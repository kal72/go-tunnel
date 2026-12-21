package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
	"golang.org/x/net/dns/dnsmessage"
	wgtun "golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"gotunnel/internal/shared/netutil"
	"gotunnel/internal/shared/protocol"
)

const (
	tunMTU      = 1400
	tunLocalIP  = "198.18.0.1"
	tunPeerIP   = "198.18.0.2"
	tunMaskBits = 15
	nicID       = tcpip.NICID(1)
	pktOffset   = 16
)

// DialFunc dials a remote target ("host:port" or protocol.ShareDNSTarget) over the Yamux share session.
type DialFunc func(target string) (io.ReadWriteCloser, error)

// Config configures the L3 TUN engine.
type Config struct {
	Dial       DialFunc
	Logger     *zap.Logger
	TunnelHost string
	BypassIPs  []string
	Routes     []string
	EnableDNS  bool
}

// Engine manages the OS TUN device, gVisor userspace TCP/IP stack, and OS routing lifecycle.
type Engine struct {
	dev     wgtun.Device
	ep      *channel.Endpoint
	stk     *stack.Stack
	cleanup func()
	cancel  context.CancelFunc
	devName string
	cfg     Config
	once    sync.Once
}

// Start creates the OS TUN interface, configures OS routing, and starts forwarding TCP + DNS traffic.
func Start(cfg Config) (*Engine, error) {
	if cfg.Dial == nil {
		return nil, errors.New("tun dial function is required")
	}
	if cfg.Logger == nil {
		cfg.Logger = zap.NewNop()
	}

	routes, err := NormalizeRoutes(cfg.Routes)
	if err != nil {
		return nil, err
	}
	cfg.Routes = routes

	dev, err := wgtun.CreateTUN(defaultTUNName(), tunMTU)
	if err != nil {
		return nil, fmt.Errorf("create TUN device (requires sudo/Administrator): %w", err)
	}
	name, err := dev.Name()
	if err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("read TUN device name: %w", err)
	}

	ep := channel.New(512, tunMTU, "")
	stk, err := buildNetstack(ep, cfg.Dial, cfg.Logger)
	if err != nil {
		_ = dev.Close()
		ep.Close()
		return nil, err
	}

	bypassIPs := cfg.BypassIPs
	if len(bypassIPs) == 0 {
		bypassIPs = ResolveBypassIPs(cfg.TunnelHost)
	}
	cleanup, err := configureOSRoutes(name, bypassIPs, cfg.Routes, cfg.EnableDNS, cfg.Logger)
	if err != nil {
		stk.Close()
		ep.Close()
		_ = dev.Close()
		return nil, fmt.Errorf("configure OS routes on %s: %w", name, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	eng := &Engine{
		cfg:     cfg,
		dev:     dev,
		devName: name,
		ep:      ep,
		stk:     stk,
		cleanup: cleanup,
		cancel:  cancel,
	}

	go eng.pumpTUNToStack(ctx)
	go eng.pumpStackToTUN(ctx)

	cfg.Logger.Info("[tun] transparent VPN interface active",
		zap.String("device", name),
		zap.String("ip", tunLocalIP),
		zap.Strings("routes", cfg.Routes),
		zap.Bool("dns", cfg.EnableDNS),
	)

	return eng, nil
}

// Close tears down routes, closes the TUN device, and stops the userspace stack.
func (e *Engine) Close() error {
	e.once.Do(func() {
		if e.cancel != nil {
			e.cancel()
		}
		if e.cleanup != nil {
			e.cleanup()
		}
		if e.stk != nil {
			e.stk.Close()
		}
		if e.ep != nil {
			e.ep.Close()
		}
		if e.dev != nil {
			_ = e.dev.Close()
		}
		if e.cfg.Logger != nil {
			e.cfg.Logger.Info("[tun] interface stopped and routes restored", zap.String("device", e.devName))
		}
	})
	return nil
}

// DeviceName returns the OS-assigned TUN interface name (e.g. utun5, gotunnel0, GoTunnel).
func (e *Engine) DeviceName() string {
	return e.devName
}

// NormalizeRoutes validates and expands CIDR route strings.
// Empty input defaults to "0.0.0.0/0", which is safely split into "0.0.0.0/1" and "128.0.0.0/1"
// so the OS default route is preserved.
func NormalizeRoutes(raw []string) ([]string, error) {
	var out []string
	for _, r := range raw {
		for _, part := range strings.Split(r, ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			_, ipNet, err := net.ParseCIDR(p)
			if err != nil {
				return nil, fmt.Errorf("invalid route CIDR %q: %w", p, err)
			}
			if ipNet.String() == "0.0.0.0/0" {
				out = append(out, "0.0.0.0/1", "128.0.0.0/1")
				continue
			}
			out = append(out, ipNet.String())
		}
	}
	if len(out) == 0 {
		return []string{"0.0.0.0/1", "128.0.0.0/1"}, nil
	}
	return out, nil
}

// ResolveBypassIPs resolves a tunnel host ("host:port", "host", or IP) to unique IPv4 addresses.
// Calling this before configuring OS TUN routes/DNS guarantees both OS bypass routes and direct
// IP dialing target the exact same addresses without triggering DNS lookups through the TUN.
func ResolveBypassIPs(tunnelHost string) []string {
	host := strings.TrimSpace(tunnelHost)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return []string{ip4.String()}
		}
		return nil
	}
	lookupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(lookupCtx, "ip", host)
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{}, len(ips))
	var out []string
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			s := ip4.String()
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				out = append(out, s)
			}
		}
	}
	return out
}

func buildNetstack(ep *channel.Endpoint, dial DialFunc, logger *zap.Logger) (*stack.Stack, error) {
	stk := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
		},
	})

	if tcpErr := stk.CreateNIC(nicID, ep); tcpErr != nil {
		stk.Close()
		return nil, fmt.Errorf("gvisor CreateNIC: %s", tcpErr)
	}
	if tcpErr := stk.SetPromiscuousMode(nicID, true); tcpErr != nil {
		stk.Close()
		return nil, fmt.Errorf("gvisor SetPromiscuousMode: %s", tcpErr)
	}
	if tcpErr := stk.SetSpoofing(nicID, true); tcpErr != nil {
		stk.Close()
		return nil, fmt.Errorf("gvisor SetSpoofing: %s", tcpErr)
	}

	stk.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	// Intercept all TCP connections arriving from the TUN device.
	tcpFwd := tcp.NewForwarder(stk, 0, 256, func(r *tcp.ForwarderRequest) {
		go func() {
			defer func() { _ = recover() }()
			handleTCPForward(r, dial, logger)
		}()
	})
	stk.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// Intercept UDP/53 DNS queries arriving from the TUN device with a local bounded cache.
	cache := newDNSCache()
	udpFwd := udp.NewForwarder(stk, func(r *udp.ForwarderRequest) bool {
		id := r.ID()
		if id.Local.Port() != 53 {
			return false
		}
		var wq waiter.Queue
		epConn, tcpErr := r.CreateEndpoint(&wq)
		if tcpErr != nil {
			return false
		}
		udpConn := gonet.NewUDPConn(&wq, epConn)
		go func() {
			defer func() { _ = recover() }()
			handleDNSUDP(udpConn, dial, cache, logger)
		}()
		return true
	})
	stk.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	return stk, nil
}

func handleTCPForward(r *tcp.ForwarderRequest, dial DialFunc, logger *zap.Logger) {
	id := r.ID()
	target := id.Local.String()

	remote, err := dial(target)
	if err != nil {
		logger.Debug("[tun] remote dial failed", zap.String("target", target), zap.Error(err))
		r.Complete(true) // send RST
		return
	}
	defer func() { _ = remote.Close() }()

	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)

	localConn := gonet.NewTCPConn(&wq, ep)
	defer func() { _ = localConn.Close() }()

	done := make(chan struct{}, 1)
	go func() {
		defer func() { _ = recover() }()
		_, _ = netutil.CopyBuffer(remote, localConn)
		_ = remote.Close()
		done <- struct{}{}
	}()
	_, _ = netutil.CopyBuffer(localConn, remote)
	_ = localConn.Close()
	<-done
}

func handleDNSUDP(conn *gonet.UDPConn, dial DialFunc, cache *dnsCache, logger *zap.Logger) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return
	}

	if cache != nil {
		if cached, hit := cache.get(buf[:n]); hit {
			_, _ = conn.Write(cached)
			return
		}
	}

	remote, err := dial(protocol.ShareDNSTarget)
	if err != nil {
		logger.Debug("[tun] remote DNS dial failed", zap.Error(err))
		if servFail, ok := buildDNSServFail(buf[:n]); ok {
			_, _ = conn.Write(servFail)
		}
		return
	}
	defer func() { _ = remote.Close() }()

	if err := protocol.WriteDNSPacket(remote, buf[:n]); err != nil {
		return
	}
	resp, err := protocol.ReadDNSPacket(remote)
	if err != nil {
		if servFail, ok := buildDNSServFail(buf[:n]); ok {
			_, _ = conn.Write(servFail)
		}
		return
	}
	if cache != nil {
		cache.set(buf[:n], resp)
	}
	_, _ = conn.Write(resp)
}

func buildDNSServFail(rawQuery []byte) ([]byte, bool) {
	var p dnsmessage.Parser
	hdr, err := p.Start(rawQuery)
	if err != nil {
		return nil, false
	}
	q, err := p.Question()
	if err != nil {
		return nil, false
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 hdr.ID,
			Response:           true,
			RecursionDesired:   hdr.RecursionDesired,
			RecursionAvailable: true,
			RCode:              dnsmessage.RCodeServerFailure,
		},
		Questions: []dnsmessage.Question{q},
	}
	packed, err := msg.Pack()
	if err != nil {
		return nil, false
	}
	return packed, true
}

func (e *Engine) pumpTUNToStack(ctx context.Context) {
	defer func() { _ = recover() }()

	batch := e.dev.BatchSize()
	if batch < 1 {
		batch = 1
	}
	bufs := make([][]byte, batch)
	sizes := make([]int, batch)
	for i := range bufs {
		bufs[i] = make([]byte, pktOffset+tunMTU+64)
	}

	for {
		n, err := e.dev.Read(bufs, sizes, pktOffset)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				return
			}
		}
		for i := 0; i < n; i++ {
			pktLen := sizes[i]
			if pktLen <= 0 {
				continue
			}
			raw := bufs[i][pktOffset : pktOffset+pktLen]
			var proto tcpip.NetworkProtocolNumber
			switch header.IPVersion(raw) {
			case header.IPv4Version:
				proto = ipv4.ProtocolNumber
			case header.IPv6Version:
				proto = ipv6.ProtocolNumber
			default:
				continue
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(raw),
			})
			e.ep.InjectInbound(proto, pkt)
			pkt.DecRef()
		}
	}
}

func (e *Engine) pumpStackToTUN(ctx context.Context) {
	defer func() { _ = recover() }()

	outBuf := make([]byte, pktOffset+tunMTU+64)
	bufs := [][]byte{outBuf}

	for {
		pkt := e.ep.ReadContext(ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		n, _ := view.Read(outBuf[pktOffset:])
		view.Release()
		pkt.DecRef()

		if n <= 0 {
			continue
		}
		bufs[0] = outBuf[:pktOffset+n]
		if _, err := e.dev.Write(bufs, pktOffset); err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
		}
	}
}
