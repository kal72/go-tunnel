package client

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"golang.org/x/net/dns/dnsmessage"

	"gotunnel/internal/shared/netutil"
	"gotunnel/internal/shared/protocol"
)

// ShareConfig configures a private network share provider agent (`gotunnel share`).
type ShareConfig struct {
	TunnelAddr    string
	AuthToken     string
	ShareName     string
	AllowedCIDRs  []net.IPNet
	SkipTLSVerify bool
}

// ParseCIDRList parses a comma-separated list of CIDR strings (e.g. "192.168.1.0/24,10.0.0.0/8").
func ParseCIDRList(raw string) ([]net.IPNet, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	cidrs := make([]net.IPNet, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(p)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", p, err)
		}
		cidrs = append(cidrs, *ipNet)
	}
	return cidrs, nil
}

// ShareAgent exposes the local network and internet exit from this host over Yamux.
type ShareAgent struct {
	cfg      *ShareConfig
	logger   *zap.Logger
	onStatus StatusHandler
	mu       sync.RWMutex
}

// SetLogger overrides the logger used by the share agent.
func (a *ShareAgent) SetLogger(l *zap.Logger) {
	if l == nil {
		return
	}
	a.mu.Lock()
	a.logger = l
	a.mu.Unlock()
}

// SetStatusHandler registers a callback invoked on lifecycle state changes.
func (a *ShareAgent) SetStatusHandler(fn StatusHandler) {
	a.mu.Lock()
	a.onStatus = fn
	a.mu.Unlock()
}

func (a *ShareAgent) getLogger() *zap.Logger {
	a.mu.RLock()
	l := a.logger
	a.mu.RUnlock()
	return l
}

func (a *ShareAgent) emitStatus(state, detail string) {
	a.mu.RLock()
	fn := a.onStatus
	a.mu.RUnlock()
	if fn != nil {
		fn(state, detail)
	}
}

// NewShareAgent creates a new ShareAgent.
func NewShareAgent(cfg *ShareConfig) *ShareAgent {
	zapCfg := zap.NewProductionConfig()
	zapCfg.Encoding = "console"
	zapCfg.DisableStacktrace = true
	zapCfg.DisableCaller = true
	zapCfg.EncoderConfig.EncodeLevel = zapcore.CapitalColorLevelEncoder
	zapCfg.EncoderConfig.EncodeTime = zapcore.RFC3339TimeEncoder
	logger, _ := zapCfg.Build()

	return &ShareAgent{
		cfg:    cfg,
		logger: logger,
	}
}

// RunForever keeps the share provider connected with jittered exponential backoff.
func (a *ShareAgent) RunForever() {
	a.Run(context.Background())
}

// Run keeps the share provider connected until ctx is cancelled.
func (a *ShareAgent) Run(ctx context.Context) {
	backoff := 1 * time.Second
	maxBackoff := 30 * time.Second

	for {
		if ctx.Err() != nil {
			a.emitStatus("stopped", "")
			return
		}

		start := time.Now()
		if err := a.runOnce(ctx); err != nil {
			if ctx.Err() != nil {
				a.emitStatus("stopped", "")
				return
			}
			a.getLogger().Error("[share] disconnected", zap.Error(err))
			a.emitStatus("error", err.Error())
		}

		if ctx.Err() != nil {
			a.emitStatus("stopped", "")
			return
		}

		if time.Since(start) > 30*time.Second {
			backoff = 1 * time.Second
		}

		n, _ := rand.Int(rand.Reader, big.NewInt(int64(backoff/2+1)))
		jitter := time.Duration(n.Int64())
		sleepDuration := backoff + jitter

		a.getLogger().Info("[share] reconnecting after backoff", zap.Duration("sleep", sleepDuration))
		a.emitStatus("reconnecting", fmt.Sprintf("retrying in %s", sleepDuration.Round(time.Millisecond)))

		timer := time.NewTimer(sleepDuration)
		select {
		case <-ctx.Done():
			timer.Stop()
			a.emitStatus("stopped", "")
			return
		case <-timer.C:
		}

		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (a *ShareAgent) runOnce(ctx context.Context) error {
	dialAddr := a.cfg.TunnelAddr
	if !strings.Contains(dialAddr, ":") {
		dialAddr += ":443"
	}

	tlsCfg := &tls.Config{
		InsecureSkipVerify: a.cfg.SkipTLSVerify, //nolint:gosec // controlled by server TLS config
		ServerName:         hostOnly(a.cfg.TunnelAddr),
	}

	a.getLogger().Info("[share] connecting to tunnel server", zap.String("server", dialAddr), zap.String("share", a.cfg.ShareName))
	a.emitStatus("connecting", dialAddr)

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 30 * time.Second},
		Config:    tlsCfg,
	}
	conn, err := dialer.DialContext(ctx, "tcp", dialAddr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	netutil.SetTCPNoDelay(conn)
	sess, err := yamux.Client(conn, netutil.YamuxConfig())
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()

	done := make(chan struct{})
	defer close(done)
	go func() {
		defer func() { _ = recover() }()
		select {
		case <-ctx.Done():
			_ = sess.Close()
		case <-done:
		}
	}()

	ctrl, err := sess.OpenStream()
	if err != nil {
		return err
	}

	reg := protocol.ShareRegisterMessage{
		Type:       protocol.MsgTypeRegisterShare,
		ShareName:  a.cfg.ShareName,
		ClientName: a.cfg.ShareName,
		AuthToken:  a.cfg.AuthToken,
	}
	if err := protocol.SendJSON(ctrl, reg); err != nil {
		return err
	}

	ack, err := protocol.ReadJSON(ctrl)
	if err != nil {
		return err
	}
	if ok, _ := ack["ok"].(bool); !ok {
		errMsg, _ := protocol.GetString(ack, "error")
		return errors.New("register_share failed: " + errMsg)
	}

	if len(a.cfg.AllowedCIDRs) == 0 {
		a.getLogger().Info("[share] active (full LAN + internet exit)", zap.String("name", a.cfg.ShareName))
		a.emitStatus("connected", "Full LAN + internet exit")
	} else {
		a.getLogger().Info("[share] active (CIDR restricted)", zap.String("name", a.cfg.ShareName), zap.Int("cidr_rules", len(a.cfg.AllowedCIDRs)))
		a.emitStatus("connected", fmt.Sprintf("Restricted (%d CIDR rules)", len(a.cfg.AllowedCIDRs)))
	}

	go func() {
		defer func() { _ = recover() }()
		for {
			m, rErr := protocol.ReadJSON(ctrl)
			if rErr != nil {
				_ = sess.Close()
				return
			}
			if t, _ := protocol.GetString(m, "type"); t == protocol.MsgTypePing {
				_ = protocol.SendJSON(ctrl, protocol.PongMessage{Type: protocol.MsgTypePong, Ts: protocol.NowMillis()})
			}
		}
	}()

	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			return err
		}
		go func(st *yamux.Stream) {
			defer func() { _ = recover() }()
			a.handleDialStream(st)
		}(stream)
	}
}

func (a *ShareAgent) handleDialStream(stream io.ReadWriteCloser) {
	defer func() { _ = stream.Close() }()

	target, err := protocol.ReadDataHeader(stream)
	if err != nil {
		return
	}

	if target == protocol.ShareDNSTarget {
		a.handleDNSStream(stream)
		return
	}

	dialTarget, err := a.resolveAndCheckTarget(target)
	if err != nil {
		a.logger.Warn("[share] blocked target", zap.String("target", target), zap.Error(err))
		_ = protocol.WriteDialStatus(stream, false, err.Error())
		return
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	localConn, err := dialer.DialContext(context.Background(), "tcp", dialTarget)
	if err != nil {
		a.logger.Warn("[share] dial failed", zap.String("target", target), zap.Error(err))
		_ = protocol.WriteDialStatus(stream, false, err.Error())
		return
	}
	defer func() { _ = localConn.Close() }()
	netutil.SetTCPNoDelay(localConn)

	if err := protocol.WriteDialStatus(stream, true, ""); err != nil {
		return
	}

	done := make(chan struct{}, 1)
	go func() {
		defer func() { _ = recover() }()
		_, _ = netutil.CopyBuffer(localConn, stream)
		_ = localConn.Close()
		done <- struct{}{}
	}()
	_, _ = netutil.CopyBuffer(stream, localConn)
	_ = stream.Close()
	<-done
}

// resolveAndCheckTarget validates the target host:port against AllowedCIDRs.
// When AllowedCIDRs is configured, DNS is resolved first and every resolved IP
// must match at least one allowed CIDR to prevent DNS-based bypasses.
func (a *ShareAgent) resolveAndCheckTarget(target string) (string, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" || port == "" {
		return "", fmt.Errorf("invalid target address: %s", target)
	}

	if len(a.cfg.AllowedCIDRs) == 0 {
		return target, nil
	}

	if ip := net.ParseIP(host); ip != nil {
		if !ipMatchesAnyCIDR(ip, a.cfg.AllowedCIDRs) {
			return "", fmt.Errorf("target IP %s blocked by --allow policy", ip.String())
		}
		return target, nil
	}

	lookupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(lookupCtx, "ip", host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("DNS lookup failed for %s", host)
	}
	for _, ip := range ips {
		if !ipMatchesAnyCIDR(ip, a.cfg.AllowedCIDRs) {
			return "", fmt.Errorf("resolved IP %s for %s blocked by --allow policy", ip.String(), host)
		}
	}

	// Dial the first validated IP directly to avoid DNS rebinding between lookup and dial.
	return net.JoinHostPort(ips[0].String(), port), nil
}

func ipMatchesAnyCIDR(ip net.IP, cidrs []net.IPNet) bool {
	for i := range cidrs {
		if cidrs[i].Contains(ip) {
			return true
		}
	}
	return false
}

// handleDNSStream resolves a single DNS wire query using the host's local OS/LAN resolver.
func (a *ShareAgent) handleDNSStream(stream io.ReadWriteCloser) {
	if err := protocol.WriteDialStatus(stream, true, ""); err != nil {
		return
	}
	rawQuery, err := protocol.ReadDNSPacket(stream)
	if err != nil {
		return
	}
	resp, err := a.resolveDNSWire(rawQuery)
	if err != nil {
		return
	}
	_ = protocol.WriteDNSPacket(stream, resp)
}

func (a *ShareAgent) resolveDNSWire(rawQuery []byte) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(rawQuery)
	if err != nil {
		return nil, err
	}
	q, err := p.Question()
	if err != nil {
		return nil, err
	}

	respHdr := dnsmessage.Header{
		ID:                 hdr.ID,
		Response:           true,
		RecursionDesired:   hdr.RecursionDesired,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	}

	host := strings.TrimSuffix(q.Name.String(), ".")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var answers []dnsmessage.Resource
	switch q.Type {
	case dnsmessage.TypeA:
		ips, lookupErr := net.DefaultResolver.LookupIP(ctx, "ip4", host)
		if lookupErr != nil {
			respHdr.RCode = dnsmessage.RCodeNameError
		} else {
			for _, ip := range ips {
				ip4 := ip.To4()
				if ip4 == nil {
					continue
				}
				if len(a.cfg.AllowedCIDRs) > 0 && !ipMatchesAnyCIDR(ip4, a.cfg.AllowedCIDRs) {
					continue
				}
				var addr [4]byte
				copy(addr[:], ip4)
				answers = append(answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{
						Name:  q.Name,
						Type:  dnsmessage.TypeA,
						Class: dnsmessage.ClassINET,
						TTL:   60,
					},
					Body: &dnsmessage.AResource{A: addr},
				})
			}
		}
	case dnsmessage.TypeAAAA:
		ips, lookupErr := net.DefaultResolver.LookupIP(ctx, "ip6", host)
		if lookupErr != nil {
			respHdr.RCode = dnsmessage.RCodeNameError
		} else {
			for _, ip := range ips {
				ip16 := ip.To16()
				if ip16 == nil || ip.To4() != nil {
					continue
				}
				if len(a.cfg.AllowedCIDRs) > 0 && !ipMatchesAnyCIDR(ip16, a.cfg.AllowedCIDRs) {
					continue
				}
				var addr [16]byte
				copy(addr[:], ip16)
				answers = append(answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{
						Name:  q.Name,
						Type:  dnsmessage.TypeAAAA,
						Class: dnsmessage.ClassINET,
						TTL:   60,
					},
					Body: &dnsmessage.AAAAResource{AAAA: addr},
				})
			}
		}
	default:
		// Return empty NOERROR for unsupported record types (e.g. HTTPS/SVCB).
	}

	msg := dnsmessage.Message{
		Header:    respHdr,
		Questions: []dnsmessage.Question{q},
		Answers:   answers,
	}
	return msg.Pack()
}
