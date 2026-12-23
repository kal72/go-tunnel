package client

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"gotunnel/internal/client/tun"
	"gotunnel/internal/shared/netutil"
	"gotunnel/internal/shared/protocol"
)

// ConnectConfig configures a private network consumer agent (`gotunnel connect`).
type ConnectConfig struct {
	TunnelAddr    string
	AuthToken     string
	ShareName     string
	ListenAddr    string
	Routes        []string
	SkipTLSVerify bool
	EnableTUN     bool
	EnableDNS     bool
}

// ConnectAgent exposes a local auto-detect SOCKS5 + HTTP proxy forwarded to a remote ShareAgent.
type ConnectAgent struct {
	cfg       *ConnectConfig
	logger    *zap.Logger
	onStatus  StatusHandler
	session   *yamux.Session
	dialFunc  func(target string) (io.ReadWriteCloser, error) // optional override for tests
	dialAddrs []string                                        // pre-resolved ip:port targets for TUN mode to avoid DNS deadlock on reconnect
	mu        sync.RWMutex
}

// SetLogger overrides the logger used by the connect agent.
func (c *ConnectAgent) SetLogger(l *zap.Logger) {
	if l == nil {
		return
	}
	c.mu.Lock()
	c.logger = l
	c.mu.Unlock()
}

// SetStatusHandler registers a callback invoked on lifecycle state changes.
func (c *ConnectAgent) SetStatusHandler(fn StatusHandler) {
	c.mu.Lock()
	c.onStatus = fn
	c.mu.Unlock()
}

func (c *ConnectAgent) getLogger() *zap.Logger {
	c.mu.RLock()
	l := c.logger
	c.mu.RUnlock()
	return l
}

func (c *ConnectAgent) emitStatus(state, detail string) {
	c.mu.RLock()
	fn := c.onStatus
	c.mu.RUnlock()
	if fn != nil {
		fn(state, detail)
	}
}

// FormatTUNRouteSummary formats a human-readable status summary for an active TUN VPN session.
func FormatTUNRouteSummary(routes []string, enableDNS bool) string {
	r := "0.0.0.0/0 (full exit)"
	if len(routes) > 0 {
		r = strings.Join(routes, ", ")
	}
	if enableDNS {
		return fmt.Sprintf("TUN active · routes: %s · remote DNS", r)
	}
	return "TUN active · routes: " + r
}

func (c *ConnectAgent) connectedDetail() string {
	if c.cfg.EnableTUN {
		return FormatTUNRouteSummary(c.cfg.Routes, c.cfg.EnableDNS)
	}
	return c.cfg.ListenAddr
}

// NewConnectAgent creates a new ConnectAgent.
func NewConnectAgent(cfg *ConnectConfig) *ConnectAgent {
	if !cfg.EnableTUN && cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:1080"
	}

	zapCfg := zap.NewProductionConfig()
	zapCfg.Encoding = "console"
	zapCfg.DisableStacktrace = true
	zapCfg.DisableCaller = true
	zapCfg.EncoderConfig.EncodeLevel = zapcore.CapitalColorLevelEncoder
	zapCfg.EncoderConfig.EncodeTime = zapcore.RFC3339TimeEncoder
	logger, _ := zapCfg.Build()

	return &ConnectAgent{
		cfg:    cfg,
		logger: logger,
	}
}

// RunForever starts either the transparent L3 TUN interface (--tun) or the local SOCKS5/HTTP proxy.
func (c *ConnectAgent) RunForever() error {
	return c.Run(context.Background())
}

// Run starts the connect agent and stops cleanly when ctx is cancelled (restoring TUN routes if active).
func (c *ConnectAgent) Run(ctx context.Context) error {
	if c.cfg.EnableTUN {
		return c.runTUN(ctx)
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", c.cfg.ListenAddr)
	if err != nil {
		c.emitStatus("error", err.Error())
		return fmt.Errorf("listen local proxy %s: %w", c.cfg.ListenAddr, err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		defer func() { _ = recover() }()
		<-ctx.Done()
		_ = ln.Close()
	}()

	c.getLogger().Info("[connect] local SOCKS5/HTTP proxy listening",
		zap.String("listen", c.cfg.ListenAddr),
		zap.String("share", c.cfg.ShareName),
	)
	c.emitStatus("connecting", c.cfg.ListenAddr)

	go func() {
		defer func() { _ = recover() }()
		c.maintainSession(ctx)
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				c.emitStatus("stopped", "")
				return nil
			}
			c.getLogger().Warn("[connect] accept error", zap.Error(err))
			continue
		}
		go func(localConn net.Conn) {
			defer func() { _ = recover() }()
			c.handleLocalConn(localConn)
		}(conn)
	}
}

func (c *ConnectAgent) runTUN(ctx context.Context) error {
	// Resolve the tunnel server IP(s) BEFORE configuring OS TUN routes and DNS.
	// Once TUN sets OS DNS to 198.18.0.2 and routes 0.0.0.0/0 into TUN, any hostname lookup
	// while disconnected would deadlock waiting on TUN DNS. Dialing the pre-resolved bypass
	// IP directly (with tls.Config.ServerName set to the original hostname) eliminates this.
	_, host, port := resolveTunnelEndpoint(c.cfg.TunnelAddr)
	bypassIPs := tun.ResolveBypassIPs(c.cfg.TunnelAddr)
	dialAddrs := buildPreResolvedDialAddrs(host, port, bypassIPs)
	if len(dialAddrs) == 0 {
		return fmt.Errorf("failed to resolve tunnel server %q before starting TUN", c.cfg.TunnelAddr)
	}
	c.dialAddrs = dialAddrs

	eng, err := tun.Start(tun.Config{
		Dial:       c.dialRemote,
		Logger:     c.logger,
		TunnelHost: c.cfg.TunnelAddr,
		BypassIPs:  bypassIPs,
		Routes:     c.cfg.Routes,
		EnableDNS:  c.cfg.EnableDNS,
	})
	if err != nil {
		return err
	}
	defer func() { _ = eng.Close() }()

	c.emitStatus("connecting", "Connecting to share "+c.cfg.ShareName+"...")

	go func() {
		defer func() { _ = recover() }()
		c.maintainSession(ctx)
	}()

	<-ctx.Done()
	return nil
}

func (c *ConnectAgent) maintainSession(ctx context.Context) {
	backoff := 1 * time.Second
	maxBackoff := 30 * time.Second

	for {
		if ctx.Err() != nil {
			return
		}
		start := time.Now()
		if err := c.connectOnce(ctx); err != nil {
			if ctx.Err() != nil {
				c.emitStatus("stopped", "")
				return
			}
			c.getLogger().Error("[connect] tunnel error", zap.Error(err))
			c.emitStatus("error", err.Error())
		}
		if time.Since(start) > 30*time.Second {
			backoff = 1 * time.Second
		}

		n, _ := rand.Int(rand.Reader, big.NewInt(int64(backoff/2+1)))
		jitter := time.Duration(n.Int64())
		sleepDuration := backoff + jitter

		c.getLogger().Info("[connect] reconnecting after backoff", zap.Duration("sleep", sleepDuration))
		c.emitStatus("reconnecting", fmt.Sprintf("retrying in %s", sleepDuration.Round(time.Millisecond)))
		select {
		case <-ctx.Done():
			return
		case <-time.After(sleepDuration):
		}

		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (c *ConnectAgent) connectOnce(ctx context.Context) error {
	dialAddr, serverName, _ := resolveTunnelEndpoint(c.cfg.TunnelAddr)

	tlsCfg := &tls.Config{
		InsecureSkipVerify: c.cfg.SkipTLSVerify, //nolint:gosec // controlled by server TLS config
		ServerName:         serverName,
	}

	conn, err := c.dialTunnel(ctx, dialAddr, tlsCfg)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	netutil.SetTCPNoDelay(conn)
	sess, err := yamux.Client(conn, netutil.YamuxConfig())
	if err != nil {
		return err
	}
	defer func() {
		c.setSession(nil)
		_ = sess.Close()
	}()

	go func() {
		<-ctx.Done()
		_ = sess.Close()
	}()

	ctrl, err := sess.OpenStream()
	if err != nil {
		return err
	}

	req := protocol.ShareConnectMessage{
		Type:      protocol.MsgTypeConnectShare,
		ShareName: c.cfg.ShareName,
		AuthToken: c.cfg.AuthToken,
	}
	if err := protocol.SendJSON(ctrl, req); err != nil {
		return err
	}

	ack, err := protocol.ReadJSON(ctrl)
	if err != nil {
		return err
	}
	if ok, _ := ack["ok"].(bool); !ok {
		errMsg, _ := protocol.GetString(ack, "error")
		return errors.New("connect_share failed: " + errMsg)
	}

	c.setSession(sess)
	c.getLogger().Info("[connect] connected to share", zap.String("share", c.cfg.ShareName))
	c.emitStatus("connected", c.connectedDetail())

	for {
		m, rErr := protocol.ReadJSON(ctrl)
		if rErr != nil {
			return rErr
		}
		if t, _ := protocol.GetString(m, "type"); t == protocol.MsgTypePing {
			_ = protocol.SendJSON(ctrl, protocol.PongMessage{Type: protocol.MsgTypePong, Ts: protocol.NowMillis()})
		}
	}
}

func (c *ConnectAgent) setSession(sess *yamux.Session) {
	c.mu.Lock()
	c.session = sess
	c.mu.Unlock()
}

func resolveTunnelEndpoint(raw string) (dialAddr, host, port string) {
	addr := strings.TrimSpace(raw)
	if h, p, err := net.SplitHostPort(addr); err == nil {
		return addr, h, p
	}
	return net.JoinHostPort(addr, "443"), addr, "443"
}

func buildPreResolvedDialAddrs(host, port string, bypassIPs []string) []string {
	if len(bypassIPs) > 0 {
		out := make([]string, 0, len(bypassIPs))
		for _, ip := range bypassIPs {
			out = append(out, net.JoinHostPort(ip, port))
		}
		return out
	}
	if ip := net.ParseIP(host); ip != nil {
		return []string{net.JoinHostPort(ip.String(), port)}
	}
	lookupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(lookupCtx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, net.JoinHostPort(ip.String(), port))
	}
	return out
}

func (c *ConnectAgent) dialTunnel(ctx context.Context, fallbackAddr string, tlsCfg *tls.Config) (net.Conn, error) {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 30 * time.Second},
		Config:    tlsCfg,
	}
	if len(c.dialAddrs) == 0 {
		return dialer.DialContext(ctx, "tcp", fallbackAddr)
	}
	var lastErr error
	for _, addr := range c.dialAddrs {
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func (c *ConnectAgent) dialRemote(target string) (io.ReadWriteCloser, error) {
	if c.dialFunc != nil {
		return c.dialFunc(target)
	}

	c.mu.RLock()
	sess := c.session
	c.mu.RUnlock()

	if sess == nil || sess.IsClosed() {
		return nil, errors.New("not connected to share provider")
	}

	stream, err := sess.OpenStream()
	if err != nil {
		return nil, err
	}

	if err := protocol.WriteDataHeader(stream, target); err != nil {
		_ = stream.Close()
		return nil, err
	}
	if err := protocol.ReadDialStatus(stream); err != nil {
		_ = stream.Close()
		return nil, err
	}
	return stream, nil
}

func (c *ConnectAgent) handleLocalConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	netutil.SetTCPNoDelay(conn)

	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}

	if first[0] == 0x05 {
		c.handleSOCKS5(conn, br)
		return
	}
	c.handleHTTPProxy(conn, br)
}

// handleSOCKS5 implements RFC 1928 SOCKS5 (No-Auth + CONNECT for IPv4, Domain, IPv6).
func (c *ConnectAgent) handleSOCKS5(conn net.Conn, br *bufio.Reader) {
	// Greeting: [VER=0x05][NMETHODS][METHODS...]
	ver, err := br.ReadByte()
	if err != nil || ver != 0x05 {
		return
	}
	nMethods, err := br.ReadByte()
	if err != nil {
		return
	}
	methods := make([]byte, int(nMethods))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// Reply: No authentication required (0x00)
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request header: [VER][CMD][RSV][ATYP]
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return
	}
	if hdr[0] != 0x05 || hdr[1] != 0x01 {
		// Command not supported (0x07)
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch hdr[3] {
	case 0x01: // IPv4
		addr := make([]byte, 4)
		if _, err := io.ReadFull(br, addr); err != nil {
			return
		}
		host = net.IP(addr).String()
	case 0x03: // Domain name (resolved remotely by ShareAgent)
		dLen, err := br.ReadByte()
		if err != nil {
			return
		}
		domain := make([]byte, int(dLen))
		if _, err := io.ReadFull(br, domain); err != nil {
			return
		}
		host = string(domain)
	case 0x04: // IPv6
		addr := make([]byte, 16)
		if _, err := io.ReadFull(br, addr); err != nil {
			return
		}
		host = net.IP(addr).String()
	default:
		// Address type not supported (0x08)
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf)
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	remote, err := c.dialRemote(target)
	if err != nil {
		c.logger.Warn("[connect] socks5 dial failed", zap.String("target", target), zap.Error(err))
		// General SOCKS server failure (0x01)
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer func() { _ = remote.Close() }()

	// Success reply (0x00)
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	relayBidirectional(conn, br, remote)
}

// handleHTTPProxy supports HTTP CONNECT (HTTPS/TCP) and plain HTTP forward proxy requests.
func (c *ConnectAgent) handleHTTPProxy(conn net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	defer func() { _ = req.Body.Close() }()

	if req.Method == http.MethodConnect {
		target := req.Host
		if !strings.Contains(target, ":") {
			target = net.JoinHostPort(target, "443")
		}
		remote, err := c.dialRemote(target)
		if err != nil {
			c.logger.Warn("[connect] http connect failed", zap.String("target", target), zap.Error(err))
			_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
			return
		}
		defer func() { _ = remote.Close() }()

		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		relayBidirectional(conn, br, remote)
		return
	}

	// Plain HTTP proxy request (e.g. GET http://example.com/path HTTP/1.1)
	target := req.Host
	if target == "" {
		target = req.URL.Host
	}
	if target == "" {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}
	if _, _, splitErr := net.SplitHostPort(target); splitErr != nil {
		target = net.JoinHostPort(target, "80")
	}

	remote, err := c.dialRemote(target)
	if err != nil {
		c.logger.Warn("[connect] http proxy failed", zap.String("target", target), zap.Error(err))
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer func() { _ = remote.Close() }()

	req.RequestURI = ""
	req.Close = true
	req.Header.Del("Proxy-Connection")
	req.Header.Set("Connection", "close")
	if err := req.Write(remote); err != nil {
		return
	}
	_, _ = netutil.CopyBuffer(conn, remote)
}

func relayBidirectional(localConn net.Conn, localReader io.Reader, remote io.ReadWriteCloser) {
	done := make(chan struct{}, 1)
	go func() {
		defer func() { _ = recover() }()
		_, _ = netutil.CopyBuffer(remote, localReader)
		_ = remote.Close()
		done <- struct{}{}
	}()
	_, _ = netutil.CopyBuffer(localConn, remote)
	_ = localConn.Close()
	<-done
}
