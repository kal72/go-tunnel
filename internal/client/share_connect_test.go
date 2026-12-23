package client

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"

	"gotunnel/internal/shared/protocol"
)

func TestParseCIDRList(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		input   string
		wantLen int
		wantErr bool
	}{
		{name: "empty", input: "", wantLen: 0, wantErr: false},
		{name: "single CIDR", input: "192.168.1.0/24", wantLen: 1, wantErr: false},
		{name: "multiple CIDRs with spaces", input: "192.168.1.0/24, 10.0.0.0/8 ", wantLen: 2, wantErr: false},
		{name: "invalid CIDR", input: "192.168.1.1", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseCIDRList(tt.input)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Len(t, got, tt.wantLen)
		})
	}
}

func TestResolveTunnelEndpointAndPreResolvedDialAddrs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		input    string
		wantDial string
		wantHost string
		wantPort string
	}{
		{
			name:     "hostname without port defaults to 443",
			input:    "ts.gotunnel.example.com",
			wantDial: "ts.gotunnel.example.com:443",
			wantHost: "ts.gotunnel.example.com",
			wantPort: "443",
		},
		{
			name:     "hostname with explicit port",
			input:    "ts.gotunnel.example.com:9443",
			wantDial: "ts.gotunnel.example.com:9443",
			wantHost: "ts.gotunnel.example.com",
			wantPort: "9443",
		},
		{
			name:     "IPv4 literal without port",
			input:    "203.0.113.5",
			wantDial: "203.0.113.5:443",
			wantHost: "203.0.113.5",
			wantPort: "443",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dialAddr, host, port := resolveTunnelEndpoint(tt.input)
			assert.Equal(t, tt.wantDial, dialAddr)
			assert.Equal(t, tt.wantHost, host)
			assert.Equal(t, tt.wantPort, port)
		})
	}

	addrs := buildPreResolvedDialAddrs("ts.gotunnel.example.com", "443", []string{"203.0.113.5", "203.0.113.6"})
	assert.Equal(t, []string{"203.0.113.5:443", "203.0.113.6:443"}, addrs)
}

func TestShareAgent_ResolveAndCheckTarget(t *testing.T) {
	t.Parallel()

	cidrs, err := ParseCIDRList("127.0.0.0/8,192.168.1.0/24")
	require.NoError(t, err)

	tests := []struct {
		name    string
		cidrs   []net.IPNet
		target  string
		wantErr bool
	}{
		{name: "unrestricted allows public IP", cidrs: nil, target: "1.1.1.1:443", wantErr: false},
		{name: "restricted allows loopback", cidrs: cidrs, target: "127.0.0.1:8080", wantErr: false},
		{name: "restricted allows LAN", cidrs: cidrs, target: "192.168.1.50:22", wantErr: false},
		{name: "restricted blocks public IP", cidrs: cidrs, target: "8.8.8.8:53", wantErr: true},
		{name: "invalid host:port rejected", cidrs: cidrs, target: "missingport", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			agent := NewShareAgent(&ShareConfig{AllowedCIDRs: tt.cidrs})
			_, checkErr := agent.resolveAndCheckTarget(tt.target)
			if tt.wantErr {
				require.Error(t, checkErr)
				return
			}
			require.NoError(t, checkErr)
		})
	}
}

func startLocalEchoTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				buf := make([]byte, 128)
				n, _ := conn.Read(buf)
				_, _ = conn.Write([]byte("echo:" + string(buf[:n])))
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestShareAgent_HandleDialStream(t *testing.T) {
	t.Parallel()

	echoAddr := startLocalEchoTCP(t)
	cidrs, err := ParseCIDRList("127.0.0.0/8")
	require.NoError(t, err)
	agent := NewShareAgent(&ShareConfig{AllowedCIDRs: cidrs})

	t.Run("allowed target dials and relays", func(t *testing.T) {
		t.Parallel()
		c1, c2 := net.Pipe()
		t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })

		go agent.handleDialStream(c2)

		require.NoError(t, protocol.WriteDataHeader(c1, echoAddr))
		require.NoError(t, protocol.ReadDialStatus(c1))
		_, err := io.WriteString(c1, "ping")
		require.NoError(t, err)

		resp, err := io.ReadAll(c1)
		require.NoError(t, err)
		assert.Equal(t, "echo:ping", string(resp))
	})

	t.Run("blocked target returns dial error", func(t *testing.T) {
		t.Parallel()
		c1, c2 := net.Pipe()
		t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })

		go agent.handleDialStream(c2)

		require.NoError(t, protocol.WriteDataHeader(c1, "8.8.8.8:443"))
		err := protocol.ReadDialStatus(c1)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "blocked by --allow")
	})
}

func TestConnectAgent_AutoDetectSOCKS5AndHTTPConnect(t *testing.T) {
	t.Parallel()

	echoAddr := startLocalEchoTCP(t)
	_, portStr, err := net.SplitHostPort(echoAddr)
	require.NoError(t, err)
	echoPort, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	agent := NewConnectAgent(&ConnectConfig{ShareName: "office-lan"})
	agent.dialFunc = func(target string) (io.ReadWriteCloser, error) {
		return net.DialTimeout("tcp", target, 2*time.Second)
	}

	t.Run("SOCKS5 IPv4 connect", func(t *testing.T) {
		t.Parallel()
		c1, c2 := net.Pipe()
		t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })

		go agent.handleLocalConn(c2)

		// Greeting: VER=5, NMETHODS=1, NO_AUTH=0
		_, err := c1.Write([]byte{0x05, 0x01, 0x00})
		require.NoError(t, err)
		reply := make([]byte, 2)
		_, err = io.ReadFull(c1, reply)
		require.NoError(t, err)
		require.Equal(t, []byte{0x05, 0x00}, reply)

		// Request: VER=5, CMD=CONNECT(1), RSV=0, ATYP=IPv4(1), 127.0.0.1, port
		req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
		binary.BigEndian.PutUint16(req[8:], uint16(echoPort))
		_, err = c1.Write(req)
		require.NoError(t, err)

		respHdr := make([]byte, 10)
		_, err = io.ReadFull(c1, respHdr)
		require.NoError(t, err)
		require.Equal(t, byte(0x00), respHdr[1])

		_, err = io.WriteString(c1, "via-socks5")
		require.NoError(t, err)
		data, err := io.ReadAll(c1)
		require.NoError(t, err)
		assert.Equal(t, "echo:via-socks5", string(data))
	})

	t.Run("HTTP CONNECT proxy", func(t *testing.T) {
		t.Parallel()
		c1, c2 := net.Pipe()
		t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })

		go agent.handleLocalConn(c2)

		_, err := io.WriteString(c1, "CONNECT "+echoAddr+" HTTP/1.1\r\nHost: "+echoAddr+"\r\n\r\n")
		require.NoError(t, err)

		br := bufio.NewReader(c1)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)

		_, err = io.WriteString(c1, "via-http-connect")
		require.NoError(t, err)
		data, err := io.ReadAll(br)
		require.NoError(t, err)
		assert.Equal(t, "echo:via-http-connect", string(data))
	})
}

func TestShareAgent_HandleDNSStream(t *testing.T) {
	t.Parallel()

	agent := NewShareAgent(&ShareConfig{})
	c1, c2 := net.Pipe()
	t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })

	go agent.handleDialStream(c2)

	require.NoError(t, protocol.WriteDataHeader(c1, protocol.ShareDNSTarget))
	require.NoError(t, protocol.ReadDialStatus(c1))

	queryMsg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 4242, RecursionDesired: true},
		Questions: []dnsmessage.Question{
			{
				Name:  dnsmessage.MustNewName("localhost."),
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
			},
		},
	}
	rawQ, err := queryMsg.Pack()
	require.NoError(t, err)
	require.NoError(t, protocol.WriteDNSPacket(c1, rawQ))

	rawResp, err := protocol.ReadDNSPacket(c1)
	require.NoError(t, err)

	var resp dnsmessage.Message
	require.NoError(t, resp.Unpack(rawResp))
	assert.Equal(t, uint16(4242), resp.Header.ID)
	assert.True(t, resp.Header.Response)
}

func TestConnectAgent_ConnectedDetail(t *testing.T) {
	t.Parallel()

	t.Run("proxy mode defaults to 127.0.0.1:1080", func(t *testing.T) {
		t.Parallel()
		agent := NewConnectAgent(&ConnectConfig{EnableTUN: false})
		assert.Equal(t, "127.0.0.1:1080", agent.cfg.ListenAddr)
		assert.Equal(t, "127.0.0.1:1080", agent.connectedDetail())
	})

	t.Run("TUN mode omits proxy address and formats route summary", func(t *testing.T) {
		t.Parallel()
		agent := NewConnectAgent(&ConnectConfig{
			EnableTUN: true,
			Routes:    []string{"192.168.1.0/24"},
			EnableDNS: true,
		})
		assert.Empty(t, agent.cfg.ListenAddr)
		assert.Equal(t, "TUN active · routes: 192.168.1.0/24 · remote DNS", agent.connectedDetail())
	})
}
