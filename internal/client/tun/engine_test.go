package tun

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
)

func TestNormalizeRoutes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		input   []string
		want    []string
		wantErr bool
	}{
		{
			name:  "single LAN CIDR",
			input: []string{"192.168.1.0/24"},
			want:  []string{"192.168.1.0/24"},
		},
		{
			name:  "full exit splits default route into two halves",
			input: []string{"0.0.0.0/0"},
			want:  []string{"0.0.0.0/1", "128.0.0.0/1"},
		},
		{
			name:  "comma separated multiple CIDRs",
			input: []string{"192.168.1.0/24, 10.0.0.0/8"},
			want:  []string{"192.168.1.0/24", "10.0.0.0/8"},
		},
		{
			name:  "empty routes defaults to full exit",
			input: nil,
			want:  []string{"0.0.0.0/1", "128.0.0.0/1"},
		},
		{
			name:    "invalid CIDR rejected",
			input:   []string{"not-a-cidr"},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := NormalizeRoutes(tt.input)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestResolveBypassIPs(t *testing.T) {
	t.Parallel()

	assert.Equal(t, []string{"203.0.113.10"}, ResolveBypassIPs("203.0.113.10:443"))
	assert.Equal(t, []string{"203.0.113.10"}, ResolveBypassIPs("203.0.113.10"))
	assert.Nil(t, ResolveBypassIPs(""))
	assert.Nil(t, ResolveBypassIPs("2001:db8::1"))
}

func TestBuildDNSServFail(t *testing.T) {
	t.Parallel()

	q := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x1234, RecursionDesired: true},
		Questions: []dnsmessage.Question{
			{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
		},
	}
	raw, err := q.Pack()
	require.NoError(t, err)

	resp, ok := buildDNSServFail(raw)
	require.True(t, ok)

	var p dnsmessage.Parser
	hdr, err := p.Start(resp)
	require.NoError(t, err)
	assert.Equal(t, uint16(0x1234), hdr.ID)
	assert.True(t, hdr.Response)
	assert.Equal(t, dnsmessage.RCodeServerFailure, hdr.RCode)

	_, ok = buildDNSServFail([]byte("bad"))
	assert.False(t, ok)
}

func TestBuildNetstack(t *testing.T) {
	t.Parallel()

	ep := channel.New(64, tunMTU, "")
	t.Cleanup(func() { ep.Close() })

	stk, err := buildNetstack(ep, nil, zap.NewNop())
	require.NoError(t, err)
	t.Cleanup(func() { stk.Close() })

	assert.True(t, stk.HasNIC(nicID))
}
