package tun

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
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
			name:    "empty routes rejected",
			input:   nil,
			wantErr: true,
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

func TestBuildNetstack(t *testing.T) {
	t.Parallel()

	ep := channel.New(64, tunMTU, "")
	t.Cleanup(func() { ep.Close() })

	stk, err := buildNetstack(ep, nil, zap.NewNop())
	require.NoError(t, err)
	t.Cleanup(func() { stk.Close() })

	assert.True(t, stk.HasNIC(nicID))
}
