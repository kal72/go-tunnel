package main

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeriveTrayState(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		connected  int
		connecting int
		want       TrayState
	}{
		{name: "disconnected when zero active", connected: 0, connecting: 0, want: TrayStateDisconnected},
		{name: "connecting when only connecting", connected: 0, connecting: 2, want: TrayStateConnecting},
		{name: "connected when any connected", connected: 1, connecting: 0, want: TrayStateConnected},
		{name: "connected takes priority over connecting", connected: 1, connecting: 1, want: TrayStateConnected},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, deriveTrayState(tt.connected, tt.connecting))
		})
	}
}

func TestFormatTrayStatus(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		state      TrayState
		connected  int
		connecting int
		want       string
	}{
		{
			name:  "disconnected",
			state: TrayStateDisconnected,
			want:  "GoTunnel — Disconnected",
		},
		{
			name:       "connecting",
			state:      TrayStateConnecting,
			connecting: 2,
			want:       "GoTunnel — Connecting (2)...",
		},
		{
			name:      "connected only",
			state:     TrayStateConnected,
			connected: 3,
			want:      "GoTunnel — Connected (3 active)",
		},
		{
			name:       "connected and connecting",
			state:      TrayStateConnected,
			connected:  1,
			connecting: 2,
			want:       "GoTunnel — Connected (1 active, 2 connecting)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, formatTrayStatus(tt.state, tt.connected, tt.connecting))
		})
	}
}

func TestSessionManager_Summary(t *testing.T) {
	t.Parallel()

	mgr := NewSessionManager(nil)
	ready := make(chan struct{})
	release := make(chan struct{})

	require.NoError(t, mgr.Start("tunnel", "connected-one", func(ctx context.Context, onStatus func(string, string)) error {
		onStatus("connected", "https://one.example")
		close(ready)
		<-release
		<-ctx.Done()
		return nil
	}))
	<-ready

	require.NoError(t, mgr.Start("forward", "connecting-one", func(ctx context.Context, _ func(string, string)) error {
		<-ctx.Done()
		return nil
	}))

	connected, connecting := mgr.Summary()
	assert.Equal(t, 1, connected)
	assert.Equal(t, 1, connecting)
	assert.Equal(t, 2, mgr.ActiveCount())

	close(release)
	mgr.StopAll()
	connected, connecting = mgr.Summary()
	assert.Equal(t, 0, connected)
	assert.Equal(t, 0, connecting)
}
