package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStateStore_DefaultsAndPersistence(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "gui-state.json")
	store, err := NewStateStore(path)
	require.NoError(t, err)

	st := store.Get()
	assert.Equal(t, defaultServerURL, st.ServerURL)
	assert.Equal(t, "light", st.Theme)
	assert.Equal(t, hasNativeTray(), st.MinimizeToTray)
	assert.Equal(t, "127.0.0.1:1080", st.LastConnectListen)

	err = store.Update(func(s *AppState) {
		s.ServerURL = "https://gotunnel.example.com"
		s.Theme = "dark"
		s.ForwardPresets = []ForwardPreset{
			{ID: "rdp:3389", Label: "Office RDP", Hostname: "rdp.example.com", RemotePort: 3389, LocalPort: 3389},
		}
	})
	require.NoError(t, err)

	reloaded, err := NewStateStore(path)
	require.NoError(t, err)

	got := reloaded.Get()
	assert.Equal(t, "https://gotunnel.example.com", got.ServerURL)
	assert.Equal(t, "dark", got.Theme)
	require.Len(t, got.ForwardPresets, 1)
	assert.Equal(t, "Office RDP", got.ForwardPresets[0].Label)
}

func TestStateStore_MigratesLegacyMinimizeToTray(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "gui-state.json")
	legacy := []byte(`{"serverUrl":"https://gotunnel.example.com","theme":"dark","minimizeToTray":false}`)
	require.NoError(t, os.WriteFile(path, legacy, 0o600))

	store, err := NewStateStore(path)
	require.NoError(t, err)
	assert.Equal(t, hasNativeTray(), store.Get().MinimizeToTray)
	assert.Equal(t, currentStateVersion, store.Get().StateVersion)

	// Explicitly disabling after migration must persist across reloads.
	require.NoError(t, store.Update(func(s *AppState) {
		s.MinimizeToTray = false
	}))
	reloaded, err := NewStateStore(path)
	require.NoError(t, err)
	assert.False(t, reloaded.Get().MinimizeToTray)
}

func TestLogHub_BoundedBufferAndZapIntegration(t *testing.T) {
	t.Parallel()

	var last LogEntry
	hub := NewLogHub(func(e LogEntry) {
		last = e
	})

	logger := hub.NewZapLogger("tunnel:web")
	logger.Info("connected")
	assert.Equal(t, "INFO", last.Level)
	assert.Equal(t, "tunnel:web", last.Source)
	assert.Equal(t, "connected", last.Message)

	for i := 0; i < maxLogEntries+25; i++ {
		hub.Append("info", "test", "msg")
	}
	assert.Len(t, hub.List(), maxLogEntries)

	hub.Clear()
	assert.Empty(t, hub.List())
}
