package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gotunnel/internal/client"
)

func TestCheckServerVersion(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/cli/version", r.URL.Path)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"version":      "v2.0.0",
			"download_url": "https://example.com/dl",
		})
	}))
	t.Cleanup(srv.Close)

	info, err := checkServerVersion(context.Background(), srv.URL, "v1.2.0")
	require.NoError(t, err)
	assert.True(t, info.UpdateAvailable)
	assert.Equal(t, "v2.0.0", info.LatestVersion)
	assert.Equal(t, "https://example.com/dl", info.DownloadURL)

	devInfo, err := checkServerVersion(context.Background(), srv.URL, "dev")
	require.NoError(t, err)
	assert.False(t, devInfo.UpdateAvailable)
}

func TestWintunZipEntry(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		goarch string
		want   string
	}{
		{name: "amd64", goarch: "amd64", want: "wintun/bin/amd64/wintun.dll"},
		{name: "386 x86", goarch: "386", want: "wintun/bin/x86/wintun.dll"},
		{name: "arm64", goarch: "arm64", want: "wintun/bin/arm64/wintun.dll"},
		{name: "arm", goarch: "arm", want: "wintun/bin/arm/wintun.dll"},
		{name: "fallback", goarch: "", want: "wintun/bin/amd64/wintun.dll"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, wintunZipEntry(tt.goarch))
		})
	}
}

func TestFetchAndExtractWintun(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		goarch  string
		entry   string
		payload string
	}{
		{
			name:    "extracts amd64 dll",
			goarch:  "amd64",
			entry:   "wintun/bin/amd64/wintun.dll",
			payload: "fake-amd64-dll",
		},
		{
			name:    "extracts x86 dll for 386",
			goarch:  "386",
			entry:   "wintun/bin/x86/wintun.dll",
			payload: "fake-x86-dll",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			zw := zip.NewWriter(&buf)
			w, err := zw.Create(tt.entry)
			require.NoError(t, err)
			_, err = w.Write([]byte(tt.payload))
			require.NoError(t, err)
			require.NoError(t, zw.Close())

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(buf.Bytes())
			}))
			t.Cleanup(srv.Close)

			dest := filepath.Join(t.TempDir(), "wintun.dll")
			require.NoError(t, fetchAndExtractWintun(context.Background(), srv.URL, dest, tt.goarch))

			got, err := os.ReadFile(dest)
			require.NoError(t, err)
			assert.Equal(t, tt.payload, string(got))
		})
	}
}

func TestApp_BuildDiagnosticsOmitsSecrets(t *testing.T) {
	t.Parallel()

	store, err := NewStateStore(filepath.Join(t.TempDir(), "gui-state.json"))
	require.NoError(t, err)
	app := NewApp(store)
	app.logs.Append("info", "app", "started")

	bundle := app.buildDiagnostics()
	assert.Equal(t, desktopVersion, bundle.Version)
	assert.NotEmpty(t, bundle.OS)
	require.Len(t, bundle.Logs, 1)
	assert.Equal(t, "started", bundle.Logs[0].Message)

	encoded, err := json.Marshal(bundle)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), "authToken")
	assert.NotContains(t, string(encoded), "stopToken")
}

func TestServerURL_LockedOutsideDev(t *testing.T) {
	origVer := desktopVersion
	origURL := defaultServerURL
	t.Cleanup(func() {
		desktopVersion = origVer
		defaultServerURL = origURL
	})

	desktopVersion = "1.0.0"
	defaultServerURL = "https://private.internal:8443"

	statePath := filepath.Join(t.TempDir(), "gui-state.json")
	store, err := NewStateStore(statePath)
	require.NoError(t, err)
	app := NewApp(store)

	// Server URL cannot be mutated outside dev builds.
	err = app.UpdateServerURL("https://attacker.example.com")
	require.Error(t, err)

	// Frontend state & auth status must not expose the private Web UI server URL.
	assert.Empty(t, app.GetState().ServerURL)
	assert.Empty(t, app.GetAuthStatus().ServerURL)

	// Persisted gui-state.json must not contain the private server URL.
	require.NoError(t, app.SavePreferences("dark", true))
	rawState, err := os.ReadFile(statePath)
	require.NoError(t, err)
	assert.NotContains(t, string(rawState), "private.internal")

	// Logs, errors, and diagnostic bundles must redact the full URL, host:port, and hostname.
	app.logs.Append("error", "auth", `Get "https://private.internal:8443/api/cli/info": dial tcp PRIVATE.INTERNAL: no such host`)
	entries := app.logs.List()
	require.Len(t, entries, 1)
	assert.NotContains(t, entries[0].Message, "private.internal")
	assert.NotContains(t, entries[0].Message, "PRIVATE.INTERNAL")
	assert.Contains(t, entries[0].Message, "[REDACTED]")

	redactedErr := app.redactErr(errors.New(`Post "https://private.internal:8443/api/login": timeout`))
	require.Error(t, redactedErr)
	assert.NotContains(t, redactedErr.Error(), "private.internal")
	assert.Contains(t, redactedErr.Error(), "[REDACTED]")

	bundle := app.buildDiagnostics()
	assert.Empty(t, bundle.ServerURL)
	rawBundle, err := json.Marshal(bundle)
	require.NoError(t, err)
	assert.NotContains(t, string(rawBundle), "private.internal")

	// In dev builds, the server URL remains visible and unredacted for local debugging.
	desktopVersion = "dev"
	assert.Equal(t, "https://private.internal:8443", app.GetState().ServerURL)
	assert.Equal(t, "https://private.internal:8443", redactServerURL("https://private.internal:8443", defaultServerURL))
}

func TestUnauthorizedHandling(t *testing.T) {
	// Isolate HOME so client.Logout() inside handleUnauthorized never touches real user credentials.
	t.Setenv("HOME", t.TempDir())

	assert.True(t, isUnauthorizedError(client.ErrUnauthorized))
	assert.True(t, isUnauthorizedText("unauthorized: invalid or expired token"))
	assert.True(t, isUnauthorizedText("register failed: invalid auth token: expired"))
	assert.False(t, isUnauthorizedText("share not found or unauthorized: office-lan"))
	assert.False(t, isUnauthorizedError(errors.New("connection refused")))

	store, err := NewStateStore(filepath.Join(t.TempDir(), "gui-state.json"))
	require.NoError(t, err)
	app := NewApp(store)

	started := make(chan struct{})
	stopped := make(chan struct{})
	require.NoError(t, app.manager.Start("tunnel", "demo", func(ctx context.Context, _ func(state, detail string)) error {
		close(started)
		<-ctx.Done()
		close(stopped)
		return nil
	}))
	<-started

	got := app.handleAPIError(client.ErrUnauthorized)
	require.Error(t, got)
	<-stopped
	assert.Equal(t, 0, app.manager.ActiveCount())
}
