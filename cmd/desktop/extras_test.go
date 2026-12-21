package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

func TestFetchAndExtractWintun(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("wintun/bin/amd64/wintun.dll")
	require.NoError(t, err)
	_, err = w.Write([]byte("fake-dll-bytes"))
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(buf.Bytes())
	}))
	t.Cleanup(srv.Close)

	dest := filepath.Join(t.TempDir(), "wintun.dll")
	require.NoError(t, fetchAndExtractWintun(context.Background(), srv.URL, dest))

	got, err := os.ReadFile(dest)
	require.NoError(t, err)
	assert.Equal(t, "fake-dll-bytes", string(got))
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
	defaultServerURL = "https://private.internal"

	store, err := NewStateStore(filepath.Join(t.TempDir(), "gui-state.json"))
	require.NoError(t, err)
	app := NewApp(store)

	err = app.UpdateServerURL("https://attacker.example.com")
	require.Error(t, err)

	bundle := app.buildDiagnostics()
	assert.Empty(t, bundle.ServerURL)
}
