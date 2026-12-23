package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gotunnel/internal/client"
)

func TestLoadAndShredHelperConfig(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	readyPath := filepath.Join(tmpDir, "ready.json")

	raw, err := json.Marshal(TUNHelperConfig{
		TunnelAddr: "ts.example.com:443",
		AuthToken:  "gtk_secret",
		ShareName:  "office-lan",
		Routes:     []string{"192.168.1.0/24"},
		EnableDNS:  true,
		StopToken:  "stop-secret",
		ReadyFile:  readyPath,
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(cfgPath, raw, 0o600))

	cfg, err := loadAndShredHelperConfig(cfgPath)
	require.NoError(t, err)
	assert.Equal(t, "office-lan", cfg.ShareName)
	assert.Equal(t, "stop-secret", cfg.StopToken)

	// Config file must be deleted immediately so secrets never remain on disk.
	_, statErr := os.Stat(cfgPath)
	assert.True(t, os.IsNotExist(statErr), "expected secret config file to be shredded")
}

func TestBuildTUNHelperHandler_AuthStatusAndStop(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	st := &helperState{state: "connected", detail: "TUN active"}
	logs := NewLogHub(nil)
	logs.Append("info", "tun", "line 1")
	logs.Append("warn", "tun", "line 2")

	handler := buildTUNHelperHandler("my-secret-token", st, logs, cancel)

	// Unauthorized request rejected.
	req := httptest.NewRequest(http.MethodGet, "/status", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	// Authorized status with since=1 returns only log entry #2.
	req = httptest.NewRequest(http.MethodGet, "/status?since=1", nil)
	req.Header.Set("Authorization", "Bearer my-secret-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	var snap tunHelperSnapshot
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &snap))
	assert.Equal(t, "connected", snap.State)
	assert.Equal(t, "TUN active", snap.Detail)
	require.Len(t, snap.Logs, 1)
	assert.Equal(t, "line 2", snap.Logs[0].Message)

	// Authorized POST /stop cancels helper context cleanly.
	stopReq := httptest.NewRequest(http.MethodPost, "/stop", nil)
	stopReq.Header.Set("Authorization", "Bearer my-secret-token")
	stopRec := httptest.NewRecorder()
	handler.ServeHTTP(stopRec, stopReq)
	require.Equal(t, http.StatusOK, stopRec.Code)
	assert.Error(t, ctx.Err())
}

func TestExecuteTUNHelper_EndToEnd(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	readyPath := filepath.Join(tmpDir, "ready.json")
	stopToken, err := generateStopToken()
	require.NoError(t, err)

	raw, err := json.Marshal(TUNHelperConfig{
		TunnelAddr: "ts.example.com:443",
		ShareName:  "lab",
		StopToken:  stopToken,
		ReadyFile:  readyPath,
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(cfgPath, raw, 0o600))

	done := make(chan error, 1)
	go func() {
		done <- executeTUNHelper(cfgPath, func(ctx context.Context, onStatus func(state, detail string)) error {
			onStatus("connected", "mock TUN ready")
			<-ctx.Done()
			return nil
		})
	}()

	ready, err := waitForReadyFile(context.Background(), readyPath, 3*time.Second, nil, "")
	require.NoError(t, err)
	assert.NotEmpty(t, ready.Addr)

	stopReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://"+ready.Addr+"/stop", http.NoBody)
	require.NoError(t, err)
	stopReq.Header.Set("Authorization", "Bearer "+stopToken)
	resp, err := http.DefaultClient.Do(stopReq)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	select {
	case runErr := <-done:
		assert.NoError(t, runErr)
	case <-time.After(3 * time.Second):
		t.Fatal("helper did not exit after /stop")
	}
}

func TestFormatTUNRouteSummary(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "TUN active · routes: 0.0.0.0/0 (full exit) · remote DNS", client.FormatTUNRouteSummary(nil, true))
	assert.Equal(t, "TUN active · routes: 192.168.1.0/24, 10.0.0.0/8", client.FormatTUNRouteSummary([]string{"192.168.1.0/24", "10.0.0.0/8"}, false))
}

func TestWaitForReadyFile_EarlyFailureAndLogTail(t *testing.T) {
	t.Parallel()

	t.Run("returns launcher error immediately with log tail", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		logPath := filepath.Join(tmpDir, "helper.log")
		require.NoError(t, os.WriteFile(logPath, []byte("tun-helper error: operation not permitted\n"), 0o600))

		done := make(chan error, 1)
		done <- errors.New("administrator authorization failed: exit status 1")
		close(done)

		start := time.Now()
		_, err := waitForReadyFile(context.Background(), filepath.Join(tmpDir, "ready.json"), 10*time.Second, done, logPath)
		require.Error(t, err)
		assert.Less(t, time.Since(start), 2*time.Second)
		assert.Contains(t, err.Error(), "administrator authorization failed")
		assert.Contains(t, err.Error(), "operation not permitted")
	})

	t.Run("returns timeout with log tail", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		logPath := filepath.Join(tmpDir, "helper.log")
		require.NoError(t, os.WriteFile(logPath, []byte("still starting"), 0o600))

		_, err := waitForReadyFile(context.Background(), filepath.Join(tmpDir, "ready.json"), 120*time.Millisecond, nil, logPath)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "timed out waiting for privileged TUN helper to start")
		assert.Contains(t, err.Error(), "still starting")
	})
}

func TestRunTUNHelperFromArgs(t *testing.T) {
	t.Parallel()

	handled, code := runTUNHelperFromArgs([]string{"GoTunnel"})
	assert.False(t, handled)
	assert.Equal(t, 0, code)

	// macOS LaunchServices may prepend -psn_* before flags.
	handled, code = runTUNHelperFromArgs([]string{"GoTunnel", "-psn_0_12345", tunHelperFlag})
	assert.True(t, handled)
	assert.Equal(t, 2, code)
}
