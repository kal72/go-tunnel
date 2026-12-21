package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"gotunnel/internal/client"
)

const tunHelperFlag = "--tun-helper"

// TUNHelperConfig is written once to a 0600 temp file and immediately removed by the helper
// so neither AuthToken nor StopToken ever appears in process arguments.
type TUNHelperConfig struct {
	TunnelAddr    string   `json:"tunnelAddr"`
	AuthToken     string   `json:"authToken"`
	ShareName     string   `json:"shareName"`
	StopToken     string   `json:"stopToken"`
	ReadyFile     string   `json:"readyFile"`
	Routes        []string `json:"routes"`
	SkipTLSVerify bool     `json:"skipTlsVerify"`
	EnableDNS     bool     `json:"enableDns"`
}

// TUNHelperReady is published to ReadyFile (contains no secrets) so the GUI can connect.
type TUNHelperReady struct {
	Addr string `json:"addr"`
	PID  int    `json:"pid"`
}

type tunHelperSnapshot struct {
	State  string     `json:"state"`
	Detail string     `json:"detail"`
	Logs   []LogEntry `json:"logs"`
}

func generateStopToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// runTUNHelperFromArgs executes the privileged TUN helper mode if args request it.
// Returns (true, exitCode) when handled, or (false, 0) for normal GUI startup.
func runTUNHelperFromArgs(args []string) (handled bool, exitCode int) {
	if len(args) < 2 || args[1] != tunHelperFlag {
		return false, 0
	}

	var configPath string
	for i := 2; i < len(args); i++ {
		if args[i] == "--config" && i+1 < len(args) {
			configPath = args[i+1]
			i++
		}
	}
	if configPath == "" {
		fmt.Fprintln(os.Stderr, "tun-helper: --config is required")
		return true, 2
	}

	if err := executeTUNHelper(configPath, nil); err != nil {
		fmt.Fprintf(os.Stderr, "tun-helper error: %v\n", err)
		return true, 1
	}
	return true, 0
}

func loadAndShredHelperConfig(configPath string) (*TUNHelperConfig, error) {
	data, err := os.ReadFile(configPath) //nolint:gosec // controlled path from parent launcher
	// Remove the secret config file immediately after reading regardless of parse outcome.
	_ = os.Remove(configPath) //nolint:gosec // shred ephemeral config file immediately
	if err != nil {
		return nil, fmt.Errorf("read helper config: %w", err)
	}

	var cfg TUNHelperConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("decode helper config: %w", err)
	}
	if cfg.StopToken == "" || cfg.ReadyFile == "" {
		return nil, errors.New("helper config missing stopToken or readyFile")
	}
	return &cfg, nil
}

type helperState struct {
	state  string
	detail string
	mu     sync.RWMutex
}

func (s *helperState) set(state, detail string) {
	s.mu.Lock()
	s.state = state
	s.detail = detail
	s.mu.Unlock()
}

func (s *helperState) get() (state, detail string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state, s.detail
}

// executeTUNHelper starts the authenticated loopback control server and runs ConnectAgent
// (or a custom runner in tests) until POST /stop is received.
func executeTUNHelper(configPath string, customRunner SessionRunner) error {
	cfg, err := loadAndShredHelperConfig(configPath)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	logs := NewLogHub(nil)
	status := &helperState{state: "connecting", detail: "Starting TUN interface"}

	handler := buildTUNHelperHandler(cfg.StopToken, status, logs, cancel)
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen helper control socket: %w", err)
	}
	defer func() { _ = ln.Close() }()

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		defer func() { _ = recover() }()
		_ = srv.Serve(ln)
	}()
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
	}()

	ready := TUNHelperReady{
		Addr: ln.Addr().String(),
		PID:  os.Getpid(),
	}
	if err := writeReadyFile(cfg.ReadyFile, ready); err != nil {
		return fmt.Errorf("write ready file: %w", err)
	}

	onStatus := func(st, detail string) {
		status.set(st, detail)
	}

	var runErr error
	if customRunner != nil {
		runErr = customRunner(ctx, onStatus)
	} else {
		agent := client.NewConnectAgent(&client.ConnectConfig{
			TunnelAddr:    cfg.TunnelAddr,
			AuthToken:     cfg.AuthToken,
			ShareName:     cfg.ShareName,
			Routes:        cfg.Routes,
			SkipTLSVerify: cfg.SkipTLSVerify,
			EnableTUN:     true,
			EnableDNS:     cfg.EnableDNS,
		})
		agent.SetLogger(logs.NewZapLogger("tun:" + cfg.ShareName))
		agent.SetStatusHandler(onStatus)
		onStatus("connected", formatTUNRouteSummary(cfg.Routes, cfg.EnableDNS))
		runErr = agent.Run(ctx)
	}

	if runErr != nil && ctx.Err() == nil {
		status.set("error", runErr.Error())
		logs.Append("error", "tun", runErr.Error())
		// Give the GUI a short window to poll the error message before exiting.
		time.Sleep(1500 * time.Millisecond)
		return runErr
	}

	status.set("stopped", "")
	return nil
}

func formatTUNRouteSummary(routes []string, dns bool) string {
	r := "0.0.0.0/0 (full exit)"
	if len(routes) > 0 {
		r = strings.Join(routes, ", ")
	}
	if dns {
		return fmt.Sprintf("TUN active · routes: %s · remote DNS", r)
	}
	return "TUN active · routes: " + r
}

func writeReadyFile(path string, ready TUNHelperReady) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(ready)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil { //nolint:gosec // readyFile contains only loopback addr/pid (no secrets) and must be readable by unprivileged GUI
		return err
	}
	return os.Rename(tmp, path)
}

func buildTUNHelperHandler(stopToken string, status *helperState, logs *LogHub, cancel context.CancelFunc) http.Handler {
	mux := http.NewServeMux()
	expectedAuth := "Bearer " + stopToken

	authorize := func(w http.ResponseWriter, r *http.Request) bool {
		got := r.Header.Get("Authorization")
		if subtle.ConstantTimeCompare([]byte(got), []byte(expectedAuth)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return false
		}
		return true
	}

	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !authorize(w, r) {
			return
		}
		sinceID, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
		all := logs.List()
		filtered := make([]LogEntry, 0, len(all))
		for _, entry := range all {
			if entry.ID > sinceID {
				filtered = append(filtered, entry)
			}
		}
		st, detail := status.get()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tunHelperSnapshot{
			State:  st,
			Detail: detail,
			Logs:   filtered,
		})
	})

	mux.HandleFunc("/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !authorize(w, r) {
			return
		}
		status.set("stopped", "")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
		cancel()
	})

	return mux
}

// runElevatedTUNClient launches the privileged helper, streams its status/logs into the GUI
// until ctx is cancelled, and then sends an authenticated POST /stop for graceful route cleanup.
func runElevatedTUNClient(ctx context.Context, cfg TUNHelperConfig, logs *LogHub, onStatus func(state, detail string)) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate executable: %w", err)
	}

	stopToken, err := generateStopToken()
	if err != nil {
		return fmt.Errorf("generate control token: %w", err)
	}

	tmpDir, err := os.MkdirTemp("", "gotunnel-tun-*")
	if err != nil {
		return fmt.Errorf("create temp directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	configPath := filepath.Join(tmpDir, "config.json")
	readyPath := filepath.Join(tmpDir, "ready.json")
	cfg.StopToken = stopToken
	cfg.ReadyFile = readyPath

	rawCfg, err := json.Marshal(cfg) //nolint:gosec // written to 0600 temp file and shredded immediately by helper
	if err != nil {
		return fmt.Errorf("encode helper config: %w", err)
	}
	if err := os.WriteFile(configPath, rawCfg, 0o600); err != nil {
		return fmt.Errorf("write helper config: %w", err)
	}

	onStatus("connecting", "Waiting for administrator permission...")
	logs.Append("info", "tun", "Requesting OS administrator permission for TUN interface")

	if err := launchElevatedHelper(exe, configPath); err != nil {
		return err
	}

	ready, err := waitForReadyFile(ctx, readyPath, 20*time.Second)
	if err != nil {
		return err
	}

	httpClient := &http.Client{Timeout: 3 * time.Second}
	var lastLogID int64
	lastState := ""
	lastDetail := ""

	poll := func() (*tunHelperSnapshot, error) {
		url := fmt.Sprintf("http://%s/status?since=%d", ready.Addr, lastLogID)
		req, rErr := http.NewRequestWithContext(context.Background(), http.MethodGet, url, http.NoBody)
		if rErr != nil {
			return nil, rErr
		}
		req.Header.Set("Authorization", "Bearer "+stopToken)
		resp, rErr := httpClient.Do(req)
		if rErr != nil {
			return nil, rErr
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("helper status HTTP %d", resp.StatusCode)
		}
		var snap tunHelperSnapshot
		if rErr := json.NewDecoder(resp.Body).Decode(&snap); rErr != nil {
			return nil, rErr
		}
		return &snap, nil
	}

	sendStop := func() {
		url := fmt.Sprintf("http://%s/stop", ready.Addr)
		req, rErr := http.NewRequestWithContext(context.Background(), http.MethodPost, url, http.NoBody)
		if rErr != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+stopToken)
		resp, rErr := httpClient.Do(req)
		if rErr == nil {
			_ = resp.Body.Close()
		}
	}

	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			sendStop()
			// Final short poll lets helper flush route-restoration logs.
			if snap, pErr := poll(); pErr == nil {
				for _, entry := range snap.Logs {
					lastLogID = entry.ID
					logs.Append(entry.Level, entry.Source, entry.Message)
				}
			}
			return nil
		case <-ticker.C:
			snap, pErr := poll()
			if pErr != nil {
				if ctx.Err() != nil {
					return nil
				}
				return errors.New("TUN helper exited unexpectedly")
			}
			for _, entry := range snap.Logs {
				lastLogID = entry.ID
				logs.Append(entry.Level, entry.Source, entry.Message)
			}
			if snap.State != lastState || snap.Detail != lastDetail {
				lastState = snap.State
				lastDetail = snap.Detail
				onStatus(snap.State, snap.Detail)
			}
			if snap.State == "error" {
				return errors.New(snap.Detail)
			}
			if snap.State == "stopped" {
				return nil
			}
		}
	}
}

func waitForReadyFile(ctx context.Context, path string, timeout time.Duration) (*TUNHelperReady, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if data, err := os.ReadFile(path); err == nil {
			var ready TUNHelperReady
			if jErr := json.Unmarshal(data, &ready); jErr == nil && ready.Addr != "" {
				return &ready, nil
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	return nil, errors.New("timed out waiting for privileged TUN helper to start")
}
