package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// ForwardPreset represents a saved TCP port forwarding bookmark in the GUI.
type ForwardPreset struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Hostname   string `json:"hostname"`
	RemotePort int    `json:"remotePort"`
	LocalPort  int    `json:"localPort"`
}

const currentStateVersion = 2

// AppState stores non-sensitive desktop preferences and saved presets locally.
type AppState struct {
	ServerURL         string          `json:"serverUrl"`
	Theme             string          `json:"theme"`
	LastShareName     string          `json:"lastShareName"`
	LastConnectShare  string          `json:"lastConnectShare"`
	LastConnectListen string          `json:"lastConnectListen"`
	LastConnectMode   string          `json:"lastConnectMode"`
	LastShareCIDRs    []string        `json:"lastShareCidrs"`
	LastConnectRoutes []string        `json:"lastConnectRoutes"`
	ForwardPresets    []ForwardPreset `json:"forwardPresets"`
	StateVersion      int             `json:"stateVersion,omitempty"`
	MinimizeToTray    bool            `json:"minimizeToTray"`
	LastConnectDNS    bool            `json:"lastConnectDns"`
}

// StateStore provides thread-safe persistence for AppState.
type StateStore struct {
	path  string
	state AppState
	mu    sync.RWMutex
}

// NewStateStore loads AppState from path, falling back to sensible defaults if absent.
func NewStateStore(path string) (*StateStore, error) {
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve home directory: %w", err)
		}
		dir := filepath.Join(home, ".gotunnel")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create config directory: %w", err)
		}
		path = filepath.Join(dir, "gui-state.json")
	}

	s := &StateStore{
		path: path,
		state: AppState{
			ServerURL:         defaultServerURL,
			Theme:             "light",
			StateVersion:      currentStateVersion,
			MinimizeToTray:    hasNativeTray(),
			LastConnectMode:   "proxy",
			LastConnectListen: "127.0.0.1:1080",
			LastConnectDNS:    true,
		},
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, fmt.Errorf("read gui state: %w", err)
	}

	var loaded AppState
	if unmarshalErr := json.Unmarshal(data, &loaded); unmarshalErr != nil {
		// Ignore corrupted state and preserve defaults rather than blocking startup.
		return s, nil //nolint:nilerr // gracefully fall back to defaults on corrupted file
	}

	if !isDevBuild() || loaded.ServerURL == "" {
		loaded.ServerURL = defaultServerURL
	}
	if loaded.Theme == "" {
		loaded.Theme = "light"
	}
	if loaded.LastConnectListen == "" {
		loaded.LastConnectListen = "127.0.0.1:1080"
	}
	if loaded.LastConnectMode == "" {
		loaded.LastConnectMode = "proxy"
	}
	migrated := false
	if loaded.StateVersion < currentStateVersion {
		// Older builds persisted minimizeToTray=false before native tray support existed.
		// Migrate once to keep running in the tray; explicit toggles afterward are preserved.
		if hasNativeTray() {
			loaded.MinimizeToTray = true
		}
		loaded.StateVersion = currentStateVersion
		migrated = true
	}
	s.state = loaded
	if migrated {
		_ = s.saveLocked()
	}
	return s, nil
}

// Get returns a defensive copy of the current AppState.
func (s *StateStore) Get() AppState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	cp := s.state
	if s.state.LastShareCIDRs != nil {
		cp.LastShareCIDRs = append([]string(nil), s.state.LastShareCIDRs...)
	}
	if s.state.LastConnectRoutes != nil {
		cp.LastConnectRoutes = append([]string(nil), s.state.LastConnectRoutes...)
	}
	if s.state.ForwardPresets != nil {
		cp.ForwardPresets = append([]ForwardPreset(nil), s.state.ForwardPresets...)
	}
	return cp
}

// Update applies mut to the state and atomically persists it to disk.
func (s *StateStore) Update(mut func(st *AppState)) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	mut(&s.state)
	return s.saveLocked()
}

func (s *StateStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("ensure state directory: %w", err)
	}

	toSave := s.state
	if !isDevBuild() {
		// Never persist the private Web UI server URL to disk outside dev builds.
		toSave.ServerURL = ""
	}
	data, err := json.MarshalIndent(toSave, "", "  ")
	if err != nil {
		return fmt.Errorf("encode gui state: %w", err)
	}

	tmpPath := s.path + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return fmt.Errorf("write temp gui state: %w", err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		return fmt.Errorf("commit gui state: %w", err)
	}
	return nil
}
