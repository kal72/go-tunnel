package main

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"
)

// SessionStatus describes the live status of a tunnel, forward, share, or connect session.
type SessionStatus struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`   // tunnel | forward | share | connect
	State     string `json:"state"`  // connecting | connected | reconnecting | stopped | error
	Detail    string `json:"detail"` // extra metadata (endpoint, error message, listen addr)
	StartedAt int64  `json:"startedAt"`
}

// SessionRunner runs a session until ctx is cancelled, reporting lifecycle updates via onStatus.
type SessionRunner func(ctx context.Context, onStatus func(state, detail string)) error

type managedSession struct {
	cancel context.CancelFunc
	status SessionStatus
}

// SessionManager coordinates concurrent client sessions safely across goroutines.
type SessionManager struct {
	sessions       map[string]*managedSession
	onUpdate       func(SessionStatus)
	detailRedactor func(string) string
	mu             sync.RWMutex
}

// NewSessionManager creates a new SessionManager.
func NewSessionManager(onUpdate func(SessionStatus)) *SessionManager {
	return &SessionManager{
		sessions: make(map[string]*managedSession),
		onUpdate: onUpdate,
	}
}

// SetUpdateListener registers a callback invoked whenever any session state changes.
func (m *SessionManager) SetUpdateListener(fn func(SessionStatus)) {
	m.mu.Lock()
	m.onUpdate = fn
	m.mu.Unlock()
}

// SetDetailRedactor registers an optional sanitizer applied to session detail strings.
func (m *SessionManager) SetDetailRedactor(fn func(string) string) {
	m.mu.Lock()
	m.detailRedactor = fn
	m.mu.Unlock()
}

func sessionKey(kind, id string) string {
	return kind + ":" + id
}

// Start launches a managed session identified by (kind, id).
// Returns an error if a session with the same key is already running.
func (m *SessionManager) Start(kind, id string, runner SessionRunner) error {
	key := sessionKey(kind, id)

	m.mu.Lock()
	if existing, ok := m.sessions[key]; ok {
		if existing.status.State != "stopped" && existing.status.State != "error" {
			m.mu.Unlock()
			return fmt.Errorf("%s %q is already running", kind, id)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	now := time.Now().UnixMilli()
	status := SessionStatus{
		ID:        id,
		Kind:      kind,
		State:     "connecting",
		Detail:    "",
		StartedAt: now,
	}
	entry := &managedSession{
		status: status,
		cancel: cancel,
	}
	m.sessions[key] = entry
	listener := m.onUpdate
	m.mu.Unlock()

	if listener != nil {
		listener(status)
	}

	onStatus := func(state, detail string) {
		m.updateStatus(key, entry, state, detail)
	}

	go func() {
		defer func() {
			if r := recover(); r != nil {
				m.updateStatus(key, entry, "error", fmt.Sprintf("panic: %v", r))
			}
		}()

		err := runner(ctx, onStatus)
		if ctx.Err() != nil {
			m.updateStatus(key, entry, "stopped", "")
			return
		}
		if err != nil {
			m.updateStatus(key, entry, "error", err.Error())
			return
		}
		m.updateStatus(key, entry, "stopped", "")
	}()

	return nil
}

func (m *SessionManager) updateStatus(key string, target *managedSession, state, detail string) {
	m.mu.RLock()
	redactor := m.detailRedactor
	m.mu.RUnlock()
	if redactor != nil && detail != "" {
		detail = redactor(detail)
	}

	m.mu.Lock()
	current, ok := m.sessions[key]
	if !ok || current != target {
		m.mu.Unlock()
		return
	}
	current.status.State = state
	current.status.Detail = detail
	snapshot := current.status
	listener := m.onUpdate
	m.mu.Unlock()

	if listener != nil {
		listener(snapshot)
	}
}

// Stop cancels a running session and marks it stopped.
func (m *SessionManager) Stop(kind, id string) {
	key := sessionKey(kind, id)

	m.mu.Lock()
	entry, ok := m.sessions[key]
	if !ok {
		m.mu.Unlock()
		return
	}
	cancel := entry.cancel
	entry.status.State = "stopped"
	entry.status.Detail = ""
	snapshot := entry.status
	listener := m.onUpdate
	m.mu.Unlock()

	cancel()
	if listener != nil {
		listener(snapshot)
	}
}

// StopAll cancels every active session.
func (m *SessionManager) StopAll() {
	m.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(m.sessions))
	snapshots := make([]SessionStatus, 0, len(m.sessions))
	for _, entry := range m.sessions {
		cancels = append(cancels, entry.cancel)
		entry.status.State = "stopped"
		entry.status.Detail = ""
		snapshots = append(snapshots, entry.status)
	}
	listener := m.onUpdate
	m.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
	if listener != nil {
		for _, snap := range snapshots {
			listener(snap)
		}
	}
}

// ListByKind returns sorted session statuses for the requested session kind.
func (m *SessionManager) ListByKind(kind string) []SessionStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]SessionStatus, 0)
	for _, entry := range m.sessions {
		if entry.status.Kind == kind {
			out = append(out, entry.status)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

// ActiveCount returns the total number of sessions currently connecting, connected, or reconnecting.
func (m *SessionManager) ActiveCount() int {
	connected, connecting := m.Summary()
	return connected + connecting
}

// Summary returns counts of connected sessions and in-flight connecting/reconnecting sessions.
func (m *SessionManager) Summary() (connected, connecting int) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, entry := range m.sessions {
		switch entry.status.State {
		case "connected":
			connected++
		case "connecting", "reconnecting":
			connecting++
		}
	}
	return connected, connecting
}
