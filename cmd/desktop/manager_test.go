package main

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSessionManager_StartAndStop(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var events []SessionStatus
	mgr := NewSessionManager(func(st SessionStatus) {
		mu.Lock()
		events = append(events, st)
		mu.Unlock()
	})

	started := make(chan struct{})
	err := mgr.Start("tunnel", "web", func(ctx context.Context, onStatus func(state, detail string)) error {
		onStatus("connected", "ts.example.com:443")
		close(started)
		<-ctx.Done()
		return nil
	})
	require.NoError(t, err)

	<-started
	assert.Equal(t, 1, mgr.ActiveCount())

	// Starting the same active session must fail.
	err = mgr.Start("tunnel", "web", func(_ context.Context, _ func(string, string)) error {
		return nil
	})
	require.Error(t, err)

	assert.True(t, mgr.Stop("tunnel", "web"))
	assert.Equal(t, 0, mgr.ActiveCount())

	statuses := mgr.ListByKind("tunnel")
	require.Len(t, statuses, 1)
	assert.Equal(t, "stopped", statuses[0].State)

	mu.Lock()
	defer mu.Unlock()
	assert.NotEmpty(t, events)
}

func TestSessionManager_ErrorAndPanicRecovery(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		runner    SessionRunner
		wantState string
		wantSub   string
	}{
		{
			name: "runner returns error",
			runner: func(_ context.Context, _ func(string, string)) error {
				return errors.New("dial failed")
			},
			wantState: "error",
			wantSub:   "dial failed",
		},
		{
			name: "runner panics",
			runner: func(_ context.Context, _ func(string, string)) error {
				panic("boom")
			},
			wantState: "error",
			wantSub:   "panic: boom",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			done := make(chan SessionStatus, 4)
			mgr := NewSessionManager(func(st SessionStatus) {
				if st.State == "error" {
					done <- st
				}
			})

			err := mgr.Start("forward", "test", tt.runner)
			require.NoError(t, err)

			select {
			case got := <-done:
				assert.Equal(t, tt.wantState, got.State)
				assert.Contains(t, got.Detail, tt.wantSub)
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for error status")
			}
		})
	}
}

func TestSessionManager_StopAll(t *testing.T) {
	t.Parallel()

	mgr := NewSessionManager(nil)
	block := func(ctx context.Context, onStatus func(string, string)) error {
		onStatus("connected", "")
		<-ctx.Done()
		return nil
	}

	require.NoError(t, mgr.Start("tunnel", "a", block))
	require.NoError(t, mgr.Start("forward", "b", block))
	require.Eventually(t, func() bool {
		return mgr.ActiveCount() == 2
	}, time.Second, 10*time.Millisecond)

	mgr.StopAll()
	assert.Equal(t, 0, mgr.ActiveCount())
}
