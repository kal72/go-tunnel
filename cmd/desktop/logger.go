package main

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

const maxLogEntries = 500

// LogEntry is a structured log event emitted to the desktop live console.
type LogEntry struct {
	ID        int64  `json:"id"`
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Source    string `json:"source"`
	Message   string `json:"message"`
}

// LogHub retains a bounded ring buffer of log entries and broadcasts new ones.
type LogHub struct {
	mu      sync.RWMutex
	nextID  int64
	entries []LogEntry
	onEntry func(LogEntry)
}

// NewLogHub creates a LogHub with an optional listener invoked on every new entry.
func NewLogHub(onEntry func(LogEntry)) *LogHub {
	return &LogHub{
		entries: make([]LogEntry, 0, 128),
		onEntry: onEntry,
	}
}

// SetListener replaces the callback invoked when new log entries arrive.
func (h *LogHub) SetListener(fn func(LogEntry)) {
	h.mu.Lock()
	h.onEntry = fn
	h.mu.Unlock()
}

// Append records a log entry in the ring buffer and notifies the listener.
func (h *LogHub) Append(level, source, message string) LogEntry {
	h.mu.Lock()
	h.nextID++
	entry := LogEntry{
		ID:        h.nextID,
		Timestamp: time.Now().Format("15:04:05"),
		Level:     strings.ToUpper(level),
		Source:    source,
		Message:   strings.TrimSpace(message),
	}
	if len(h.entries) >= maxLogEntries {
		copy(h.entries, h.entries[1:])
		h.entries[len(h.entries)-1] = entry
	} else {
		h.entries = append(h.entries, entry)
	}
	listener := h.onEntry
	h.mu.Unlock()

	if listener != nil {
		listener(entry)
	}
	return entry
}

// List returns a snapshot of buffered log entries.
func (h *LogHub) List() []LogEntry {
	h.mu.RLock()
	defer h.mu.RUnlock()

	out := make([]LogEntry, len(h.entries))
	copy(out, h.entries)
	return out
}

// Clear drops all buffered log entries.
func (h *LogHub) Clear() {
	h.mu.Lock()
	h.entries = h.entries[:0]
	h.mu.Unlock()
}

// NewZapLogger returns a zap.Logger tagged with source that writes into the LogHub.
func (h *LogHub) NewZapLogger(source string) *zap.Logger {
	core := &hubCore{
		hub:    h,
		source: source,
		level:  zapcore.InfoLevel,
	}
	return zap.New(core)
}

type hubCore struct {
	hub    *LogHub
	source string
	level  zapcore.Level
	fields []zapcore.Field
}

func (c *hubCore) Enabled(lvl zapcore.Level) bool {
	return lvl >= c.level
}

func (c *hubCore) With(fields []zapcore.Field) zapcore.Core {
	merged := make([]zapcore.Field, 0, len(c.fields)+len(fields))
	merged = append(merged, c.fields...)
	merged = append(merged, fields...)
	return &hubCore{
		hub:    c.hub,
		source: c.source,
		level:  c.level,
		fields: merged,
	}
}

func (c *hubCore) Check(ent zapcore.Entry, ce *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if c.Enabled(ent.Level) {
		return ce.AddCore(ent, c)
	}
	return ce
}

func (c *hubCore) Write(ent zapcore.Entry, fields []zapcore.Field) error {
	allFields := make([]zapcore.Field, 0, len(c.fields)+len(fields))
	allFields = append(allFields, c.fields...)
	allFields = append(allFields, fields...)

	msg := ent.Message
	if len(allFields) > 0 {
		enc := zapcore.NewMapObjectEncoder()
		for _, f := range allFields {
			f.AddTo(enc)
		}
		parts := make([]string, 0, len(enc.Fields))
		for k, v := range enc.Fields {
			parts = append(parts, fmt.Sprintf("%s=%v", k, v))
		}
		msg = fmt.Sprintf("%s (%s)", msg, strings.Join(parts, ", "))
	}

	c.hub.Append(ent.Level.String(), c.source, msg)
	return nil
}

func (c *hubCore) Sync() error {
	return nil
}
