package main

import "fmt"

// TrayState represents the high-level connection state displayed by the OS system tray.
type TrayState string

const (
	// TrayStateDisconnected renders the tray icon dimmed when no sessions are active.
	TrayStateDisconnected TrayState = "disconnected"
	// TrayStateConnecting pulses the tray icon while sessions are connecting or reconnecting.
	TrayStateConnecting TrayState = "connecting"
	// TrayStateConnected renders the tray icon at full brightness when sessions are connected.
	TrayStateConnected TrayState = "connected"
)

// TrayCallbacks connects native tray menu actions back to the desktop App controller.
type TrayCallbacks struct {
	OnShow          func()
	OnDisconnectAll func()
	OnQuit          func()
}

// TrayController defines the minimal contract for desktop tray/status updates.
type TrayController interface {
	Start(callbacks TrayCallbacks)
	UpdateState(state TrayState, connectedCount, connectingCount int)
	Close()
}

func deriveTrayState(connected, connecting int) TrayState {
	if connected > 0 {
		return TrayStateConnected
	}
	if connecting > 0 {
		return TrayStateConnecting
	}
	return TrayStateDisconnected
}

func formatTrayStatus(state TrayState, connected, connecting int) string { //nolint:unused // called by platform tray backends and unit tests
	switch state {
	case TrayStateConnected:
		if connecting > 0 {
			return fmt.Sprintf("GoTunnel — Connected (%d active, %d connecting)", connected, connecting)
		}
		return fmt.Sprintf("GoTunnel — Connected (%d active)", connected)
	case TrayStateConnecting:
		return fmt.Sprintf("GoTunnel — Connecting (%d)...", connecting)
	default:
		return "GoTunnel — Disconnected"
	}
}
