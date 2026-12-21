package main

import "fmt"

// TrayController defines the minimal contract for desktop tray/status updates.
// Wails v2 keeps the window hidden cleanly via HideWindowOnClose; a native menu-bar
// icon implementation (e.g. via fyne.io/systray or Wails v3 native systray) can
// satisfy this interface without altering SessionManager or App bindings.
type TrayController interface {
	UpdateSummary(activeCount int)
	Close()
}

type noopTrayController struct{}

func (n *noopTrayController) UpdateSummary(activeCount int) {
	// Native OS tray icon integration is wired here when a systray backend is enabled.
	_ = fmt.Sprintf("GoTunnel (%d active)", activeCount)
}

func (n *noopTrayController) Close() {}

// NewTrayController returns the active TrayController for the current build.
func NewTrayController() TrayController {
	return &noopTrayController{}
}
