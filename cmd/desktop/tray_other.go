//go:build (!darwin || !cgo) && !windows

package main

type noopTrayController struct{}

func (n *noopTrayController) Start(TrayCallbacks) {}

func (n *noopTrayController) UpdateState(TrayState, int, int) {}

func (n *noopTrayController) Close() {}

// hasNativeTray reports whether this build provides a native OS system tray icon.
func hasNativeTray() bool {
	return false
}

// NewTrayController returns a no-op tray controller on platforms without a native tray backend.
func NewTrayController() TrayController {
	return &noopTrayController{}
}
