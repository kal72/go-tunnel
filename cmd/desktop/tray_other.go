//go:build (!darwin || !cgo) && !windows

package main

type noopTrayController struct{}

func (n *noopTrayController) Start(TrayCallbacks) {}

func (n *noopTrayController) UpdateState(TrayState, int, int) {}

func (n *noopTrayController) Close() {}

// NewTrayController returns a no-op tray controller on platforms without a native tray backend.
func NewTrayController() TrayController {
	return &noopTrayController{}
}
