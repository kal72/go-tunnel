//go:build darwin && cgo

package main

/*
#cgo darwin CFLAGS: -x objective-c -fobjc-arc
#cgo darwin LDFLAGS: -framework Cocoa
#include <stdlib.h>
#include "tray_darwin.h"
*/
import "C" //nolint:gocritic // cgo preamble requires standalone import "C" block

import (
	_ "embed"
	"sync"
	"unsafe" //nolint:gocritic // false positive alongside cgo import "C"
)

//go:embed assets/trayiconTemplate.png
var darwinTrayIconPNG []byte

type darwinTrayController struct {
	callbacks TrayCallbacks
	mu        sync.RWMutex
	started   bool
}

var (
	activeDarwinTrayMu sync.RWMutex
	activeDarwinTray   *darwinTrayController
)

// hasNativeTray reports whether this build provides a native OS system tray icon.
func hasNativeTray() bool {
	return true
}

// NewTrayController returns the native macOS NSStatusBar tray controller.
func NewTrayController() TrayController {
	return &darwinTrayController{}
}

func (t *darwinTrayController) Start(callbacks TrayCallbacks) {
	t.mu.Lock()
	if t.started {
		t.callbacks = callbacks
		t.mu.Unlock()
		return
	}
	t.callbacks = callbacks
	t.started = true
	t.mu.Unlock()

	activeDarwinTrayMu.Lock()
	activeDarwinTray = t
	activeDarwinTrayMu.Unlock()

	var ptr unsafe.Pointer
	if len(darwinTrayIconPNG) > 0 {
		ptr = unsafe.Pointer(&darwinTrayIconPNG[0])
	}
	C.gtTrayInit(ptr, C.size_t(len(darwinTrayIconPNG)))
}

func (t *darwinTrayController) UpdateState(state TrayState, connectedCount, connectingCount int) {
	t.mu.RLock()
	started := t.started
	t.mu.RUnlock()
	if !started {
		return
	}

	var code C.int
	switch state {
	case TrayStateConnected:
		code = 2
	case TrayStateConnecting:
		code = 1
	default:
		code = 0
	}

	statusText := formatTrayStatus(state, connectedCount, connectingCount)
	cStatus := C.CString(statusText)
	defer C.free(unsafe.Pointer(cStatus))

	canDisconnect := C.int(0)
	if connectedCount+connectingCount > 0 {
		canDisconnect = 1
	}
	C.gtTrayUpdate(code, cStatus, canDisconnect)
}

func (t *darwinTrayController) Close() {
	t.mu.Lock()
	if !t.started {
		t.mu.Unlock()
		return
	}
	t.started = false
	t.callbacks = TrayCallbacks{}
	t.mu.Unlock()

	activeDarwinTrayMu.Lock()
	if activeDarwinTray == t {
		activeDarwinTray = nil
	}
	activeDarwinTrayMu.Unlock()

	C.gtTrayClose()
}

func getDarwinTrayCallback(pick func(TrayCallbacks) func()) func() {
	activeDarwinTrayMu.RLock()
	tray := activeDarwinTray
	activeDarwinTrayMu.RUnlock()
	if tray == nil {
		return nil
	}
	tray.mu.RLock()
	cb := pick(tray.callbacks)
	tray.mu.RUnlock()
	return cb
}

//export goTrayOnShow
func goTrayOnShow() {
	cb := getDarwinTrayCallback(func(c TrayCallbacks) func() { return c.OnShow })
	if cb == nil {
		return
	}
	go func() {
		defer func() { _ = recover() }()
		cb()
		C.gtTrayActivateApp()
	}()
}

//export goTrayOnDisconnectAll
func goTrayOnDisconnectAll() {
	cb := getDarwinTrayCallback(func(c TrayCallbacks) func() { return c.OnDisconnectAll })
	if cb == nil {
		return
	}
	go func() {
		defer func() { _ = recover() }()
		cb()
	}()
}

//export goTrayOnQuit
func goTrayOnQuit() {
	cb := getDarwinTrayCallback(func(c TrayCallbacks) func() { return c.OnQuit })
	if cb == nil {
		return
	}
	go func() {
		defer func() { _ = recover() }()
		cb()
	}()
}
