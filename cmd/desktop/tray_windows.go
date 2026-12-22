//go:build windows

package main

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math"
	goruntime "runtime"
	"sync"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

//go:embed assets/trayicon.png
var windowsTrayIconPNG []byte

const (
	wmDestroy       = 0x0002
	wmTimer         = 0x0113
	wmNull          = 0x0000
	wmApp           = 0x8000
	wmTrayCallback  = wmApp + 1
	wmTrayUpdate    = wmApp + 2
	wmTrayClose     = wmApp + 3
	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	wmContextMenu   = 0x007B

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString    = 0x00000000
	mfGrayed    = 0x00000001
	mfDisabled  = 0x00000002
	mfSeparator = 0x00000800

	tpmRightButton = 0x0002
	tpmNonotify    = 0x0080
	tpmReturnCmd   = 0x0100

	trayMenuShow       = 1001
	trayMenuDisconnect = 1002
	trayMenuExit       = 1003

	trayTimerPulseID = 1
	trayPulseMs      = 450
	trayIconID       = 1

	wsOverlapped = 0x00000000
	wsPopup      = 0x80000000

	trayIconSize = 32
)

var (
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")
	modUser32   = syscall.NewLazyDLL("user32.dll")
	modShell32  = syscall.NewLazyDLL("shell32.dll")

	procGetModuleHandleW       = modKernel32.NewProc("GetModuleHandleW")
	procRegisterClassExW       = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW        = modUser32.NewProc("CreateWindowExW")
	procDestroyWindow          = modUser32.NewProc("DestroyWindow")
	procDefWindowProcW         = modUser32.NewProc("DefWindowProcW")
	procGetMessageW            = modUser32.NewProc("GetMessageW")
	procTranslateMessage       = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW       = modUser32.NewProc("DispatchMessageW")
	procPostMessageW           = modUser32.NewProc("PostMessageW")
	procPostQuitMessage        = modUser32.NewProc("PostQuitMessage")
	procCreatePopupMenu        = modUser32.NewProc("CreatePopupMenu")
	procDestroyMenu            = modUser32.NewProc("DestroyMenu")
	procAppendMenuW            = modUser32.NewProc("AppendMenuW")
	procTrackPopupMenuEx       = modUser32.NewProc("TrackPopupMenuEx")
	procGetCursorPos           = modUser32.NewProc("GetCursorPos")
	procSetForegroundWindow    = modUser32.NewProc("SetForegroundWindow")
	procSetTimer               = modUser32.NewProc("SetTimer")
	procKillTimer              = modUser32.NewProc("KillTimer")
	procRegisterWindowMessageW = modUser32.NewProc("RegisterWindowMessageW")
	procCreateIconFromResEx    = modUser32.NewProc("CreateIconFromResourceEx")
	procDestroyIcon            = modUser32.NewProc("DestroyIcon")
	procShellNotifyIconW       = modShell32.NewProc("Shell_NotifyIconW")
)

type wndClassExW struct { //nolint:govet // field order must match Win32 WNDCLASSEXW ABI
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     syscall.Handle
	hIcon         syscall.Handle
	hCursor       syscall.Handle
	hbrBackground syscall.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       syscall.Handle
}

type winPoint struct {
	x int32
	y int32
}

type winMsg struct { //nolint:govet // field order must match Win32 MSG ABI
	hWnd    syscall.Handle
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      winPoint
}

type notifyIconDataW struct { //nolint:govet // field order must match Win32 NOTIFYICONDATAW ABI
	cbSize           uint32
	hWnd             syscall.Handle
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            syscall.Handle
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         [16]byte
	hBalloonIcon     syscall.Handle
}

type windowsTraySnapshot struct {
	state      TrayState
	statusText string
	connected  int
	connecting int
}

type windowsTrayController struct {
	done      chan struct{}
	callbacks TrayCallbacks
	snapshot  windowsTraySnapshot
	mu        sync.RWMutex
	hwnd      syscall.Handle
	iconFull  syscall.Handle
	iconDim   syscall.Handle
	taskbarWM uint32
	pulseHigh bool
	started   bool
}

var (
	activeWinTrayMu sync.RWMutex
	activeWinTray   *windowsTrayController
)

// hasNativeTray reports whether this build provides a native OS system tray icon.
func hasNativeTray() bool {
	return true
}

// NewTrayController returns the native Windows Shell_NotifyIconW tray controller.
func NewTrayController() TrayController {
	return &windowsTrayController{
		snapshot: windowsTraySnapshot{
			state:      TrayStateDisconnected,
			statusText: formatTrayStatus(TrayStateDisconnected, 0, 0),
		},
	}
}

func (t *windowsTrayController) Start(callbacks TrayCallbacks) {
	t.mu.Lock()
	if t.started {
		t.callbacks = callbacks
		t.mu.Unlock()
		return
	}
	t.callbacks = callbacks
	t.started = true
	t.done = make(chan struct{})
	t.mu.Unlock()

	activeWinTrayMu.Lock()
	activeWinTray = t
	activeWinTrayMu.Unlock()

	ready := make(chan struct{})
	go func() {
		defer func() {
			_ = recover()
			close(t.done)
		}()
		t.runLoop(ready)
	}()
	<-ready
}

func (t *windowsTrayController) UpdateState(state TrayState, connectedCount, connectingCount int) {
	t.mu.Lock()
	if !t.started {
		t.mu.Unlock()
		return
	}
	t.snapshot = windowsTraySnapshot{
		state:      state,
		statusText: formatTrayStatus(state, connectedCount, connectingCount),
		connected:  connectedCount,
		connecting: connectingCount,
	}
	hwnd := t.hwnd
	t.mu.Unlock()

	if hwnd != 0 {
		_, _, _ = procPostMessageW.Call(uintptr(hwnd), wmTrayUpdate, 0, 0)
	}
}

func (t *windowsTrayController) Close() {
	t.mu.Lock()
	if !t.started {
		t.mu.Unlock()
		return
	}
	t.started = false
	t.callbacks = TrayCallbacks{}
	hwnd := t.hwnd
	done := t.done
	t.mu.Unlock()

	if hwnd != 0 {
		_, _, _ = procPostMessageW.Call(uintptr(hwnd), wmTrayClose, 0, 0)
	}
	if done != nil {
		<-done
	}

	activeWinTrayMu.Lock()
	if activeWinTray == t {
		activeWinTray = nil
	}
	activeWinTrayMu.Unlock()
}

func (t *windowsTrayController) runLoop(ready chan struct{}) {
	goruntime.LockOSThread()
	defer goruntime.UnlockOSThread()

	className, err := syscall.UTF16PtrFromString("GoTunnelTrayWindow")
	if err != nil {
		close(ready)
		return
	}
	title, err := syscall.UTF16PtrFromString("GoTunnel Tray")
	if err != nil {
		close(ready)
		return
	}
	taskbarName, err := syscall.UTF16PtrFromString("TaskbarCreated")
	if err == nil {
		wm, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(taskbarName)))
		t.taskbarWM = uint32(wm) //nolint:gosec // RegisterWindowMessageW returns a UINT message ID
	}

	hInstanceRaw, _, _ := procGetModuleHandleW.Call(0)
	hInstance := syscall.Handle(hInstanceRaw)

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(winTrayWndProc),
		hInstance:     hInstance,
		lpszClassName: className,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	hwndRaw, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(title)),
		wsOverlapped|wsPopup,
		0, 0, 0, 0,
		0, 0,
		uintptr(hInstance),
		0,
	)
	hwnd := syscall.Handle(hwndRaw)
	if hwnd == 0 {
		close(ready)
		return
	}

	t.iconFull = createWinIconFromPNG(windowsTrayIconPNG, 1.0)
	t.iconDim = createWinIconFromPNG(windowsTrayIconPNG, 0.35)

	t.mu.Lock()
	t.hwnd = hwnd
	t.mu.Unlock()

	t.addIcon()
	t.applySnapshot()
	close(ready)

	var msg winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 { //nolint:gosec // GetMessageW returns BOOL (-1, 0, or >0)
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}

	t.cleanup()
}

func (t *windowsTrayController) cleanup() {
	if t.hwnd != 0 {
		_, _, _ = procKillTimer.Call(uintptr(t.hwnd), trayTimerPulseID)
		nid := notifyIconDataW{
			cbSize: uint32(unsafe.Sizeof(notifyIconDataW{})),
			hWnd:   t.hwnd,
			uID:    trayIconID,
		}
		_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
	}
	if t.iconFull != 0 {
		_, _, _ = procDestroyIcon.Call(uintptr(t.iconFull))
		t.iconFull = 0
	}
	if t.iconDim != 0 {
		_, _, _ = procDestroyIcon.Call(uintptr(t.iconDim))
		t.iconDim = 0
	}
	t.mu.Lock()
	t.hwnd = 0
	t.mu.Unlock()
}

func (t *windowsTrayController) addIcon() {
	t.mu.RLock()
	snap := t.snapshot
	t.mu.RUnlock()

	icon := t.iconForState(snap.state)
	nid := t.newNotifyData(icon, snap.statusText)
	_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
}

func (t *windowsTrayController) applySnapshot() {
	t.mu.RLock()
	snap := t.snapshot
	t.mu.RUnlock()

	if snap.state == TrayStateConnecting {
		t.pulseHigh = true
		_, _, _ = procSetTimer.Call(uintptr(t.hwnd), trayTimerPulseID, trayPulseMs, 0)
		nid := t.newNotifyData(t.iconFull, snap.statusText)
		_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
		return
	}

	_, _, _ = procKillTimer.Call(uintptr(t.hwnd), trayTimerPulseID)
	nid := t.newNotifyData(t.iconForState(snap.state), snap.statusText)
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (t *windowsTrayController) onPulseTimer() {
	t.mu.RLock()
	snap := t.snapshot
	t.mu.RUnlock()

	if snap.state != TrayStateConnecting {
		_, _, _ = procKillTimer.Call(uintptr(t.hwnd), trayTimerPulseID)
		return
	}
	t.pulseHigh = !t.pulseHigh
	icon := t.iconDim
	if t.pulseHigh {
		icon = t.iconFull
	}
	nid := t.newNotifyData(icon, snap.statusText)
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (t *windowsTrayController) iconForState(state TrayState) syscall.Handle {
	if state == TrayStateConnected || (state == TrayStateConnecting && t.pulseHigh) {
		return t.iconFull
	}
	return t.iconDim
}

func (t *windowsTrayController) newNotifyData(icon syscall.Handle, tip string) notifyIconDataW {
	nid := notifyIconDataW{
		cbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:             t.hwnd,
		uID:              trayIconID,
		uFlags:           nifMessage | nifIcon | nifTip,
		uCallbackMessage: wmTrayCallback,
		hIcon:            icon,
	}
	encoded := utf16.Encode([]rune(tip))
	if len(encoded) > len(nid.szTip)-1 {
		encoded = encoded[:len(nid.szTip)-1]
	}
	copy(nid.szTip[:], encoded)
	return nid
}

func (t *windowsTrayController) showMenu() {
	menuRaw, _, _ := procCreatePopupMenu.Call()
	if menuRaw == 0 {
		return
	}
	defer func() { _, _, _ = procDestroyMenu.Call(menuRaw) }()

	t.mu.RLock()
	snap := t.snapshot
	t.mu.RUnlock()

	appendMenuString(menuRaw, mfString|mfDisabled|mfGrayed, 0, snap.statusText)
	_, _, _ = procAppendMenuW.Call(menuRaw, mfSeparator, 0, 0)
	appendMenuString(menuRaw, mfString, trayMenuShow, "Show GoTunnel")

	disconnectFlags := uintptr(mfString)
	if snap.connected+snap.connecting == 0 {
		disconnectFlags |= mfDisabled | mfGrayed
	}
	appendMenuString(menuRaw, disconnectFlags, trayMenuDisconnect, "Disconnect All")
	_, _, _ = procAppendMenuW.Call(menuRaw, mfSeparator, 0, 0)
	appendMenuString(menuRaw, mfString, trayMenuExit, "Exit")

	var pt winPoint
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(uintptr(t.hwnd))

	cmd, _, _ := procTrackPopupMenuEx.Call(
		menuRaw,
		tpmRightButton|tpmNonotify|tpmReturnCmd,
		uintptr(pt.x), //nolint:gosec // Win32 TrackPopupMenuEx expects signed screen coord in uintptr
		uintptr(pt.y), //nolint:gosec // Win32 TrackPopupMenuEx expects signed screen coord in uintptr
		uintptr(t.hwnd),
		0,
	)
	_, _, _ = procPostMessageW.Call(uintptr(t.hwnd), wmNull, 0, 0)

	switch cmd {
	case trayMenuShow:
		t.invokeCallback(func(c TrayCallbacks) func() { return c.OnShow })
	case trayMenuDisconnect:
		t.invokeCallback(func(c TrayCallbacks) func() { return c.OnDisconnectAll })
	case trayMenuExit:
		t.invokeCallback(func(c TrayCallbacks) func() { return c.OnQuit })
	}
}

func (t *windowsTrayController) invokeCallback(pick func(TrayCallbacks) func()) {
	t.mu.RLock()
	cb := pick(t.callbacks)
	t.mu.RUnlock()
	if cb == nil {
		return
	}
	go func() {
		defer func() { _ = recover() }()
		cb()
	}()
}

func appendMenuString(menu, flags, id uintptr, label string) {
	ptr, err := syscall.UTF16PtrFromString(label)
	if err != nil {
		return
	}
	_, _, _ = procAppendMenuW.Call(menu, flags, id, uintptr(unsafe.Pointer(ptr)))
}

func winTrayWndProc(hwnd syscall.Handle, msg uint32, wParam, lParam uintptr) uintptr {
	activeWinTrayMu.RLock()
	t := activeWinTray
	activeWinTrayMu.RUnlock()

	if t != nil && t.hwnd == hwnd {
		switch msg {
		case wmTrayCallback:
			switch lParam {
			case wmLButtonUp, wmLButtonDblClk:
				t.invokeCallback(func(c TrayCallbacks) func() { return c.OnShow })
				return 0
			case wmRButtonUp, wmContextMenu:
				t.showMenu()
				return 0
			}
		case wmTrayUpdate:
			t.applySnapshot()
			return 0
		case wmTimer:
			if wParam == trayTimerPulseID {
				t.onPulseTimer()
				return 0
			}
		case wmTrayClose:
			_, _, _ = procDestroyWindow.Call(uintptr(hwnd))
			return 0
		case wmDestroy:
			_, _, _ = procPostQuitMessage.Call(0)
			return 0
		default:
			if t.taskbarWM != 0 && msg == t.taskbarWM {
				t.addIcon()
				t.applySnapshot()
				return 0
			}
		}
	}

	ret, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(msg), wParam, lParam)
	return ret
}

// createWinIconFromPNG decodes an embedded PNG and builds a 32-bit BGRA HICON
// with the requested alpha multiplier (1.0 for active, ~0.35 for dimmed).
func createWinIconFromPNG(pngBytes []byte, alphaScale float64) syscall.Handle {
	img, err := png.Decode(bytes.NewReader(pngBytes))
	if err != nil {
		return 0
	}
	dib := buildIconDIB(img, trayIconSize, alphaScale)
	if len(dib) == 0 {
		return 0
	}
	hIcon, _, _ := procCreateIconFromResEx.Call(
		uintptr(unsafe.Pointer(&dib[0])),
		uintptr(len(dib)),
		1,          // fIcon = TRUE
		0x00030000, // Windows icon format version
		trayIconSize,
		trayIconSize,
		0,
	)
	return syscall.Handle(hIcon)
}

// buildIconDIB converts any Go image into a Windows ICO/RT_ICON 32-bit BGRA DIB
// payload (BITMAPINFOHEADER + bottom-up XOR pixels + zeroed 1-bit AND mask).
func buildIconDIB(src image.Image, size int, alphaScale float64) []byte {
	b := src.Bounds()
	sw, sh := b.Dx(), b.Dy()
	if sw <= 0 || sh <= 0 || size <= 0 {
		return nil
	}

	maskStride := ((size + 31) / 32) * 4
	pixelBytes := size * size * 4
	maskBytes := maskStride * size
	buf := make([]byte, 40+pixelBytes+maskBytes)

	// BITMAPINFOHEADER (biHeight is doubled to cover both XOR color and AND mask).
	if size > 1024 {
		return nil
	}
	uSize := uint32(size) //nolint:gosec // bounded to (0, 1024]
	binary.LittleEndian.PutUint32(buf[0:4], 40)
	binary.LittleEndian.PutUint32(buf[4:8], uSize)
	binary.LittleEndian.PutUint32(buf[8:12], uSize*2)
	binary.LittleEndian.PutUint16(buf[12:14], 1)
	binary.LittleEndian.PutUint16(buf[14:16], 32)
	binary.LittleEndian.PutUint32(buf[20:24], uint32(len(buf)-40)) //nolint:gosec // bounded by size<=1024

	// Box-average downscale into bottom-up BGRA rows.
	scaleX := float64(sw) / float64(size)
	scaleY := float64(sh) / float64(size)
	for dy := 0; dy < size; dy++ {
		dstRow := (size - 1 - dy) * size * 4
		sy0 := float64(dy) * scaleY
		sy1 := float64(dy+1) * scaleY
		iy0 := int(math.Floor(sy0))
		iy1 := int(math.Min(float64(sh), math.Ceil(sy1)))
		for dx := 0; dx < size; dx++ {
			sx0 := float64(dx) * scaleX
			sx1 := float64(dx+1) * scaleX
			ix0 := int(math.Floor(sx0))
			ix1 := int(math.Min(float64(sw), math.Ceil(sx1)))

			var pr, pg, pb, pa, wsum float64
			for sy := iy0; sy < iy1; sy++ {
				yc := math.Min(sy1, float64(sy+1)) - math.Max(sy0, float64(sy))
				if yc <= 0 {
					continue
				}
				for sx := ix0; sx < ix1; sx++ {
					xc := math.Min(sx1, float64(sx+1)) - math.Max(sx0, float64(sx))
					if xc <= 0 {
						continue
					}
					w := xc * yc
					c := color.NRGBAModel.Convert(src.At(b.Min.X+sx, b.Min.Y+sy)).(color.NRGBA)
					a := float64(c.A) / 255.0
					pr += float64(c.R) * a * w
					pg += float64(c.G) * a * w
					pb += float64(c.B) * a * w
					pa += a * w
					wsum += w
				}
			}

			off := 40 + dstRow + dx*4
			if pa > 1e-6 && wsum > 0 {
				outA := (pa / wsum) * alphaScale
				if outA > 1 {
					outA = 1
				}
				buf[off+0] = uint8(math.Round(math.Min(255, pb/pa)))
				buf[off+1] = uint8(math.Round(math.Min(255, pg/pa)))
				buf[off+2] = uint8(math.Round(math.Min(255, pr/pa)))
				buf[off+3] = uint8(math.Round(outA * 255))
			}
		}
	}
	return buf
}
