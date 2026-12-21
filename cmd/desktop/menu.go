package main

import (
	goruntime "runtime"

	"github.com/wailsapp/wails/v2/pkg/menu"
	"github.com/wailsapp/wails/v2/pkg/menu/keys"
)

func buildAppMenu(app *App) *menu.Menu {
	appMenu := menu.NewMenu()

	if goruntime.GOOS == "darwin" {
		appMenu.Append(menu.AppMenu())
	}

	appMenu.Append(menu.EditMenu())

	nav := appMenu.AddSubmenu("Navigate")
	nav.AddText("Public Tunnels", keys.CmdOrCtrl("1"), func(_ *menu.CallbackData) {
		app.emitEvent("nav:select", "tunnels")
	})
	nav.AddText("Port Forward", keys.CmdOrCtrl("2"), func(_ *menu.CallbackData) {
		app.emitEvent("nav:select", "forward")
	})
	nav.AddText("Connect Host / VPN", keys.CmdOrCtrl("3"), func(_ *menu.CallbackData) {
		app.emitEvent("nav:select", "connect")
	})
	nav.AddText("Share Host", keys.CmdOrCtrl("4"), func(_ *menu.CallbackData) {
		app.emitEvent("nav:select", "share")
	})
	nav.AddText("Live Logs", keys.CmdOrCtrl("5"), func(_ *menu.CallbackData) {
		app.emitEvent("nav:select", "logs")
	})
	nav.AddSeparator()
	nav.AddText("Settings", keys.CmdOrCtrl(","), func(_ *menu.CallbackData) {
		app.emitEvent("nav:select", "settings")
	})

	actions := appMenu.AddSubmenu("Sessions")
	actions.AddText("Disconnect All Sessions", nil, func(_ *menu.CallbackData) {
		app.DisconnectAll()
	})
	actions.AddSeparator()
	actions.AddText("Quit GoTunnel", keys.CmdOrCtrl("q"), func(_ *menu.CallbackData) {
		app.QuitApp()
	})

	return appMenu
}
