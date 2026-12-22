package main

import (
	"embed"
	"log"
	"os"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	if handled, code := runTUNHelperFromArgs(os.Args); handled {
		os.Exit(code)
	}

	// Start with an in-memory default store so Wails binding generation never touches $HOME;
	// startup() loads the persisted ~/.gotunnel/gui-state.json once the app runs.
	store := &StateStore{
		state: AppState{
			ServerURL:         defaultServerURL,
			Theme:             "light",
			StateVersion:      currentStateVersion,
			MinimizeToTray:    hasNativeTray(),
			LastConnectMode:   "proxy",
			LastConnectListen: "127.0.0.1:1080",
			LastConnectDNS:    true,
		},
	}

	app := NewApp(store)

	err := wails.Run(&options.App{
		Title:             "GoTunnel",
		Width:             1080,
		Height:            700,
		MinWidth:          880,
		MinHeight:         580,
		HideWindowOnClose: false,
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		BackgroundColour: &options.RGBA{R: 248, G: 250, B: 252, A: 1},
		Menu:             buildAppMenu(app),
		OnStartup:        app.startup,
		OnBeforeClose:    app.beforeClose,
		OnShutdown:       app.shutdown,
		Bind: []any{
			app,
		},
	})
	if err != nil {
		log.Fatalf("wails error: %v", err)
	}
}
