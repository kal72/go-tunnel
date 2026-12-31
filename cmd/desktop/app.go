package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"gotunnel/internal/client"
	clientconfig "gotunnel/internal/client/config"
)

var (
	// desktopVersion and defaultServerURL can be overridden at build time via -ldflags.
	desktopVersion   = "dev"
	defaultServerURL = "http://localhost:8080"
)

const (
	shareSessionID = "default-share"
	connSessionID  = "default-connect"
)

func isDevBuild() bool {
	return desktopVersion == "dev"
}

// AuthStatus reports whether valid credentials are stored locally.
type AuthStatus struct {
	ServerURL     string `json:"serverUrl"`
	TokenPrefix   string `json:"tokenPrefix"`
	Authenticated bool   `json:"authenticated"`
}

// ConfigSummary represents a remote tunnel configuration fetched from the server.
type ConfigSummary struct {
	Name    string              `json:"name"`
	Tunnels []TunnelRouteDetail `json:"tunnels"`
	Status  SessionStatus       `json:"status"`
}

// TunnelRouteDetail summarizes one route entry inside a tunnel config.
type TunnelRouteDetail struct {
	Hostname string `json:"hostname"`
	Target   string `json:"target"`
	Mode     string `json:"mode"`
}

// App exposes typed methods bound to the Wails React frontend.
type App struct {
	ctx      context.Context
	store    *StateStore
	logs     *LogHub
	manager  *SessionManager
	tray     TrayController
	ctxMu    sync.RWMutex
	quitting bool
}

// NewApp constructs the desktop App controller.
func NewApp(store *StateStore) *App {
	app := &App{
		store: store,
		tray:  NewTrayController(),
	}

	app.logs = NewLogHub(func(entry LogEntry) {
		app.emitEvent("log:entry", entry)
	})
	app.logs.SetRedactor(app.redactText)
	app.manager = NewSessionManager(func(status SessionStatus) {
		app.emitEvent("session:update", status)
		app.syncTray()
		if status.State == "error" && isUnauthorizedText(status.Detail) {
			go func() {
				defer func() { _ = recover() }()
				app.handleUnauthorized("Your session has expired or is unauthorized. Please sign in again.")
			}()
		}
	})
	app.manager.SetDetailRedactor(app.redactText)
	return app
}

func isUnauthorizedText(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "unauthorized: invalid or expired token") ||
		strings.Contains(lower, "invalid auth token")
}

func isUnauthorizedError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, client.ErrUnauthorized) || isUnauthorizedText(err.Error())
}

func (a *App) handleUnauthorized(reason string) {
	a.manager.StopAll()
	_ = client.Logout()
	a.logs.Append("warn", "auth", "Session unauthorized or expired; sign in again required")
	a.emitEvent("auth:unauthorized", reason)
}

func (a *App) handleAPIError(err error) error {
	if err == nil {
		return nil
	}
	if isUnauthorizedError(err) {
		a.handleUnauthorized("Your session has expired or is unauthorized. Please sign in again.")
	}
	return a.redactErr(err)
}

func (a *App) redactText(text string) string {
	if isDevBuild() || text == "" {
		return text
	}
	out := redactServerURL(text, defaultServerURL)
	if a.store != nil {
		out = redactServerURL(out, a.store.Get().ServerURL)
	}
	return out
}

func (a *App) redactErr(err error) error {
	if err == nil || isDevBuild() {
		return err
	}
	return errors.New(a.redactText(err.Error()))
}

func (a *App) syncTray() {
	connected, connecting := a.manager.Summary()
	a.tray.UpdateState(deriveTrayState(connected, connecting), connected, connecting)
}

func (a *App) startup(ctx context.Context) {
	a.ctxMu.Lock()
	a.ctx = ctx
	a.ctxMu.Unlock()

	if store, err := NewStateStore(""); err == nil {
		a.store = store
	} else {
		a.logs.Append("warn", "app", fmt.Sprintf("Using in-memory state: %v", err))
	}

	a.tray.Start(TrayCallbacks{
		OnShow: func() {
			a.ctxMu.RLock()
			cur := a.ctx
			a.ctxMu.RUnlock()
			if cur != nil {
				runtime.WindowUnminimise(cur)
				runtime.WindowShow(cur)
			}
		},
		OnDisconnectAll: func() {
			a.DisconnectAll()
		},
		OnQuit: func() {
			a.QuitApp()
		},
	})
	a.syncTray()
	a.logs.Append("info", "app", "GoTunnel Desktop started")
}

func (a *App) beforeClose(_ context.Context) bool {
	a.ctxMu.RLock()
	quitting := a.quitting
	a.ctxMu.RUnlock()

	if quitting {
		return false
	}
	if a.store.Get().MinimizeToTray && hasNativeTray() {
		// Hide the window instead of exiting so active tunnels and the system tray keep running.
		a.ctxMu.RLock()
		ctx := a.ctx
		a.ctxMu.RUnlock()
		if ctx != nil {
			runtime.WindowHide(ctx)
		}
		return true
	}
	a.manager.StopAll()
	return false
}

func (a *App) shutdown(_ context.Context) {
	a.manager.StopAll()
	a.tray.Close()
}

func (a *App) emitEvent(name string, payload any) {
	a.ctxMu.RLock()
	ctx := a.ctx
	a.ctxMu.RUnlock()
	if ctx == nil {
		return
	}
	runtime.EventsEmit(ctx, name, payload)
}

func normalizeServerURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimRight(raw, "/")
	if raw == "" {
		return "", errors.New("server URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid server URL %q (use http:// or https://)", raw)
	}
	return raw, nil
}

// ---------- Auth & Settings ----------

// GetAuthStatus checks whether local credentials exist and returns the active server URL.
func (a *App) GetAuthStatus() AuthStatus {
	serverURL := ""
	if isDevBuild() {
		serverURL = a.store.Get().ServerURL
	}
	creds, err := client.ReadCredentials()
	if err != nil || strings.TrimSpace(creds.Token) == "" {
		return AuthStatus{
			Authenticated: false,
			ServerURL:     serverURL,
		}
	}
	prefix := "jwt"
	if strings.HasPrefix(creds.Token, "gtk_") {
		if len(creds.Token) > 10 {
			prefix = creds.Token[:10] + "..."
		} else {
			prefix = "gtk_..."
		}
	}
	return AuthStatus{
		Authenticated: true,
		ServerURL:     serverURL,
		TokenPrefix:   prefix,
	}
}

// LoginWithPassword authenticates via username/password and saves encrypted credentials.
func (a *App) LoginWithPassword(serverURL, username, password string) error {
	targetURL := defaultServerURL
	if isDevBuild() {
		targetURL = serverURL
	}
	normURL, err := normalizeServerURL(targetURL)
	if err != nil {
		return a.redactErr(err)
	}
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return errors.New("username and password are required")
	}
	if err := client.Login(normURL, username, password); err != nil {
		a.logs.Append("error", "auth", fmt.Sprintf("Login failed: %v", err))
		return a.redactErr(err)
	}
	if isDevBuild() {
		if err := a.store.Update(func(st *AppState) {
			st.ServerURL = normURL
		}); err != nil {
			return err
		}
		a.logs.Append("info", "auth", fmt.Sprintf("Signed in to %s as %s", normURL, username))
	} else {
		a.logs.Append("info", "auth", "Signed in as "+username)
	}
	return nil
}

// LoginWithToken validates a gtk_ access token against the server and stores it locally.
func (a *App) LoginWithToken(serverURL, token string) error {
	targetURL := defaultServerURL
	if isDevBuild() {
		targetURL = serverURL
	}
	normURL, err := normalizeServerURL(targetURL)
	if err != nil {
		return a.redactErr(err)
	}
	token = strings.TrimSpace(token)
	if !strings.HasPrefix(token, "gtk_") {
		return errors.New("access token must start with 'gtk_' prefix")
	}
	if _, err := client.FetchServerInfo(normURL, token); err != nil {
		a.logs.Append("error", "auth", fmt.Sprintf("Token validation failed: %v", err))
		return a.redactErr(err)
	}
	if err := client.SaveToken(token); err != nil {
		return err
	}
	if isDevBuild() {
		if err := a.store.Update(func(st *AppState) {
			st.ServerURL = normURL
		}); err != nil {
			return err
		}
		a.logs.Append("info", "auth", "Authenticated with access token on "+normURL)
	} else {
		a.logs.Append("info", "auth", "Authenticated with access token")
	}
	return nil
}

// Logout stops all active sessions and clears stored credentials.
func (a *App) Logout() error {
	a.manager.StopAll()
	if err := client.Logout(); err != nil {
		return err
	}
	a.logs.Append("info", "auth", "Logged out and stopped all active sessions")
	return nil
}

// GetState returns non-sensitive desktop preferences and saved presets.
func (a *App) GetState() AppState {
	st := a.store.Get()
	if !isDevBuild() {
		st.ServerURL = ""
	}
	return st
}

// SavePreferences updates theme and tray behavior.
func (a *App) SavePreferences(theme string, minimizeToTray bool) error {
	if theme != "light" && theme != "dark" {
		theme = "light"
	}
	return a.store.Update(func(st *AppState) {
		st.Theme = theme
		st.MinimizeToTray = minimizeToTray
	})
}

// UpdateServerURL persists a new default server URL (dev builds only).
func (a *App) UpdateServerURL(serverURL string) error {
	if !isDevBuild() {
		return errors.New("server URL cannot be changed in production builds")
	}
	normURL, err := normalizeServerURL(serverURL)
	if err != nil {
		return err
	}
	return a.store.Update(func(st *AppState) {
		st.ServerURL = normURL
	})
}

// GetVersion returns the desktop application version string.
func (a *App) GetVersion() string {
	return desktopVersion
}

// QuitApp stops all running sessions and exits the desktop app cleanly.
func (a *App) QuitApp() {
	a.ctxMu.Lock()
	a.quitting = true
	ctx := a.ctx
	a.ctxMu.Unlock()

	a.manager.StopAll()
	if ctx != nil {
		runtime.Quit(ctx)
	}
}

// OpenExternal opens a URL in the user's default OS browser.
func (a *App) OpenExternal(targetURL string) {
	a.ctxMu.RLock()
	ctx := a.ctx
	a.ctxMu.RUnlock()
	if ctx != nil && (strings.HasPrefix(targetURL, "http://") || strings.HasPrefix(targetURL, "https://")) {
		runtime.BrowserOpenURL(ctx, targetURL)
	}
}

// OpenWebUIDashboard opens the configured Web UI configs page in the default OS browser
// without exposing the private server URL to the frontend state.
func (a *App) OpenWebUIDashboard() {
	serverURL := strings.TrimRight(strings.TrimSpace(a.store.Get().ServerURL), "/")
	if serverURL == "" {
		return
	}
	a.OpenExternal(serverURL + "/configs")
}

// ---------- Public Tunnels ----------

// ListConfigs fetches remote tunnel configurations and enriches them with live status.
func (a *App) ListConfigs() ([]ConfigSummary, error) {
	serverURL := a.store.Get().ServerURL
	names, err := client.FetchConfigNames(serverURL, "")
	if err != nil {
		return nil, a.handleAPIError(err)
	}

	activeMap := make(map[string]SessionStatus)
	for _, s := range a.manager.ListByKind("tunnel") {
		activeMap[s.ID] = s
	}

	summaries := make([]ConfigSummary, 0, len(names))
	for _, name := range names {
		summary := ConfigSummary{
			Name: name,
			Status: SessionStatus{
				ID:    name,
				Kind:  "tunnel",
				State: "stopped",
			},
		}
		if st, ok := activeMap[name]; ok {
			summary.Status = st
		}
		cfg, cfgErr := client.FetchConfig(serverURL, name, "")
		if cfgErr != nil {
			if isUnauthorizedError(cfgErr) {
				return nil, a.handleAPIError(cfgErr)
			}
		} else {
			summary.Tunnels = toRouteDetails(cfg)
		}
		summaries = append(summaries, summary)
	}
	return summaries, nil
}

func toRouteDetails(cfg *clientconfig.TunnelClientConfig) []TunnelRouteDetail {
	routes := make([]TunnelRouteDetail, 0, len(cfg.Tunnels))
	for _, t := range cfg.Tunnels {
		mode := t.Mode
		if mode == "" {
			mode = "http"
		}
		routes = append(routes, TunnelRouteDetail{
			Hostname: t.Hostname,
			Target:   t.Target,
			Mode:     mode,
		})
	}
	return routes
}

// StartTunnel starts a persistent tunnel session for configName.
func (a *App) StartTunnel(configName string) error {
	configName = strings.TrimSpace(configName)
	if configName == "" {
		return errors.New("config name is required")
	}
	serverURL := a.store.Get().ServerURL
	cfg, err := client.FetchConfig(serverURL, configName, "")
	if err != nil {
		a.logs.Append("error", "tunnel", fmt.Sprintf("Fetch config %s failed: %v", configName, err))
		return a.handleAPIError(err)
	}

	return a.manager.Start("tunnel", configName, func(ctx context.Context, onStatus func(state, detail string)) error {
		c := client.NewClient(cfg)
		c.SetLogger(a.logs.NewZapLogger("tunnel:" + configName))
		c.SetStatusHandler(onStatus)
		c.Run(ctx)
		return nil
	})
}

// StopTunnel stops the running tunnel session for configName.
func (a *App) StopTunnel(configName string) {
	a.manager.Stop("tunnel", configName)
	a.logs.Append("info", "tunnel:"+configName, "Tunnel stopped by user")
}

// ListTunnelStatuses returns current statuses of all managed tunnel sessions.
func (a *App) ListTunnelStatuses() []SessionStatus {
	return a.manager.ListByKind("tunnel")
}

// ---------- TCP Port Forward ----------

// SaveForwardPreset creates or updates a saved TCP port forwarding bookmark.
func (a *App) SaveForwardPreset(preset ForwardPreset) (ForwardPreset, error) {
	preset.Label = strings.TrimSpace(preset.Label)
	preset.Hostname = strings.TrimSpace(preset.Hostname)
	if preset.Hostname == "" {
		return preset, errors.New("hostname is required")
	}
	if preset.RemotePort < 1 || preset.RemotePort > 65535 {
		return preset, errors.New("remote port must be between 1 and 65535")
	}
	if preset.LocalPort == 0 {
		preset.LocalPort = preset.RemotePort
	}
	if preset.LocalPort < 1 || preset.LocalPort > 65535 {
		return preset, errors.New("local port must be between 1 and 65535")
	}
	if preset.ID == "" {
		preset.ID = fmt.Sprintf("%s:%d", preset.Hostname, preset.LocalPort)
	}
	if preset.Label == "" {
		preset.Label = preset.Hostname
	}

	err := a.store.Update(func(st *AppState) {
		for i, existing := range st.ForwardPresets {
			if existing.ID == preset.ID {
				st.ForwardPresets[i] = preset
				return
			}
		}
		st.ForwardPresets = append(st.ForwardPresets, preset)
	})
	return preset, err
}

// DeleteForwardPreset stops any active session for preset id and deletes the bookmark.
func (a *App) DeleteForwardPreset(id string) error {
	a.manager.Stop("forward", id)
	return a.store.Update(func(st *AppState) {
		filtered := make([]ForwardPreset, 0, len(st.ForwardPresets))
		for _, p := range st.ForwardPresets {
			if p.ID != id {
				filtered = append(filtered, p)
			}
		}
		st.ForwardPresets = filtered
	})
}

// StartForward launches a local TCP forwarder for the given preset ID.
func (a *App) StartForward(id string) error {
	st := a.store.Get()
	var preset *ForwardPreset
	for i := range st.ForwardPresets {
		if st.ForwardPresets[i].ID == id {
			preset = &st.ForwardPresets[i]
			break
		}
	}
	if preset == nil {
		return fmt.Errorf("forward preset %q not found", id)
	}

	info, err := client.FetchServerInfo(st.ServerURL, "")
	if err != nil {
		return a.handleAPIError(err)
	}

	localAddr := fmt.Sprintf("127.0.0.1:%d", preset.LocalPort)
	hostname := preset.Hostname
	return a.manager.Start("forward", preset.ID, func(ctx context.Context, onStatus func(state, detail string)) error {
		fwd := client.NewLocalForwarder(localAddr, hostname, info.TunnelAddr, info.SkipTLSVerify)
		fwd.SetLogger(a.logs.NewZapLogger("forward:" + hostname))
		fwd.SetStatusHandler(onStatus)
		return fwd.Run(ctx)
	})
}

// StopForward stops an active TCP forwarder.
func (a *App) StopForward(id string) {
	a.manager.Stop("forward", id)
	a.logs.Append("info", "forward:"+id, "Port forward stopped by user")
}

// ListForwardStatuses returns statuses for all managed TCP forward sessions.
func (a *App) ListForwardStatuses() []SessionStatus {
	return a.manager.ListByKind("forward")
}

// ---------- Private LAN Share & Connect (Proxy Mode) ----------

// StartShare exposes this host's LAN/internet exit under shareName with optional CIDR restrictions.
func (a *App) StartShare(shareName string, cidrs []string) error {
	shareName = strings.TrimSpace(shareName)
	if shareName == "" {
		return errors.New("share name is required")
	}

	cleanCIDRs := make([]string, 0, len(cidrs))
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c != "" {
			cleanCIDRs = append(cleanCIDRs, c)
		}
	}

	allowedCIDRs, err := client.ParseCIDRList(strings.Join(cleanCIDRs, ","))
	if err != nil {
		return err
	}

	serverURL := a.store.Get().ServerURL
	info, err := client.FetchServerInfo(serverURL, "")
	if err != nil {
		return a.handleAPIError(err)
	}

	_ = a.store.Update(func(st *AppState) {
		st.LastShareName = shareName
		st.LastShareCIDRs = cleanCIDRs
	})

	cfg := &client.ShareConfig{
		TunnelAddr:    info.TunnelAddr,
		AuthToken:     info.AuthToken,
		ShareName:     shareName,
		AllowedCIDRs:  allowedCIDRs,
		SkipTLSVerify: info.SkipTLSVerify,
	}

	return a.manager.Start("share", shareSessionID, func(ctx context.Context, onStatus func(state, detail string)) error {
		agent := client.NewShareAgent(cfg)
		agent.SetLogger(a.logs.NewZapLogger("share:" + shareName))
		agent.SetStatusHandler(onStatus)
		agent.Run(ctx)
		return nil
	})
}

// StopShare stops the active LAN share provider.
func (a *App) StopShare() {
	a.manager.Stop("share", shareSessionID)
	a.logs.Append("info", "share", "Share session stopped by user")
}

// GetShareStatus returns the current share session status.
func (a *App) GetShareStatus() SessionStatus {
	for _, s := range a.manager.ListByKind("share") {
		if s.ID == shareSessionID {
			return s
		}
	}
	return SessionStatus{ID: shareSessionID, Kind: "share", State: "stopped"}
}

// StartConnectProxy connects to a remote share using local auto-detect SOCKS5 + HTTP proxy mode.
func (a *App) StartConnectProxy(shareName, listenAddr string) error {
	shareName = strings.TrimSpace(shareName)
	listenAddr = strings.TrimSpace(listenAddr)
	if shareName == "" {
		return errors.New("share name is required")
	}
	if listenAddr == "" {
		listenAddr = "127.0.0.1:1080"
	}

	serverURL := a.store.Get().ServerURL
	info, err := client.FetchServerInfo(serverURL, "")
	if err != nil {
		return a.handleAPIError(err)
	}

	_ = a.store.Update(func(st *AppState) {
		st.LastConnectShare = shareName
		st.LastConnectListen = listenAddr
		st.LastConnectMode = "proxy"
	})

	cfg := &client.ConnectConfig{
		TunnelAddr:    info.TunnelAddr,
		AuthToken:     info.AuthToken,
		ShareName:     shareName,
		ListenAddr:    listenAddr,
		SkipTLSVerify: info.SkipTLSVerify,
		EnableTUN:     false,
	}

	return a.manager.Start("connect", connSessionID, func(ctx context.Context, onStatus func(state, detail string)) error {
		agent := client.NewConnectAgent(cfg)
		agent.SetLogger(a.logs.NewZapLogger("connect:" + shareName))
		agent.SetStatusHandler(onStatus)
		return agent.Run(ctx)
	})
}

// TUNStatus reports OS-level readiness for transparent L3 TUN VPN mode.
type TUNStatus struct {
	Note  string `json:"note"`
	Ready bool   `json:"ready"`
}

// GetTUNStatus checks platform prerequisites (e.g. pkexec on Linux, wintun.dll on Windows).
func (a *App) GetTUNStatus() TUNStatus {
	ready, note := checkTUNPrerequisites()
	return TUNStatus{Ready: ready, Note: note}
}

// StartConnectTUN connects to a remote share using transparent L3 TUN VPN via a privileged helper.
func (a *App) StartConnectTUN(shareName string, routes []string, enableDNS bool) error {
	shareName = strings.TrimSpace(shareName)
	if shareName == "" {
		return errors.New("share name is required")
	}

	cleanRoutes := make([]string, 0, len(routes))
	for _, r := range routes {
		r = strings.TrimSpace(r)
		if r != "" {
			cleanRoutes = append(cleanRoutes, r)
		}
	}
	if len(cleanRoutes) > 0 {
		if _, err := client.ParseCIDRList(strings.Join(cleanRoutes, ",")); err != nil {
			return err
		}
	}

	serverURL := a.store.Get().ServerURL
	info, err := client.FetchServerInfo(serverURL, "")
	if err != nil {
		return a.handleAPIError(err)
	}

	_ = a.store.Update(func(st *AppState) {
		st.LastConnectShare = shareName
		st.LastConnectMode = "tun"
		st.LastConnectRoutes = cleanRoutes
		st.LastConnectDNS = enableDNS
	})

	cfg := TUNHelperConfig{
		TunnelAddr:    info.TunnelAddr,
		AuthToken:     info.AuthToken,
		ShareName:     shareName,
		Routes:        cleanRoutes,
		SkipTLSVerify: info.SkipTLSVerify,
		EnableDNS:     enableDNS,
	}

	return a.manager.Start("connect", connSessionID, func(ctx context.Context, onStatus func(state, detail string)) error {
		return runElevatedTUNClient(ctx, cfg, a.logs, onStatus)
	})
}

// StopConnect stops the active private LAN connect session.
func (a *App) StopConnect() {
	a.manager.Stop("connect", connSessionID)
	a.logs.Append("info", "connect", "Connect session stopped by user")
}

// GetConnectStatus returns the current connect session status.
func (a *App) GetConnectStatus() SessionStatus {
	for _, s := range a.manager.ListByKind("connect") {
		if s.ID == connSessionID {
			return s
		}
	}
	return SessionStatus{ID: connSessionID, Kind: "connect", State: "stopped"}
}

// ---------- Live Logs ----------

// GetLogs returns buffered log entries for initial UI hydration.
func (a *App) GetLogs() []LogEntry {
	return a.logs.List()
}

// ClearLogs clears all buffered log entries.
func (a *App) ClearLogs() {
	a.logs.Clear()
}
