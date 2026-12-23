package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

const wintunDownloadURL = "https://www.wintun.net/builds/wintun-0.14.1.zip"

// UpdateInfo describes the result of checking the server for a newer GoTunnel version.
type UpdateInfo struct {
	CurrentVersion  string `json:"currentVersion"`
	LatestVersion   string `json:"latestVersion"`
	DownloadURL     string `json:"downloadUrl"`
	UpdateAvailable bool   `json:"updateAvailable"`
}

// DiagnosticBundle is a sanitized snapshot safe to share for troubleshooting.
type DiagnosticBundle struct {
	GeneratedAt string          `json:"generatedAt"`
	Version     string          `json:"version"`
	OS          string          `json:"os"`
	Arch        string          `json:"arch"`
	ServerURL   string          `json:"serverUrl"`
	TUNStatus   TUNStatus       `json:"tunStatus"`
	Tunnels     []SessionStatus `json:"tunnels"`
	Forwards    []SessionStatus `json:"forwards"`
	Logs        []LogEntry      `json:"logs"`
	Share       SessionStatus   `json:"share"`
	Connect     SessionStatus   `json:"connect"`
}

func checkServerVersion(ctx context.Context, serverURL, currentVersion string) (UpdateInfo, error) {
	serverURL = strings.TrimRight(strings.TrimSpace(serverURL), "/")
	if serverURL == "" {
		return UpdateInfo{}, errors.New("server URL is empty")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, serverURL+"/api/cli/version", http.NoBody)
	if err != nil {
		return UpdateInfo{}, err
	}
	client := &http.Client{Timeout: 6 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return UpdateInfo{}, fmt.Errorf("check version failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return UpdateInfo{}, fmt.Errorf("server returned HTTP %d", resp.StatusCode)
	}

	var payload struct {
		Version     string `json:"version"`
		DownloadURL string `json:"download_url"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return UpdateInfo{}, fmt.Errorf("decode version response: %w", err)
	}

	latest := strings.TrimSpace(payload.Version)
	available := latest != "" && currentVersion != "" && currentVersion != "dev" && latest != currentVersion
	return UpdateInfo{
		CurrentVersion:  currentVersion,
		LatestVersion:   latest,
		UpdateAvailable: available,
		DownloadURL:     payload.DownloadURL,
	}, nil
}

// CheckForUpdate checks the configured server for a newer version.
func (a *App) CheckForUpdate() (UpdateInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	info, err := checkServerVersion(ctx, a.store.Get().ServerURL, desktopVersion)
	if err != nil {
		return UpdateInfo{}, a.redactErr(err)
	}
	if !isDevBuild() && info.DownloadURL != "" && a.redactText(info.DownloadURL) != info.DownloadURL {
		// Hide download links hosted on the private Web UI server outside dev builds.
		info.DownloadURL = ""
	}
	return info, nil
}

func (a *App) buildDiagnostics() DiagnosticBundle {
	serverURL := ""
	if isDevBuild() {
		serverURL = a.store.Get().ServerURL
	}
	return DiagnosticBundle{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Version:     desktopVersion,
		OS:          goruntime.GOOS,
		Arch:        goruntime.GOARCH,
		ServerURL:   serverURL,
		TUNStatus:   a.GetTUNStatus(),
		Tunnels:     a.manager.ListByKind("tunnel"),
		Forwards:    a.manager.ListByKind("forward"),
		Share:       a.GetShareStatus(),
		Connect:     a.GetConnectStatus(),
		Logs:        a.logs.List(),
	}
}

// ExportDiagnostics opens a native Save dialog and writes a sanitized JSON diagnostic bundle.
// Returns the saved file path, or an empty string if the user cancelled.
func (a *App) ExportDiagnostics() (string, error) {
	a.ctxMu.RLock()
	ctx := a.ctx
	a.ctxMu.RUnlock()
	if ctx == nil {
		return "", errors.New("window context not ready")
	}

	defaultName := fmt.Sprintf("gotunnel-diagnostics-%s.json", time.Now().Format("20060102-150405"))
	savePath, err := runtime.SaveFileDialog(ctx, runtime.SaveDialogOptions{
		Title:           "Export GoTunnel Diagnostics",
		DefaultFilename: defaultName,
		Filters: []runtime.FileFilter{
			{DisplayName: "JSON Files (*.json)", Pattern: "*.json"},
		},
	})
	if err != nil {
		return "", err
	}
	if savePath == "" {
		return "", nil
	}

	bundle := a.buildDiagnostics()
	data, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode diagnostics: %w", err)
	}
	if err := os.WriteFile(savePath, data, 0o600); err != nil {
		return "", fmt.Errorf("write diagnostics: %w", err)
	}

	a.logs.Append("info", "app", "Exported diagnostic bundle to "+filepath.Base(savePath))
	return savePath, nil
}

// DownloadWintun downloads the official wintun.dll next to the executable on Windows.
func (a *App) DownloadWintun() (string, error) {
	if goruntime.GOOS != "windows" {
		return "", errors.New("wintun.dll is only required on Windows")
	}
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate executable: %w", err)
	}
	targetPath := filepath.Join(filepath.Dir(exe), "wintun.dll")
	if err := fetchAndExtractWintun(context.Background(), wintunDownloadURL, targetPath, goruntime.GOARCH); err != nil {
		return "", err
	}
	a.logs.Append("info", "tun", "Downloaded official wintun.dll to "+targetPath)
	return targetPath, nil
}

func wintunZipEntry(goarch string) string {
	switch goarch {
	case "386":
		return "wintun/bin/x86/wintun.dll"
	case "arm64":
		return "wintun/bin/arm64/wintun.dll"
	case "arm":
		return "wintun/bin/arm/wintun.dll"
	default:
		return "wintun/bin/amd64/wintun.dll"
	}
}

func fetchAndExtractWintun(ctx context.Context, url, destPath, goarch string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download wintun archive: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download failed with HTTP %d", resp.StatusCode)
	}

	archiveBytes, err := io.ReadAll(io.LimitReader(resp.Body, 20<<20))
	if err != nil {
		return fmt.Errorf("read wintun archive: %w", err)
	}

	zr, err := zip.NewReader(bytes.NewReader(archiveBytes), int64(len(archiveBytes)))
	if err != nil {
		return fmt.Errorf("open wintun zip: %w", err)
	}

	wantEntry := wintunZipEntry(goarch)
	for _, f := range zr.File {
		if f.Name != wantEntry {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}

		tmp := destPath + ".tmp"
		out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			_ = rc.Close()
			return err
		}
		_, copyErr := io.Copy(out, io.LimitReader(rc, 10<<20))
		_ = rc.Close()
		if copyErr != nil {
			_ = out.Close()
			_ = os.Remove(tmp)
			return copyErr
		}
		if err := out.Close(); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		return os.Rename(tmp, destPath)
	}
	return fmt.Errorf("%s not found in archive", wantEntry)
}

// DisconnectAll stops every active tunnel, forward, share, and connect session.
func (a *App) DisconnectAll() {
	a.manager.StopAll()
	a.logs.Append("info", "app", "Disconnected all active sessions")
}
