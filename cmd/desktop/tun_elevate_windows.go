//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func psQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func wintunPath() (string, bool) {
	exe, err := os.Executable()
	if err != nil {
		return "", false
	}
	candidate := filepath.Join(filepath.Dir(exe), "wintun.dll")
	if _, err := os.Stat(candidate); err == nil {
		return candidate, true
	}
	return candidate, false
}

func launchElevatedHelper(exe, configPath, _ string) (*elevatedLaunch, error) {
	if _, ok := wintunPath(); !ok {
		return nil, fmt.Errorf("wintun.dll not found next to %s", filepath.Base(exe))
	}
	psCmd := fmt.Sprintf(
		"Start-Process -FilePath %s -ArgumentList %s,'--config',%s -Verb RunAs -WindowStyle Hidden",
		psQuote(exe),
		psQuote(tunHelperFlag),
		psQuote(configPath),
	)
	cmd := exec.CommandContext(context.Background(), "powershell", "-NoProfile", "-NonInteractive", "-Command", psCmd)
	if out, err := cmd.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return nil, fmt.Errorf("UAC elevation failed: %s", msg)
		}
		return nil, fmt.Errorf("UAC elevation failed: %w", err)
	}
	return &elevatedLaunch{readyTimeout: defaultHelperReadyTimeout}, nil
}

func checkTUNPrerequisites() (ready bool, note string) {
	if path, ok := wintunPath(); !ok {
		return false, fmt.Sprintf("Missing wintun.dll (place it next to %s).", filepath.Base(filepath.Dir(path)))
	}
	return true, "Wintun driver detected (prompts once for Windows UAC)."
}
