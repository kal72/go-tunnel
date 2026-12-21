//go:build darwin

package main

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func launchElevatedHelper(exe, configPath string) error {
	shellCmd := fmt.Sprintf("nohup %s %s --config %s >/dev/null 2>&1 &", shQuote(exe), tunHelperFlag, shQuote(configPath))
	script := fmt.Sprintf("do shell script %q with administrator privileges", shellCmd)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "osascript", "-e", script)
	if out, err := cmd.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("administrator authorization failed: %s", msg)
		}
		return fmt.Errorf("administrator authorization failed: %w", err)
	}
	return nil
}

func checkTUNPrerequisites() (ready bool, note string) {
	return true, "Uses macOS utun interface (prompts once for Touch ID / admin password)."
}
