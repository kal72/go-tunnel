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

func appleScriptQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func buildDarwinHelperScript(exe, configPath, logPath string) string {
	// Run the helper directly in the foreground of `do shell script` (no nohup / '&')
	// so macOS security_authtrampoline does not reap it on exit and startup errors propagate.
	shellCmd := fmt.Sprintf(
		"%s %s --config %s </dev/null >>%s 2>&1",
		shQuote(exe),
		tunHelperFlag,
		shQuote(configPath),
		shQuote(logPath),
	)
	return fmt.Sprintf("do shell script %s with administrator privileges", appleScriptQuote(shellCmd))
}

func launchElevatedHelper(exe, configPath, logPath string) (*elevatedLaunch, error) {
	script := buildDarwinHelperScript(exe, configPath, logPath)
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, "osascript", "-e", script) //nolint:gosec // controlled executable and temp paths quoted for sh and AppleScript

	done := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Errorf("administrator authorization panicked: %v", r)
			}
			close(done)
		}()
		out, err := cmd.CombinedOutput()
		if err == nil {
			done <- nil
			return
		}
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			done <- fmt.Errorf("administrator authorization failed: %s", msg)
			return
		}
		done <- fmt.Errorf("administrator authorization failed: %w", err)
	}()

	return &elevatedLaunch{
		done:         done,
		cancel:       cancel,
		readyTimeout: 90 * time.Second,
	}, nil
}

func checkTUNPrerequisites() (ready bool, note string) {
	return true, "Uses macOS utun interface (prompts once for Touch ID / admin password)."
}
