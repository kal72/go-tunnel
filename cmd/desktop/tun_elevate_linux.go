//go:build linux

package main

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

func launchElevatedHelper(exe, configPath, _ string) (*elevatedLaunch, error) {
	if _, err := exec.LookPath("pkexec"); err != nil {
		return nil, fmt.Errorf("pkexec is required for GUI TUN elevation: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, "pkexec", exe, tunHelperFlag, "--config", configPath) //nolint:gosec // controlled executable and temp config path

	done := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Errorf("pkexec helper panicked: %v", r)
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
			done <- fmt.Errorf("pkexec elevation failed: %s", msg)
			return
		}
		done <- fmt.Errorf("pkexec elevation failed: %w", err)
	}()

	return &elevatedLaunch{
		done:         done,
		cancel:       cancel,
		readyTimeout: 90 * time.Second,
	}, nil
}

func checkTUNPrerequisites() (ready bool, note string) {
	if _, err := exec.LookPath("pkexec"); err != nil {
		return false, "Install polkit (pkexec) to enable one-click TUN elevation on Linux."
	}
	return true, "Uses Linux gotunnel0 TUN interface via pkexec."
}
