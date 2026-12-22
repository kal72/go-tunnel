//go:build linux

package main

import (
	"context"
	"fmt"
	"os/exec"
)

func launchElevatedHelper(exe, configPath string) error {
	if _, err := exec.LookPath("pkexec"); err != nil {
		return fmt.Errorf("pkexec is required for GUI TUN elevation: %w", err)
	}
	cmd := exec.CommandContext(context.Background(), "pkexec", exe, tunHelperFlag, "--config", configPath)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to launch pkexec helper: %w", err)
	}
	go func() {
		defer func() { _ = recover() }()
		_ = cmd.Wait()
	}()
	return nil
}

func checkTUNPrerequisites() (ready bool, note string) {
	if _, err := exec.LookPath("pkexec"); err != nil {
		return false, "Install polkit (pkexec) to enable one-click TUN elevation on Linux."
	}
	return true, "Uses Linux gotunnel0 TUN interface via pkexec."
}
