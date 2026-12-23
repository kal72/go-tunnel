//go:build !darwin && !linux && !windows

package main

import "errors"

func launchElevatedHelper(_, _, _ string) (*elevatedLaunch, error) {
	return nil, errors.New("TUN elevation is not supported on this platform")
}

func checkTUNPrerequisites() (ready bool, note string) {
	return false, "TUN VPN is only supported on macOS, Linux, and Windows."
}
