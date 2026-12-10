//go:build !darwin && !linux && !windows

package tun

import (
	"fmt"
	"runtime"

	"go.uber.org/zap"
)

func defaultTUNName() string {
	return "gotunnel0"
}

func configureOSRoutes(_ string, _, _ []string, _ bool, _ *zap.Logger) (func(), error) {
	return nil, fmt.Errorf("TUN routing is not supported on OS %s", runtime.GOOS)
}
