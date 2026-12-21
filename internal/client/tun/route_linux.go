//go:build linux

package tun

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"
)

const osCmdTimeout = 10 * time.Second

func runOSCmd(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), osCmdTimeout)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func outputOSCmd(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), osCmdTimeout)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).Output()
}

func defaultTUNName() string {
	return "gotunnel0"
}

func configureOSRoutes(devName string, bypassIPs, routes []string, enableDNS bool, logger *zap.Logger) (func(), error) {
	if out, err := runOSCmd("ip", "addr", "add", fmt.Sprintf("%s/%d", tunLocalIP, tunMaskBits), "dev", devName); err != nil {
		return nil, fmt.Errorf("ip addr add: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := runOSCmd("ip", "link", "set", "dev", devName, "mtu", strconv.Itoa(tunMTU), "up"); err != nil {
		return nil, fmt.Errorf("ip link set up: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	origGW, origDev := linuxDefaultGateway()
	var addedBypass []string
	if origGW != "" || origDev != "" {
		for _, ip := range bypassIPs {
			args := []string{"route", "replace", ip + "/32"}
			if origGW != "" {
				args = append(args, "via", origGW)
			}
			if origDev != "" {
				args = append(args, "dev", origDev)
			}
			if _, err := runOSCmd("ip", args...); err == nil {
				addedBypass = append(addedBypass, ip)
			}
		}
	}

	var addedRoutes []string
	for _, cidr := range routes {
		if out, err := runOSCmd("ip", "route", "replace", cidr, "dev", devName); err != nil {
			cleanupLinux(devName, addedBypass, addedRoutes, false)
			return nil, fmt.Errorf("ip route replace %s: %w (%s)", cidr, err, strings.TrimSpace(string(out)))
		}
		addedRoutes = append(addedRoutes, cidr)
	}

	dnsConfigured := false
	if enableDNS {
		if _, err := runOSCmd("resolvectl", "dns", devName, tunPeerIP); err == nil {
			_, _ = runOSCmd("resolvectl", "domain", devName, "~.")
			dnsConfigured = true
		} else {
			logger.Warn("[tun] resolvectl unavailable; configure DNS to 198.18.0.2 manually if internal domains are needed")
		}
	}

	return func() {
		cleanupLinux(devName, addedBypass, addedRoutes, dnsConfigured)
	}, nil
}

func cleanupLinux(devName string, bypassIPs, routes []string, dnsConfigured bool) {
	if dnsConfigured {
		_, _ = runOSCmd("resolvectl", "revert", devName)
	}
	for _, cidr := range routes {
		_, _ = runOSCmd("ip", "route", "del", cidr, "dev", devName)
	}
	for _, ip := range bypassIPs {
		_, _ = runOSCmd("ip", "route", "del", ip+"/32")
	}
}

func linuxDefaultGateway() (string, string) {
	out, err := outputOSCmd("ip", "route", "show", "default")
	if err != nil {
		return "", ""
	}
	fields := strings.Fields(string(out))
	var gw, dev string
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "via" && gw == "" {
			gw = fields[i+1]
		}
		if fields[i] == "dev" && dev == "" {
			dev = fields[i+1]
		}
	}
	return gw, dev
}
