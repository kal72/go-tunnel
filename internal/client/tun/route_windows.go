//go:build windows

package tun

import (
	"context"
	"fmt"
	"net"
	"os/exec"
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
	return "GoTunnel"
}

func configureOSRoutes(devName string, bypassIPs, routes []string, enableDNS bool, logger *zap.Logger) (func(), error) {
	if out, err := runOSCmd("netsh", "interface", "ip", "set", "address", "name="+devName, "static", tunLocalIP, "255.254.0.0", "none"); err != nil {
		return nil, fmt.Errorf("netsh set address: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	_, _ = runOSCmd("netsh", "interface", "ipv4", "set", "subinterface", devName, fmt.Sprintf("mtu=%d", tunMTU), "store=active")

	origGW := windowsDefaultGateway()
	var addedBypass []string
	if origGW != "" {
		for _, ip := range bypassIPs {
			_, _ = runOSCmd("route", "delete", ip)
			if _, err := runOSCmd("route", "add", ip, "mask", "255.255.255.255", origGW); err == nil {
				addedBypass = append(addedBypass, ip)
			}
		}
	}

	var addedRoutes [][2]string
	for _, cidr := range routes {
		ip, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		mask := net.IP(ipNet.Mask).String()
		netIP := ip.Mask(ipNet.Mask).String()
		if out, err := runOSCmd("route", "add", netIP, "mask", mask, tunPeerIP, "metric", "5"); err != nil {
			cleanupWindows(addedBypass, addedRoutes)
			return nil, fmt.Errorf("route add %s: %w (%s)", cidr, err, strings.TrimSpace(string(out)))
		}
		addedRoutes = append(addedRoutes, [2]string{netIP, mask})
	}

	if enableDNS {
		if _, err := runOSCmd("netsh", "interface", "ip", "set", "dns", "name="+devName, "static", tunPeerIP); err != nil {
			logger.Warn("[tun] failed to configure Windows DNS", zap.Error(err))
		}
	}

	return func() {
		cleanupWindows(addedBypass, addedRoutes)
	}, nil
}

func cleanupWindows(bypassIPs []string, routes [][2]string) {
	for _, r := range routes {
		_, _ = runOSCmd("route", "delete", r[0], "mask", r[1])
	}
	for _, ip := range bypassIPs {
		_, _ = runOSCmd("route", "delete", ip)
	}
}

func windowsDefaultGateway() string {
	out, err := outputOSCmd("route", "print", "0.0.0.0")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
			if ip := net.ParseIP(fields[2]); ip != nil && ip.To4() != nil {
				return fields[2]
			}
		}
	}
	return ""
}
