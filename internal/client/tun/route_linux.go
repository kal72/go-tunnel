//go:build linux

package tun

import (
	"fmt"
	"os/exec"
	"strings"

	"go.uber.org/zap"
)

func defaultTUNName() string {
	return "gotunnel0"
}

func configureOSRoutes(devName string, bypassIPs, routes []string, enableDNS bool, logger *zap.Logger) (func(), error) {
	if out, err := exec.Command("ip", "addr", "add", fmt.Sprintf("%s/%d", tunLocalIP, tunMaskBits), "dev", devName).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("ip addr add: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("ip", "link", "set", "dev", devName, "mtu", fmt.Sprintf("%d", tunMTU), "up").CombinedOutput(); err != nil {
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
			if err := exec.Command("ip", args...).Run(); err == nil {
				addedBypass = append(addedBypass, ip)
			}
		}
	}

	var addedRoutes []string
	for _, cidr := range routes {
		if out, err := exec.Command("ip", "route", "replace", cidr, "dev", devName).CombinedOutput(); err != nil {
			cleanupLinux(devName, addedBypass, addedRoutes, false)
			return nil, fmt.Errorf("ip route replace %s: %w (%s)", cidr, err, strings.TrimSpace(string(out)))
		}
		addedRoutes = append(addedRoutes, cidr)
	}

	dnsConfigured := false
	if enableDNS {
		if err := exec.Command("resolvectl", "dns", devName, tunPeerIP).Run(); err == nil {
			_ = exec.Command("resolvectl", "domain", devName, "~.").Run()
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
		_ = exec.Command("resolvectl", "revert", devName).Run()
	}
	for _, cidr := range routes {
		_ = exec.Command("ip", "route", "del", cidr, "dev", devName).Run()
	}
	for _, ip := range bypassIPs {
		_ = exec.Command("ip", "route", "del", ip+"/32").Run()
	}
}

func linuxDefaultGateway() (string, string) {
	out, err := exec.Command("ip", "route", "show", "default").Output()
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
