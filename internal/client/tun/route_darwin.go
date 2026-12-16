//go:build darwin

package tun

import (
	"fmt"
	"os/exec"
	"strings"

	"go.uber.org/zap"
)

func defaultTUNName() string {
	return "utun"
}

func configureOSRoutes(devName string, bypassIPs, routes []string, enableDNS bool, logger *zap.Logger) (func(), error) {
	if out, err := exec.Command("ifconfig", devName, "inet", tunLocalIP, tunPeerIP, "mtu", fmt.Sprintf("%d", tunMTU), "up").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("ifconfig %s: %w (%s)", devName, err, strings.TrimSpace(string(out)))
	}

	origGW := darwinDefaultGateway()
	var addedBypass []string
	if origGW != "" {
		for _, ip := range bypassIPs {
			_ = exec.Command("route", "-n", "delete", "-host", ip).Run()
			if err := exec.Command("route", "-n", "add", "-host", ip, origGW).Run(); err == nil {
				addedBypass = append(addedBypass, ip)
			}
		}
	}

	// Route peer DNS IP through TUN so DNS queries to 198.18.0.2 enter the TUN interface.
	_ = exec.Command("route", "-n", "delete", "-host", tunPeerIP).Run()
	_ = exec.Command("route", "-n", "add", "-host", tunPeerIP, "-interface", devName).Run()

	var addedRoutes []string
	for _, cidr := range routes {
		if out, err := exec.Command("route", "-n", "add", "-net", cidr, "-interface", devName).CombinedOutput(); err != nil {
			cleanupDarwin(devName, addedBypass, addedRoutes, "", nil)
			return nil, fmt.Errorf("route add %s: %w (%s)", cidr, err, strings.TrimSpace(string(out)))
		}
		addedRoutes = append(addedRoutes, cidr)
	}

	var dnsService string
	var origDNS []string
	if enableDNS {
		dnsService = darwinPrimaryNetworkService()
		if dnsService != "" {
			origDNS = darwinGetDNS(dnsService)
			if err := exec.Command("networksetup", "-setdnsservers", dnsService, tunPeerIP).Run(); err != nil {
				logger.Warn("[tun] failed to configure macOS DNS", zap.String("service", dnsService), zap.Error(err))
				dnsService = ""
			}
		}
	}

	return func() {
		cleanupDarwin(devName, addedBypass, addedRoutes, dnsService, origDNS)
	}, nil
}

func cleanupDarwin(devName string, bypassIPs, routes []string, dnsService string, origDNS []string) {
	if dnsService != "" {
		if len(origDNS) == 0 {
			_ = exec.Command("networksetup", "-setdnsservers", dnsService, "empty").Run()
		} else {
			args := append([]string{"-setdnsservers", dnsService}, origDNS...)
			_ = exec.Command("networksetup", args...).Run()
		}
	}
	for _, cidr := range routes {
		_ = exec.Command("route", "-n", "delete", "-net", cidr, "-interface", devName).Run()
	}
	_ = exec.Command("route", "-n", "delete", "-host", tunPeerIP, "-interface", devName).Run()
	for _, ip := range bypassIPs {
		_ = exec.Command("route", "-n", "delete", "-host", ip).Run()
	}
}

func darwinDefaultGateway() string {
	out, err := exec.Command("route", "-n", "get", "default").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "gateway:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
		}
	}
	return ""
}

func darwinPrimaryNetworkService() string {
	out, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "An asterisk") || strings.HasPrefix(line, "*") {
			continue
		}
		if strings.Contains(strings.ToLower(line), "wi-fi") || strings.Contains(strings.ToLower(line), "ethernet") {
			return line
		}
	}
	return ""
}

func darwinGetDNS(service string) []string {
	out, err := exec.Command("networksetup", "-getdnsservers", service).Output()
	if err != nil {
		return nil
	}
	text := strings.TrimSpace(string(out))
	if text == "" || strings.Contains(text, "There aren't any DNS Servers") {
		return nil
	}
	var servers []string
	for _, line := range strings.Split(text, "\n") {
		if s := strings.TrimSpace(line); s != "" {
			servers = append(servers, s)
		}
	}
	return servers
}
