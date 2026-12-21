//go:build darwin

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
	return "utun"
}

func configureOSRoutes(devName string, bypassIPs, routes []string, enableDNS bool, logger *zap.Logger) (func(), error) {
	if out, err := runOSCmd("ifconfig", devName, "inet", tunLocalIP, tunPeerIP, "mtu", strconv.Itoa(tunMTU), "up"); err != nil {
		return nil, fmt.Errorf("ifconfig %s: %w (%s)", devName, err, strings.TrimSpace(string(out)))
	}

	origGW := darwinDefaultGateway()
	var addedBypass []string
	if origGW != "" {
		for _, ip := range bypassIPs {
			_, _ = runOSCmd("route", "-n", "delete", "-host", ip)
			if _, err := runOSCmd("route", "-n", "add", "-host", ip, origGW); err == nil {
				addedBypass = append(addedBypass, ip)
			}
		}
	}

	// Route peer DNS IP through TUN so DNS queries to 198.18.0.2 enter the TUN interface.
	_, _ = runOSCmd("route", "-n", "delete", "-host", tunPeerIP)
	_, _ = runOSCmd("route", "-n", "add", "-host", tunPeerIP, "-interface", devName)

	var addedRoutes []string
	for _, cidr := range routes {
		if out, err := runOSCmd("route", "-n", "add", "-net", cidr, "-interface", devName); err != nil {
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
			if _, err := runOSCmd("networksetup", "-setdnsservers", dnsService, tunPeerIP); err != nil {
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
			_, _ = runOSCmd("networksetup", "-setdnsservers", dnsService, "empty")
		} else {
			args := append([]string{"-setdnsservers", dnsService}, origDNS...)
			_, _ = runOSCmd("networksetup", args...)
		}
	}
	for _, cidr := range routes {
		_, _ = runOSCmd("route", "-n", "delete", "-net", cidr, "-interface", devName)
	}
	_, _ = runOSCmd("route", "-n", "delete", "-host", tunPeerIP, "-interface", devName)
	for _, ip := range bypassIPs {
		_, _ = runOSCmd("route", "-n", "delete", "-host", ip)
	}
}

func darwinDefaultGateway() string {
	out, err := outputOSCmd("route", "-n", "get", "default")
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
	out, err := outputOSCmd("networksetup", "-listallnetworkservices")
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
	out, err := outputOSCmd("networksetup", "-getdnsservers", service)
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
