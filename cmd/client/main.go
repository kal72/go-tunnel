package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"gotunnel/internal/client"
)

var (
	version   = "dev"
	ServerURL = "http://localhost:8080"
)

func main() {
	showVersion := flag.Bool("version", false, "Print version information and exit")
	flag.BoolVar(showVersion, "v", false, "Print version information and exit (shorthand)")

	flag.Usage = func() {
		banner := `
   ______     ______                     __
  / ____/___ /_  __/_  ______  ____  ___/ /
 / / __/ __ \ / / / / / / __ \/ __ \/ _  / 
/ /_/ / /_/ // / / /_/ / / / / / / /  __/  
\____/\____//_/  \__,_/_/ /_/_/ /_/\___/   `
		fmt.Fprintf(os.Stderr, "\033[1;36m%s\033[0m \033[1;33m%s\033[0m\n\n", banner, version)
		fmt.Fprintf(os.Stderr, "\033[1mGotunnel\033[0m is a client tool for creating secure, encrypted tunnels to your local services.\n\n")

		fmt.Fprintf(os.Stderr, "\033[1mUsage:\033[0m\n")
		fmt.Fprintf(os.Stderr, "  gotunnel [command]\n\n")

		fmt.Fprintf(os.Stderr, "\033[1mAvailable Commands:\033[0m\n")
		cmds := []struct {
			name string
			args string
			desc string
		}{
			{name: "login", desc: "Login to the WebUI server"},
			{name: "list", args: "[--token gtk_xxx]", desc: "List available remote configurations"},
			{name: "run", args: "[--token gtk_xxx] <config_name>", desc: "Run a remote configuration"},
			{name: "forward", args: "<hostname> <port>", desc: "Forward a local port to a TCP tunnel"},
			{name: "share", args: "[--token gtk_xxx] [--allow cidr] <name>", desc: "Share this host's LAN & internet"},
			{name: "connect", args: "[--token gtk_xxx] [--listen addr | --tun --route cidr] <name>", desc: "Connect to a shared network (Proxy or TUN VPN)"},
			{name: "update", desc: "Update gotunnel to the latest version"},
			{name: "logout", desc: "Logout and clear credentials"},
			{name: "uninstall", desc: "Uninstall gotunnel and clear local data"},
		}
		maxWidth := 0
		for _, c := range cmds {
			w := len(c.name)
			if c.args != "" {
				w += 1 + len(c.args)
			}
			if w > maxWidth {
				maxWidth = w
			}
		}
		for _, c := range cmds {
			w := len(c.name)
			argPart := ""
			if c.args != "" {
				w += 1 + len(c.args)
				argPart = " " + c.args
			}
			pad := strings.Repeat(" ", maxWidth-w+2)
			fmt.Fprintf(os.Stderr, "  \033[32m%s\033[0m%s%s%s\n", c.name, argPart, pad, c.desc)
		}
		fmt.Fprintf(os.Stderr, "\n")

		fmt.Fprintf(os.Stderr, "\033[1mForward Examples:\033[0m\n")
		fmt.Fprintf(os.Stderr, "  RDP (Windows Remote Desktop), database server, etc.:\n")
		fmt.Fprintf(os.Stderr, "    gotunnel forward rdp.domain.com 3389\n")
		fmt.Fprintf(os.Stderr, "    → then connect RDP client to localhost:3389\n\n")
		fmt.Fprintf(os.Stderr, "  Custom local port (avoid conflicts):\n")
		fmt.Fprintf(os.Stderr, "    gotunnel forward --local-port 13389 rdp.domain.com 3389\n\n")
		fmt.Fprintf(os.Stderr, "  NOTE: Tunnel must be configured with mode=tcp on the agent side.\n\n")

		fmt.Fprintf(os.Stderr, "\033[1mShare & Connect Examples:\033[0m\n")
		fmt.Fprintf(os.Stderr, "  1. On the target host/LAN (full LAN + internet exit, or restrict with --allow):\n")
		fmt.Fprintf(os.Stderr, "    gotunnel share office-lan\n")
		fmt.Fprintf(os.Stderr, "    gotunnel share --allow 192.168.1.0/24 office-lan\n\n")
		fmt.Fprintf(os.Stderr, "  2. On your client machine (Proxy mode or transparent TUN VPN mode):\n")
		fmt.Fprintf(os.Stderr, "    gotunnel connect office-lan --listen 127.0.0.1:1080\n")
		fmt.Fprintf(os.Stderr, "    sudo gotunnel connect --tun --route 192.168.1.0/24 office-lan\n\n")

		fmt.Fprintf(os.Stderr, "\033[1mUsage:\033[0m\n")
		fmt.Fprintf(os.Stderr, "  gotunnel [options]\n\n")
		fmt.Fprintf(os.Stderr, "\033[1mOptions:\033[0m\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\n")
	}

	flag.Parse()

	if *showVersion {
		fmt.Printf("version: %s\n", version)
		os.Exit(0)
	}

	if len(flag.Args()) == 0 {
		flag.Usage()
		client.CheckForNewVersion(ServerURL, version)
		os.Exit(1)
	}

	command := flag.Args()[0]

	if command != "update" && command != "uninstall" {
		client.CheckForNewVersion(ServerURL, version)
	}

	switch command {
	case "login":
		loginCmd := flag.NewFlagSet("login", flag.ExitOnError)
		username := loginCmd.String("username", "", "Username")
		password := loginCmd.String("password", "", "Password")
		_ = loginCmd.Parse(flag.Args()[1:])

		if err := client.Login(ServerURL, *username, *password); err != nil {
			log.Fatalf("Login failed: %v", err)
		}

	case "logout":
		if err := client.Logout(); err != nil {
			log.Fatalf("Logout error: %v", err)
		}

	case "update":
		if err := client.UpdateClient(ServerURL, version); err != nil {
			log.Fatalf("Update error: %v", err)
		}

	case "uninstall":
		if err := client.UninstallClient(); err != nil {
			log.Fatalf("Uninstall error: %v", err)
		}

	case "list":
		listCmd := flag.NewFlagSet("list", flag.ExitOnError)
		tokenFlag := listCmd.String("token", "", "API key for authentication (gtk_...)")
		listCmd.StringVar(tokenFlag, "t", "", "API key for authentication (shorthand)")
		_ = listCmd.Parse(flag.Args()[1:])

		token := *tokenFlag
		if token == "" {
			token = os.Getenv("GOTUNNEL_TOKEN")
		}
		if token != "" && !strings.HasPrefix(token, "gtk_") {
			fmt.Fprintln(os.Stderr, "Error: token must start with 'gtk_' prefix")
			os.Exit(1)
		}

		if err := client.ListConfigs(ServerURL, token); err != nil {
			log.Fatalf("Failed to list configs: %v", err)
		}

	case "run":
		runCmd := flag.NewFlagSet("run", flag.ExitOnError)
		tokenFlag := runCmd.String("token", "", "API key for authentication (gtk_...)")
		runCmd.StringVar(tokenFlag, "t", "", "API key for authentication (shorthand)")
		_ = runCmd.Parse(flag.Args()[1:])

		if runCmd.NArg() < 1 {
			fmt.Println("Error: config_name is required. Usage: gotunnel run [-token gtk_xxx] <config_name>")
			os.Exit(1)
		}
		configName := runCmd.Arg(0)

		// Check for token: flag > env > stored
		token := *tokenFlag
		if token == "" {
			token = os.Getenv("GOTUNNEL_TOKEN")
		}

		// Validate token format if provided
		if token != "" {
			if !strings.HasPrefix(token, "gtk_") {
				fmt.Fprintln(os.Stderr, "Error: token must start with 'gtk_' prefix")
				os.Exit(1)
			}
		}

		log.Printf("Fetching configuration: %s\n", configName)
		cfg, err := client.FetchConfig(ServerURL, configName, token)
		if err != nil {
			log.Fatalf("Failed to fetch config %s: %v", configName, err)
		}

		// Override auth token if direct token provided
		if token != "" {
			cfg.AuthToken = token
		}

		// Check that we have some form of authentication
		if cfg.AuthToken == "" {
			fmt.Fprintln(os.Stderr, "Error: authentication required. Use --token flag, GOTUNNEL_TOKEN env, or run 'gotunnel login'")
			os.Exit(1)
		}

		c := client.NewClient(cfg)
		c.RunForever()

	case "forward":
		forwardCmd := flag.NewFlagSet("forward", flag.ExitOnError)
		localPort := forwardCmd.Int("local-port", 0, "Local port to listen on (default: same as target port)")
		insecure := forwardCmd.Bool("insecure", false, "Skip TLS certificate verification (development only)")
		forwardCmd.Usage = func() {
			fmt.Fprintf(os.Stderr, "Usage: gotunnel forward [options] <hostname> <port>\n\n")
			fmt.Fprintf(os.Stderr, "Forward a local TCP port through go-tunnel to a remote service.\n")
			fmt.Fprintf(os.Stderr, "Works for any TCP protocol: RDP, VNC, MySQL, PostgreSQL, Redis, MSSQL, MongoDB, etc.\n")
			fmt.Fprintf(os.Stderr, "All traffic is encrypted and flows through port 443 — no port 3389/5432/etc needed.\n\n")
			fmt.Fprintf(os.Stderr, "Options:\n")
			forwardCmd.PrintDefaults()
			fmt.Fprintf(os.Stderr, "\nExamples:\n")
			fmt.Fprintf(os.Stderr, "  gotunnel forward rdp.domain.com 3389          # RDP to localhost:3389\n")
			fmt.Fprintf(os.Stderr, "  gotunnel forward db.domain.com 5432           # PostgreSQL to localhost:5432\n")
			fmt.Fprintf(os.Stderr, "  gotunnel forward db.domain.com 3306           # MySQL to localhost:3306\n")
			fmt.Fprintf(os.Stderr, "  gotunnel forward redis.domain.com 6379        # Redis to localhost:6379\n")
			fmt.Fprintf(os.Stderr, "  gotunnel forward vnc.domain.com 5900          # VNC to localhost:5900\n")
			fmt.Fprintf(os.Stderr, "  gotunnel forward --local-port 13389 rdp.domain.com 3389  # custom local port\n")
		}
		_ = forwardCmd.Parse(flag.Args()[1:])

		if forwardCmd.NArg() < 2 {
			forwardCmd.Usage()
			os.Exit(1)
		}

		hostname := forwardCmd.Arg(0)
		targetPortStr := forwardCmd.Arg(1)
		targetPort, err := strconv.Atoi(targetPortStr)
		if err != nil || targetPort < 1 || targetPort > 65535 {
			fmt.Fprintf(os.Stderr, "Error: invalid port %q — must be a number between 1 and 65535\n", targetPortStr)
			os.Exit(1)
		}

		listenPort := targetPort
		if *localPort > 0 {
			if *localPort > 65535 {
				fmt.Fprintf(os.Stderr, "Error: --local-port must be between 1 and 65535\n")
				os.Exit(1)
			}
			listenPort = *localPort
		}

		// Derive gateway address from the build-time ServerURL.
		gatewayAddr := client.GatewayAddrFromServerURL(ServerURL)

		fwd := client.NewLocalForwarder(
			fmt.Sprintf("localhost:%d", listenPort),
			hostname,
			gatewayAddr,
			*insecure,
		)

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		runErr := fwd.Run(ctx)
		stop()
		if runErr != nil {
			log.Printf("Forward error: %v", runErr)
			os.Exit(1)
		}

	case "share":
		shareCmd := flag.NewFlagSet("share", flag.ExitOnError)
		tokenFlag := shareCmd.String("token", "", "API key for authentication (gtk_...)")
		shareCmd.StringVar(tokenFlag, "t", "", "API key for authentication (shorthand)")
		allowFlag := shareCmd.String("allow", "", "Comma-separated allowed target CIDRs (e.g. 192.168.1.0/24,10.0.0.0/8)")
		_ = shareCmd.Parse(flag.Args()[1:])

		if shareCmd.NArg() < 1 {
			fmt.Println("Error: share name is required. Usage: gotunnel share [-token gtk_xxx] [-allow cidr,...] <name>")
			os.Exit(1)
		}
		shareName := shareCmd.Arg(0)

		token := resolveDirectToken(*tokenFlag)
		cidrs, err := client.ParseCIDRList(*allowFlag)
		if err != nil {
			log.Fatalf("Invalid --allow flag: %v", err)
		}

		info, err := client.FetchServerInfo(ServerURL, token)
		if err != nil {
			log.Fatalf("Failed to fetch server info: %v", err)
		}

		agent := client.NewShareAgent(&client.ShareConfig{
			TunnelAddr:    info.TunnelAddr,
			SkipTLSVerify: info.SkipTLSVerify,
			AuthToken:     info.AuthToken,
			ShareName:     shareName,
			AllowedCIDRs:  cidrs,
		})
		agent.RunForever()

	case "connect":
		connectCmd := flag.NewFlagSet("connect", flag.ExitOnError)
		tokenFlag := connectCmd.String("token", "", "API key for authentication (gtk_...)")
		connectCmd.StringVar(tokenFlag, "t", "", "API key for authentication (shorthand)")
		listenFlag := connectCmd.String("listen", "127.0.0.1:1080", "Local SOCKS5/HTTP proxy listen address")
		connectCmd.StringVar(listenFlag, "l", "127.0.0.1:1080", "Local proxy listen address (shorthand)")
		tunFlag := connectCmd.Bool("tun", false, "Enable transparent L3 TUN VPN mode (requires sudo/Administrator)")
		routeFlag := connectCmd.String("route", "", "Comma-separated CIDRs to route via TUN (e.g. 192.168.1.0/24 or 0.0.0.0/0)")
		dnsFlag := connectCmd.Bool("dns", true, "Forward DNS queries over TUN to the share host's LAN resolver")
		_ = connectCmd.Parse(flag.Args()[1:])

		if connectCmd.NArg() < 1 {
			fmt.Println("Error: share name is required. Usage: gotunnel connect [--token gtk_xxx] [--listen 127.0.0.1:1080 | --tun --route cidr] <name>")
			os.Exit(1)
		}
		shareName := connectCmd.Arg(0)

		var routes []string
		if *routeFlag != "" {
			routes = strings.Split(*routeFlag, ",")
		}
		if *tunFlag && len(routes) == 0 {
			fmt.Fprintln(os.Stderr, "Error: --route is required when --tun is enabled (e.g. --route 192.168.1.0/24 or --route 0.0.0.0/0)")
			os.Exit(1)
		}

		token := resolveDirectToken(*tokenFlag)
		info, err := client.FetchServerInfo(ServerURL, token)
		if err != nil {
			log.Fatalf("Failed to fetch server info: %v", err)
		}

		agent := client.NewConnectAgent(&client.ConnectConfig{
			TunnelAddr:    info.TunnelAddr,
			SkipTLSVerify: info.SkipTLSVerify,
			AuthToken:     info.AuthToken,
			ShareName:     shareName,
			ListenAddr:    *listenFlag,
			EnableTUN:     *tunFlag,
			Routes:        routes,
			EnableDNS:     *dnsFlag,
		})
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		runErr := agent.Run(ctx)
		stop()
		if runErr != nil {
			log.Fatalf("Connect error: %v", runErr)
		}

	default:
		fmt.Printf("Unknown command: %s\n", command)
		flag.Usage()
		os.Exit(1)
	}
}

func resolveDirectToken(flagVal string) string {
	token := flagVal
	if token == "" {
		token = os.Getenv("GOTUNNEL_TOKEN")
	}
	if token != "" && !strings.HasPrefix(token, "gtk_") {
		fmt.Fprintln(os.Stderr, "Error: token must start with 'gtk_' prefix")
		os.Exit(1)
	}
	return token
}
