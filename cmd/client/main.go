package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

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
		fmt.Fprintf(os.Stderr, "  gotunnel [command] [options]\n\n")

		fmt.Fprintf(os.Stderr, "\033[1mAvailable Commands:\033[0m\n")
		cmds := []struct {
			name string
			args string
			desc string
		}{
			{name: "login", desc: "Login to the WebUI server"},
			{name: "list", desc: "List available remote configurations"},
			{name: "run", args: "[-token gtk_xxx] <config_name>", desc: "Run a remote configuration"},
			{name: "share", args: "[-token gtk_xxx] [-allow cidr] <name>", desc: "Share this host's LAN & internet"},
			{name: "connect", args: "[-token gtk_xxx] [-listen addr] <name>", desc: "Connect to a shared network (SOCKS5/HTTP)"},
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
		if err := client.ListConfigs(ServerURL); err != nil {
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
		cfg, err := client.FetchConfig(ServerURL, configName)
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
		_ = connectCmd.Parse(flag.Args()[1:])

		if connectCmd.NArg() < 1 {
			fmt.Println("Error: share name is required. Usage: gotunnel connect [-token gtk_xxx] [-listen 127.0.0.1:1080] <name>")
			os.Exit(1)
		}
		shareName := connectCmd.Arg(0)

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
		})
		if err := agent.RunForever(); err != nil {
			log.Fatalf("Connect error: %v", err)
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
