package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	clientconfig "gotunnel/internal/client/config"
)

// ErrUnauthorized indicates that the stored or provided credential was rejected (HTTP 401).
var ErrUnauthorized = errors.New("unauthorized: invalid or expired token")

type ListConfigsResponse []struct {
	Name string `json:"name"`
}

// FetchConfigNames returns the names of all remote configurations accessible by token.
// When token is empty, stored credentials are used.
func FetchConfigNames(serverURL, token string) ([]string, error) {
	if token == "" {
		creds, err := ReadCredentials()
		if err != nil {
			return nil, err
		}
		token = creds.Token
	}

	endpoint := serverURL + "/api/cli/configs"
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, endpoint, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch configs: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrUnauthorized
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server returned status %d", resp.StatusCode)
	}

	var configs ListConfigsResponse
	if err := json.NewDecoder(resp.Body).Decode(&configs); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	names := make([]string, 0, len(configs))
	for _, c := range configs {
		names = append(names, c.Name)
	}
	return names, nil
}

func ListConfigs(serverURL, token string) error {
	names, err := FetchConfigNames(serverURL, token)
	if err != nil {
		return err
	}

	fmt.Println("Available configurations:")
	if len(names) == 0 {
		fmt.Println("  (none)")
	} else {
		for _, name := range names {
			fmt.Printf("  - %s\n", name)
		}
	}

	return nil
}

func FetchConfig(serverURL, configName, token string) (*clientconfig.TunnelClientConfig, error) {
	if token == "" {
		creds, err := ReadCredentials()
		if err != nil {
			return nil, err
		}
		token = creds.Token
	}

	endpoint := fmt.Sprintf("%s/api/cli/config/%s", serverURL, configName)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, endpoint, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch config: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrUnauthorized
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("configuration '%s' not found", configName)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server returned status %d", resp.StatusCode)
	}

	var cfg clientconfig.TunnelClientConfig
	if err := json.NewDecoder(resp.Body).Decode(&cfg); err != nil {
		return nil, fmt.Errorf("failed to decode config %s: %w", configName, err)
	}

	// Use the token as the tunnel authentication token
	cfg.AuthToken = token

	return &cfg, nil
}

// ServerInfo holds tunnel connection details fetched from the Web UI server.
type ServerInfo struct {
	TunnelAddr    string `json:"tunnel_addr"`
	AuthToken     string `json:"-"`
	SkipTLSVerify bool   `json:"skip_tls_verify"`
}

// FetchServerInfo resolves authentication credentials (directToken > stored creds)
// and fetches the tunnel server address and TLS settings from the Web UI API.
func FetchServerInfo(serverURL, directToken string) (*ServerInfo, error) {
	token := directToken
	if token == "" {
		creds, err := ReadCredentials()
		if err != nil {
			return nil, fmt.Errorf("authentication required (use --token, GOTUNNEL_TOKEN, or run 'gotunnel login'): %w", err)
		}
		token = creds.Token
	}

	endpoint := serverURL + "/api/cli/server-info"
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, endpoint, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch server info: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrUnauthorized
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server returned status %d", resp.StatusCode)
	}

	var info ServerInfo
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return nil, fmt.Errorf("failed to decode server info: %w", err)
	}
	if info.TunnelAddr == "" {
		return nil, errors.New("server returned empty tunnel_addr")
	}
	info.AuthToken = token

	return &info, nil
}
