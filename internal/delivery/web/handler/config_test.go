package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gotunnel/internal/delivery/web/handler"
	"gotunnel/internal/domain/tunnel"
	mockTunnel "gotunnel/internal/usecase/tunnel/mocks"
	webassets "gotunnel/web"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandler_Index_RoleFiltering(t *testing.T) {
	mockUC := new(mockTunnel.MockTunnelUsecase)
	tunnels := []tunnel.TunnelInfo{
		{
			Name:        "admin-tunnel",
			ClientName:  "ADMIN",
			Hosts:       []string{"admin.example.com"},
			ConnectedAt: time.Now(),
			LastPing:    time.Now(),
		},
		{
			Name:        "user1-tunnel",
			ClientName:  "USER1",
			Hosts:       []string{"user1.example.com"},
			ConnectedAt: time.Now(),
			LastPing:    time.Now(),
		},
	}
	mockUC.On("ListTunnels", mock.Anything).Return(tunnels, nil)

	h := handler.New(webassets.EmbeddedFS, mockUC, nil, nil, "secret", "tunnel.test", "example.com", "gateway.test", false, 3, "v1.0.0", 100, nil)

	tests := []struct {
		name         string
		role         int16
		username     string
		expectedLen  int
		expectedName string
	}{
		{
			name:         "admin sees all tunnels",
			role:         1,
			username:     "ADMIN",
			expectedLen:  2,
			expectedName: "admin-tunnel",
		},
		{
			name:         "regular user sees only own tunnels",
			role:         0,
			username:     "USER1",
			expectedLen:  1,
			expectedName: "user1-tunnel",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			ctx := context.WithValue(req.Context(), handler.UserRoleKey, tt.role)
			ctx = context.WithValue(ctx, handler.UserNameKey, tt.username)
			req = req.WithContext(ctx)

			w := httptest.NewRecorder()
			h.Index(w, req)

			require.Equal(t, http.StatusOK, w.Code)
			assert.Contains(t, w.Body.String(), tt.expectedName)
			if tt.role == 0 {
				assert.NotContains(t, w.Body.String(), "admin-tunnel")
			}
		})
	}
}

func TestHandler_HandleTunnelStream_RoleFiltering(t *testing.T) {
	mockUC := new(mockTunnel.MockTunnelUsecase)
	tunnels := []tunnel.TunnelInfo{
		{
			Name:        "admin-tunnel",
			ClientName:  "ADMIN",
			Hosts:       []string{"admin.example.com"},
			ConnectedAt: time.Now(),
			LastPing:    time.Now(),
		},
		{
			Name:        "user1-tunnel",
			ClientName:  "USER1",
			Hosts:       []string{"user1.example.com"},
			ConnectedAt: time.Now(),
			LastPing:    time.Now(),
		},
	}
	mockUC.On("ListTunnels", mock.Anything).Return(tunnels, nil)

	ch := make(chan string)
	close(ch)
	mockUC.On("SubscribeTunnelEvents", mock.Anything).Return((<-chan string)(ch), nil)

	h := handler.New(webassets.EmbeddedFS, mockUC, nil, nil, "secret", "tunnel.test", "example.com", "gateway.test", false, 3, "v1.0.0", 100, nil)

	req := httptest.NewRequest(http.MethodGet, "/api/tunnels/stream", nil)
	ctx, cancel := context.WithTimeout(req.Context(), 50*time.Millisecond)
	defer cancel()
	ctx = context.WithValue(ctx, handler.UserRoleKey, int16(0))
	ctx = context.WithValue(ctx, handler.UserNameKey, "USER1")
	req = req.WithContext(ctx)

	w := httptest.NewRecorder()
	h.HandleTunnelStream(w, req)

	body := w.Body.String()
	require.True(t, strings.HasPrefix(body, "data: "))

	lines := strings.Split(body, "\n")
	var dataPart string
	for _, line := range lines {
		if strings.HasPrefix(line, "data: ") {
			dataPart = strings.TrimPrefix(line, "data: ")
			break
		}
	}
	require.NotEmpty(t, dataPart)

	var parsed []map[string]any
	err := json.Unmarshal([]byte(dataPart), &parsed)
	require.NoError(t, err)
	assert.Len(t, parsed, 1)
	assert.Equal(t, "user1-tunnel", parsed[0]["TunnelName"])
}

func TestHandler_HandleTunnelStream_InspectEligibility(t *testing.T) {
	mockUC := new(mockTunnel.MockTunnelUsecase)
	tunnels := []tunnel.TunnelInfo{
		{
			Name:         "http-tunnel",
			ClientName:   "ADMIN",
			Hosts:        []string{"web.example.com"},
			InspectHosts: []string{"web.example.com"},
			ConnectedAt:  time.Now(),
			LastPing:     time.Now(),
		},
		{
			Name:         "mixed-tunnel",
			ClientName:   "ADMIN",
			Hosts:        []string{"rdp.example.com", "api.example.com"},
			InspectHosts: []string{"api.example.com"},
			ConnectedAt:  time.Now(),
			LastPing:     time.Now(),
		},
		{
			Name:         "tcp-only",
			ClientName:   "ADMIN",
			Hosts:        []string{"mc.example.com"},
			InspectHosts: []string{},
			ConnectedAt:  time.Now(),
			LastPing:     time.Now(),
		},
		{
			Name:         "office-lan",
			ClientName:   "ADMIN",
			Hosts:        []string{"share://office-lan"},
			InspectHosts: []string{},
			ConnectedAt:  time.Now(),
			LastPing:     time.Now(),
		},
		{
			Name:        "legacy-share",
			ClientName:  "ADMIN",
			Hosts:       []string{"share://legacy"},
			ConnectedAt: time.Now(),
			LastPing:    time.Now(),
		},
	}
	mockUC.On("ListTunnels", mock.Anything).Return(tunnels, nil)

	ch := make(chan string)
	close(ch)
	mockUC.On("SubscribeTunnelEvents", mock.Anything).Return((<-chan string)(ch), nil)

	h := handler.New(webassets.EmbeddedFS, mockUC, nil, nil, "secret", "tunnel.test", "example.com", "gateway.test", false, 3, "v1.0.0", 100, nil)

	req := httptest.NewRequest(http.MethodGet, "/api/tunnels/stream", nil)
	ctx, cancel := context.WithTimeout(req.Context(), 50*time.Millisecond)
	defer cancel()
	ctx = context.WithValue(ctx, handler.UserRoleKey, int16(1))
	ctx = context.WithValue(ctx, handler.UserNameKey, "ADMIN")
	req = req.WithContext(ctx)

	w := httptest.NewRecorder()
	h.HandleTunnelStream(w, req)

	var dataPart string
	for _, line := range strings.Split(w.Body.String(), "\n") {
		if strings.HasPrefix(line, "data: ") {
			dataPart = strings.TrimPrefix(line, "data: ")
			break
		}
	}
	require.NotEmpty(t, dataPart)

	var parsed []map[string]any
	require.NoError(t, json.Unmarshal([]byte(dataPart), &parsed))
	require.Len(t, parsed, 5)

	byName := make(map[string]map[string]any, len(parsed))
	for _, item := range parsed {
		byName[item["TunnelName"].(string)] = item
	}

	assert.Equal(t, true, byName["http-tunnel"]["CanInspect"])
	assert.Equal(t, []any{"web.example.com"}, byName["http-tunnel"]["InspectHosts"])

	assert.Equal(t, true, byName["mixed-tunnel"]["CanInspect"])
	assert.Equal(t, []any{"api.example.com"}, byName["mixed-tunnel"]["InspectHosts"])

	assert.Equal(t, false, byName["tcp-only"]["CanInspect"])
	assert.Empty(t, byName["tcp-only"]["InspectHosts"])

	assert.Equal(t, false, byName["office-lan"]["CanInspect"])
	assert.Empty(t, byName["office-lan"]["InspectHosts"])

	assert.Equal(t, false, byName["legacy-share"]["CanInspect"])
	assert.Empty(t, byName["legacy-share"]["InspectHosts"])
}
