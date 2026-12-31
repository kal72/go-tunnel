package client

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRemoteEndpoints_ReturnErrUnauthorizedOn401(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)

	t.Run("FetchConfigNames", func(t *testing.T) {
		t.Parallel()
		_, err := FetchConfigNames(srv.URL, "gtk_expired")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrUnauthorized)
	})

	t.Run("FetchConfig", func(t *testing.T) {
		t.Parallel()
		_, err := FetchConfig(srv.URL, "demo", "gtk_expired")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrUnauthorized)
	})

	t.Run("FetchServerInfo", func(t *testing.T) {
		t.Parallel()
		_, err := FetchServerInfo(srv.URL, "gtk_expired")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrUnauthorized)
	})
}
