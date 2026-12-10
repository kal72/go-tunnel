package handler

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"strings"
	"time"

	domainErrors "gotunnel/internal/domain/errors"
	usecaseUser "gotunnel/internal/usecase/user"
)

const (
	jwtCookieName = "tunnel_token"
)

type contextKey string

const (
	UserRoleKey  contextKey = "user_role"
	UserNameKey  contextKey = "user_name"
	UserIDKey    contextKey = "user_id"
	CSRFTokenKey contextKey = "csrf_token"
)

// AuthHandler handles login, landing page, and session management.
type AuthHandler struct {
	tmpl        *template.Template
	landingHTML []byte
	authUsecase usecaseUser.AuthUsecase
}

func NewAuth(fs embed.FS, authUsecase usecaseUser.AuthUsecase) *AuthHandler {
	tmpl := template.Must(template.ParseFS(fs,
		"templates/base.html",
		"templates/login.html",
	))
	landingHTML, _ := fs.ReadFile("static/index.html")
	return &AuthHandler{
		tmpl:        tmpl,
		landingHTML: landingHTML,
		authUsecase: authUsecase,
	}
}

// LandingPage renders the public landing page, or redirects to /dashboard if already authenticated.
func (h *AuthHandler) LandingPage(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(jwtCookieName); err == nil && cookie.Value != "" && h.authUsecase != nil {
		if _, verifyErr := h.authUsecase.VerifyToken(r.Context(), cookie.Value); verifyErr == nil {
			http.Redirect(w, r, "/dashboard", http.StatusFound)
			return
		}
	}
	if len(h.landingHTML) == 0 {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(h.landingHTML)
}

func (h *AuthHandler) LoginPage(w http.ResponseWriter, r *http.Request) {
	_ = h.tmpl.ExecuteTemplate(w, "base", map[string]any{
		"HideSidebar": true,
	})
}

func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	userStr := r.FormValue("username")
	passStr := r.FormValue("password")

	tokenString, err := h.authUsecase.Login(r.Context(), userStr, passStr)
	if err != nil {
		_ = h.tmpl.ExecuteTemplate(w, "base", map[string]any{
			"HideSidebar": true,
			"Error":       "Invalid username or password",
		})
		return
	}

	// Set cookie
	expiration := h.authUsecase.GetWebExpireDuration()
	http.SetCookie(w, &http.Cookie{
		Name:     jwtCookieName,
		Value:    tokenString,
		Path:     "/",
		Expires:  time.Now().Add(expiration),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})

	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(jwtCookieName)
	if err == nil {
		_ = h.authUsecase.Logout(r.Context(), cookie.Value)
	}

	http.SetCookie(w, &http.Cookie{
		Name:     jwtCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// JWTMiddleware handles JWT validation and revocation check.
func (h *AuthHandler) JWTMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Allow login page and assets
		if r.URL.Path == "/login" || strings.HasPrefix(r.URL.Path, "/static") {
			next.ServeHTTP(w, r)
			return
		}

		var tokenString string

		// First try Authorization header
		authHeader := r.Header.Get("Authorization")
		if strings.HasPrefix(authHeader, "Bearer ") {
			tokenString = strings.TrimPrefix(authHeader, "Bearer ")
		}

		// Fallback to cookie
		if tokenString == "" {
			cookie, err := r.Cookie(jwtCookieName)
			if err == nil {
				tokenString = cookie.Value
			}
		}

		if tokenString == "" {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}

		user, err := h.authUsecase.VerifyToken(r.Context(), tokenString)
		if err != nil {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}

		ctx := r.Context()
		ctx = context.WithValue(ctx, UserRoleKey, user.Role)
		ctx = context.WithValue(ctx, UserNameKey, strings.ToUpper(user.Username))
		ctx = context.WithValue(ctx, UserIDKey, user.ID.String())
		ctx = context.WithValue(ctx, CSRFTokenKey, user.CSRFToken)
		r = r.WithContext(ctx)

		next.ServeHTTP(w, r)
	})
}

// APILogin handles CLI login to get a 30-day JWT.
func (h *AuthHandler) APILogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	userStr := r.FormValue("username")
	passStr := r.FormValue("password")

	tokenString, err := h.authUsecase.LoginCLI(r.Context(), userStr, passStr)
	if err != nil {
		if errors.Is(err, domainErrors.ErrUnauthorized) {
			http.Error(w, "Invalid credentials or inactive account", http.StatusUnauthorized)
			return
		}
		http.Error(w, "Failed to login", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"token": tokenString})
}
