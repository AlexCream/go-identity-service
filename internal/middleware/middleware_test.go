package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
)

type stubValidator struct {
	id uuid.UUID
}

func (s stubValidator) ValidateAccessToken(
	token string,
) (*application.AccessTokenClaims, error) {
	if token != "good" {
		return nil, application.ErrInvalidToken
	}

	return &application.AccessTokenClaims{UserID: s.id}, nil
}

func TestRequireAuth(t *testing.T) {
	id := uuid.New()

	handler := RequireAuth(stubValidator{id: id})(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got, ok := UserIDFromContext(r.Context())
			if !ok || got != id {
				t.Errorf("user id missing from context")
			}

			w.WriteHeader(http.StatusOK)
		}),
	)

	cases := []struct {
		name   string
		header string
		want   int
	}{
		{"valid", "Bearer good", http.StatusOK},
		{"case insensitive scheme", "bearer good", http.StatusOK},
		{"missing", "", http.StatusUnauthorized},
		{"wrong scheme", "Basic good", http.StatusUnauthorized},
		{"empty token", "Bearer ", http.StatusUnauthorized},
		{"invalid token", "Bearer nope", http.StatusUnauthorized},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)

			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}

			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != tc.want {
				t.Fatalf("expected %d, got %d", tc.want, rec.Code)
			}
		})
	}
}

type stubRoleChecker struct {
	allowed bool
	err     error
}

func (s stubRoleChecker) UserHasAnyRole(
	context.Context,
	uuid.UUID,
	...string,
) (bool, error) {
	return s.allowed, s.err
}

func TestRequireRole(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	cases := []struct {
		name    string
		checker stubRoleChecker
		withUID bool
		want    int
	}{
		{"allowed", stubRoleChecker{allowed: true}, true, http.StatusOK},
		{"forbidden", stubRoleChecker{allowed: false}, true, http.StatusForbidden},
		{"no auth context", stubRoleChecker{allowed: true}, false, http.StatusUnauthorized},
		{"checker error", stubRoleChecker{err: errors.New("db down")}, true, http.StatusInternalServerError},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handler := RequireRole(tc.checker, "ADMINISTRATOR")(ok)

			req := httptest.NewRequest(http.MethodGet, "/", nil)

			if tc.withUID {
				req = req.WithContext(
					ContextWithUserID(req.Context(), uuid.New()),
				)
			}

			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != tc.want {
				t.Fatalf("expected %d, got %d", tc.want, rec.Code)
			}
		})
	}
}

func TestCORS(t *testing.T) {
	handler := CORS([]string{"http://localhost:5173"})(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	)

	// Preflight desde un origen permitido
	req := httptest.NewRequest(http.MethodOptions, "/api/v1/auth/login", nil)
	req.Header.Set("Origin", "http://localhost:5173")
	req.Header.Set("Access-Control-Request-Method", "POST")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}

	if rec.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatal("allowed origin was not echoed")
	}

	// Origen no permitido
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Origin", "http://evil.example")
	rec = httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("disallowed origin must not be echoed")
	}
}
