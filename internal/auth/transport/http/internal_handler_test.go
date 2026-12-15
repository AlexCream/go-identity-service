package httptransport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/middleware"
	"github.com/google/uuid"
)

type fakeInternalService struct {
	get func(ctx context.Context, id uuid.UUID) (*application.AccountStatus, error)
}

func (f fakeInternalService) GetAccountStatus(ctx context.Context, id uuid.UUID) (*application.AccountStatus, error) {
	return f.get(ctx, id)
}

func newInternalMux(service internalService) *http.ServeMux {
	mux := http.NewServeMux()
	NewInternalHandler(service).RegisterRoutes(mux, middleware.RequireInternalToken("secreto-de-prueba"))

	return mux
}

func TestInternalGetUser(t *testing.T) {
	id := uuid.New()
	mux := newInternalMux(fakeInternalService{get: func(_ context.Context, got uuid.UUID) (*application.AccountStatus, error) {
		if got != id {
			return nil, application.ErrTargetUserNotFound
		}

		return &application.AccountStatus{ID: id, Status: "ACTIVE", Roles: []string{"TOURIST", "PROPIETARY"}}, nil
	}})

	cases := []struct {
		name   string
		path   string
		auth   string
		status int
	}{
		{"cuenta existente", "/api/v1/internal/users/" + id.String(), "Bearer secreto-de-prueba", http.StatusOK},
		{"cuenta inexistente", "/api/v1/internal/users/" + uuid.NewString(), "Bearer secreto-de-prueba", http.StatusNotFound},
		{"id invalido", "/api/v1/internal/users/abc", "Bearer secreto-de-prueba", http.StatusBadRequest},
		{"sin token", "/api/v1/internal/users/" + id.String(), "", http.StatusUnauthorized},
		{"token incorrecto", "/api/v1/internal/users/" + id.String(), "Bearer otro", http.StatusUnauthorized},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}

			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != tc.status {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}

			if tc.status == http.StatusOK {
				var body accountStatusResponse
				if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
					t.Fatal(err)
				}

				if body.Status != "ACTIVE" || len(body.Roles) != 2 {
					t.Fatalf("unexpected body %+v", body)
				}
			}
		})
	}
}

func TestRequireInternalTokenWithoutConfiguredToken(t *testing.T) {
	handler := middleware.RequireInternalToken("")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer ")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", rec.Code)
	}
}
