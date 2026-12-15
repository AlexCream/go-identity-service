package httptransport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/middleware"
	"github.com/google/uuid"
)

func withUser(req *http.Request, id uuid.UUID) *http.Request {
	return req.WithContext(middleware.ContextWithUserID(req.Context(), id))
}

func TestHandlerRequestEmailChangeCooldownRetryAfter(t *testing.T) {
	id := uuid.New()

	service := &fakeSessionService{
		requestEmailChangeFunc: func(context.Context, uuid.UUID, string, string) error {
			return &application.CooldownError{
				Err:        application.ErrEmailChangeCooldown,
				RetryAfter: 90 * time.Second,
			}
		},
	}

	req := withUser(httptest.NewRequest(
		http.MethodPost,
		"/api/v1/users/me/email-change",
		strings.NewReader(`{"new_email":"nuevo@example.com","current_password":"secreta"}`),
	), id)
	rec := httptest.NewRecorder()

	NewHandler(service).RequestEmailChange(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec.Code)
	}

	if got := rec.Header().Get("Retry-After"); got != "90" {
		t.Fatalf("Retry-After = %q, want 90", got)
	}

	if !strings.Contains(rec.Body.String(), "email_change_recently_requested") {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}
}

func TestHandlerRequestEmailChange(t *testing.T) {
	id := uuid.New()

	cases := []struct {
		name     string
		err      error
		wantCode int
		wantBody string
	}{
		{"accepted", nil, http.StatusAccepted, ""},
		{
			"wrong password",
			application.ErrInvalidCurrentPassword,
			http.StatusBadRequest,
			`"code":"invalid_current_password"`,
		},
		{
			"email taken",
			application.ErrEmailAlreadyExists,
			http.StatusConflict,
			`"code":"email_already_exists"`,
		},
		{
			"cooldown",
			application.ErrEmailChangeCooldown,
			http.StatusTooManyRequests,
			`"code":"email_change_recently_requested"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			service := &fakeSessionService{
				requestEmailChangeFunc: func(
					_ context.Context,
					userID uuid.UUID,
					newEmail, password string,
				) error {
					if userID != id || newEmail != "nuevo@example.com" || password != "secreta" {
						t.Errorf("unexpected args %s %q %q", userID, newEmail, password)
					}

					return tc.err
				},
			}

			req := withUser(httptest.NewRequest(
				http.MethodPost,
				"/api/v1/users/me/email-change",
				strings.NewReader(
					`{"new_email":"nuevo@example.com","current_password":"secreta"}`,
				),
			), id)
			rec := httptest.NewRecorder()

			NewHandler(service).RequestEmailChange(rec, req)

			if rec.Code != tc.wantCode {
				t.Fatalf("expected %d, got %d", tc.wantCode, rec.Code)
			}

			if !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Fatalf("unexpected body: %s", rec.Body.String())
			}
		})
	}
}

func TestHandlerConfirmEmailChange(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		wantCode int
		wantBody string
	}{
		{"success", nil, http.StatusNoContent, ""},
		{
			"invalid token",
			application.ErrInvalidEmailChangeToken,
			http.StatusBadRequest,
			`"code":"invalid_email_change_token"`,
		},
		{
			"email taken meanwhile",
			application.ErrEmailAlreadyExists,
			http.StatusConflict,
			`"code":"email_already_exists"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			service := &fakeSessionService{
				confirmEmailChangeFunc: func(_ context.Context, token string) error {
					if token != "tok" {
						t.Errorf("unexpected token %q", token)
					}

					return tc.err
				},
			}

			req := httptest.NewRequest(
				http.MethodPost,
				"/api/v1/auth/confirm-email-change",
				strings.NewReader(`{"token":"tok"}`),
			)
			rec := httptest.NewRecorder()

			NewHandler(service).ConfirmEmailChange(rec, req)

			if rec.Code != tc.wantCode {
				t.Fatalf("expected %d, got %d", tc.wantCode, rec.Code)
			}

			if !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Fatalf("unexpected body: %s", rec.Body.String())
			}
		})
	}
}

func TestHandlerGetPendingEmailChange(t *testing.T) {
	id := uuid.New()

	service := &fakeSessionService{
		pendingEmailChangeFunc: func(
			context.Context,
			uuid.UUID,
		) (*application.PendingEmailChange, error) {
			return &application.PendingEmailChange{
				NewEmail:  "nuevo@example.com",
				CreatedAt: time.Now(),
				ExpiresAt: time.Now().Add(30 * time.Minute),
			}, nil
		},
	}

	rec := httptest.NewRecorder()

	NewHandler(service).GetPendingEmailChange(
		rec,
		withUser(httptest.NewRequest(http.MethodGet, "/x", nil), id),
	)

	if rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"new_email":"nuevo@example.com"`) {
		t.Fatalf("unexpected response %d: %s", rec.Code, rec.Body.String())
	}

	service.pendingEmailChangeFunc = func(
		context.Context,
		uuid.UUID,
	) (*application.PendingEmailChange, error) {
		return nil, application.ErrNoPendingEmailChange
	}

	rec = httptest.NewRecorder()

	NewHandler(service).GetPendingEmailChange(
		rec,
		withUser(httptest.NewRequest(http.MethodGet, "/x", nil), id),
	)

	if rec.Code != http.StatusNotFound ||
		!strings.Contains(rec.Body.String(), `"code":"no_pending_email_change"`) {
		t.Fatalf("unexpected response %d: %s", rec.Code, rec.Body.String())
	}
}

func TestHandlerCancelEmailChange(t *testing.T) {
	id := uuid.New()

	service := &fakeSessionService{
		cancelEmailChangeFunc: func(_ context.Context, userID uuid.UUID) error {
			if userID != id {
				t.Errorf("unexpected user %s", userID)
			}

			return nil
		},
	}

	rec := httptest.NewRecorder()

	NewHandler(service).CancelEmailChange(
		rec,
		withUser(httptest.NewRequest(http.MethodDelete, "/x", nil), id),
	)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}
}

// Las rutas de email-change no chocan con /users/{id}/roles ni con /users/me, y
// las protegidas exigen Bearer.
func TestEmailChangeRoutes(t *testing.T) {
	mux := http.NewServeMux()

	handler := NewHandler(&fakeSessionService{})
	auth := middleware.RequireAuth(rejectAllValidator{})

	handler.RegisterRoutes(mux, auth)
	NewRoleHandler(&fakeRoleService{}).RegisterRoutes(mux, passThrough, passThrough)

	for _, method := range []string{
		http.MethodPost,
		http.MethodGet,
		http.MethodDelete,
	} {
		req := httptest.NewRequest(method, "/api/v1/users/me/email-change", nil)
		req.Header.Set("Authorization", "Bearer malo")
		rec := httptest.NewRecorder()

		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: expected 401, got %d", method, rec.Code)
		}
	}
}
