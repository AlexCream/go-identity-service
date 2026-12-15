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

func TestHandlerForgotPasswordAlwaysAccepted(t *testing.T) {
	service := &fakeSessionService{
		forgotFunc: func(_ context.Context, email string) error {
			if email != "ana@example.com" {
				t.Errorf("unexpected email %q", email)
			}

			return nil
		},
	}

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/forgot-password",
		strings.NewReader(`{"email":"ana@example.com"}`),
	)
	rec := httptest.NewRecorder()

	NewHandler(service).ForgotPassword(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", rec.Code)
	}

	if rec.Body.Len() != 0 {
		t.Fatalf("expected empty body, got %s", rec.Body.String())
	}
}

func TestHandlerForgotPasswordInvalidEmail(t *testing.T) {
	service := &fakeSessionService{
		forgotFunc: func(context.Context, string) error {
			return application.ErrInvalidInput
		},
	}

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/forgot-password",
		strings.NewReader(`{"email":"x"}`),
	)
	rec := httptest.NewRecorder()

	NewHandler(service).ForgotPassword(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}

func TestHandlerResetPassword(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		wantCode int
		wantBody string
	}{
		{"success", nil, http.StatusNoContent, ""},
		{
			"invalid token",
			application.ErrInvalidPasswordResetToken,
			http.StatusBadRequest,
			`"code":"invalid_password_reset_token"`,
		},
		{
			"weak password",
			application.ErrInvalidInput,
			http.StatusBadRequest,
			`"code":"invalid_input"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			service := &fakeSessionService{
				resetFunc: func(_ context.Context, token, password string) error {
					if token != "tok" || password != "NuevaPassword456!" {
						t.Errorf("unexpected args %q %q", token, password)
					}

					return tc.err
				},
			}

			req := httptest.NewRequest(
				http.MethodPost,
				"/api/v1/auth/reset-password",
				strings.NewReader(
					`{"token":"tok","new_password":"NuevaPassword456!"}`,
				),
			)
			rec := httptest.NewRecorder()

			NewHandler(service).ResetPassword(rec, req)

			if rec.Code != tc.wantCode {
				t.Fatalf("expected %d, got %d", tc.wantCode, rec.Code)
			}

			if !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Fatalf("unexpected body: %s", rec.Body.String())
			}
		})
	}
}

func TestHandlerChangePasswordSuccess(t *testing.T) {
	id := uuid.New()

	service := &fakeSessionService{
		changeFunc: func(
			_ context.Context,
			userID uuid.UUID,
			current, next, _ string,
		) (*application.TokenResult, error) {
			if userID != id || current != "vieja" || next != "NuevaPassword456!" {
				t.Errorf("unexpected args %s %q %q", userID, current, next)
			}

			return &application.TokenResult{
				AccessToken:      "new-jwt",
				TokenType:        "Bearer",
				RefreshToken:     "new-refresh",
				ExpiresAt:        time.Now().Add(15 * time.Minute),
				RefreshExpiresAt: time.Now().Add(720 * time.Hour),
			}, nil
		},
	}

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/change-password",
		strings.NewReader(
			`{"current_password":"vieja","new_password":"NuevaPassword456!"}`,
		),
	)
	req = req.WithContext(middleware.ContextWithUserID(req.Context(), id))
	rec := httptest.NewRecorder()

	NewHandler(service).ChangePassword(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	if !strings.Contains(rec.Body.String(), `"refresh_token":"new-refresh"`) {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}
}

func TestHandlerChangePasswordErrors(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		wantCode int
		wantBody string
	}{
		{
			"wrong current password",
			application.ErrInvalidCurrentPassword,
			http.StatusBadRequest,
			`"code":"invalid_current_password"`,
		},
		{
			"same password",
			application.ErrInvalidInput,
			http.StatusBadRequest,
			`"code":"invalid_input"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			service := &fakeSessionService{
				changeFunc: func(
					context.Context,
					uuid.UUID,
					string,
					string,
					string,
				) (*application.TokenResult, error) {
					return nil, tc.err
				},
			}

			req := httptest.NewRequest(
				http.MethodPost,
				"/api/v1/auth/change-password",
				strings.NewReader(`{"current_password":"a","new_password":"b"}`),
			)
			req = req.WithContext(
				middleware.ContextWithUserID(req.Context(), uuid.New()),
			)
			rec := httptest.NewRecorder()

			NewHandler(service).ChangePassword(rec, req)

			if rec.Code != tc.wantCode {
				t.Fatalf("expected %d, got %d", tc.wantCode, rec.Code)
			}

			if !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Fatalf("unexpected body: %s", rec.Body.String())
			}
		})
	}
}

func TestChangePasswordRouteRequiresAuth(t *testing.T) {
	mux := http.NewServeMux()

	NewHandler(&fakeSessionService{}).RegisterRoutes(
		mux,
		middleware.RequireAuth(rejectAllValidator{}),
	)

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/change-password",
		strings.NewReader(`{}`),
	)
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestInvalidInputMessageExposesValidationDetail(t *testing.T) {
	rec := httptest.NewRecorder()

	handleAuthError(
		rec,
		application.ErrInvalidInput,
	)

	if !strings.Contains(rec.Body.String(), `"message":"Invalid input"`) {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()

	handleAuthError(
		rec,
		wrapInvalidInput("password too short"),
	)

	if !strings.Contains(
		rec.Body.String(),
		`"message":"Invalid input: password too short"`,
	) {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}
}

func wrapInvalidInput(detail string) error {
	return &wrappedErr{detail: detail}
}

type wrappedErr struct{ detail string }

func (e *wrappedErr) Error() string {
	return application.ErrInvalidInput.Error() + ": " + e.detail
}

func (e *wrappedErr) Unwrap() error { return application.ErrInvalidInput }
