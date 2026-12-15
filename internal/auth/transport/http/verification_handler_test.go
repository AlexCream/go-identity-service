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

func TestHandlerVerifyEmailSuccess(t *testing.T) {
	service := &fakeSessionService{
		verifyEmailFunc: func(_ context.Context, token string) error {
			if token != "abc123" {
				t.Errorf("unexpected token %q", token)
			}

			return nil
		},
	}

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/verify-email",
		strings.NewReader(`{"token":"abc123"}`),
	)
	rec := httptest.NewRecorder()

	NewHandler(service).VerifyEmail(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}
}

func TestHandlerVerifyEmailErrors(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		wantCode int
		wantBody string
	}{
		{
			"invalid token",
			application.ErrInvalidVerificationToken,
			http.StatusBadRequest,
			`"code":"invalid_verification_token"`,
		},
		{
			"missing token",
			application.ErrInvalidInput,
			http.StatusBadRequest,
			`"code":"invalid_input"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			service := &fakeSessionService{
				verifyEmailFunc: func(context.Context, string) error {
					return tc.err
				},
			}

			req := httptest.NewRequest(
				http.MethodPost,
				"/api/v1/auth/verify-email",
				strings.NewReader(`{"token":"x"}`),
			)
			rec := httptest.NewRecorder()

			NewHandler(service).VerifyEmail(rec, req)

			if rec.Code != tc.wantCode {
				t.Fatalf("expected %d, got %d", tc.wantCode, rec.Code)
			}

			if !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Fatalf("unexpected body: %s", rec.Body.String())
			}
		})
	}
}

func TestHandlerResendVerificationEmail(t *testing.T) {
	id := uuid.New()

	cases := []struct {
		name     string
		err      error
		wantCode int
	}{
		{"accepted", nil, http.StatusAccepted},
		{"already verified", application.ErrEmailAlreadyVerified, http.StatusConflict},
		{"cooldown", application.ErrVerificationCooldown, http.StatusTooManyRequests},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			service := &fakeSessionService{
				resendFunc: func(_ context.Context, userID uuid.UUID) error {
					if userID != id {
						t.Errorf("unexpected user id %s", userID)
					}

					return tc.err
				},
			}

			req := httptest.NewRequest(
				http.MethodPost,
				"/api/v1/auth/verify-email/resend",
				nil,
			)
			req = req.WithContext(
				middleware.ContextWithUserID(req.Context(), id),
			)
			rec := httptest.NewRecorder()

			NewHandler(service).ResendVerificationEmail(rec, req)

			if rec.Code != tc.wantCode {
				t.Fatalf("expected %d, got %d", tc.wantCode, rec.Code)
			}
		})
	}
}

func TestHandlerResendVerificationEmailCooldownRetryAfter(t *testing.T) {
	id := uuid.New()

	service := &fakeSessionService{
		resendFunc: func(context.Context, uuid.UUID) error {
			return &application.CooldownError{
				Err:        application.ErrVerificationCooldown,
				RetryAfter: 41500 * time.Millisecond,
			}
		},
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/verify-email/resend", nil)
	req = req.WithContext(middleware.ContextWithUserID(req.Context(), id))
	rec := httptest.NewRecorder()

	NewHandler(service).ResendVerificationEmail(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec.Code)
	}

	if got := rec.Header().Get("Retry-After"); got != "42" {
		t.Fatalf("Retry-After = %q, want 42", got)
	}

	if !strings.Contains(rec.Body.String(), "verification_email_recently_sent") {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}
}
