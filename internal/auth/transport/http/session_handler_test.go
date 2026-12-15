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

type fakeSessionService struct {
	updateProfileFunc func(
		context.Context,
		uuid.UUID,
		application.ProfileInput,
	) (*application.UserResult, error)

	deleteAccountFunc func(context.Context, uuid.UUID, string) error

	requestEmailChangeFunc func(context.Context, uuid.UUID, string, string) error

	confirmEmailChangeFunc func(context.Context, string) error

	cancelEmailChangeFunc func(context.Context, uuid.UUID) error

	pendingEmailChangeFunc func(
		context.Context,
		uuid.UUID,
	) (*application.PendingEmailChange, error)

	forgotFunc func(context.Context, string) error

	resetFunc func(context.Context, string, string) error

	changeFunc func(
		context.Context,
		uuid.UUID,
		string,
		string,
		string,
	) (*application.TokenResult, error)

	verifyEmailFunc func(context.Context, string) error

	resendFunc func(context.Context, uuid.UUID) error

	refreshFunc func(
		context.Context,
		application.RefreshInput,
	) (*application.TokenResult, error)

	logoutFunc func(context.Context, string) error

	meFunc func(
		context.Context,
		uuid.UUID,
	) (*application.UserResult, error)
}

func (f *fakeSessionService) SignUp(
	context.Context,
	application.SignUpInput,
) (*application.UserResult, error) {
	return nil, nil
}

func (f *fakeSessionService) Login(
	context.Context,
	application.LoginInput,
) (*application.LoginResult, error) {
	return nil, nil
}

func (f *fakeSessionService) Refresh(
	ctx context.Context,
	input application.RefreshInput,
) (*application.TokenResult, error) {
	return f.refreshFunc(ctx, input)
}

func (f *fakeSessionService) Logout(
	ctx context.Context,
	refreshToken string,
) error {
	return f.logoutFunc(ctx, refreshToken)
}

func (f *fakeSessionService) VerifyEmail(
	ctx context.Context,
	token string,
) error {
	return f.verifyEmailFunc(ctx, token)
}

func (f *fakeSessionService) ResendVerificationEmail(
	ctx context.Context,
	userID uuid.UUID,
) error {
	return f.resendFunc(ctx, userID)
}

func (f *fakeSessionService) GetCurrentUser(
	ctx context.Context,
	userID uuid.UUID,
) (*application.UserResult, error) {
	return f.meFunc(ctx, userID)
}

func TestHandlerRefreshSuccess(t *testing.T) {
	service := &fakeSessionService{
		refreshFunc: func(
			_ context.Context,
			input application.RefreshInput,
		) (*application.TokenResult, error) {
			if input.RefreshToken != "old-token" {
				t.Errorf("unexpected token %q", input.RefreshToken)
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
		"/api/v1/auth/refresh",
		strings.NewReader(`{"refresh_token":"old-token"}`),
	)
	rec := httptest.NewRecorder()

	NewHandler(service).Refresh(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	body := rec.Body.String()

	for _, want := range []string{
		`"access_token":"new-jwt"`,
		`"refresh_token":"new-refresh"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("%s not found in %s", want, body)
		}
	}
}

func TestHandlerRefreshInvalidToken(t *testing.T) {
	service := &fakeSessionService{
		refreshFunc: func(
			context.Context,
			application.RefreshInput,
		) (*application.TokenResult, error) {
			return nil, application.ErrInvalidRefreshToken
		},
	}

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/refresh",
		strings.NewReader(`{"refresh_token":"x"}`),
	)
	rec := httptest.NewRecorder()

	NewHandler(service).Refresh(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	if !strings.Contains(rec.Body.String(), `"code":"invalid_refresh_token"`) {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}
}

func TestHandlerLogoutNoContent(t *testing.T) {
	service := &fakeSessionService{
		logoutFunc: func(_ context.Context, token string) error {
			if token != "abc" {
				t.Errorf("unexpected token %q", token)
			}

			return nil
		},
	}

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/logout",
		strings.NewReader(`{"refresh_token":"abc"}`),
	)
	rec := httptest.NewRecorder()

	NewHandler(service).Logout(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}
}

func TestHandlerMe(t *testing.T) {
	id := uuid.New()

	service := &fakeSessionService{
		meFunc: func(
			_ context.Context,
			userID uuid.UUID,
		) (*application.UserResult, error) {
			if userID != id {
				t.Errorf("unexpected user id %s", userID)
			}

			return &application.UserResult{
				ID:    id.String(),
				Email: "usuario@example.com",
			}, nil
		},
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/users/me", nil)
	req = req.WithContext(
		middleware.ContextWithUserID(req.Context(), id),
	)
	rec := httptest.NewRecorder()

	NewHandler(service).Me(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	if !strings.Contains(rec.Body.String(), `"email":"usuario@example.com"`) {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}
}

func TestHandlerMeWithoutAuthContext(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/users/me", nil)
	rec := httptest.NewRecorder()

	NewHandler(&fakeSessionService{}).Me(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

type rejectAllValidator struct{}

func (rejectAllValidator) ValidateAccessToken(
	string,
) (*application.AccessTokenClaims, error) {
	return nil, application.ErrInvalidToken
}

// Verifica el enrutado real (metodo + ruta + middleware).
func TestRoutes(t *testing.T) {
	mux := http.NewServeMux()

	NewHandler(&fakeSessionService{}).RegisterRoutes(
		mux,
		middleware.RequireAuth(rejectAllValidator{}),
	)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/users/me", nil)
	req.Header.Set("Authorization", "Bearer bad")
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/login", nil)
	rec = httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
}

func (f *fakeSessionService) ForgotPassword(
	ctx context.Context,
	email string,
) error {
	return f.forgotFunc(ctx, email)
}

func (f *fakeSessionService) ResetPassword(
	ctx context.Context,
	token string,
	newPassword string,
) error {
	return f.resetFunc(ctx, token, newPassword)
}

func (f *fakeSessionService) ChangePassword(
	ctx context.Context,
	userID uuid.UUID,
	currentPassword string,
	newPassword string,
	userAgent string,
) (*application.TokenResult, error) {
	return f.changeFunc(ctx, userID, currentPassword, newPassword, userAgent)
}

func (f *fakeSessionService) RequestEmailChange(
	ctx context.Context,
	userID uuid.UUID,
	newEmail string,
	currentPassword string,
) error {
	return f.requestEmailChangeFunc(ctx, userID, newEmail, currentPassword)
}

func (f *fakeSessionService) ConfirmEmailChange(
	ctx context.Context,
	token string,
) error {
	return f.confirmEmailChangeFunc(ctx, token)
}

func (f *fakeSessionService) CancelEmailChange(
	ctx context.Context,
	userID uuid.UUID,
) error {
	return f.cancelEmailChangeFunc(ctx, userID)
}

func (f *fakeSessionService) GetPendingEmailChange(
	ctx context.Context,
	userID uuid.UUID,
) (*application.PendingEmailChange, error) {
	return f.pendingEmailChangeFunc(ctx, userID)
}

func (f *fakeSessionService) UpdateProfile(
	ctx context.Context,
	userID uuid.UUID,
	input application.ProfileInput,
) (*application.UserResult, error) {
	return f.updateProfileFunc(ctx, userID, input)
}

func (f *fakeSessionService) DeleteAccount(
	ctx context.Context,
	userID uuid.UUID,
	currentPassword string,
) error {
	return f.deleteAccountFunc(ctx, userID, currentPassword)
}
