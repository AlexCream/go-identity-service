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

// denyAll rechaza todo: permite comprobar que cada ruta tiene su limite
// enganchado y que el handler no se ejecuta cuando se excede.
type denyAll struct{}

func (denyAll) Allow(
	context.Context,
	string,
	int,
	time.Duration,
) (middleware.RateDecision, error) {
	return middleware.RateDecision{Allowed: false, RetryAfter: time.Minute}, nil
}

func newLimitedMux(t *testing.T, service *fakeSessionService) *http.ServeMux {
	t.Helper()

	always := func(key string) middleware.Rule {
		return middleware.Rule{
			Name:   key,
			Limit:  1,
			Window: time.Minute,
			Key:    func(*http.Request) (string, bool) { return "x", true },
		}
	}

	limit := func(name string) func(http.Handler) http.Handler {
		return middleware.RateLimit(denyAll{}, always(name))
	}

	mux := http.NewServeMux()

	NewHandler(service).
		WithRateLimits(RateLimits{
			SignUp:         limit("signup"),
			Login:          limit("login"),
			ForgotPassword: limit("forgot"),
			Refresh:        limit("refresh"),
			TokenAction:    limit("token"),
			Sensitive:      limit("sensitive"),
		}).
		RegisterRoutes(mux, middleware.RequireAuth(acceptAllValidator{}))

	return mux
}

func TestRateLimitedRoutesReturn429WithoutRunningTheHandler(t *testing.T) {
	// El fake no tiene funciones definidas: si algun handler llegara a ejecutarse
	// el servicio haria panic (nil func), asi que un 429 prueba que no se ejecuto.
	mux := newLimitedMux(t, &fakeSessionService{})

	routes := []string{
		"/api/v1/auth/signup",
		"/api/v1/auth/login",
		"/api/v1/auth/forgot-password",
		"/api/v1/auth/refresh",
		"/api/v1/auth/verify-email",
		"/api/v1/auth/reset-password",
		"/api/v1/auth/confirm-email-change",
		"/api/v1/auth/change-password",
		"/api/v1/users/me/email-change",
	}

	for _, path := range routes {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
			req.Header.Set("Authorization", "Bearer valido")
			rec := httptest.NewRecorder()

			mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusTooManyRequests {
				t.Fatalf("expected 429, got %d: %s", rec.Code, rec.Body.String())
			}

			if rec.Header().Get("Retry-After") == "" {
				t.Fatal("missing Retry-After header")
			}
		})
	}
}

// Los limites por usuario corren despues de la autenticacion: sin token se
// responde 401, no 429.
func TestSensitiveLimitRunsAfterAuthentication(t *testing.T) {
	mux := newLimitedMux(t, &fakeSessionService{})

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/change-password",
		strings.NewReader(`{}`),
	)
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 before rate limiting, got %d", rec.Code)
	}
}

// Rutas sin limite configurado (logout, /users/me) no se ven afectadas.
func TestUnlimitedRoutesStillWork(t *testing.T) {
	mux := newLimitedMux(t, &fakeSessionService{
		logoutFunc: func(context.Context, string) error { return nil },
	})

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/logout",
		strings.NewReader(`{"refresh_token":"x"}`),
	)
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}
}

// acceptAllValidator acepta cualquier token y autentica a un usuario fijo.
type acceptAllValidator struct{}

func (acceptAllValidator) ValidateAccessToken(
	string,
) (*application.AccessTokenClaims, error) {
	return &application.AccessTokenClaims{UserID: uuid.New()}, nil
}
