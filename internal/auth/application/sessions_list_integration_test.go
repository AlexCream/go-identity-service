package application_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
)

// sessionOf lee el "jti" del access token: el id de la sesion con que se emitio.
func sessionOf(t *testing.T, accessToken string) uuid.UUID {
	t.Helper()

	parts := strings.Split(accessToken, ".")
	if len(parts) != 3 {
		t.Fatalf("access token mal formado")
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("payload: %v", err)
	}

	var claims struct {
		ID string `json:"jti"`
	}

	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("claims: %v", err)
	}

	id, err := uuid.Parse(claims.ID)
	if err != nil {
		t.Fatalf("jti no es una sesion: %q", claims.ID)
	}

	return id
}

// TestListAndCloseSessions cubre DEF-063-05-09 (PF-IDE-12): el usuario ve sus sesiones,
// cierra una o todas, y cerrar una no se toma como robo de token (las demas siguen).
func TestListAndCloseSessions(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	service := env.service

	_, email := env.signUpTestUser(t, "sessions")

	login := func(userAgent string) *application.LoginResult {
		t.Helper()

		result, err := service.Login(ctx, application.LoginInput{
			Email: email, Password: "Password123!", UserAgent: userAgent,
		})
		if err != nil {
			t.Fatalf("login %s: %v", userAgent, err)
		}

		return result
	}

	laptop := login("laptop")
	phone := login("phone")
	userID := uuid.MustParse(laptop.User.ID)
	laptopSession := sessionOf(t, laptop.AccessToken)

	sessions, err := service.ListSessions(ctx, userID, laptopSession)
	if err != nil {
		t.Fatalf("list: %v", err)
	}

	if len(sessions) != 2 {
		t.Fatalf("sesiones = %d, se esperaban 2", len(sessions))
	}

	for _, s := range sessions {
		if s.Current != (s.ID == laptopSession) {
			t.Errorf("%s: current = %v", s.UserAgent, s.Current)
		}
	}

	// Cerrar la del telefono: su refresh deja de servir y la laptop sigue renovando.
	if err := service.CloseSession(ctx, userID, sessionOf(t, phone.AccessToken)); err != nil {
		t.Fatalf("cerrar telefono: %v", err)
	}

	if _, err := service.Refresh(ctx, application.RefreshInput{RefreshToken: phone.RefreshToken, UserAgent: "phone"}); !errors.Is(err, application.ErrInvalidRefreshToken) {
		t.Fatalf("refresh del telefono cerrado: err = %v", err)
	}

	laptopRenewed, err := service.Refresh(ctx, application.RefreshInput{RefreshToken: laptop.RefreshToken, UserAgent: "laptop"})
	if err != nil {
		t.Fatalf("la laptop debe seguir renovando: %v", err)
	}

	if err := service.CloseSession(ctx, userID, sessionOf(t, phone.AccessToken)); !errors.Is(err, application.ErrSessionNotFound) {
		t.Fatalf("cerrar dos veces: err = %v", err)
	}

	// Otro usuario no puede cerrar una sesion ajena.
	if err := service.CloseSession(ctx, uuid.New(), sessionOf(t, laptopRenewed.AccessToken)); !errors.Is(err, application.ErrSessionNotFound) {
		t.Fatalf("sesion ajena: err = %v", err)
	}

	// Cerrar las demas conserva la actual.
	tablet := login("tablet")
	current := sessionOf(t, laptopRenewed.AccessToken)

	closed, err := service.CloseSessions(ctx, userID, current)
	if err != nil || closed != 1 {
		t.Fatalf("cerrar las demas: closed = %d, err = %v", closed, err)
	}

	if _, err := service.Refresh(ctx, application.RefreshInput{RefreshToken: tablet.RefreshToken, UserAgent: "tablet"}); !errors.Is(err, application.ErrInvalidRefreshToken) {
		t.Fatalf("refresh de la tableta cerrada: err = %v", err)
	}

	laptopRenewed, err = service.Refresh(ctx, application.RefreshInput{RefreshToken: laptopRenewed.RefreshToken, UserAgent: "laptop"})
	if err != nil {
		t.Fatalf("la sesion actual debe seguir: %v", err)
	}

	// Cerrar todas: ninguna renueva.
	if closed, err := service.CloseSessions(ctx, userID, uuid.Nil); err != nil || closed != 1 {
		t.Fatalf("cerrar todas: closed = %d, err = %v", closed, err)
	}

	if _, err := service.Refresh(ctx, application.RefreshInput{RefreshToken: laptopRenewed.RefreshToken, UserAgent: "laptop"}); !errors.Is(err, application.ErrInvalidRefreshToken) {
		t.Fatalf("refresh tras cerrar todas: err = %v", err)
	}

	if sessions, err := service.ListSessions(ctx, userID, uuid.Nil); err != nil || len(sessions) != 0 {
		t.Fatalf("sesiones tras cerrar todas: %d, err = %v", len(sessions), err)
	}
}
