package application_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/requestinfo"
)

// memoryRefreshSuccessors reemplaza a Redis en las pruebas (sin vencimiento: el margen
// lo decide Refresh con la fecha de revocación de la sesión).
type memoryRefreshSuccessors struct {
	mu         sync.Mutex
	successors map[string]string
}

func newMemoryRefreshSuccessors() *memoryRefreshSuccessors {
	return &memoryRefreshSuccessors{successors: map[string]string{}}
}

func (m *memoryRefreshSuccessors) Remember(
	_ context.Context,
	successorHash string,
	_ time.Duration,
	previousHashes ...string,
) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, previous := range previousHashes {
		m.successors[previous] = successorHash
	}

	return nil
}

func (m *memoryRefreshSuccessors) Successor(
	_ context.Context,
	previousHash string,
) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	successor, ok := m.successors[previousHash]
	if !ok {
		return "", application.ErrTokenNotFound
	}

	return successor, nil
}

func loginWithGrace(
	t *testing.T,
	grace time.Duration,
) (*application.Service, *application.LoginResult) {
	t.Helper()

	env := newTestEnvWithGrace(t, grace)
	_, email := env.signUpTestUser(t, "grace")

	login, err := env.service.Login(context.Background(), application.LoginInput{
		Email:    email,
		Password: "Password123!",
	})
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}

	return env.service, login
}

func refresh(
	service *application.Service,
	token string,
) (*application.TokenResult, error) {
	return service.Refresh(context.Background(), application.RefreshInput{
		RefreshToken: token,
	})
}

// El cliente pierde la respuesta de la renovación (recarga la página) y reintenta con el
// token anterior: dentro del margen recibe un par nuevo y la sesión sigue viva.
func TestRefreshWithinGraceRecoversLostRotation(t *testing.T) {
	service, login := loginWithGrace(t, time.Minute)

	lost, err := refresh(service, login.RefreshToken)
	if err != nil {
		t.Fatalf("first refresh failed: %v", err)
	}

	recovered, err := refresh(service, login.RefreshToken)
	if err != nil {
		t.Fatalf("retry within grace failed: %v", err)
	}

	if recovered.RefreshToken == lost.RefreshToken {
		t.Fatal("retry must issue a new refresh token")
	}

	// Puede volver a perderse dentro del margen: el token original apunta al par vigente.
	again, err := refresh(service, login.RefreshToken)
	if err != nil {
		t.Fatalf("second retry within grace failed: %v", err)
	}

	// El par más reciente sigue funcionando con normalidad.
	if _, err := refresh(service, again.RefreshToken); err != nil {
		t.Fatalf("refresh with the latest token failed: %v", err)
	}
}

// Si el sucesor ya se usó, el token anterior no es un reintento sino un robo: se cierran
// todas las sesiones aunque esté dentro del margen.
func TestRefreshWithinGraceRejectsWhenSuccessorUsed(t *testing.T) {
	service, login := loginWithGrace(t, time.Minute)

	first, err := refresh(service, login.RefreshToken)
	if err != nil {
		t.Fatalf("first refresh failed: %v", err)
	}

	second, err := refresh(service, first.RefreshToken)
	if err != nil {
		t.Fatalf("second refresh failed: %v", err)
	}

	if _, err := refresh(service, login.RefreshToken); !errors.Is(
		err,
		application.ErrInvalidRefreshToken,
	) {
		t.Fatalf("expected ErrInvalidRefreshToken, got %v", err)
	}

	if _, err := refresh(service, second.RefreshToken); !errors.Is(
		err,
		application.ErrInvalidRefreshToken,
	) {
		t.Fatalf("expected every session revoked, got %v", err)
	}
}

// Tras cerrar sesión con el token vigente, el anterior tampoco sirve.
func TestRefreshWithinGraceRejectsAfterLogout(t *testing.T) {
	service, login := loginWithGrace(t, time.Minute)

	current, err := refresh(service, login.RefreshToken)
	if err != nil {
		t.Fatalf("refresh failed: %v", err)
	}

	if err := service.Logout(context.Background(), current.RefreshToken); err != nil {
		t.Fatalf("logout failed: %v", err)
	}

	if _, err := refresh(service, login.RefreshToken); !errors.Is(
		err,
		application.ErrInvalidRefreshToken,
	) {
		t.Fatalf("expected ErrInvalidRefreshToken, got %v", err)
	}
}

// Pasado el margen, reutilizar un token rotado vuelve a cerrar todas las sesiones.
func TestRefreshAfterGraceRevokesAllSessions(t *testing.T) {
	service, login := loginWithGrace(t, time.Millisecond)

	current, err := refresh(service, login.RefreshToken)
	if err != nil {
		t.Fatalf("refresh failed: %v", err)
	}

	time.Sleep(20 * time.Millisecond)

	if _, err := refresh(service, login.RefreshToken); !errors.Is(
		err,
		application.ErrInvalidRefreshToken,
	) {
		t.Fatalf("expected ErrInvalidRefreshToken, got %v", err)
	}

	if _, err := refresh(service, current.RefreshToken); !errors.Is(
		err,
		application.ErrInvalidRefreshToken,
	) {
		t.Fatalf("expected every session revoked, got %v", err)
	}
}

// Un token copiado que llega dentro del margen desde otro navegador o desde otra IP no es
// una respuesta perdida: se trata como reutilizacion y se cierran todas las sesiones
// (DEF-028-05-01).
func TestRefreshWithinGraceRejectsOtherClient(t *testing.T) {
	cases := []struct {
		name      string
		userAgent string
		ip        string
	}{
		{name: "otro navegador", userAgent: "Atacante/1.0", ip: "203.0.113.10"},
		{name: "otra IP", userAgent: "Navegador/1.0", ip: "198.51.100.7"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			service, login := loginWithGrace(t, time.Minute)

			owner := requestinfo.WithClientIP(context.Background(), "203.0.113.10")

			current, err := service.Refresh(owner, application.RefreshInput{
				RefreshToken: login.RefreshToken,
				UserAgent:    "Navegador/1.0",
			})
			if err != nil {
				t.Fatalf("first refresh failed: %v", err)
			}

			other := requestinfo.WithClientIP(context.Background(), tc.ip)

			_, err = service.Refresh(other, application.RefreshInput{
				RefreshToken: login.RefreshToken,
				UserAgent:    tc.userAgent,
			})
			if !errors.Is(err, application.ErrInvalidRefreshToken) {
				t.Fatalf("expected ErrInvalidRefreshToken, got %v", err)
			}

			// La deteccion de reutilizacion revoca tambien la sesion vigente del dueno.
			if _, err := service.Refresh(owner, application.RefreshInput{
				RefreshToken: current.RefreshToken,
				UserAgent:    "Navegador/1.0",
			}); !errors.Is(err, application.ErrInvalidRefreshToken) {
				t.Fatalf("expected current session revoked, got %v", err)
			}
		})
	}
}

// El mismo navegador y la misma IP si recuperan la renovacion perdida.
func TestRefreshWithinGraceAcceptsSameClient(t *testing.T) {
	service, login := loginWithGrace(t, time.Minute)

	ctx := requestinfo.WithClientIP(context.Background(), "203.0.113.10")
	input := application.RefreshInput{RefreshToken: login.RefreshToken, UserAgent: "Navegador/1.0"}

	if _, err := service.Refresh(ctx, input); err != nil {
		t.Fatalf("first refresh failed: %v", err)
	}

	if _, err := service.Refresh(ctx, input); err != nil {
		t.Fatalf("retry from the same client failed: %v", err)
	}
}
