package application_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/infrastructure/postgres"
	"github.com/AlexCream/go-identity-service/internal/requestinfo"
	"github.com/google/uuid"
)

// newSessionTestService crea un usuario nuevo y devuelve el servicio y su login.
func newSessionTestService(
	t *testing.T,
) (*application.Service, *application.LoginResult) {

	t.Helper()

	ctx := context.Background()

	env := newTestEnv(t)
	service := env.service

	_, email := env.signUpTestUser(t, "session")

	login, err := service.Login(ctx, application.LoginInput{
		Email:     email,
		Password:  "Password123!",
		UserAgent: "go-test",
	})
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}

	if login.RefreshToken == "" {
		t.Fatal("login did not return a refresh token")
	}

	return service, login
}

func TestRefreshRotatesToken(t *testing.T) {
	ctx := context.Background()
	service, login := newSessionTestService(t)

	refreshed, err := service.Refresh(ctx, application.RefreshInput{
		RefreshToken: login.RefreshToken,
	})
	if err != nil {
		t.Fatalf("refresh failed: %v", err)
	}

	if refreshed.RefreshToken == "" ||
		refreshed.RefreshToken == login.RefreshToken {
		t.Fatal("refresh token was not rotated")
	}

	if refreshed.AccessToken == "" {
		t.Fatal("refresh did not return an access token")
	}
}

func TestRefreshReuseRevokesAllSessions(t *testing.T) {
	ctx := context.Background()
	service, login := newSessionTestService(t)

	refreshed, err := service.Refresh(ctx, application.RefreshInput{
		RefreshToken: login.RefreshToken,
	})
	if err != nil {
		t.Fatalf("first refresh failed: %v", err)
	}

	// Reutilizar el token ya rotado debe fallar...
	_, err = service.Refresh(ctx, application.RefreshInput{
		RefreshToken: login.RefreshToken,
	})
	if !errors.Is(err, application.ErrInvalidRefreshToken) {
		t.Fatalf("expected ErrInvalidRefreshToken, got %v", err)
	}

	// ...y tambien invalida el token nuevo de esa familia.
	_, err = service.Refresh(ctx, application.RefreshInput{
		RefreshToken: refreshed.RefreshToken,
	})
	if !errors.Is(err, application.ErrInvalidRefreshToken) {
		t.Fatalf("expected ErrInvalidRefreshToken, got %v", err)
	}
}

func TestRefreshUnknownToken(t *testing.T) {
	ctx := context.Background()
	service, _ := newSessionTestService(t)

	_, err := service.Refresh(ctx, application.RefreshInput{
		RefreshToken: "no-existe",
	})
	if !errors.Is(err, application.ErrInvalidRefreshToken) {
		t.Fatalf("expected ErrInvalidRefreshToken, got %v", err)
	}
}

func TestLogoutRevokesRefreshToken(t *testing.T) {
	ctx := context.Background()
	service, login := newSessionTestService(t)

	if err := service.Logout(ctx, login.RefreshToken); err != nil {
		t.Fatalf("logout failed: %v", err)
	}

	// Logout es idempotente.
	if err := service.Logout(ctx, login.RefreshToken); err != nil {
		t.Fatalf("second logout failed: %v", err)
	}

	_, err := service.Refresh(ctx, application.RefreshInput{
		RefreshToken: login.RefreshToken,
	})
	if !errors.Is(err, application.ErrInvalidRefreshToken) {
		t.Fatalf("expected ErrInvalidRefreshToken, got %v", err)
	}
}

func TestGetCurrentUser(t *testing.T) {
	ctx := context.Background()
	service, login := newSessionTestService(t)

	id, err := uuid.Parse(login.User.ID)
	if err != nil {
		t.Fatal(err)
	}

	me, err := service.GetCurrentUser(ctx, id)
	if err != nil {
		t.Fatalf("get current user failed: %v", err)
	}

	if me.Email != login.User.Email {
		t.Fatalf("expected %s, got %s", login.User.Email, me.Email)
	}

	_, err = service.GetCurrentUser(ctx, uuid.New())
	if !errors.Is(err, application.ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound, got %v", err)
	}
}

// La limpieza borra las sesiones vencidas o revocadas antes del corte y conserva las
// revocadas hace poco (siguen sirviendo para detectar reutilizacion) y las vigentes.
func TestDeleteStaleSessions(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	created, email := env.signUpTestUser(t, "cleanup")

	for i := 0; i < 4; i++ {
		if _, err := env.service.Login(ctx, application.LoginInput{
			Email:    email,
			Password: "Password123!",
		}); err != nil {
			t.Fatalf("login %d failed: %v", i, err)
		}
	}

	rows, err := env.db.Query(ctx,
		`SELECT id FROM user_sessions WHERE user_id = $1 ORDER BY created_at, id`,
		created.ID)
	if err != nil {
		t.Fatal(err)
	}

	var ids []uuid.UUID

	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}

		ids = append(ids, id)
	}

	rows.Close()

	if len(ids) != 4 {
		t.Fatalf("expected 4 sessions, got %d", len(ids))
	}

	// 0: vencida hace 8 dias; 1: revocada hace 8 dias; 2: revocada hace 6 dias; 3: vigente.
	updates := []string{
		`UPDATE user_sessions SET expires_at = NOW() - INTERVAL '8 days' WHERE id = $1`,
		`UPDATE user_sessions SET revoked_at = NOW() - INTERVAL '8 days' WHERE id = $1`,
		`UPDATE user_sessions SET revoked_at = NOW() - INTERVAL '6 days' WHERE id = $1`,
	}

	for i, q := range updates {
		if _, err := env.db.Exec(ctx, q, ids[i]); err != nil {
			t.Fatal(err)
		}
	}

	repo := postgres.NewSessionRepository(env.db)

	if _, err := repo.DeleteStale(ctx, time.Now().Add(-7*24*time.Hour), 1000); err != nil {
		t.Fatalf("DeleteStale failed: %v", err)
	}

	remaining := map[uuid.UUID]bool{}

	rows, err = env.db.Query(ctx, `SELECT id FROM user_sessions WHERE user_id = $1`, created.ID)
	if err != nil {
		t.Fatal(err)
	}

	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}

		remaining[id] = true
	}

	rows.Close()

	if remaining[ids[0]] || remaining[ids[1]] {
		t.Fatal("stale sessions were not deleted")
	}

	if !remaining[ids[2]] || !remaining[ids[3]] {
		t.Fatal("recent or active sessions were deleted")
	}

	// La actividad del usuario se conserva aunque se borren sus sesiones.
	var days int
	if err := env.db.QueryRow(ctx,
		`SELECT COUNT(*) FROM user_activity_days WHERE user_id = $1`, created.ID,
	).Scan(&days); err != nil {
		t.Fatal(err)
	}

	if days == 0 {
		t.Fatal("user activity was lost")
	}
}

// El inicio de sesion guarda la IP del cliente que trae el contexto de la peticion.
func TestLoginStoresClientIP(t *testing.T) {
	env := newTestEnv(t)

	created, email := env.signUpTestUser(t, "sessionip")

	ctx := requestinfo.WithClientIP(context.Background(), "2001:db8::7")

	if _, err := env.service.Login(ctx, application.LoginInput{
		Email:    email,
		Password: "Password123!",
	}); err != nil {
		t.Fatalf("login failed: %v", err)
	}

	// Sin IP en el contexto la sesion se crea igual, con la columna vacia.
	if _, err := env.service.Login(context.Background(), application.LoginInput{
		Email:    email,
		Password: "Password123!",
	}); err != nil {
		t.Fatalf("login without IP failed: %v", err)
	}

	var withIP, withoutIP int
	if err := env.db.QueryRow(context.Background(),
		`SELECT
			COUNT(*) FILTER (WHERE ip_address = '2001:db8::7'::inet),
			COUNT(*) FILTER (WHERE ip_address IS NULL)
		 FROM user_sessions WHERE user_id = $1`, created.ID,
	).Scan(&withIP, &withoutIP); err != nil {
		t.Fatal(err)
	}

	if withIP != 1 || withoutIP != 1 {
		t.Fatalf("expected 1 session with IP and 1 without, got %d and %d", withIP, withoutIP)
	}
}
