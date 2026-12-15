package application_test

import (
	"context"
	"errors"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/infrastructure/postgres"
	"github.com/AlexCream/go-identity-service/internal/outbox"
	"github.com/google/uuid"
)

// pendingOwnerNotices cuenta los avisos sin entregar para contenido de una cuenta.
func pendingOwnerNotices(t *testing.T, env *testEnv, userID uuid.UUID) int {
	t.Helper()

	var count int

	err := env.db.QueryRow(context.Background(), `
		SELECT COUNT(*) FROM outbox_events
		WHERE user_id = $1 AND event_type = $2 AND delivered_at IS NULL`,
		userID, outbox.EventOwnerAccessRevoked).Scan(&count)
	if err != nil {
		t.Fatal(err)
	}

	return count
}

// COM-RF-NEG-08: quitar el rol PROPIETARY deja un aviso para contenido; otros roles no.
func TestRevokingPropietaryRoleNotifiesContent(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	service, adminID, targetID := newRoleTestUsers(t, env, true)

	if err := service.AssignRole(ctx, adminID, targetID, "EDITOR"); err != nil {
		t.Fatal(err)
	}

	if err := service.RevokeRole(ctx, adminID, targetID, "EDITOR"); err != nil {
		t.Fatal(err)
	}

	if got := pendingOwnerNotices(t, env, targetID); got != 0 {
		t.Fatalf("revoking EDITOR must not notify content, got %d notices", got)
	}

	if err := service.AssignRole(ctx, adminID, targetID, "PROPIETARY"); err != nil {
		t.Fatal(err)
	}

	if err := service.RevokeRole(ctx, adminID, targetID, "PROPIETARY"); err != nil {
		t.Fatal(err)
	}

	if got := pendingOwnerNotices(t, env, targetID); got != 1 {
		t.Fatalf("expected 1 notice after revoking PROPIETARY, got %d", got)
	}

	// Revocar un rol que ya no tiene no genera otro aviso.
	if err := service.RevokeRole(ctx, adminID, targetID, "PROPIETARY"); err != nil {
		t.Fatal(err)
	}

	if got := pendingOwnerNotices(t, env, targetID); got != 1 {
		t.Fatalf("revoking a missing role must not notify again, got %d notices", got)
	}
}

// COM-RF-NEG-08: dar de baja una cuenta deja un aviso para contenido, en la misma
// transaccion (si la baja falla, no hay aviso).
func TestDeleteAccountNotifiesContent(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	id, _ := newProfileUser(t, env, "notice")

	if err := env.service.DeleteAccount(ctx, id, "wrong-password"); err == nil {
		t.Fatal("expected an error with a wrong password")
	}

	if got := pendingOwnerNotices(t, env, id); got != 0 {
		t.Fatalf("a failed deletion must not notify, got %d notices", got)
	}

	if err := env.service.DeleteAccount(ctx, id, "Password123!"); err != nil {
		t.Fatal(err)
	}

	if got := pendingOwnerNotices(t, env, id); got != 1 {
		t.Fatalf("expected 1 notice after deleting the account, got %d", got)
	}
}

// El repositorio entrega los avisos y reprograma los que fallan.
func TestOutboxDeliveryAndRetry(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	repo := postgres.NewOutboxRepository(env.db)

	delivered, failing := uuid.New(), uuid.New()

	for _, id := range []uuid.UUID{delivered, failing} {
		if _, err := env.db.Exec(ctx,
			`INSERT INTO outbox_events (event_type, user_id) VALUES ($1, $2)`,
			outbox.EventOwnerAccessRevoked, id); err != nil {
			t.Fatal(err)
		}
	}

	seen := map[uuid.UUID]int{}

	// Procesa todo lo vencido de la base de pruebas; solo falla el aviso de "failing".
	if _, err := repo.ProcessDue(ctx, 1000, func(_ context.Context, event outbox.Event) error {
		seen[event.UserID]++

		if event.UserID == failing {
			return errors.New("content unavailable")
		}

		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if seen[delivered] != 1 || seen[failing] != 1 {
		t.Fatalf("each notice must be handled once, got %v", seen)
	}

	if got := pendingOwnerNotices(t, env, delivered); got != 0 {
		t.Fatalf("delivered notice must not be pending, got %d", got)
	}

	var attempts int
	var lastError string
	var waiting bool

	if err := env.db.QueryRow(ctx, `
		SELECT attempts, last_error, next_attempt_at > NOW()
		FROM outbox_events WHERE user_id = $1`, failing).Scan(&attempts, &lastError, &waiting); err != nil {
		t.Fatal(err)
	}

	if attempts != 1 || lastError != "content unavailable" || !waiting {
		t.Fatalf("failed notice: attempts=%d last_error=%q waiting=%t", attempts, lastError, waiting)
	}

	// Mientras no venza la espera, no se vuelve a intentar.
	if _, err := repo.ProcessDue(ctx, 1000, func(_ context.Context, event outbox.Event) error {
		if event.UserID == failing {
			t.Error("a notice must not be retried before its next attempt")
		}

		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
