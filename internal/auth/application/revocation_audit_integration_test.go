package application_test

import (
	"context"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/outbox"
	"github.com/google/uuid"
)

func pendingTokenRevocations(t *testing.T, env *testEnv, userID uuid.UUID) int {
	t.Helper()

	var count int

	if err := env.db.QueryRow(context.Background(), `
		SELECT COUNT(*) FROM outbox_events
		WHERE user_id = $1 AND event_type = $2 AND delivered_at IS NULL`,
		userID, outbox.EventUserTokensRevoked).Scan(&count); err != nil {
		t.Fatal(err)
	}

	return count
}

func auditActions(t *testing.T, env *testEnv, targetID uuid.UUID) []application.AuditEntry {
	t.Helper()

	page, err := env.service.ListAuditLog(context.Background(), application.AuditFilter{TargetID: &targetID})
	if err != nil {
		t.Fatal(err)
	}

	return page.Items
}

// CU-09, DEF-029-05-02: suspender una cuenta o quitarle un rol avisa a contenido para que
// deje de aceptar los tokens ya emitidos; reactivarla no.
func TestSuspensionAndRoleRemovalRevokeTokensInContent(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	roles, adminID, targetID := newRoleTestUsers(t, env, true)

	if err := env.service.SetUserStatus(ctx, adminID, targetID, "SUSPENDED"); err != nil {
		t.Fatal(err)
	}

	if got := pendingTokenRevocations(t, env, targetID); got != 1 {
		t.Fatalf("expected 1 notice after suspending, got %d", got)
	}

	if err := env.service.SetUserStatus(ctx, adminID, targetID, "ACTIVE"); err != nil {
		t.Fatal(err)
	}

	if got := pendingTokenRevocations(t, env, targetID); got != 1 {
		t.Fatalf("reactivating must not notify, got %d", got)
	}

	if err := roles.AssignRole(ctx, adminID, targetID, "EDITOR"); err != nil {
		t.Fatal(err)
	}

	if got := pendingTokenRevocations(t, env, targetID); got != 1 {
		t.Fatalf("assigning a role must not notify, got %d", got)
	}

	if err := roles.RevokeRole(ctx, adminID, targetID, "EDITOR"); err != nil {
		t.Fatal(err)
	}

	if got := pendingTokenRevocations(t, env, targetID); got != 2 {
		t.Fatalf("expected 2 notices after revoking EDITOR, got %d", got)
	}
}

// COM-RNF-SEG-12, DEF-038-06-03: cada accion administrativa queda con quien, que y cuando.
func TestAdministrativeActionsAreAudited(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	roles, adminID, targetID := newRoleTestUsers(t, env, true)

	if err := roles.AssignRole(ctx, adminID, targetID, "EDITOR"); err != nil {
		t.Fatal(err)
	}

	if err := roles.RevokeRole(ctx, adminID, targetID, "EDITOR"); err != nil {
		t.Fatal(err)
	}

	if err := env.service.SetUserStatus(ctx, adminID, targetID, "SUSPENDED"); err != nil {
		t.Fatal(err)
	}

	entries := auditActions(t, env, targetID)

	want := []string{application.AuditUserStatusChanged, application.AuditRoleRevoked, application.AuditRoleAssigned}
	if len(entries) != len(want) {
		t.Fatalf("expected %d entries, got %d", len(want), len(entries))
	}

	for i, action := range want {
		e := entries[i]
		if e.Action != action || e.ActorID == nil || *e.ActorID != adminID {
			t.Fatalf("entry %d = %s by %v, want %s by %s", i, e.Action, e.ActorID, action, adminID)
		}
	}

	if entries[0].Details["status"] != "SUSPENDED" || entries[1].Details["role"] != "EDITOR" {
		t.Fatalf("unexpected details: %v / %v", entries[0].Details, entries[1].Details)
	}

	// Filtro por accion.
	page, err := env.service.ListAuditLog(ctx, application.AuditFilter{
		TargetID: &targetID, Action: application.AuditRoleAssigned,
	})
	if err != nil || page.Total != 1 {
		t.Fatalf("filter by action: total=%v err=%v", page, err)
	}
}
