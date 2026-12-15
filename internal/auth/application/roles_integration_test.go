package application_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/infrastructure/postgres"
	"github.com/google/uuid"
)

// newRoleTestUsers crea un actor y un usuario objetivo. Con makeAdmin el actor recibe el
// rol ADMINISTRATOR (directo en la base, sin pasar por el servicio) y lo pierde al
// terminar la prueba, para no dejar administradores de prueba en la base.
func newRoleTestUsers(
	t *testing.T,
	env *testEnv,
	makeAdmin bool,
) (*application.RoleService, uuid.UUID, uuid.UUID) {
	t.Helper()

	actor, _ := env.signUpTestUser(t, "roleadmin")
	target, _ := env.signUpTestUser(t, "roletarget")

	actorID, _ := uuid.Parse(actor.ID)
	targetID, _ := uuid.Parse(target.ID)

	if makeAdmin {
		grantRoleForTest(t, env, actorID, application.AdministratorRole)
	}

	return application.NewRoleService(env.users, env.roles).
		WithAudit(postgres.NewAuditRepository(env.db)), actorID, targetID
}

// grantRoleForTest asigna un rol directo en la base y lo retira al terminar.
func grantRoleForTest(
	t *testing.T,
	env *testEnv,
	userID uuid.UUID,
	role string,
) {
	t.Helper()

	if err := env.roles.AssignRole(context.Background(), userID, role, nil); err != nil {
		t.Fatalf("grant %s: %v", role, err)
	}

	t.Cleanup(func() {
		_, _ = env.db.Exec(
			context.Background(),
			"DELETE FROM user_roles WHERE user_id = $1 AND role_id = (SELECT id FROM roles WHERE name = $2)",
			userID,
			role,
		)
	})
}

func TestNewUserHasTouristRole(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	service, _, targetID := newRoleTestUsers(t, env, false)

	roles, err := service.GetUserRoles(ctx, targetID)
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(roles, []string{"TOURIST"}) {
		t.Fatalf("expected [TOURIST], got %v", roles)
	}
}

func TestAssignAndRevokeRole(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	service, adminID, targetID := newRoleTestUsers(t, env, true)

	// Asignar es idempotente y normaliza el nombre.
	for range 2 {
		if err := service.AssignRole(ctx, adminID, targetID, " editor "); err != nil {
			t.Fatalf("assign role failed: %v", err)
		}
	}

	roles, err := service.GetUserRoles(ctx, targetID)
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(roles, []string{"EDITOR", "TOURIST"}) {
		t.Fatalf("unexpected roles %v", roles)
	}

	allowed, err := env.roles.UserHasAnyRole(ctx, targetID, "EDITOR", "PUBLISHER")
	if err != nil || !allowed {
		t.Fatalf("UserHasAnyRole = %v, %v; want true", allowed, err)
	}

	if err := service.RevokeRole(ctx, adminID, targetID, "EDITOR"); err != nil {
		t.Fatalf("revoke role failed: %v", err)
	}

	allowed, err = env.roles.UserHasAnyRole(ctx, targetID, "EDITOR")
	if err != nil || allowed {
		t.Fatalf("UserHasAnyRole = %v, %v; want false", allowed, err)
	}

	// Revocar de nuevo no falla.
	if err := service.RevokeRole(ctx, adminID, targetID, "EDITOR"); err != nil {
		t.Fatalf("second revoke failed: %v", err)
	}
}

func TestAssignRoleErrors(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	service, adminID, targetID := newRoleTestUsers(t, env, true)

	err := service.AssignRole(ctx, adminID, targetID, "NO_EXISTE")
	if !errors.Is(err, application.ErrRoleNotFound) {
		t.Fatalf("expected ErrRoleNotFound, got %v", err)
	}

	err = service.AssignRole(ctx, adminID, uuid.New(), "EDITOR")
	if !errors.Is(err, application.ErrTargetUserNotFound) {
		t.Fatalf("expected ErrTargetUserNotFound, got %v", err)
	}

	err = service.AssignRole(ctx, adminID, targetID, "   ")
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
}

// Requiere una base sin administradores (por ejemplo, recien migrada), porque
// la regla se evalua sobre todos los ADMINISTRATOR existentes.
func TestCannotRevokeLastAdministrator(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	var admins int

	err := env.db.QueryRow(
		ctx,
		"SELECT COUNT(*) FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE r.name = 'ADMINISTRATOR'",
	).Scan(&admins)
	if err != nil {
		t.Fatal(err)
	}

	if admins > 0 {
		t.Skip("database already has administrators")
	}

	// El actor es el unico administrador: no puede quitarse a si mismo el rol.
	service, adminID, targetID := newRoleTestUsers(t, env, true)

	err = service.RevokeRole(ctx, adminID, adminID, "ADMINISTRATOR")
	if !errors.Is(err, application.ErrLastAdministrator) {
		t.Fatalf("expected ErrLastAdministrator, got %v", err)
	}

	// Con dos administradores, revocar uno es valido; el que queda ya no se puede quitar.
	t.Cleanup(func() {
		_, _ = env.db.Exec(
			context.Background(),
			"DELETE FROM user_roles WHERE user_id = $1 AND role_id = (SELECT id FROM roles WHERE name = 'ADMINISTRATOR')",
			targetID,
		)
	})

	if err := service.AssignRole(ctx, adminID, targetID, "ADMINISTRATOR"); err != nil {
		t.Fatal(err)
	}

	if err := service.RevokeRole(ctx, adminID, targetID, "ADMINISTRATOR"); err != nil {
		t.Fatalf("revoking one of two administrators must work: %v", err)
	}

	err = service.RevokeRole(ctx, adminID, adminID, "ADMINISTRATOR")
	if !errors.Is(err, application.ErrLastAdministrator) {
		t.Fatalf("expected ErrLastAdministrator, got %v", err)
	}
}

// El soporte solo gestiona el rol PROPIETARY (COM-RF-IDE-23); los demas son del administrador.
func TestSupportCanOnlyManagePropietaryRole(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	service, supportID, targetID := newRoleTestUsers(t, env, false)
	grantRoleForTest(t, env, supportID, application.SupportRole)

	if err := service.AssignRole(ctx, supportID, targetID, "propietary"); err != nil {
		t.Fatalf("support must be able to assign PROPIETARY: %v", err)
	}

	roles, err := service.GetUserRoles(ctx, targetID)
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(roles, []string{"PROPIETARY", "TOURIST"}) {
		t.Fatalf("expected [PROPIETARY TOURIST], got %v", roles)
	}

	// Cualquier otro rol esta vedado al soporte, incluso al asignarselo a si mismo.
	for _, role := range []string{"EDITOR", "PUBLISHER", "SUPPORT", "ADMINISTRATOR"} {
		err := service.AssignRole(ctx, supportID, targetID, role)
		if !errors.Is(err, application.ErrRoleChangeForbidden) {
			t.Fatalf("assign %s: expected ErrRoleChangeForbidden, got %v", role, err)
		}

		err = service.AssignRole(ctx, supportID, supportID, role)
		if !errors.Is(err, application.ErrRoleChangeForbidden) {
			t.Fatalf("self-assign %s: expected ErrRoleChangeForbidden, got %v", role, err)
		}
	}

	if err := service.RevokeRole(ctx, supportID, targetID, "EDITOR"); !errors.Is(err, application.ErrRoleChangeForbidden) {
		t.Fatalf("revoke EDITOR: expected ErrRoleChangeForbidden, got %v", err)
	}

	if err := service.RevokeRole(ctx, supportID, targetID, "PROPIETARY"); err != nil {
		t.Fatalf("support must be able to revoke PROPIETARY: %v", err)
	}

	roles, _ = service.GetUserRoles(ctx, targetID)
	if !slices.Equal(roles, []string{"TOURIST"}) {
		t.Fatalf("expected [TOURIST] after revoking, got %v", roles)
	}
}

// Quien no es personal no puede gestionar ningun rol aunque llegue al servicio.
func TestNonStaffCannotChangeRoles(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	service, touristID, targetID := newRoleTestUsers(t, env, false)

	for _, role := range []string{"PROPIETARY", "EDITOR"} {
		err := service.AssignRole(ctx, touristID, targetID, role)
		if !errors.Is(err, application.ErrRoleChangeForbidden) {
			t.Fatalf("assign %s: expected ErrRoleChangeForbidden, got %v", role, err)
		}
	}

	err := service.RevokeRole(ctx, touristID, targetID, "PROPIETARY")
	if !errors.Is(err, application.ErrRoleChangeForbidden) {
		t.Fatalf("expected ErrRoleChangeForbidden, got %v", err)
	}
}

// Un administrador suspendido pierde el permiso: UserHasAnyRole solo cuenta cuentas activas.
func TestSuspendedAdministratorCannotChangeRoles(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	service, adminID, targetID := newRoleTestUsers(t, env, true)

	if _, err := env.db.Exec(ctx, "UPDATE users SET status = 'SUSPENDED' WHERE id = $1", adminID); err != nil {
		t.Fatal(err)
	}

	err := service.AssignRole(ctx, adminID, targetID, "EDITOR")
	if !errors.Is(err, application.ErrRoleChangeForbidden) {
		t.Fatalf("expected ErrRoleChangeForbidden, got %v", err)
	}
}
