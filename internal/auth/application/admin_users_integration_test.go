package application_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
)

func newInternal(prefix string, role string) application.InternalAccountInput {
	suffix := uuid.NewString()[:8]

	return application.InternalAccountInput{
		Name:     "Staff " + prefix,
		Username: prefix + "_" + suffix,
		Email:    prefix + "_" + suffix + "@example.com",
		Role:     role,
	}
}

func TestInternalAccountResidenceIsValidatedOnlyWhenGiven(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	// Mexico sin estado se rechaza, igual que en el registro.
	in := newInternal("residence_mx", "editor")
	in.CountryCode = "MX"

	if _, _, err := env.service.CreateInternalAccount(ctx, in); !errors.Is(
		err,
		application.ErrInvalidInput,
	) {
		t.Fatalf("MX without state must be invalid, got %v", err)
	}

	// Un pais extranjero sin estado se acepta y se guarda.
	in = newInternal("residence_us", "editor")
	in.CountryCode = "us"

	account, _, err := env.service.CreateInternalAccount(ctx, in)
	if err != nil {
		t.Fatalf("create internal account failed: %v", err)
	}

	stored, err := env.users.FindByID(ctx, account.ID)
	if err != nil {
		t.Fatal(err)
	}

	if stored.CountryCode != "US" || stored.ResidenceStateCode != nil {
		t.Fatalf("unexpected residence: %+v", stored)
	}
}

func TestInternalAccountInvitationFlow(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	in := newInternal("editor", " editor ")

	account, sent, err := env.service.CreateInternalAccount(ctx, in)
	if err != nil {
		t.Fatalf("create internal account failed: %v", err)
	}

	if !sent {
		t.Fatal("the invitation must be reported as sent")
	}

	if len(account.Roles) != 1 || account.Roles[0] != "EDITOR" || account.EmailVerified {
		t.Fatalf("unexpected account %+v", account)
	}

	// Solo tiene el rol interno (no TOURIST) y no tiene pais ni estado por defecto.
	roles, _ := env.roles.GetUserRoles(ctx, account.ID)

	if len(roles) != 1 || roles[0] != "EDITOR" {
		t.Fatalf("expected only EDITOR, got %v", roles)
	}

	stored, err := env.users.FindByID(ctx, account.ID)
	if err != nil {
		t.Fatal(err)
	}

	if stored.CountryCode != "" || stored.ResidenceStateCode != nil {
		t.Fatalf("country and state must be empty by default: %+v", stored)
	}

	invitation := waitFor(t, env.mailer.invitations, "invitation")

	if invitation.To != in.Email || invitation.RoleLabel != "Editor" {
		t.Fatalf("unexpected invitation %+v", invitation)
	}

	if !strings.HasPrefix(invitation.Link, "http://localhost:5173/reset-password?token=") {
		t.Fatalf("unexpected link %s", invitation.Link)
	}

	// Antes de activar no hay forma de entrar.
	if _, err := loginAs(t, env, in.Email, "Password123!"); !errors.Is(
		err,
		application.ErrInvalidCredentials,
	) {
		t.Fatalf("the account must not be usable before activation, got %v", err)
	}

	// La persona define su contrasena con el enlace de la invitacion.
	token := tokenFromLink(t, invitation.Link)

	if err := env.service.ResetPassword(ctx, token, "MiPassword456!"); err != nil {
		t.Fatalf("setting the password failed: %v", err)
	}

	login, err := loginAs(t, env, in.Email, "MiPassword456!")
	if err != nil {
		t.Fatalf("login after activation failed: %v", err)
	}

	if !login.User.EmailVerified {
		t.Fatal("setting the password from the invitation must verify the email")
	}

	if len(login.User.Roles) != 1 || login.User.Roles[0] != "EDITOR" {
		t.Fatalf("unexpected roles %v", login.User.Roles)
	}

	// El enlace es de un solo uso.
	err = env.service.ResetPassword(ctx, token, "OtraPassword789!")
	if !errors.Is(err, application.ErrInvalidPasswordResetToken) {
		t.Fatalf("expected ErrInvalidPasswordResetToken, got %v", err)
	}
}

func TestInternalAccountValidation(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	existing := newInternal("exists", "SUPPORT")

	if _, _, err := env.service.CreateInternalAccount(ctx, existing); err != nil {
		t.Fatal(err)
	}

	duplicateEmail := newInternal("dupmail", "EDITOR")
	duplicateEmail.Email = existing.Email

	duplicateUsername := newInternal("dupuser", "EDITOR")
	duplicateUsername.Username = existing.Username

	badEmail := newInternal("bademail", "EDITOR")
	badEmail.Email = "no-es-correo"

	cases := []struct {
		name string
		in   application.InternalAccountInput
		want error
	}{
		{"tourist role is not internal", newInternal("tour", "TOURIST"), application.ErrInvalidInput},
		{"unknown role", newInternal("boss", "BOSS"), application.ErrInvalidInput},
		{"empty role", newInternal("norole", ""), application.ErrInvalidInput},
		{"bad email", badEmail, application.ErrInvalidInput},
		{"duplicate email", duplicateEmail, application.ErrEmailAlreadyExists},
		{"duplicate username", duplicateUsername, application.ErrUsernameAlreadyExists},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := env.service.CreateInternalAccount(ctx, tc.in)

			if !errors.Is(err, tc.want) {
				t.Fatalf("expected %v, got %v", tc.want, err)
			}
		})
	}
}

func TestResendInvitation(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	in := newInternal("resend", "PUBLISHER")

	account, _, err := env.service.CreateInternalAccount(ctx, in)
	if err != nil {
		t.Fatal(err)
	}

	first := tokenFromLink(t, waitFor(t, env.mailer.invitations, "invitation").Link)

	if err := env.service.ResendInvitation(ctx, account.ID); err != nil {
		t.Fatalf("resend failed: %v", err)
	}

	resent := waitFor(t, env.mailer.invitations, "invitation")

	if resent.RoleLabel != "Publicador" {
		t.Fatalf("unexpected role label %q", resent.RoleLabel)
	}

	second := tokenFromLink(t, resent.Link)

	// El reenvio invalida el enlace anterior.
	err = env.service.ResetPassword(ctx, first, "MiPassword456!")
	if !errors.Is(err, application.ErrInvalidPasswordResetToken) {
		t.Fatalf("the previous invitation must be invalid, got %v", err)
	}

	err = env.service.ResendInvitation(ctx, account.ID)
	if !errors.Is(err, application.ErrInvitationCooldown) {
		t.Fatalf("expected ErrInvitationCooldown, got %v", err)
	}

	if err := env.service.ResetPassword(ctx, second, "MiPassword456!"); err != nil {
		t.Fatalf("the latest invitation must work: %v", err)
	}

	// Ya activada: no hace falta invitar.
	env.resets.clearCooldown(account.ID)

	err = env.service.ResendInvitation(ctx, account.ID)
	if !errors.Is(err, application.ErrInvitationNotNeeded) {
		t.Fatalf("expected ErrInvitationNotNeeded, got %v", err)
	}

	err = env.service.ResendInvitation(ctx, uuid.New())
	if !errors.Is(err, application.ErrTargetUserNotFound) {
		t.Fatalf("expected ErrTargetUserNotFound, got %v", err)
	}
}

func TestListUsersFiltersAndPagination(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	tag := "listado" + uuid.NewString()[:6]

	for _, role := range []string{"EDITOR", "EDITOR", "SUPPORT"} {
		in := newInternal(tag, role)
		in.Name = tag + " " + role

		if _, _, err := env.service.CreateInternalAccount(ctx, in); err != nil {
			t.Fatal(err)
		}
	}

	page, err := env.service.ListUsers(ctx, application.UserFilter{Query: tag})
	if err != nil || page.Total != 3 || len(page.Items) != 3 {
		t.Fatalf("expected 3 users, got %+v (%v)", page, err)
	}

	for _, item := range page.Items {
		if item.Status != "ACTIVE" || len(item.Roles) != 1 {
			t.Fatalf("unexpected item %+v", item)
		}
	}

	page, _ = env.service.ListUsers(ctx, application.UserFilter{Query: tag, Role: "editor"})

	if page.Total != 2 {
		t.Fatalf("role filter: expected 2, got %d", page.Total)
	}

	page, _ = env.service.ListUsers(ctx, application.UserFilter{Query: tag, Limit: 2, Offset: 2})

	if page.Total != 3 || len(page.Items) != 1 || page.Limit != 2 || page.Offset != 2 {
		t.Fatalf("pagination: %+v", page)
	}

	// Los comodines de LIKE se buscan literalmente.
	page, _ = env.service.ListUsers(ctx, application.UserFilter{Query: "%"})

	for _, item := range page.Items {
		if !strings.Contains(item.Name+item.Username+item.Email, "%") {
			t.Fatalf("wildcard must be literal, matched %+v", item)
		}
	}

	page, _ = env.service.ListUsers(ctx, application.UserFilter{Limit: 5000})

	if page.Limit != 100 {
		t.Fatalf("limit must be capped at 100, got %d", page.Limit)
	}

	_, err = env.service.ListUsers(ctx, application.UserFilter{Status: "BORRADO"})
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}

	// DEF-04-04: un rol inexistente es 400, no una lista vacia.
	_, err = env.service.ListUsers(ctx, application.UserFilter{Role: "FOO"})
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for unknown role, got %v", err)
	}
}

func TestSetUserStatusSuspendsAndReactivates(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	target, email := env.signUpTestUser(t, "suspend")
	targetID, _ := uuid.Parse(target.ID)
	actor := uuid.New()

	login, err := loginAs(t, env, email, "Password123!")
	if err != nil {
		t.Fatal(err)
	}

	if err := env.service.SetUserStatus(ctx, actor, targetID, " suspended "); err != nil {
		t.Fatalf("suspend failed: %v", err)
	}

	if _, err := loginAs(t, env, email, "Password123!"); !errors.Is(err, application.ErrUserDisabled) {
		t.Fatalf("a suspended account must not log in, got %v", err)
	}

	// Sus sesiones se cerraron.
	_, err = env.service.Refresh(ctx, application.RefreshInput{RefreshToken: login.RefreshToken})
	if !errors.Is(err, application.ErrInvalidRefreshToken) {
		t.Fatalf("sessions must be revoked, got %v", err)
	}

	if err := env.service.SetUserStatus(ctx, actor, targetID, "ACTIVE"); err != nil {
		t.Fatalf("reactivate failed: %v", err)
	}

	if _, err := loginAs(t, env, email, "Password123!"); err != nil {
		t.Fatalf("a reactivated account must log in: %v", err)
	}

	// Los historicos no se borran: el usuario sigue existiendo.
	if _, err := env.users.FindByID(ctx, targetID); err != nil {
		t.Fatalf("the user record must be kept: %v", err)
	}
}

func TestSetUserStatusErrors(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	target, _ := env.signUpTestUser(t, "statuserr")
	targetID, _ := uuid.Parse(target.ID)

	err := env.service.SetUserStatus(ctx, targetID, targetID, "SUSPENDED")
	if !errors.Is(err, application.ErrCannotChangeOwnStatus) {
		t.Fatalf("expected ErrCannotChangeOwnStatus, got %v", err)
	}

	err = env.service.SetUserStatus(ctx, uuid.New(), uuid.New(), "SUSPENDED")
	if !errors.Is(err, application.ErrTargetUserNotFound) {
		t.Fatalf("expected ErrTargetUserNotFound, got %v", err)
	}

	err = env.service.SetUserStatus(ctx, uuid.New(), targetID, "BORRADO")
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
}

// Una cuenta suspendida pierde de inmediato los permisos que dependen de su rol,
// aunque conserve un access token todavia vigente.
func TestSuspendedAccountLosesRolePermissionsImmediately(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	account, _, err := env.service.CreateInternalAccount(ctx, newInternal("perm", "EDITOR"))
	if err != nil {
		t.Fatal(err)
	}

	if ok, _ := env.roles.UserHasAnyRole(ctx, account.ID, "EDITOR"); !ok {
		t.Fatal("an active editor must have the role")
	}

	if err := env.service.SetUserStatus(ctx, uuid.New(), account.ID, "SUSPENDED"); err != nil {
		t.Fatal(err)
	}

	if ok, _ := env.roles.UserHasAnyRole(ctx, account.ID, "EDITOR"); ok {
		t.Fatal("a suspended account must not pass role checks")
	}
}

// Requiere una base sin administradores activos, porque la regla se evalua sobre
// todos los ADMINISTRATOR existentes.
func TestCannotDeactivateTheLastActiveAdministrator(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	var admins int

	err := env.db.QueryRow(
		ctx,
		`SELECT COUNT(*)
		 FROM users u
		 JOIN user_roles ur ON ur.user_id = u.id
		 JOIN roles r ON r.id = ur.role_id
		 WHERE r.name = 'ADMINISTRATOR' AND u.status = 'ACTIVE'`,
	).Scan(&admins)
	if err != nil {
		t.Fatal(err)
	}

	if admins > 0 {
		t.Skip("database already has active administrators")
	}

	first, _, err := env.service.CreateInternalAccount(ctx, newInternal("adm1", "ADMINISTRATOR"))
	if err != nil {
		t.Fatal(err)
	}

	second, _, err := env.service.CreateInternalAccount(ctx, newInternal("adm2", "ADMINISTRATOR"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		_, _ = env.db.Exec(
			context.Background(),
			`DELETE FROM user_roles
			 WHERE user_id = ANY($1)
			   AND role_id = (SELECT id FROM roles WHERE name = 'ADMINISTRATOR')`,
			[]uuid.UUID{first.ID, second.ID},
		)
	})

	actor := uuid.New()

	// Con dos administradores se puede suspender uno...
	if err := env.service.SetUserStatus(ctx, actor, first.ID, "SUSPENDED"); err != nil {
		t.Fatalf("suspending one of two administrators must work: %v", err)
	}

	// ...pero no el ultimo.
	err = env.service.SetUserStatus(ctx, actor, second.ID, "SUSPENDED")
	if !errors.Is(err, application.ErrLastAdministrator) {
		t.Fatalf("expected ErrLastAdministrator, got %v", err)
	}

	err = env.service.SetUserStatus(ctx, actor, second.ID, "DISABLED")
	if !errors.Is(err, application.ErrLastAdministrator) {
		t.Fatalf("expected ErrLastAdministrator for DISABLED, got %v", err)
	}
}

func TestResetPasswordVerifiesEmail(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	result, email := env.signUpTestUser(t, "verifyreset")
	id, _ := uuid.Parse(result.ID)

	if err := env.service.ForgotPassword(ctx, email); err != nil {
		t.Fatal(err)
	}

	token := tokenFromLink(t, env.mailer.nextReset(t).Link)

	if err := env.service.ResetPassword(ctx, token, newPassword); err != nil {
		t.Fatal(err)
	}

	stored, err := env.users.FindByID(ctx, id)
	if err != nil || stored.EmailVerifiedAt == nil {
		t.Fatalf("receiving the reset link proves email ownership: %+v (%v)", stored, err)
	}
}
