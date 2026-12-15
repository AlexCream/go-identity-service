package application_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
)

func ptr[T any](v T) *T { return &v }

func newProfileUser(t *testing.T, env *testEnv, prefix string) (uuid.UUID, string) {
	t.Helper()

	result, email := env.signUpTestUser(t, prefix)
	id, _ := uuid.Parse(result.ID)

	return id, email
}

func TestUpdateProfileChangesOnlyTheGivenFields(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	id, _ := newProfileUser(t, env, "profile")

	before, err := env.service.GetCurrentUser(ctx, id)
	if err != nil {
		t.Fatal(err)
	}

	updated, err := env.service.UpdateProfile(ctx, id, application.ProfileInput{
		Name:              ptr("  Nombre Nuevo  "),
		PreferredLanguage: ptr("en-US"),
		BirthYear:         ptr(1990),
	})
	if err != nil {
		t.Fatalf("update failed: %v", err)
	}

	if updated.Name != "Nombre Nuevo" || updated.PreferredLanguage == nil ||
		*updated.PreferredLanguage != "en-US" || updated.BirthYear == nil ||
		*updated.BirthYear != 1990 {
		t.Fatalf("unexpected result %+v", updated)
	}

	// Lo que no se envio no cambia.
	if updated.Username != before.Username || updated.Email != before.Email ||
		updated.CountryCode != "MX" || updated.ResidenceStateCode == nil ||
		*updated.ResidenceStateCode != "MX-BCS" {
		t.Fatalf("untouched fields changed: %+v", updated)
	}

	// Y se refleja en /users/me.
	me, err := env.service.GetCurrentUser(ctx, id)
	if err != nil || me.Name != "Nombre Nuevo" || me.BirthYear == nil {
		t.Fatalf("/users/me must reflect the update: %+v (%v)", me, err)
	}

	if me.CreatedAt.IsZero() || len(me.Roles) != 1 {
		t.Fatalf("unexpected /users/me %+v", me)
	}
}

func TestUpdateProfileClearsOptionalFields(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	id, _ := newProfileUser(t, env, "clear")

	if _, err := env.service.UpdateProfile(ctx, id, application.ProfileInput{
		PreferredLanguage: ptr("es"),
		BirthYear:         ptr(1985),
	}); err != nil {
		t.Fatal(err)
	}

	cleared, err := env.service.UpdateProfile(ctx, id, application.ProfileInput{
		PreferredLanguage: ptr(""),
		BirthYear:         ptr(0),
	})
	if err != nil {
		t.Fatal(err)
	}

	if cleared.PreferredLanguage != nil || cleared.BirthYear != nil {
		t.Fatalf("optional fields must be cleared: %+v", cleared)
	}
}

func TestUpdateProfileCountryAndStateRules(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	id, _ := newProfileUser(t, env, "country")

	// Salir de Mexico limpia el estado automaticamente.
	abroad, err := env.service.UpdateProfile(ctx, id, application.ProfileInput{
		CountryCode: ptr("us"),
	})
	if err != nil {
		t.Fatalf("leaving Mexico failed: %v", err)
	}

	if abroad.CountryCode != "US" || abroad.ResidenceStateCode != nil {
		t.Fatalf("the state must be cleared outside Mexico: %+v", abroad)
	}

	// Volver a Mexico exige el estado...
	_, err = env.service.UpdateProfile(ctx, id, application.ProfileInput{
		CountryCode: ptr("MX"),
	})
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput without a state, got %v", err)
	}

	back, err := env.service.UpdateProfile(ctx, id, application.ProfileInput{
		CountryCode:        ptr("MX"),
		ResidenceStateCode: ptr("mx-jal"),
	})
	if err != nil || back.ResidenceStateCode == nil || *back.ResidenceStateCode != "MX-JAL" {
		t.Fatalf("returning to Mexico with a state must work: %+v (%v)", back, err)
	}

	// Un estado fuera de Mexico no es valido.
	_, err = env.service.UpdateProfile(ctx, id, application.ProfileInput{
		CountryCode:        ptr("US"),
		ResidenceStateCode: ptr("MX-JAL"),
	})
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("a Mexican state outside Mexico must be rejected, got %v", err)
	}

	// Estado inexistente en el catalogo.
	_, err = env.service.UpdateProfile(ctx, id, application.ProfileInput{
		ResidenceStateCode: ptr("MX-XXX"),
	})
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("an unknown state must be rejected, got %v", err)
	}
}

func TestUpdateProfileUsername(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	id, _ := newProfileUser(t, env, "uname")
	other, _ := newProfileUser(t, env, "uother")

	otherUser, _ := env.users.FindByID(ctx, other)

	// No se puede tomar el de otro (sin importar mayusculas).
	_, err := env.service.UpdateProfile(ctx, id, application.ProfileInput{
		Username: ptr("  " + otherUser.Username + "  "),
	})
	if !errors.Is(err, application.ErrUsernameAlreadyExists) {
		t.Fatalf("expected ErrUsernameAlreadyExists, got %v", err)
	}

	// Cambiar solo las mayusculas del propio es valido.
	self, _ := env.users.FindByID(ctx, id)

	if _, err := env.service.UpdateProfile(ctx, id, application.ProfileInput{
		Username: ptr(strings_ToUpper(self.Username)),
	}); err != nil {
		t.Fatalf("changing the case of your own username must work: %v", err)
	}

	renamed, err := env.service.UpdateProfile(ctx, id, application.ProfileInput{
		Username: ptr("nuevo_" + uuid.NewString()[:8]),
	})
	if err != nil || renamed.Username == self.Username {
		t.Fatalf("rename failed: %+v (%v)", renamed, err)
	}

	// El nombre anterior queda libre para otros.
	if _, err := env.service.UpdateProfile(ctx, other, application.ProfileInput{
		Username: ptr(self.Username),
	}); err != nil {
		t.Fatalf("the old username must be free: %v", err)
	}
}

func strings_ToUpper(s string) string {
	out := []rune(s)

	for i, r := range out {
		if r >= 'a' && r <= 'z' {
			out[i] = r - 32
		}
	}

	return string(out)
}

func TestUpdateProfileValidation(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	id, _ := newProfileUser(t, env, "validate")

	longName := ""
	for range 151 {
		longName += "a"
	}

	cases := map[string]application.ProfileInput{
		"empty patch":    {},
		"empty name":     {Name: ptr("   ")},
		"long name":      {Name: ptr(longName)},
		"short username": {Username: ptr("ab")},
		"bad country":    {CountryCode: ptr("MEX")},
		"bad language":   {PreferredLanguage: ptr("espanol!!")},
		"future year":    {BirthYear: ptr(time.Now().Year() + 1)},
		"ancient year":   {BirthYear: ptr(1850)},
	}

	for name, in := range cases {
		if _, err := env.service.UpdateProfile(ctx, id, in); !errors.Is(err, application.ErrInvalidInput) {
			t.Errorf("%s: expected ErrInvalidInput, got %v", name, err)
		}
	}

	_, err := env.service.UpdateProfile(ctx, uuid.New(), application.ProfileInput{Name: ptr("Ana")})
	if !errors.Is(err, application.ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound, got %v", err)
	}
}

func TestUpdateProfileRejectsSuspendedAccounts(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	id, _ := newProfileUser(t, env, "suspprof")

	if err := env.service.SetUserStatus(ctx, uuid.New(), id, "SUSPENDED"); err != nil {
		t.Fatal(err)
	}

	_, err := env.service.UpdateProfile(ctx, id, application.ProfileInput{Name: ptr("Ana")})
	if !errors.Is(err, application.ErrUserDisabled) {
		t.Fatalf("expected ErrUserDisabled, got %v", err)
	}
}

// ---- Baja de cuenta ----

func TestDeleteAccountAnonymizesAndFreesTheEmail(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	id, email := newProfileUser(t, env, "delete")

	login, err := loginAs(t, env, email, "Password123!")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := env.service.UpdateProfile(ctx, id, application.ProfileInput{
		BirthYear: ptr(1990), PreferredLanguage: ptr("es-MX"),
	}); err != nil {
		t.Fatal(err)
	}

	if err := env.service.DeleteAccount(ctx, id, "Password123!"); err != nil {
		t.Fatalf("delete account failed: %v", err)
	}

	// El registro se conserva pero ya no es localizable ni usable.
	if _, err := env.users.FindByID(ctx, id); err == nil {
		t.Fatal("a deleted account must not be found by the user repository")
	}

	var name, storedEmail string
	var birthYear *int
	var deletedAt *time.Time

	err = env.db.QueryRow(
		ctx,
		`SELECT name, email, birth_year, deleted_at FROM users WHERE id = $1`,
		id,
	).Scan(&name, &storedEmail, &birthYear, &deletedAt)
	if err != nil {
		t.Fatalf("the row must be kept for history: %v", err)
	}

	if name != "Cuenta eliminada" || storedEmail == email || birthYear != nil || deletedAt == nil {
		t.Fatalf("personal data must be anonymized: %q %q %v %v", name, storedEmail, birthYear, deletedAt)
	}

	if _, err := loginAs(t, env, email, "Password123!"); !errors.Is(err, application.ErrInvalidCredentials) {
		t.Fatalf("a deleted account must not log in, got %v", err)
	}

	// Sus sesiones se cerraron.
	_, err = env.service.Refresh(ctx, application.RefreshInput{RefreshToken: login.RefreshToken})
	if !errors.Is(err, application.ErrInvalidRefreshToken) {
		t.Fatalf("sessions must be revoked, got %v", err)
	}

	// El mismo correo se puede volver a registrar.
	state := "MX-BCS"

	if _, err := env.service.SignUp(ctx, application.SignUpInput{
		Name: "Otra Persona", Username: "reuse_" + uuid.NewString()[:8], Email: email,
		Password: "Password123!", CountryCode: "MX", ResidenceStateCode: &state,
		AgeDeclaration: application.AgeAdult,
		AcceptLegal:    true,
	}); err != nil {
		t.Fatalf("the email must be free after deletion: %v", err)
	}
}

func TestDeleteAccountRequiresThePassword(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	id, email := newProfileUser(t, env, "delpw")

	err := env.service.DeleteAccount(ctx, id, "incorrecta")
	if !errors.Is(err, application.ErrInvalidCurrentPassword) {
		t.Fatalf("expected ErrInvalidCurrentPassword, got %v", err)
	}

	if _, err := loginAs(t, env, email, "Password123!"); err != nil {
		t.Fatalf("a failed deletion must not affect the account: %v", err)
	}

	err = env.service.DeleteAccount(ctx, uuid.New(), "Password123!")
	if !errors.Is(err, application.ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound, got %v", err)
	}
}

func TestDeleteAccountRemovesRolesAndCancelsEmailChange(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	account, _, err := env.service.CreateInternalAccount(ctx, newInternal("delstaff", "EDITOR"))
	if err != nil {
		t.Fatal(err)
	}

	token := tokenFromLink(t, waitFor(t, env.mailer.invitations, "invitation").Link)

	if err := env.service.ResetPassword(ctx, token, "MiPassword456!"); err != nil {
		t.Fatal(err)
	}

	if err := env.service.RequestEmailChange(ctx, account.ID, newEmailFor("nuevo"), "MiPassword456!"); err != nil {
		t.Fatal(err)
	}

	if err := env.service.DeleteAccount(ctx, account.ID, "MiPassword456!"); err != nil {
		t.Fatal(err)
	}

	roles, _ := env.roles.GetUserRoles(ctx, account.ID)

	if len(roles) != 0 {
		t.Fatalf("a deleted account must have no roles, got %v", roles)
	}

	if _, err := env.service.GetPendingEmailChange(ctx, account.ID); !errors.Is(err, application.ErrNoPendingEmailChange) {
		t.Fatalf("pending email changes must be cancelled, got %v", err)
	}
}

// Requiere una base sin administradores activos (la regla se evalua sobre todos).
func TestCannotDeleteTheLastAdministrator(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	var admins int

	err := env.db.QueryRow(
		ctx,
		`SELECT COUNT(*) FROM users u
		 JOIN user_roles ur ON ur.user_id = u.id
		 JOIN roles r ON r.id = ur.role_id
		 WHERE r.name = 'ADMINISTRATOR' AND u.status = 'ACTIVE' AND u.deleted_at IS NULL`,
	).Scan(&admins)
	if err != nil {
		t.Fatal(err)
	}

	if admins > 0 {
		t.Skip("database already has active administrators")
	}

	account, _, err := env.service.CreateInternalAccount(ctx, newInternal("lastadm", "ADMINISTRATOR"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		_, _ = env.db.Exec(
			context.Background(),
			`DELETE FROM user_roles WHERE user_id = $1`,
			account.ID,
		)
	})

	token := tokenFromLink(t, waitFor(t, env.mailer.invitations, "invitation").Link)

	if err := env.service.ResetPassword(ctx, token, "MiPassword456!"); err != nil {
		t.Fatal(err)
	}

	err = env.service.DeleteAccount(ctx, account.ID, "MiPassword456!")
	if !errors.Is(err, application.ErrLastAdministrator) {
		t.Fatalf("expected ErrLastAdministrator, got %v", err)
	}

	// Sigue pudiendo usar su cuenta.
	if _, err := loginAs(t, env, account.Email, "MiPassword456!"); err != nil {
		t.Fatalf("a rejected deletion must not affect the account: %v", err)
	}
}
