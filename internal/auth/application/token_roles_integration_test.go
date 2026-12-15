package application_test

import (
	"context"
	"slices"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
)

func rolesInToken(t *testing.T, accessToken string) []string {
	t.Helper()

	claims, err := newTestJWTManager(t).ValidateAccessToken(accessToken)
	if err != nil {
		t.Fatalf("invalid access token: %v", err)
	}

	return claims.Roles
}

func TestLoginTokenCarriesTheUsersRoles(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	// Viajero: solo TOURIST.
	_, email := env.signUpTestUser(t, "tokroles")

	login, err := loginAs(t, env, email, "Password123!")
	if err != nil {
		t.Fatal(err)
	}

	if got := rolesInToken(t, login.AccessToken); !slices.Equal(got, []string{"TOURIST"}) {
		t.Fatalf("expected [TOURIST] in the token, got %v", got)
	}

	// Cuenta interna: solo su rol.
	in := newInternal("tokstaff", "PUBLISHER")

	account, _, err := env.service.CreateInternalAccount(ctx, in)
	if err != nil {
		t.Fatal(err)
	}

	token := tokenFromLink(t, waitFor(t, env.mailer.invitations, "invitation").Link)

	if err := env.service.ResetPassword(ctx, token, "MiPassword456!"); err != nil {
		t.Fatal(err)
	}

	staff, err := loginAs(t, env, in.Email, "MiPassword456!")
	if err != nil {
		t.Fatal(err)
	}

	if got := rolesInToken(t, staff.AccessToken); !slices.Equal(got, []string{"PUBLISHER"}) {
		t.Fatalf("expected [PUBLISHER] in the token, got %v", got)
	}

	_ = account
}

// Un cambio de rol llega a los otros servicios con el siguiente token: el token ya
// emitido conserva los roles con los que se firmo hasta que expira.
func TestRoleChangesReachTheNextToken(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	result, email := env.signUpTestUser(t, "rolechange")
	id, _ := uuid.Parse(result.ID)

	login, err := loginAs(t, env, email, "Password123!")
	if err != nil {
		t.Fatal(err)
	}

	if err := env.roles.AssignRole(ctx, id, "EDITOR", nil); err != nil {
		t.Fatal(err)
	}

	if got := rolesInToken(t, login.AccessToken); slices.Contains(got, "EDITOR") {
		t.Fatalf("the already issued token must keep its original roles, got %v", got)
	}

	refreshed, err := env.service.Refresh(ctx, application.RefreshInput{
		RefreshToken: login.RefreshToken,
	})
	if err != nil {
		t.Fatal(err)
	}

	if got := rolesInToken(t, refreshed.AccessToken); !slices.Equal(got, []string{"EDITOR", "TOURIST"}) {
		t.Fatalf("refresh must issue a token with the current roles, got %v", got)
	}
}

func TestChangePasswordTokenCarriesRoles(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	result, _ := env.signUpTestUser(t, "pwroles")
	id, _ := uuid.Parse(result.ID)

	tokens, err := env.service.ChangePassword(ctx, id, "Password123!", newPassword, "go-test")
	if err != nil {
		t.Fatal(err)
	}

	if got := rolesInToken(t, tokens.AccessToken); !slices.Equal(got, []string{"TOURIST"}) {
		t.Fatalf("expected [TOURIST] in the token, got %v", got)
	}
}

func emailVerifiedInToken(t *testing.T, accessToken string) bool {
	t.Helper()

	claims, err := newTestJWTManager(t).ValidateAccessToken(accessToken)
	if err != nil {
		t.Fatalf("invalid access token: %v", err)
	}

	return claims.EmailVerified
}

// El token indica si el correo esta verificado al emitirlo; al verificarlo, el token
// que se emite al renovar la sesion ya lo refleja.
func TestTokenCarriesEmailVerifiedState(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	_, email := env.signUpTestUser(t, "tokverified")
	verifyToken := tokenFromLink(t, env.mailer.next(t).Link)

	login, err := loginAs(t, env, email, "Password123!")
	if err != nil {
		t.Fatal(err)
	}

	if emailVerifiedInToken(t, login.AccessToken) {
		t.Fatal("a new account must not be verified in its token")
	}

	if err := env.service.VerifyEmail(ctx, verifyToken); err != nil {
		t.Fatal(err)
	}

	if emailVerifiedInToken(t, login.AccessToken) {
		t.Fatal("the already issued token keeps the state it was signed with")
	}

	refreshed, err := env.service.Refresh(ctx, application.RefreshInput{
		RefreshToken: login.RefreshToken,
	})
	if err != nil {
		t.Fatal(err)
	}

	if !emailVerifiedInToken(t, refreshed.AccessToken) {
		t.Fatal("refresh must issue a token with the email verified")
	}
}
