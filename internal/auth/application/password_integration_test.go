package application_test

import (
	"context"
	"errors"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
)

const newPassword = "NuevaPassword456!"

func loginAs(
	t *testing.T,
	env *testEnv,
	email string,
	password string,
) (*application.LoginResult, error) {
	t.Helper()

	return env.service.Login(context.Background(), application.LoginInput{
		Email:    email,
		Password: password,
	})
}

func TestForgotPasswordSendsEmailForExistingUser(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	_, email := env.signUpTestUser(t, "forgot")

	if err := env.service.ForgotPassword(ctx, "  "+email+"  "); err != nil {
		t.Fatalf("forgot password failed: %v", err)
	}

	sent := env.mailer.nextReset(t)

	if sent.To != email {
		t.Fatalf("expected email to %s, got %s", email, sent.To)
	}

	token := tokenFromLink(t, sent.Link)

	if token == "" {
		t.Fatal("reset link has no token")
	}
}

func TestForgotPasswordDoesNotRevealUnknownEmail(t *testing.T) {
	env := newTestEnv(t)

	err := env.service.ForgotPassword(
		context.Background(),
		"nadie_"+uuid.NewString()[:8]+"@example.com",
	)
	if err != nil {
		t.Fatalf("unknown email must not return an error, got %v", err)
	}

	env.mailer.expectNoResetEmail(t)
}

func TestForgotPasswordRejectsInvalidEmailFormat(t *testing.T) {
	env := newTestEnv(t)

	err := env.service.ForgotPassword(context.Background(), "no-es-correo")
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
}

func TestForgotPasswordCooldownIsSilent(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	_, email := env.signUpTestUser(t, "forgotcd")

	for range 2 {
		if err := env.service.ForgotPassword(ctx, email); err != nil {
			t.Fatalf("forgot password failed: %v", err)
		}
	}

	env.mailer.nextReset(t)
	env.mailer.expectNoResetEmail(t)
}

func TestResetPasswordFlow(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	_, email := env.signUpTestUser(t, "reset")

	// Sesion previa: debe quedar revocada tras el reset.
	before, err := loginAs(t, env, email, "Password123!")
	if err != nil {
		t.Fatal(err)
	}

	if err := env.service.ForgotPassword(ctx, email); err != nil {
		t.Fatal(err)
	}

	token := tokenFromLink(t, env.mailer.nextReset(t).Link)

	if err := env.service.ResetPassword(ctx, token, newPassword); err != nil {
		t.Fatalf("reset password failed: %v", err)
	}

	env.mailer.nextChanged(t)

	if _, err := loginAs(t, env, email, "Password123!"); !errors.Is(
		err,
		application.ErrInvalidCredentials,
	) {
		t.Fatalf("old password must stop working, got %v", err)
	}

	if _, err := loginAs(t, env, email, newPassword); err != nil {
		t.Fatalf("new password must work: %v", err)
	}

	_, err = env.service.Refresh(ctx, application.RefreshInput{
		RefreshToken: before.RefreshToken,
	})
	if !errors.Is(err, application.ErrInvalidRefreshToken) {
		t.Fatalf("old sessions must be revoked, got %v", err)
	}

	// El token es de un solo uso.
	err = env.service.ResetPassword(ctx, token, "OtraPassword789!")
	if !errors.Is(err, application.ErrInvalidPasswordResetToken) {
		t.Fatalf("expected ErrInvalidPasswordResetToken, got %v", err)
	}
}

func TestResetPasswordWeakPasswordKeepsTokenValid(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	_, email := env.signUpTestUser(t, "resetweak")

	if err := env.service.ForgotPassword(ctx, email); err != nil {
		t.Fatal(err)
	}

	token := tokenFromLink(t, env.mailer.nextReset(t).Link)

	err := env.service.ResetPassword(ctx, token, "corta")
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}

	if err := env.service.ResetPassword(ctx, token, newPassword); err != nil {
		t.Fatalf("token must still be valid after a weak password: %v", err)
	}
}

func TestResetPasswordRejectsUnknownAndEmptyToken(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	err := env.service.ResetPassword(ctx, "no-existe", newPassword)
	if !errors.Is(err, application.ErrInvalidPasswordResetToken) {
		t.Fatalf("expected ErrInvalidPasswordResetToken, got %v", err)
	}

	err = env.service.ResetPassword(ctx, "  ", newPassword)
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
}

// Un token de verificacion de correo no sirve para restablecer contrasenas.
func TestVerificationTokenCannotResetPassword(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	env.signUpTestUser(t, "crosstoken")

	verifyToken := tokenFromLink(t, env.mailer.next(t).Link)

	err := env.service.ResetPassword(ctx, verifyToken, newPassword)
	if !errors.Is(err, application.ErrInvalidPasswordResetToken) {
		t.Fatalf("expected ErrInvalidPasswordResetToken, got %v", err)
	}
}

func TestChangePasswordFlow(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	result, email := env.signUpTestUser(t, "change")
	id, _ := uuid.Parse(result.ID)

	before, err := loginAs(t, env, email, "Password123!")
	if err != nil {
		t.Fatal(err)
	}

	tokens, err := env.service.ChangePassword(
		ctx,
		id,
		"Password123!",
		newPassword,
		"go-test",
	)
	if err != nil {
		t.Fatalf("change password failed: %v", err)
	}

	if tokens.AccessToken == "" || tokens.RefreshToken == "" {
		t.Fatal("change password must return a new token pair")
	}

	env.mailer.nextChanged(t)

	if _, err := loginAs(t, env, email, newPassword); err != nil {
		t.Fatalf("new password must work: %v", err)
	}

	if _, err := loginAs(t, env, email, "Password123!"); !errors.Is(
		err,
		application.ErrInvalidCredentials,
	) {
		t.Fatalf("old password must stop working, got %v", err)
	}

	// Las demas sesiones se cierran...
	_, err = env.service.Refresh(ctx, application.RefreshInput{
		RefreshToken: before.RefreshToken,
	})
	if !errors.Is(err, application.ErrInvalidRefreshToken) {
		t.Fatalf("old sessions must be revoked, got %v", err)
	}
}

func TestChangePasswordKeepsCurrentDeviceLoggedIn(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	result, _ := env.signUpTestUser(t, "changekeep")
	id, _ := uuid.Parse(result.ID)

	tokens, err := env.service.ChangePassword(
		ctx,
		id,
		"Password123!",
		newPassword,
		"go-test",
	)
	if err != nil {
		t.Fatal(err)
	}

	// ...pero el par nuevo devuelto si funciona.
	if _, err := env.service.Refresh(ctx, application.RefreshInput{
		RefreshToken: tokens.RefreshToken,
	}); err != nil {
		t.Fatalf("returned refresh token must work: %v", err)
	}
}

func TestChangePasswordErrors(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	result, _ := env.signUpTestUser(t, "changeerr")
	id, _ := uuid.Parse(result.ID)

	_, err := env.service.ChangePassword(ctx, id, "incorrecta", newPassword, "")
	if !errors.Is(err, application.ErrInvalidCurrentPassword) {
		t.Fatalf("expected ErrInvalidCurrentPassword, got %v", err)
	}

	_, err = env.service.ChangePassword(ctx, id, "Password123!", "corta", "")
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for weak password, got %v", err)
	}

	_, err = env.service.ChangePassword(
		ctx,
		id,
		"Password123!",
		"Password123!",
		"",
	)
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for same password, got %v", err)
	}

	_, err = env.service.ChangePassword(
		ctx,
		uuid.New(),
		"Password123!",
		newPassword,
		"",
	)
	if !errors.Is(err, application.ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound, got %v", err)
	}
}
