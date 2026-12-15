package application_test

import (
	"context"
	"errors"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
)

const testPassword = "Password123!"

func newEmailFor(prefix string) string {
	return prefix + "_" + uuid.NewString()[:8] + "@example.com"
}

func TestEmailChangeFlow(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	result, oldEmail := env.signUpTestUser(t, "chg")
	id, _ := uuid.Parse(result.ID)
	newEmail := newEmailFor("nuevo")

	if err := env.service.RequestEmailChange(ctx, id, "  "+newEmail+"  ", testPassword); err != nil {
		t.Fatalf("request email change failed: %v", err)
	}

	confirm := waitFor(t, env.mailer.emailConfirm, "confirmation")

	if confirm.To != newEmail {
		t.Fatalf("confirmation must go to the NEW email, got %s", confirm.To)
	}

	notice := waitFor(t, env.mailer.emailRequested, "requested notice")

	if notice.To != oldEmail {
		t.Fatalf("notice must go to the CURRENT email, got %s", notice.To)
	}

	if notice.NewEmail != "n***@example.com" {
		t.Fatalf("new email must be masked, got %s", notice.NewEmail)
	}

	// users.email NO cambia hasta confirmar.
	stored, err := env.users.FindByID(ctx, id)
	if err != nil || stored.Email != oldEmail {
		t.Fatalf("email must not change before confirmation: %v %v", stored, err)
	}

	pending, err := env.service.GetPendingEmailChange(ctx, id)
	if err != nil || pending.NewEmail != newEmail {
		t.Fatalf("pending change = %v, %v", pending, err)
	}

	token := tokenFromLink(t, confirm.Link)

	if err := env.service.ConfirmEmailChange(ctx, token); err != nil {
		t.Fatalf("confirm failed: %v", err)
	}

	changed := waitFor(t, env.mailer.emailChanged, "changed notice")

	if changed.To != oldEmail {
		t.Fatalf("changed notice must go to the OLD email, got %s", changed.To)
	}

	stored, err = env.users.FindByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}

	if stored.Email != newEmail {
		t.Fatalf("expected email %s, got %s", newEmail, stored.Email)
	}

	if stored.EmailVerifiedAt == nil {
		t.Fatal("the new email must be marked as verified")
	}

	// Login con el correo nuevo funciona; con el viejo ya no.
	if _, err := loginAs(t, env, newEmail, testPassword); err != nil {
		t.Fatalf("login with new email failed: %v", err)
	}

	if _, err := loginAs(t, env, oldEmail, testPassword); !errors.Is(
		err,
		application.ErrInvalidCredentials,
	) {
		t.Fatalf("old email must stop working, got %v", err)
	}

	// Token de un solo uso y ya no hay solicitud pendiente.
	err = env.service.ConfirmEmailChange(ctx, token)
	if !errors.Is(err, application.ErrInvalidEmailChangeToken) {
		t.Fatalf("expected ErrInvalidEmailChangeToken, got %v", err)
	}

	_, err = env.service.GetPendingEmailChange(ctx, id)
	if !errors.Is(err, application.ErrNoPendingEmailChange) {
		t.Fatalf("expected ErrNoPendingEmailChange, got %v", err)
	}
}

func TestRequestEmailChangeErrors(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	result, email := env.signUpTestUser(t, "chgerr")
	_, otherEmail := env.signUpTestUser(t, "chgother")

	id, _ := uuid.Parse(result.ID)

	err := env.service.RequestEmailChange(ctx, id, newEmailFor("x"), "incorrecta")
	if !errors.Is(err, application.ErrInvalidCurrentPassword) {
		t.Fatalf("expected ErrInvalidCurrentPassword, got %v", err)
	}

	err = env.service.RequestEmailChange(ctx, id, "no-es-correo", testPassword)
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}

	err = env.service.RequestEmailChange(ctx, id, email, testPassword)
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("same email must be rejected, got %v", err)
	}

	err = env.service.RequestEmailChange(ctx, id, otherEmail, testPassword)
	if !errors.Is(err, application.ErrEmailAlreadyExists) {
		t.Fatalf("expected ErrEmailAlreadyExists, got %v", err)
	}

	err = env.service.RequestEmailChange(ctx, uuid.New(), newEmailFor("x"), testPassword)
	if !errors.Is(err, application.ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound, got %v", err)
	}
}

func TestEmailChangeCooldownAndReplacement(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	result, _ := env.signUpTestUser(t, "chgcd")
	id, _ := uuid.Parse(result.ID)

	if err := env.service.RequestEmailChange(ctx, id, newEmailFor("uno"), testPassword); err != nil {
		t.Fatal(err)
	}

	firstToken := tokenFromLink(
		t,
		waitFor(t, env.mailer.emailConfirm, "confirmation").Link,
	)

	err := env.service.RequestEmailChange(ctx, id, newEmailFor("dos"), testPassword)
	if !errors.Is(err, application.ErrEmailChangeCooldown) {
		t.Fatalf("expected ErrEmailChangeCooldown, got %v", err)
	}

	var cooldown *application.CooldownError
	if !errors.As(err, &cooldown) || cooldown.RetryAfter <= 0 {
		t.Fatalf("expected a positive RetryAfter, got %v", err)
	}

	// Cancelar permite pedir otra enseguida y deja inservible el enlace anterior.
	if err := env.service.CancelEmailChange(ctx, id); err != nil {
		t.Fatal(err)
	}

	err = env.service.ConfirmEmailChange(ctx, firstToken)
	if !errors.Is(err, application.ErrInvalidEmailChangeToken) {
		t.Fatalf("cancelled request must be invalid, got %v", err)
	}

	if err := env.service.RequestEmailChange(ctx, id, newEmailFor("dos"), testPassword); err != nil {
		t.Fatalf("new request after cancel failed: %v", err)
	}

	secondToken := tokenFromLink(
		t,
		waitFor(t, env.mailer.emailConfirm, "confirmation").Link,
	)

	if err := env.service.ConfirmEmailChange(ctx, secondToken); err != nil {
		t.Fatalf("confirm second request failed: %v", err)
	}

	// Cancelar sin solicitud pendiente no falla.
	if err := env.service.CancelEmailChange(ctx, id); err != nil {
		t.Fatalf("cancel must be idempotent: %v", err)
	}
}

func TestConfirmEmailChangeRejectsEmptyUnknownAndTaken(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	err := env.service.ConfirmEmailChange(ctx, "   ")
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}

	err = env.service.ConfirmEmailChange(ctx, "no-existe")
	if !errors.Is(err, application.ErrInvalidEmailChangeToken) {
		t.Fatalf("expected ErrInvalidEmailChangeToken, got %v", err)
	}

	// El correo nuevo lo toma otra cuenta antes de confirmar.
	result, _ := env.signUpTestUser(t, "chgtaken")
	id, _ := uuid.Parse(result.ID)
	target := newEmailFor("ocupado")

	if err := env.service.RequestEmailChange(ctx, id, target, testPassword); err != nil {
		t.Fatal(err)
	}

	token := tokenFromLink(
		t,
		waitFor(t, env.mailer.emailConfirm, "confirmation").Link,
	)

	state := "MX-BCS"

	_, err = env.service.SignUp(ctx, application.SignUpInput{
		Name:               "Ocupa",
		Username:           "ocupa_" + uuid.NewString()[:8],
		Email:              target,
		Password:           testPassword,
		AgeDeclaration:     application.AgeAdult,
		AcceptLegal:        true,
		CountryCode:        "MX",
		ResidenceStateCode: &state,
	})
	if err != nil {
		t.Fatal(err)
	}

	err = env.service.ConfirmEmailChange(ctx, token)
	if !errors.Is(err, application.ErrEmailAlreadyExists) {
		t.Fatalf("expected ErrEmailAlreadyExists, got %v", err)
	}
}
