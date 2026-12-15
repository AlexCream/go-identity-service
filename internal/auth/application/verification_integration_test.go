package application_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
)

func tokenFromLink(t *testing.T, link string) string {
	t.Helper()

	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatalf("invalid link %q: %v", link, err)
	}

	token := parsed.Query().Get("token")
	if token == "" {
		t.Fatalf("link without token: %s", link)
	}

	return token
}

func TestSignUpSendsVerificationEmail(t *testing.T) {
	env := newTestEnv(t)

	result, email := env.signUpTestUser(t, "verify")

	if result.EmailVerified {
		t.Fatal("new user must not be verified")
	}

	sent := env.mailer.next(t)

	if sent.To != email {
		t.Fatalf("expected email to %s, got %s", email, sent.To)
	}

	if !strings.HasPrefix(
		sent.Link,
		"http://localhost:5173/verify-email?token=",
	) {
		t.Fatalf("unexpected link: %s", sent.Link)
	}
}

func TestVerifyEmailFlow(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	result, email := env.signUpTestUser(t, "verifyflow")
	token := tokenFromLink(t, env.mailer.next(t).Link)

	if err := env.service.VerifyEmail(ctx, token); err != nil {
		t.Fatalf("verify email failed: %v", err)
	}

	stored, err := env.users.FindByEmail(ctx, email)
	if err != nil {
		t.Fatal(err)
	}

	if stored.EmailVerifiedAt == nil {
		t.Fatal("email_verified_at was not set")
	}

	id, _ := uuid.Parse(result.ID)

	me, err := env.service.GetCurrentUser(ctx, id)
	if err != nil {
		t.Fatal(err)
	}

	if !me.EmailVerified {
		t.Fatal("GetCurrentUser must report email_verified")
	}

	// El token es de un solo uso.
	err = env.service.VerifyEmail(ctx, token)
	if !errors.Is(err, application.ErrInvalidVerificationToken) {
		t.Fatalf("expected ErrInvalidVerificationToken, got %v", err)
	}
}

func TestVerifyEmailRejectsUnknownAndEmptyToken(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	err := env.service.VerifyEmail(ctx, "no-existe")
	if !errors.Is(err, application.ErrInvalidVerificationToken) {
		t.Fatalf("expected ErrInvalidVerificationToken, got %v", err)
	}

	err = env.service.VerifyEmail(ctx, "   ")
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
}

func TestResendVerificationInvalidatesPreviousToken(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	result, _ := env.signUpTestUser(t, "resend")
	id, _ := uuid.Parse(result.ID)

	firstToken := tokenFromLink(t, env.mailer.next(t).Link)

	if err := env.service.ResendVerificationEmail(ctx, id); err != nil {
		t.Fatalf("resend failed: %v", err)
	}

	secondToken := tokenFromLink(t, env.mailer.next(t).Link)

	if firstToken == secondToken {
		t.Fatal("resend must generate a new token")
	}

	err := env.service.VerifyEmail(ctx, firstToken)
	if !errors.Is(err, application.ErrInvalidVerificationToken) {
		t.Fatalf("old token must be invalid, got %v", err)
	}

	if err := env.service.VerifyEmail(ctx, secondToken); err != nil {
		t.Fatalf("new token must work: %v", err)
	}
}

func TestResendVerificationCooldownAndAlreadyVerified(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	result, _ := env.signUpTestUser(t, "cooldown")
	id, _ := uuid.Parse(result.ID)

	env.mailer.next(t)

	if err := env.service.ResendVerificationEmail(ctx, id); err != nil {
		t.Fatalf("first resend failed: %v", err)
	}

	err := env.service.ResendVerificationEmail(ctx, id)
	if !errors.Is(err, application.ErrVerificationCooldown) {
		t.Fatalf("expected ErrVerificationCooldown, got %v", err)
	}

	var cooldown *application.CooldownError
	if !errors.As(err, &cooldown) || cooldown.RetryAfter <= 0 {
		t.Fatalf("expected a positive RetryAfter, got %v", err)
	}

	token := tokenFromLink(t, env.mailer.next(t).Link)

	if err := env.service.VerifyEmail(ctx, token); err != nil {
		t.Fatal(err)
	}

	env.store.clearCooldown(id)

	err = env.service.ResendVerificationEmail(ctx, id)
	if !errors.Is(err, application.ErrEmailAlreadyVerified) {
		t.Fatalf("expected ErrEmailAlreadyVerified, got %v", err)
	}
}
