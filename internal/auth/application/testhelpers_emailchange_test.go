package application_test

import (
	"context"
	"testing"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
)

func (m *captureMailer) SendEmailChangeConfirmation(
	_ context.Context,
	email application.EmailChangeConfirmationEmail,
) error {
	m.emailConfirm <- email

	return nil
}

func (m *captureMailer) SendEmailChangeRequestedNotice(
	_ context.Context,
	email application.EmailChangeRequestedNotice,
) error {
	m.emailRequested <- email

	return nil
}

func (m *captureMailer) SendEmailChangedNotice(
	_ context.Context,
	email application.EmailChangedNotice,
) error {
	m.emailChanged <- email

	return nil
}

// waitFor espera un correo asincrono en el canal indicado.
func waitFor[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()

	select {
	case value := <-ch:
		return value

	case <-time.After(5 * time.Second):
		t.Fatalf("no %s email was sent", what)

		var zero T

		return zero
	}
}

func (m *captureMailer) SendAccountInvitation(
	_ context.Context,
	email application.AccountInvitationEmail,
) error {
	m.invitations <- email

	return nil
}
