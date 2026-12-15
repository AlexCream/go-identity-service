package email

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
)

type SMTPConfig struct {
	Host     string
	Port     int
	Username string
	Password string

	// From es la direccion remitente, p. ej. "TurismoApp <no-reply@dominio.mx>".
	From string
}

// SMTPSender envia correos por SMTP. net/smtp usa STARTTLS automaticamente
// cuando el servidor lo anuncia (puerto 587). No soporta TLS implicito (465).
type SMTPSender struct {
	config SMTPConfig
	from   string
}

var _ application.EmailSender = (*SMTPSender)(nil)

func NewSMTPSender(config SMTPConfig) (*SMTPSender, error) {
	if config.Host == "" {
		return nil, fmt.Errorf("SMTP host is required")
	}

	if config.Port == 0 {
		config.Port = 587
	}

	address, err := mail.ParseAddress(config.From)
	if err != nil {
		return nil, fmt.Errorf("invalid SMTP from address: %w", err)
	}

	return &SMTPSender{
		config: config,
		from:   address.Address,
	}, nil
}

func (s *SMTPSender) SendVerificationEmail(
	ctx context.Context,
	email application.VerificationEmail,
) error {
	message, err := buildVerificationMessage(s.config.From, email)
	if err != nil {
		return err
	}

	return s.send(ctx, email.To, message)
}

func (s *SMTPSender) SendPasswordResetEmail(
	ctx context.Context,
	email application.PasswordResetEmail,
) error {
	message, err := buildPasswordResetMessage(s.config.From, email)
	if err != nil {
		return err
	}

	return s.send(ctx, email.To, message)
}

func (s *SMTPSender) SendPasswordChangedEmail(
	ctx context.Context,
	email application.PasswordChangedEmail,
) error {
	message, err := buildPasswordChangedMessage(s.config.From, email)
	if err != nil {
		return err
	}

	return s.send(ctx, email.To, message)
}

func (s *SMTPSender) SendEmailChangeConfirmation(
	ctx context.Context,
	email application.EmailChangeConfirmationEmail,
) error {
	message, err := buildEmailChangeConfirmationMessage(s.config.From, email)
	if err != nil {
		return err
	}

	return s.send(ctx, email.To, message)
}

func (s *SMTPSender) SendEmailChangeRequestedNotice(
	ctx context.Context,
	email application.EmailChangeRequestedNotice,
) error {
	message, err := buildEmailChangeRequestedMessage(s.config.From, email)
	if err != nil {
		return err
	}

	return s.send(ctx, email.To, message)
}

func (s *SMTPSender) SendEmailChangedNotice(
	ctx context.Context,
	email application.EmailChangedNotice,
) error {
	message, err := buildEmailChangedMessage(s.config.From, email)
	if err != nil {
		return err
	}

	return s.send(ctx, email.To, message)
}

func (s *SMTPSender) SendAccountInvitation(
	ctx context.Context,
	email application.AccountInvitationEmail,
) error {
	message, err := buildAccountInvitationMessage(s.config.From, email)
	if err != nil {
		return err
	}

	return s.send(ctx, email.To, message)
}

func (s *SMTPSender) SendRoleRequestResult(
	ctx context.Context,
	email application.RoleRequestResultEmail,
) error {
	message, err := buildRoleRequestResultMessage(s.config.From, email)
	if err != nil {
		return err
	}

	return s.send(ctx, email.To, message)
}

func (s *SMTPSender) send(
	ctx context.Context,
	to string,
	message []byte,
) error {
	if err := validateAddress(to); err != nil {
		return err
	}

	var auth smtp.Auth

	if s.config.Username != "" {
		auth = smtp.PlainAuth(
			"",
			s.config.Username,
			s.config.Password,
			s.config.Host,
		)
	}

	address := net.JoinHostPort(
		s.config.Host,
		strconv.Itoa(s.config.Port),
	)

	// net/smtp no recibe context: se ejecuta en una goroutine para poder
	// respetar la cancelacion de la peticion.
	done := make(chan error, 1)

	go func() {
		done <- smtp.SendMail(
			address,
			auth,
			s.from,
			[]string{to},
			message,
		)
	}()

	select {
	case err := <-done:
		return err

	case <-ctx.Done():
		return ctx.Err()
	}
}

// LogSender no envia nada: escribe el enlace en el log. Solo para desarrollo
// cuando no hay SMTP configurado.
type LogSender struct{}

var _ application.EmailSender = LogSender{}

func (LogSender) SendVerificationEmail(
	_ context.Context,
	email application.VerificationEmail,
) error {

	slog.Warn(
		"SMTP not configured: verification email not sent",
		"to", email.To,
		"link", email.Link,
	)

	return nil
}

func (LogSender) SendPasswordResetEmail(
	_ context.Context,
	email application.PasswordResetEmail,
) error {

	slog.Warn(
		"SMTP not configured: password reset email not sent",
		"to", email.To,
		"link", email.Link,
	)

	return nil
}

func (LogSender) SendPasswordChangedEmail(
	_ context.Context,
	email application.PasswordChangedEmail,
) error {

	slog.Warn(
		"SMTP not configured: password changed notice not sent",
		"to", email.To,
	)

	return nil
}

func (LogSender) SendEmailChangeConfirmation(
	_ context.Context,
	email application.EmailChangeConfirmationEmail,
) error {

	slog.Warn(
		"SMTP not configured: email change confirmation not sent",
		"to", email.To,
		"link", email.Link,
	)

	return nil
}

func (LogSender) SendEmailChangeRequestedNotice(
	_ context.Context,
	email application.EmailChangeRequestedNotice,
) error {

	slog.Warn(
		"SMTP not configured: email change notice not sent",
		"to", email.To,
	)

	return nil
}

func (LogSender) SendEmailChangedNotice(
	_ context.Context,
	email application.EmailChangedNotice,
) error {

	slog.Warn(
		"SMTP not configured: email changed notice not sent",
		"to", email.To,
	)

	return nil
}

func (LogSender) SendAccountInvitation(
	_ context.Context,
	email application.AccountInvitationEmail,
) error {

	slog.Warn(
		"SMTP not configured: account invitation not sent",
		"to", email.To,
		"link", email.Link,
	)

	return nil
}

func (LogSender) SendRoleRequestResult(
	_ context.Context,
	email application.RoleRequestResultEmail,
) error {

	slog.Warn(
		"SMTP not configured: role request result not sent",
		"to", email.To,
		"approved", email.Approved,
	)

	return nil
}
