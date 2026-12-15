package application

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/AlexCream/go-identity-service/internal/user"
	"github.com/google/uuid"
)

// maskEmail oculta la parte local de un correo: "ana@example.com" -> "a***@example.com".
func maskEmail(email string) string {
	local, domain, found := strings.Cut(email, "@")
	if !found || local == "" {
		return "***"
	}

	return local[:1] + "***@" + domain
}

func normalizeNewEmail(email string) (string, error) {
	email = strings.ToLower(strings.TrimSpace(email))

	if len(email) > 254 {
		return "", fmt.Errorf("%w: email too long", ErrInvalidInput)
	}

	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email {
		return "", fmt.Errorf("%w: invalid email", ErrInvalidInput)
	}

	return email, nil
}

func (s *Service) emailChangeLink(token string) string {
	separator := "?"

	if strings.Contains(s.config.EmailChangeURL, "?") {
		separator = "&"
	}

	return s.config.EmailChangeURL +
		separator +
		"token=" +
		url.QueryEscape(token)
}

// RequestEmailChange inicia el cambio de correo del usuario autenticado.
//
// users.email NO cambia hasta que se confirme el correo nuevo. Se exige la
// contrasena actual, se envia el enlace al correo nuevo y se avisa al actual.
func (s *Service) RequestEmailChange(
	ctx context.Context,
	userID uuid.UUID,
	newEmail string,
	currentPassword string,
) error {

	u, err := s.users.FindByID(ctx, userID)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return ErrUserNotFound
		}

		return fmt.Errorf("find user: %w", err)
	}

	if u.Status != "ACTIVE" {
		return ErrUserDisabled
	}

	if err := s.passwordHasher.Compare(
		u.PasswordHash,
		currentPassword,
	); err != nil {
		return ErrInvalidCurrentPassword
	}

	newEmail, err = normalizeNewEmail(newEmail)
	if err != nil {
		return err
	}

	if newEmail == strings.ToLower(u.Email) {
		return fmt.Errorf(
			"%w: new email must be different",
			ErrInvalidInput,
		)
	}

	_, err = s.users.FindByEmail(ctx, newEmail)

	switch {
	case err == nil:
		return ErrEmailAlreadyExists

	case !errors.Is(err, user.ErrNotFound):
		return fmt.Errorf("check existing email: %w", err)
	}

	now := time.Now()

	pending, err := s.emailChanges.FindPendingByUser(ctx, u.ID, now)

	switch {
	case err == nil:
		if now.Sub(pending.CreatedAt) < s.config.EmailChangeCooldown {
			return &CooldownError{
				Err:        ErrEmailChangeCooldown,
				RetryAfter: s.config.EmailChangeCooldown - now.Sub(pending.CreatedAt),
			}
		}

	case !errors.Is(err, ErrEmailChangeNotFound):
		return fmt.Errorf("find pending email change: %w", err)
	}

	token, tokenHash, err := generateOpaqueToken()
	if err != nil {
		return err
	}

	if err := s.emailChanges.Create(ctx, &EmailChangeRequest{
		ID:        uuid.New(),
		UserID:    u.ID,
		NewEmail:  newEmail,
		TokenHash: tokenHash,
		ExpiresAt: now.Add(s.config.EmailChangeTTL),
	}); err != nil {
		return fmt.Errorf("create email change request: %w", err)
	}

	link := s.emailChangeLink(token)

	runAsync("email change confirmation", u.ID, func(ctx context.Context) error {
		return s.mailer.SendEmailChangeConfirmation(
			ctx,
			EmailChangeConfirmationEmail{
				To:        newEmail,
				Name:      u.Name,
				Link:      link,
				ExpiresIn: s.config.EmailChangeTTL,
			},
		)
	})

	runAsync("email change notice", u.ID, func(ctx context.Context) error {
		return s.mailer.SendEmailChangeRequestedNotice(
			ctx,
			EmailChangeRequestedNotice{
				To:       u.Email,
				Name:     u.Name,
				NewEmail: maskEmail(newEmail),
			},
		)
	})

	return nil
}

// ConfirmEmailChange completa el cambio con el token enviado al correo nuevo.
func (s *Service) ConfirmEmailChange(
	ctx context.Context,
	token string,
) error {

	token = strings.TrimSpace(token)
	if token == "" {
		return fmt.Errorf(
			"%w: token is required",
			ErrInvalidInput,
		)
	}

	result, err := s.emailChanges.Complete(
		ctx,
		hashOpaqueToken(token),
		time.Now(),
	)
	if err != nil {
		if errors.Is(err, ErrInvalidEmailChangeToken) ||
			errors.Is(err, ErrEmailAlreadyExists) {
			return err
		}

		return fmt.Errorf("complete email change: %w", err)
	}

	runAsync("email changed notice", result.UserID, func(ctx context.Context) error {
		return s.mailer.SendEmailChangedNotice(ctx, EmailChangedNotice{
			To:       result.OldEmail,
			Name:     result.Name,
			NewEmail: maskEmail(result.NewEmail),
		})
	})

	return nil
}

// CancelEmailChange cancela la solicitud pendiente. Es idempotente.
func (s *Service) CancelEmailChange(
	ctx context.Context,
	userID uuid.UUID,
) error {

	if err := s.emailChanges.CancelPending(ctx, userID); err != nil {
		return fmt.Errorf("cancel email change: %w", err)
	}

	return nil
}

// GetPendingEmailChange devuelve la solicitud vigente del usuario.
func (s *Service) GetPendingEmailChange(
	ctx context.Context,
	userID uuid.UUID,
) (*PendingEmailChange, error) {

	request, err := s.emailChanges.FindPendingByUser(
		ctx,
		userID,
		time.Now(),
	)
	if err != nil {
		if errors.Is(err, ErrEmailChangeNotFound) {
			return nil, ErrNoPendingEmailChange
		}

		return nil, fmt.Errorf("find pending email change: %w", err)
	}

	return &PendingEmailChange{
		NewEmail:  request.NewEmail,
		CreatedAt: request.CreatedAt,
		ExpiresAt: request.ExpiresAt,
	}, nil
}
