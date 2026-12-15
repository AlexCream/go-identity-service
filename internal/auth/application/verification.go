package application

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/AlexCream/go-identity-service/internal/user"
	"github.com/google/uuid"
)

// sendVerificationEmail genera un token de un solo uso, guarda su hash con
// expiracion y envia al usuario el enlace hacia el frontend.
func (s *Service) sendVerificationEmail(
	ctx context.Context,
	u *user.User,
) error {

	token, tokenHash, err := generateOpaqueToken()
	if err != nil {
		return err
	}

	if err := s.verifications.Save(
		ctx,
		u.ID,
		tokenHash,
		s.config.EmailVerificationTTL,
	); err != nil {
		return fmt.Errorf("save verification token: %w", err)
	}

	err = s.mailer.SendVerificationEmail(ctx, VerificationEmail{
		To:        u.Email,
		Name:      u.Name,
		Link:      s.verificationLink(token),
		ExpiresIn: s.config.EmailVerificationTTL,
	})
	if err != nil {
		return fmt.Errorf("send verification email: %w", err)
	}

	return nil
}

func (s *Service) verificationLink(token string) string {
	separator := "?"

	if strings.Contains(s.config.EmailVerificationURL, "?") {
		separator = "&"
	}

	return s.config.EmailVerificationURL +
		separator +
		"token=" +
		url.QueryEscape(token)
}

// sendVerificationEmailAsync no bloquea el signup: si el correo falla, el
// usuario puede pedir un reenvio.
func (s *Service) sendVerificationEmailAsync(u *user.User) {
	go func() {
		ctx, cancel := context.WithTimeout(
			context.Background(),
			30*time.Second,
		)
		defer cancel()

		if err := s.sendVerificationEmail(ctx, u); err != nil {
			slog.Error(
				"verification email failed",
				"user_id", u.ID,
				"error", err,
			)
		}
	}()
}

// VerifyEmail confirma el correo con el token recibido por enlace.
func (s *Service) VerifyEmail(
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

	userID, err := s.verifications.Consume(
		ctx,
		hashOpaqueToken(token),
	)
	if err != nil {
		if errors.Is(err, ErrTokenNotFound) {
			return ErrInvalidVerificationToken
		}

		return fmt.Errorf("consume verification token: %w", err)
	}

	if err := s.users.MarkEmailVerified(ctx, userID); err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return ErrInvalidVerificationToken
		}

		return fmt.Errorf("mark email verified: %w", err)
	}

	return nil
}

// ResendVerificationEmail reenvia el enlace al usuario autenticado.
func (s *Service) ResendVerificationEmail(
	ctx context.Context,
	userID uuid.UUID,
) error {

	u, err := s.users.FindByID(ctx, userID)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return ErrUserNotFound
		}

		return fmt.Errorf("find user: %w", err)
	}

	if u.EmailVerifiedAt != nil {
		return ErrEmailAlreadyVerified
	}

	allowed, err := s.verifications.AllowSend(
		ctx,
		u.ID,
		s.config.EmailVerificationCooldown,
	)
	if err != nil {
		return fmt.Errorf("check resend cooldown: %w", err)
	}

	if !allowed {
		remaining, err := s.verifications.CooldownRemaining(ctx, u.ID)
		if err != nil {
			return fmt.Errorf("read resend cooldown: %w", err)
		}

		return &CooldownError{Err: ErrVerificationCooldown, RetryAfter: remaining}
	}

	return s.sendVerificationEmail(ctx, u)
}
