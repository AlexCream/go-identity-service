package application

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/AlexCream/go-identity-service/internal/user"
	"github.com/google/uuid"
)

func (s *Service) passwordResetLink(token string) string {
	separator := "?"

	if strings.Contains(s.config.PasswordResetURL, "?") {
		separator = "&"
	}

	return s.config.PasswordResetURL +
		separator +
		"token=" +
		url.QueryEscape(token)
}

func (s *Service) sendPasswordResetEmail(
	ctx context.Context,
	u *user.User,
) error {

	token, tokenHash, err := generateOpaqueToken()
	if err != nil {
		return err
	}

	if err := s.passwordResets.Save(
		ctx,
		u.ID,
		tokenHash,
		s.config.PasswordResetTTL,
	); err != nil {
		return fmt.Errorf("save password reset token: %w", err)
	}

	err = s.mailer.SendPasswordResetEmail(ctx, PasswordResetEmail{
		To:        u.Email,
		Name:      u.Name,
		Link:      s.passwordResetLink(token),
		ExpiresIn: s.config.PasswordResetTTL,
	})
	if err != nil {
		return fmt.Errorf("send password reset email: %w", err)
	}

	return nil
}

// runAsync ejecuta tareas de correo sin bloquear la respuesta HTTP.
func runAsync(description string, userID uuid.UUID, task func(context.Context) error) {
	go func() {
		ctx, cancel := context.WithTimeout(
			context.Background(),
			30*time.Second,
		)
		defer cancel()

		if err := task(ctx); err != nil {
			slog.Error(
				description+" failed",
				"user_id", userID,
				"error", err,
			)
		}
	}()
}

// ForgotPassword inicia la recuperacion. Responde igual exista o no la cuenta
// para no revelar que correos estan registrados, y el envio es asincrono para
// que el tiempo de respuesta tampoco lo revele.
func (s *Service) ForgotPassword(
	ctx context.Context,
	email string,
) error {

	email = strings.ToLower(strings.TrimSpace(email))

	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email {
		return fmt.Errorf(
			"%w: invalid email",
			ErrInvalidInput,
		)
	}

	u, err := s.users.FindByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return nil
		}

		return fmt.Errorf("find user by email: %w", err)
	}

	if u.Status != "ACTIVE" {
		return nil
	}

	allowed, err := s.passwordResets.AllowSend(
		ctx,
		u.ID,
		s.config.PasswordResetCooldown,
	)
	if err != nil {
		return fmt.Errorf("check password reset cooldown: %w", err)
	}

	// Dentro del cooldown se ignora en silencio (misma respuesta).
	if !allowed {
		return nil
	}

	runAsync("password reset email", u.ID, func(ctx context.Context) error {
		return s.sendPasswordResetEmail(ctx, u)
	})

	return nil
}

// ResetPassword fija una contrasena nueva con el token recibido por correo y
// cierra todas las sesiones del usuario.
func (s *Service) ResetPassword(
	ctx context.Context,
	token string,
	newPassword string,
) error {

	token = strings.TrimSpace(token)
	if token == "" {
		return fmt.Errorf(
			"%w: token is required",
			ErrInvalidInput,
		)
	}

	// Se valida antes de consumir el token para que una contrasena debil no
	// obligue al usuario a pedir otro enlace.
	if err := validatePassword(newPassword); err != nil {
		return err
	}

	userID, err := s.passwordResets.Consume(
		ctx,
		hashOpaqueToken(token),
	)
	if err != nil {
		if errors.Is(err, ErrTokenNotFound) {
			return ErrInvalidPasswordResetToken
		}

		return fmt.Errorf("consume password reset token: %w", err)
	}

	u, err := s.users.FindByID(ctx, userID)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return ErrInvalidPasswordResetToken
		}

		return fmt.Errorf("find user: %w", err)
	}

	if err := s.setPassword(ctx, u, newPassword); err != nil {
		return err
	}

	// Haber recibido el enlace en el correo demuestra que el correo es del usuario
	// (tambien al activar una cuenta interna invitada).
	if err := s.users.MarkEmailVerified(ctx, u.ID); err != nil {
		return fmt.Errorf("mark email verified: %w", err)
	}

	s.notifyPasswordChanged(u)

	return nil
}

// ChangePassword cambia la contrasena del usuario autenticado. Cierra todas
// las sesiones y devuelve un par de tokens nuevo para el dispositivo actual.
func (s *Service) ChangePassword(
	ctx context.Context,
	userID uuid.UUID,
	currentPassword string,
	newPassword string,
	userAgent string,
) (*TokenResult, error) {

	u, err := s.users.FindByID(ctx, userID)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return nil, ErrUserNotFound
		}

		return nil, fmt.Errorf("find user: %w", err)
	}

	if u.Status != "ACTIVE" {
		return nil, ErrUserDisabled
	}

	if err := s.passwordHasher.Compare(
		u.PasswordHash,
		currentPassword,
	); err != nil {
		return nil, ErrInvalidCurrentPassword
	}

	if err := validatePassword(newPassword); err != nil {
		return nil, err
	}

	if newPassword == currentPassword {
		return nil, fmt.Errorf(
			"%w: new password must be different",
			ErrInvalidInput,
		)
	}

	if err := s.setPassword(ctx, u, newPassword); err != nil {
		return nil, err
	}

	roles, err := s.roles.GetUserRoles(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("get user roles: %w", err)
	}

	tokens, err := s.issueTokens(ctx, u.ID, roles, u.EmailVerifiedAt != nil, userAgent)
	if err != nil {
		return nil, err
	}

	s.notifyPasswordChanged(u)

	return tokens, nil
}

// setPassword guarda el hash nuevo y revoca todos los refresh tokens.
func (s *Service) setPassword(
	ctx context.Context,
	u *user.User,
	newPassword string,
) error {

	hash, err := s.passwordHasher.Hash(newPassword)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}

	if err := s.users.UpdatePassword(ctx, u.ID, hash); err != nil {
		return fmt.Errorf("update password: %w", err)
	}

	if err := s.sessions.RevokeAllForUser(ctx, u.ID); err != nil {
		return fmt.Errorf("revoke user sessions: %w", err)
	}

	return nil
}

func (s *Service) notifyPasswordChanged(u *user.User) {
	runAsync("password changed email", u.ID, func(ctx context.Context) error {
		return s.mailer.SendPasswordChangedEmail(ctx, PasswordChangedEmail{
			To:   u.Email,
			Name: u.Name,
		})
	})
}
