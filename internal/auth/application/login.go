package application

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"strings"

	"github.com/AlexCream/go-identity-service/internal/user"
)

func normalizeLoginInput(
	req LoginInput,
) LoginInput {

	req.Email = strings.ToLower(
		strings.TrimSpace(req.Email),
	)

	return req
}

func validateLoginInput(
	req LoginInput,
) error {

	if req.Email == "" {
		return fmt.Errorf(
			"%w: email is required",
			ErrInvalidInput,
		)
	}

	address, err := mail.ParseAddress(req.Email)

	if err != nil ||
		address.Address != req.Email {

		return fmt.Errorf(
			"%w: invalid email",
			ErrInvalidInput,
		)
	}

	if req.Password == "" {
		return fmt.Errorf(
			"%w: password is required",
			ErrInvalidInput,
		)
	}

	return nil
}

func (s *Service) Login(
	ctx context.Context,
	req LoginInput,
) (*LoginResult, error) {

	req = normalizeLoginInput(req)

	if err := validateLoginInput(req); err != nil {
		return nil, err
	}

	u, err := s.users.FindByEmail(
		ctx,
		req.Email,
	)

	if err != nil {

		if errors.Is(err, user.ErrNotFound) {
			s.compareDummyPassword(req.Password)

			return nil, ErrInvalidCredentials
		}

		return nil, fmt.Errorf(
			"find user by email: %w",
			err,
		)
	}

	if err := s.passwordHasher.Compare(
		u.PasswordHash,
		req.Password,
	); err != nil {

		return nil, ErrInvalidCredentials
	}

	if u.Status != "ACTIVE" {
		return nil, ErrUserDisabled
	}

	if err := s.users.UpdateLastLogin(
		ctx,
		u.ID,
	); err != nil {

		return nil, fmt.Errorf(
			"update last login: %w",
			err,
		)
	}

	roles, err := s.roles.GetUserRoles(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("get user roles: %w", err)
	}

	tokens, err := s.issueTokens(
		ctx,
		u.ID,
		roles,
		u.EmailVerifiedAt != nil,
		req.UserAgent,
	)

	if err != nil {
		return nil, err
	}

	return &LoginResult{
		User: newUserResult(u, roles),

		TokenResult: *tokens,
	}, nil
}

// compareDummyPassword gasta el mismo tiempo que una comparacion real de bcrypt. Se usa
// cuando el correo no existe, para que el tiempo de respuesta no revele si hay cuenta.
func (s *Service) compareDummyPassword(password string) {
	s.dummyHashOnce.Do(func() {
		hash, err := s.passwordHasher.Hash("dummy-" + strings.Repeat("x", 24))
		if err == nil {
			s.dummyHash = hash
		}
	})

	if s.dummyHash != "" {
		_ = s.passwordHasher.Compare(s.dummyHash, password)
	}
}
