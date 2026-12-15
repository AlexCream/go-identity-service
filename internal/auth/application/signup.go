package application

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/AlexCream/go-identity-service/internal/user"
	"github.com/google/uuid"
)

func normalizeSignUpInput(
	req SignUpInput,
) SignUpInput {

	req.Name = strings.TrimSpace(req.Name)

	req.Username = strings.TrimSpace(
		req.Username,
	)

	req.Email = strings.ToLower(
		strings.TrimSpace(req.Email),
	)

	req.CountryCode = strings.ToUpper(
		strings.TrimSpace(req.CountryCode),
	)

	if req.ResidenceStateCode != nil {
		value := strings.ToUpper(
			strings.TrimSpace(
				*req.ResidenceStateCode,
			),
		)

		req.ResidenceStateCode = &value
	}

	if req.PreferredLanguage != nil {
		value := strings.TrimSpace(
			*req.PreferredLanguage,
		)

		req.PreferredLanguage = &value
	}

	req.AgeDeclaration = strings.ToUpper(
		strings.TrimSpace(req.AgeDeclaration),
	)

	return req
}

func validateSignUpInput(
	req SignUpInput,
) error {

	if err := validateAccountFields(req); err != nil {
		return err
	}

	if err := validateResidence(req.CountryCode, req.ResidenceStateCode); err != nil {
		return err
	}

	if _, err := normalizeAgeDeclaration(req.AgeDeclaration, req.GuardianConsent); err != nil {
		return err
	}

	if !req.AcceptLegal {
		return fmt.Errorf(
			"%w: accept_legal must be true (Terms and Privacy Notice)",
			ErrInvalidInput,
		)
	}

	return nil
}

// validateAccountFields valida los datos de la cuenta sin el pais ni el estado, que
// las cuentas internas pueden dejar vacios.
func validateAccountFields(
	req SignUpInput,
) error {

	if req.Name == "" {
		return fmt.Errorf(
			"%w: name is required",
			ErrInvalidInput,
		)
	}

	if len(req.Username) < 3 ||
		len(req.Username) > 100 {

		return fmt.Errorf(
			"%w: invalid username length",
			ErrInvalidInput,
		)
	}

	if len(req.Email) > 254 {
		return fmt.Errorf(
			"%w: email too long",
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

	return validatePassword(req.Password)
}

// validateResidence comprueba el pais y el estado de residencia: el pais son 2 letras y
// el estado es obligatorio solo para Mexico.
func validateResidence(country string, state *string) error {
	if len(country) != 2 {
		return fmt.Errorf(
			"%w: invalid country code",
			ErrInvalidInput,
		)
	}

	if country == "MX" {

		if state == nil || *state == "" {

			return fmt.Errorf(
				"%w: residence state is required for Mexico",
				ErrInvalidInput,
			)
		}

	} else if state != nil {

		return fmt.Errorf(
			"%w: residence state is only allowed for Mexico",
			ErrInvalidInput,
		)
	}

	return nil
}

func (s *Service) SignUp(
	ctx context.Context,
	req SignUpInput,
) (*UserResult, error) {

	req = normalizeSignUpInput(req)

	if err := validateSignUpInput(req); err != nil {
		return nil, err
	}

	if err := s.ensureAvailable(ctx, req.Email, req.Username); err != nil {
		return nil, err
	}

	passwordHash, err := s.passwordHasher.Hash(
		req.Password,
	)

	if err != nil {
		return nil, fmt.Errorf(
			"hash password: %w",
			err,
		)
	}

	declaredAt := time.Now().UTC()

	newUser := &user.User{
		ID: uuid.New(),

		Name:     req.Name,
		Username: req.Username,

		CountryCode: req.CountryCode,

		ResidenceStateCode: req.ResidenceStateCode,

		PreferredLanguage: req.PreferredLanguage,

		Email: req.Email,

		PasswordHash: passwordHash,

		Status: "ACTIVE",

		AgeDeclaration: &req.AgeDeclaration,
		AgeDeclaredAt:  &declaredAt,
	}

	// Aceptar los Terminos y el aviso de privacidad es condicion del registro; queda la
	// constancia de la version vigente (COM-RN-59).
	err = s.registration.CreateUserWithRole(
		ctx,
		newUser,
		DefaultUserRole,
		s.requiredConsents(),
	)

	if err != nil {
		return nil, err
	}

	s.sendVerificationEmailAsync(newUser)

	result := newUserResult(newUser, []string{DefaultUserRole})

	return &result, nil
}

// validatePassword aplica la politica de contrasenas (registro, reset y cambio).
func validatePassword(password string) error {
	length := len([]byte(password))

	if length < 8 {
		return fmt.Errorf(
			"%w: password too short",
			ErrInvalidInput,
		)
	}

	// bcrypt tiene límite de 72 bytes.
	if length > 72 {
		return fmt.Errorf(
			"%w: password too long",
			ErrInvalidInput,
		)
	}

	// Contrasenas comunes, de un solo caracter repetido o secuencias (COM-RNF-SEG-05).
	if isWeakPassword(password) {
		return fmt.Errorf(
			"%w: password is too common",
			ErrInvalidInput,
		)
	}

	return nil
}

// ensureAvailable comprueba que el correo y el nombre de usuario no esten en uso.
func (s *Service) ensureAvailable(
	ctx context.Context,
	email string,
	username string,
) error {

	_, err := s.users.FindByEmail(ctx, email)

	switch {
	case err == nil:
		return ErrEmailAlreadyExists

	case !errors.Is(err, user.ErrNotFound):
		return fmt.Errorf("check existing email: %w", err)
	}

	_, err = s.users.FindByUsername(ctx, username)

	switch {
	case err == nil:
		return ErrUsernameAlreadyExists

	case !errors.Is(err, user.ErrNotFound):
		return fmt.Errorf("check existing username: %w", err)
	}

	return nil
}
