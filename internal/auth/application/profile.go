package application

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/AlexCream/go-identity-service/internal/user"
	"github.com/google/uuid"
)

var languagePattern = regexp.MustCompile(`^[a-z]{2,3}(-[A-Za-z0-9]{2,8})?$`)

// UpdateProfile modifica los datos de perfil permitidos del usuario autenticado.
//
// El correo y la contrasena NO se cambian aqui: tienen sus propios flujos con
// confirmacion (cambio de correo y cambio de contrasena).
func (s *Service) UpdateProfile(
	ctx context.Context,
	userID uuid.UUID,
	in ProfileInput,
) (*UserResult, error) {

	if in.Name == nil && in.Username == nil && in.CountryCode == nil &&
		in.ResidenceStateCode == nil && in.PreferredLanguage == nil &&
		in.BirthYear == nil && in.AgeDeclaration == nil {
		return nil, fmt.Errorf("%w: no fields to update", ErrInvalidInput)
	}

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

	update := ProfileUpdate{
		Name:               u.Name,
		Username:           u.Username,
		CountryCode:        u.CountryCode,
		ResidenceStateCode: u.ResidenceStateCode,
		PreferredLanguage:  u.PreferredLanguage,
		BirthYear:          u.BirthYear,
		AgeDeclaration:     u.AgeDeclaration,
	}

	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)

		if name == "" || len([]rune(name)) > 150 {
			return nil, fmt.Errorf(
				"%w: name must have between 1 and 150 characters",
				ErrInvalidInput,
			)
		}

		update.Name = name
	}

	if in.Username != nil {
		username := strings.TrimSpace(*in.Username)

		if len(username) < 3 || len(username) > 100 {
			return nil, fmt.Errorf(
				"%w: invalid username length",
				ErrInvalidInput,
			)
		}

		if !strings.EqualFold(username, u.Username) {
			if err := s.ensureUsernameAvailable(ctx, username, u.ID); err != nil {
				return nil, err
			}
		}

		update.Username = username
	}

	if in.CountryCode != nil {
		country := strings.ToUpper(strings.TrimSpace(*in.CountryCode))

		if len(country) != 2 {
			return nil, fmt.Errorf(
				"%w: invalid country code",
				ErrInvalidInput,
			)
		}

		update.CountryCode = country
	}

	switch {
	case in.ResidenceStateCode != nil:
		state := strings.ToUpper(strings.TrimSpace(*in.ResidenceStateCode))

		if state == "" {
			update.ResidenceStateCode = nil
		} else {
			update.ResidenceStateCode = &state
		}

	// Al salir de Mexico el estado deja de aplicar.
	case update.CountryCode != "MX":
		update.ResidenceStateCode = nil
	}

	if update.CountryCode == "MX" && update.ResidenceStateCode == nil {
		return nil, fmt.Errorf(
			"%w: residence state is required for Mexico",
			ErrInvalidInput,
		)
	}

	if update.CountryCode != "MX" && update.ResidenceStateCode != nil {
		return nil, fmt.Errorf(
			"%w: residence state is only allowed for Mexico",
			ErrInvalidInput,
		)
	}

	if in.PreferredLanguage != nil {
		language := strings.TrimSpace(*in.PreferredLanguage)

		switch {
		case language == "":
			update.PreferredLanguage = nil

		case len(language) > 10 || !languagePattern.MatchString(language):
			return nil, fmt.Errorf(
				"%w: preferred_language must be a language tag such as es or es-MX",
				ErrInvalidInput,
			)

		default:
			update.PreferredLanguage = &language
		}
	}

	if in.BirthYear != nil {
		switch year := *in.BirthYear; {
		case year == 0:
			update.BirthYear = nil

		case year < 1900 || year > time.Now().Year():
			return nil, fmt.Errorf(
				"%w: birth_year must be between 1900 and the current year",
				ErrInvalidInput,
			)

		default:
			update.BirthYear = &year
		}
	}

	if in.AgeDeclaration != nil {
		declaration, changed, err := nextAgeDeclaration(
			u.AgeDeclaration,
			*in.AgeDeclaration,
			in.GuardianConsent,
		)
		if err != nil {
			return nil, err
		}

		update.AgeDeclaration = &declaration
		update.AgeDeclarationChanged = changed
	}

	if err := s.accounts.UpdateProfile(ctx, u.ID, update); err != nil {
		return nil, err
	}

	updated, err := s.users.FindByID(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("reload user: %w", err)
	}

	roles, err := s.roles.GetUserRoles(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("get user roles: %w", err)
	}

	result := newUserResult(updated, roles)

	return &result, nil
}

// ensureUsernameAvailable falla si otra cuenta usa el nombre de usuario.
func (s *Service) ensureUsernameAvailable(
	ctx context.Context,
	username string,
	selfID uuid.UUID,
) error {

	existing, err := s.users.FindByUsername(ctx, username)

	switch {
	case err == nil && existing.ID != selfID:
		return ErrUsernameAlreadyExists

	case err != nil && !errors.Is(err, user.ErrNotFound):
		return fmt.Errorf("check existing username: %w", err)
	}

	return nil
}

// DeleteAccount da de baja la cuenta propia tras confirmar la contrasena. No borra
// el registro: se anonimizan los datos personales y se cierran todas las sesiones.
func (s *Service) DeleteAccount(
	ctx context.Context,
	userID uuid.UUID,
	currentPassword string,
) error {

	u, err := s.users.FindByID(ctx, userID)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return ErrUserNotFound
		}

		return fmt.Errorf("find user: %w", err)
	}

	if err := s.passwordHasher.Compare(
		u.PasswordHash,
		currentPassword,
	); err != nil {
		return ErrInvalidCurrentPassword
	}

	if err := s.accounts.DeleteAccount(ctx, u.ID); err != nil {
		return err
	}

	recordAudit(ctx, s.audit, &u.ID, AuditAccountDeleted, u.ID, nil)

	if err := s.sessions.RevokeAllForUser(ctx, u.ID); err != nil {
		return fmt.Errorf("revoke user sessions: %w", err)
	}

	return nil
}
