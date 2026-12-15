package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/user"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type RegistrationRepository struct {
	db *pgxpool.Pool
}

func NewRegistrationRepository(
	db *pgxpool.Pool,
) *RegistrationRepository {
	return &RegistrationRepository{
		db: db,
	}
}

var _ application.RegistrationRepository = (*RegistrationRepository)(nil)

func (r *RegistrationRepository) CreateUserWithRole(
	ctx context.Context,
	u *user.User,
	roleName string,
	consents []application.Consent,
) error {

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf(
			"begin signup transaction: %w",
			err,
		)
	}

	// Si hacemos COMMIT, Rollback simplemente
	// devolverá que la transacción ya terminó.
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	const createUserQuery = `
		INSERT INTO users (
			id,
			name,
			username,
			country_code,
			residence_state_code,
			preferred_language,
			email,
			password_hash,
			status,
			age_declaration,
			age_declared_at
		)
		VALUES (
			$1,
			$2,
			$3,
			NULLIF($4::text, ''),
			$5,
			$6,
			$7,
			$8,
			$9,
			$10,
			$11
		)
		RETURNING
			created_at,
			updated_at
	`

	err = tx.QueryRow(
		ctx,
		createUserQuery,
		u.ID,
		u.Name,
		u.Username,
		u.CountryCode,
		u.ResidenceStateCode,
		u.PreferredLanguage,
		u.Email,
		u.PasswordHash,
		u.Status,
		u.AgeDeclaration,
		u.AgeDeclaredAt,
	).Scan(
		&u.CreatedAt,
		&u.UpdatedAt,
	)

	if err != nil {
		return mapRegistrationError(err)
	}

	const assignRoleQuery = `
		INSERT INTO user_roles (
			user_id,
			role_id,
			assigned_at,
			assigned_by
		)
		SELECT
			$1,
			id,
			NOW(),
			NULL
		FROM roles
		WHERE name = $2
	`

	result, err := tx.Exec(
		ctx,
		assignRoleQuery,
		u.ID,
		roleName,
	)

	if err != nil {
		return fmt.Errorf(
			"assign default role: %w",
			err,
		)
	}

	if result.RowsAffected() != 1 {
		return application.ErrDefaultRoleNotFound
	}

	if err := insertConsents(ctx, tx, u.ID, consents); err != nil {
		return err
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf(
			"commit signup transaction: %w",
			err,
		)
	}

	return nil
}

func mapRegistrationError(err error) error {
	var pgErr *pgconn.PgError

	if !errors.As(err, &pgErr) {
		return err
	}

	switch pgErr.Code {

	// UNIQUE violation
	case "23505":
		switch pgErr.ConstraintName {
		case "uq_users_email_lower", "users_email_key":
			return application.ErrEmailAlreadyExists

		case "uq_users_username_lower", "users_username_key":
			return application.ErrUsernameAlreadyExists

		default:
			return application.ErrRegistrationConflict
		}

	// FOREIGN KEY violation
	case "23503":
		return application.ErrInvalidInput

	// CHECK violation
	case "23514":
		return application.ErrInvalidInput
	}

	return err
}
