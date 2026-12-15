package postgres

import (
	"context"
	"errors"

	"github.com/AlexCream/go-identity-service/internal/user"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type UserRepository struct {
	db *pgxpool.Pool
}

var _ user.Repository = (*UserRepository)(nil)

func NewUserRepository(
	db *pgxpool.Pool,
) *UserRepository {

	return &UserRepository{
		db: db,
	}
}

func (r *UserRepository) Create(
	ctx context.Context,
	u *user.User,
) error {

	const query = `
		INSERT INTO users (
			id,
			name,
			username,
			country_code,
			residence_state_code,
			preferred_language,
			email,
			password_hash,
			status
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
			$9
		)
		RETURNING
			created_at,
			updated_at
	`

	return r.db.QueryRow(
		ctx,
		query,
		u.ID,
		u.Name,
		u.Username,
		u.CountryCode,
		u.ResidenceStateCode,
		u.PreferredLanguage,
		u.Email,
		u.PasswordHash,
		u.Status,
	).Scan(
		&u.CreatedAt,
		&u.UpdatedAt,
	)
}

func (r *UserRepository) FindByEmail(
	ctx context.Context,
	email string,
) (*user.User, error) {

	const query = `
		SELECT
			id,
			name,
			username,
			COALESCE(country_code::text, ''),
			residence_state_code,
			preferred_language,
			birth_year,
			age_declaration,
			age_declared_at,
			email,
			password_hash,
			status,
			email_verified_at,
			last_login_at,
			created_at,
			updated_at,
			deleted_at
		FROM users
		WHERE LOWER(email) = LOWER($1)
		  AND deleted_at IS NULL
	`

	u := &user.User{}

	err := r.db.QueryRow(
		ctx,
		query,
		email,
	).Scan(
		&u.ID,
		&u.Name,
		&u.Username,
		&u.CountryCode,
		&u.ResidenceStateCode,
		&u.PreferredLanguage,
		&u.BirthYear,
		&u.AgeDeclaration,
		&u.AgeDeclaredAt,
		&u.Email,
		&u.PasswordHash,
		&u.Status,
		&u.EmailVerifiedAt,
		&u.LastLoginAt,
		&u.CreatedAt,
		&u.UpdatedAt,
		&u.DeletedAt,
	)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, user.ErrNotFound
		}

		return nil, err
	}

	return u, nil
}

func (r *UserRepository) FindByUsername(
	ctx context.Context,
	username string,
) (*user.User, error) {

	const query = `
		SELECT
			id,
			name,
			username,
			COALESCE(country_code::text, ''),
			residence_state_code,
			preferred_language,
			birth_year,
			age_declaration,
			age_declared_at,
			email,
			password_hash,
			status,
			email_verified_at,
			last_login_at,
			created_at,
			updated_at,
			deleted_at
		FROM users
		WHERE LOWER(username) = LOWER($1)
		  AND deleted_at IS NULL
	`

	u := &user.User{}

	err := r.db.QueryRow(
		ctx,
		query,
		username,
	).Scan(
		&u.ID,
		&u.Name,
		&u.Username,
		&u.CountryCode,
		&u.ResidenceStateCode,
		&u.PreferredLanguage,
		&u.BirthYear,
		&u.AgeDeclaration,
		&u.AgeDeclaredAt,
		&u.Email,
		&u.PasswordHash,
		&u.Status,
		&u.EmailVerifiedAt,
		&u.LastLoginAt,
		&u.CreatedAt,
		&u.UpdatedAt,
		&u.DeletedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, user.ErrNotFound
		}

		return nil, err
	}

	return u, nil
}

func (r *UserRepository) FindByID(
	ctx context.Context,
	id uuid.UUID,
) (*user.User, error) {

	const query = `
		SELECT
			id,
			name,
			username,
			COALESCE(country_code::text, ''),
			residence_state_code,
			preferred_language,
			birth_year,
			age_declaration,
			age_declared_at,
			email,
			password_hash,
			status,
			email_verified_at,
			last_login_at,
			created_at,
			updated_at,
			deleted_at
		FROM users
		WHERE id = $1
		  AND deleted_at IS NULL
	`

	u := &user.User{}

	err := r.db.QueryRow(
		ctx,
		query,
		id,
	).Scan(
		&u.ID,
		&u.Name,
		&u.Username,
		&u.CountryCode,
		&u.ResidenceStateCode,
		&u.PreferredLanguage,
		&u.BirthYear,
		&u.AgeDeclaration,
		&u.AgeDeclaredAt,
		&u.Email,
		&u.PasswordHash,
		&u.Status,
		&u.EmailVerifiedAt,
		&u.LastLoginAt,
		&u.CreatedAt,
		&u.UpdatedAt,
		&u.DeletedAt,
	)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, user.ErrNotFound
		}

		return nil, err
	}

	return u, nil
}

func (r *UserRepository) UpdateLastLogin(
	ctx context.Context,
	id uuid.UUID,
) error {

	const query = `
		UPDATE users
		SET
			last_login_at = NOW(),
			updated_at = NOW()
		WHERE id = $1
		  AND deleted_at IS NULL
	`

	_, err := r.db.Exec(
		ctx,
		query,
		id,
	)

	return err
}

func (r *UserRepository) MarkEmailVerified(
	ctx context.Context,
	id uuid.UUID,
) error {

	const query = `
		UPDATE users
		SET
			email_verified_at = COALESCE(email_verified_at, NOW()),
			updated_at = NOW()
		WHERE id = $1
		  AND deleted_at IS NULL
	`

	tag, err := r.db.Exec(ctx, query, id)
	if err != nil {
		return err
	}

	if tag.RowsAffected() == 0 {
		return user.ErrNotFound
	}

	return nil
}

func (r *UserRepository) UpdatePassword(
	ctx context.Context,
	id uuid.UUID,
	passwordHash string,
) error {

	const query = `
		UPDATE users
		SET
			password_hash = $2,
			updated_at = NOW()
		WHERE id = $1
		  AND deleted_at IS NULL
	`

	tag, err := r.db.Exec(ctx, query, id, passwordHash)
	if err != nil {
		return err
	}

	if tag.RowsAffected() == 0 {
		return user.ErrNotFound
	}

	return nil
}
