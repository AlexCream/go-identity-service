package postgres

import (
	"context"
	"fmt"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/outbox"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type AccountRepository struct {
	db *pgxpool.Pool
}

var _ application.AccountRepository = (*AccountRepository)(nil)

func NewAccountRepository(
	db *pgxpool.Pool,
) *AccountRepository {
	return &AccountRepository{
		db: db,
	}
}

func (r *AccountRepository) UpdateProfile(
	ctx context.Context,
	id uuid.UUID,
	p application.ProfileUpdate,
) error {

	tag, err := r.db.Exec(
		ctx,
		`UPDATE users
		 SET name = $2,
		     username = $3,
		     country_code = NULLIF($4::text, ''),
		     residence_state_code = $5,
		     preferred_language = $6,
		     birth_year = $7,
		     age_declaration = $8,
		     age_declared_at = CASE WHEN $9 THEN NOW() ELSE age_declared_at END,
		     updated_at = NOW()
		 WHERE id = $1 AND deleted_at IS NULL`,
		id, p.Name, p.Username, p.CountryCode,
		p.ResidenceStateCode, p.PreferredLanguage, p.BirthYear,
		p.AgeDeclaration, p.AgeDeclarationChanged,
	)
	if err != nil {
		code, constraint := pgCode(err)

		switch {
		case code == "23505" &&
			(constraint == "uq_users_username_lower" || constraint == "users_username_key"):
			return application.ErrUsernameAlreadyExists

		case code == "23503":
			return fmt.Errorf("%w: unknown residence state", application.ErrInvalidInput)

		case code == "23514":
			return fmt.Errorf("%w: invalid profile data", application.ErrInvalidInput)
		}

		return err
	}

	if tag.RowsAffected() == 0 {
		return application.ErrUserNotFound
	}

	return nil
}

func (r *AccountRepository) DeleteAccount(
	ctx context.Context,
	id uuid.UUID,
) error {

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin delete account transaction: %w", err)
	}

	defer func() {
		_ = tx.Rollback(ctx)
	}()

	if err := guardLastAdministrator(ctx, tx, id); err != nil {
		return err
	}

	// Se conserva la fila (historicos y referencias de otros servicios) pero se
	// eliminan los datos personales; el correo y el usuario quedan libres.
	tag, err := tx.Exec(
		ctx,
		`UPDATE users
		 SET status = 'DISABLED',
		     deleted_at = NOW(),
		     updated_at = NOW(),
		     name = 'Cuenta eliminada',
		     email = 'deleted-' || id::text || '@deleted.invalid',
		     username = 'deleted_' || substr(replace(id::text, '-', ''), 1, 16),
		     password_hash = '!',
		     preferred_language = NULL,
		     birth_year = NULL,
		     email_verified_at = NULL
		 WHERE id = $1 AND deleted_at IS NULL`,
		id,
	)
	if err != nil {
		return err
	}

	if tag.RowsAffected() == 0 {
		return application.ErrUserNotFound
	}

	if _, err := tx.Exec(
		ctx,
		`DELETE FROM user_roles WHERE user_id = $1`,
		id,
	); err != nil {
		return err
	}

	if _, err := tx.Exec(
		ctx,
		`UPDATE email_change_requests
		 SET cancelled_at = NOW()
		 WHERE user_id = $1 AND completed_at IS NULL AND cancelled_at IS NULL`,
		id,
	); err != nil {
		return err
	}

	if _, err := tx.Exec(
		ctx,
		`UPDATE role_requests
		 SET status = 'CANCELLED', resolved_at = NOW()
		 WHERE user_id = $1 AND status = 'PENDING'`,
		id,
	); err != nil {
		return err
	}

	// Contenido debe retirar la cuenta de los negocios en los que sea propietaria
	// (COM-RF-NEG-08). Se avisa siempre: un vinculo de propietario no depende del rol.
	if err := enqueueOutbox(ctx, tx, outbox.EventOwnerAccessRevoked, id); err != nil {
		return err
	}

	if err := enqueueOutbox(ctx, tx, outbox.EventUserTokensRevoked, id); err != nil {
		return err
	}

	return tx.Commit(ctx)
}
