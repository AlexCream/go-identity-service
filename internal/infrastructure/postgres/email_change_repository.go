package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type EmailChangeRepository struct {
	db *pgxpool.Pool
}

var _ application.EmailChangeRepository = (*EmailChangeRepository)(nil)

func NewEmailChangeRepository(
	db *pgxpool.Pool,
) *EmailChangeRepository {
	return &EmailChangeRepository{
		db: db,
	}
}

func (r *EmailChangeRepository) Create(
	ctx context.Context,
	request *application.EmailChangeRequest,
) error {

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin email change transaction: %w", err)
	}

	defer func() {
		_ = tx.Rollback(ctx)
	}()

	_, err = tx.Exec(
		ctx,
		`UPDATE email_change_requests
		 SET cancelled_at = NOW()
		 WHERE user_id = $1
		   AND completed_at IS NULL
		   AND cancelled_at IS NULL`,
		request.UserID,
	)
	if err != nil {
		return err
	}

	err = tx.QueryRow(
		ctx,
		`INSERT INTO email_change_requests (
			id, user_id, new_email, token_hash, expires_at
		 )
		 VALUES ($1, $2, $3, $4, $5)
		 RETURNING created_at`,
		request.ID,
		request.UserID,
		request.NewEmail,
		request.TokenHash,
		request.ExpiresAt,
	).Scan(&request.CreatedAt)
	if err != nil {
		return err
	}

	return tx.Commit(ctx)
}

func (r *EmailChangeRepository) FindPendingByUser(
	ctx context.Context,
	userID uuid.UUID,
	now time.Time,
) (*application.EmailChangeRequest, error) {

	const query = `
		SELECT id, user_id, new_email, token_hash, created_at, expires_at
		FROM email_change_requests
		WHERE user_id = $1
		  AND completed_at IS NULL
		  AND cancelled_at IS NULL
		  AND expires_at > $2
	`

	var request application.EmailChangeRequest

	err := r.db.QueryRow(ctx, query, userID, now).Scan(
		&request.ID,
		&request.UserID,
		&request.NewEmail,
		&request.TokenHash,
		&request.CreatedAt,
		&request.ExpiresAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, application.ErrEmailChangeNotFound
		}

		return nil, err
	}

	return &request, nil
}

func (r *EmailChangeRepository) Complete(
	ctx context.Context,
	tokenHash string,
	now time.Time,
) (*application.EmailChangeResult, error) {

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin email change transaction: %w", err)
	}

	defer func() {
		_ = tx.Rollback(ctx)
	}()

	var (
		requestID    uuid.UUID
		result       application.EmailChangeResult
		completedAt  *time.Time
		cancelledAt  *time.Time
		expiresAt    time.Time
		currentEmail string
	)

	// Bloquea la solicitud para que dos confirmaciones simultaneas no choquen.
	err = tx.QueryRow(
		ctx,
		`SELECT id, user_id, new_email, completed_at, cancelled_at, expires_at
		 FROM email_change_requests
		 WHERE token_hash = $1
		 FOR UPDATE`,
		tokenHash,
	).Scan(
		&requestID,
		&result.UserID,
		&result.NewEmail,
		&completedAt,
		&cancelledAt,
		&expiresAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, application.ErrInvalidEmailChangeToken
		}

		return nil, err
	}

	if completedAt != nil || cancelledAt != nil || !expiresAt.After(now) {
		return nil, application.ErrInvalidEmailChangeToken
	}

	err = tx.QueryRow(
		ctx,
		`SELECT name, email
		 FROM users
		 WHERE id = $1 AND deleted_at IS NULL
		 FOR UPDATE`,
		result.UserID,
	).Scan(&result.Name, &currentEmail)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, application.ErrInvalidEmailChangeToken
		}

		return nil, err
	}

	result.OldEmail = currentEmail

	// El correo nuevo se confirmo con el enlace, por eso queda verificado.
	_, err = tx.Exec(
		ctx,
		`UPDATE users
		 SET email = $2,
		     email_verified_at = NOW(),
		     updated_at = NOW()
		 WHERE id = $1`,
		result.UserID,
		result.NewEmail,
	)
	if err != nil {
		var pgErr *pgconn.PgError

		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, application.ErrEmailAlreadyExists
		}

		return nil, err
	}

	_, err = tx.Exec(
		ctx,
		`UPDATE email_change_requests SET completed_at = NOW() WHERE id = $1`,
		requestID,
	)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	return &result, nil
}

func (r *EmailChangeRepository) CancelPending(
	ctx context.Context,
	userID uuid.UUID,
) error {

	_, err := r.db.Exec(
		ctx,
		`UPDATE email_change_requests
		 SET cancelled_at = NOW()
		 WHERE user_id = $1
		   AND completed_at IS NULL
		   AND cancelled_at IS NULL`,
		userID,
	)

	return err
}
