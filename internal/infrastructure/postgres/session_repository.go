package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type SessionRepository struct {
	db *pgxpool.Pool
}

var _ application.SessionRepository = (*SessionRepository)(nil)

func NewSessionRepository(
	db *pgxpool.Pool,
) *SessionRepository {
	return &SessionRepository{
		db: db,
	}
}

func (r *SessionRepository) Create(
	ctx context.Context,
	s *application.Session,
) error {

	const query = `
		INSERT INTO user_sessions (
			id,
			user_id,
			refresh_token_hash,
			user_agent,
			ip_address,
			expires_at
		)
		VALUES ($1, $2, $3, NULLIF($4, ''), NULLIF($5, '')::inet, $6)
	`

	_, err := r.db.Exec(
		ctx,
		query,
		s.ID,
		s.UserID,
		s.RefreshTokenHash,
		s.UserAgent,
		s.IPAddress,
		s.ExpiresAt,
	)

	return err
}

func (r *SessionRepository) FindByRefreshTokenHash(
	ctx context.Context,
	hash string,
) (*application.Session, error) {

	const query = `
		SELECT
			id,
			user_id,
			refresh_token_hash,
			COALESCE(user_agent, ''),
			COALESCE(host(ip_address), ''),
			expires_at,
			revoked_at
		FROM user_sessions
		WHERE refresh_token_hash = $1
	`

	var s application.Session

	err := r.db.QueryRow(ctx, query, hash).Scan(
		&s.ID,
		&s.UserID,
		&s.RefreshTokenHash,
		&s.UserAgent,
		&s.IPAddress,
		&s.ExpiresAt,
		&s.RevokedAt,
	)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, application.ErrSessionNotFound
		}

		return nil, err
	}

	return &s, nil
}

func (r *SessionRepository) Revoke(
	ctx context.Context,
	id uuid.UUID,
) (bool, error) {

	const query = `
		UPDATE user_sessions
		SET revoked_at = NOW()
		WHERE id = $1
		AND revoked_at IS NULL
	`

	tag, err := r.db.Exec(ctx, query, id)
	if err != nil {
		return false, err
	}

	return tag.RowsAffected() == 1, nil
}

func (r *SessionRepository) RevokeAllForUser(
	ctx context.Context,
	userID uuid.UUID,
) error {

	const query = `
		UPDATE user_sessions
		SET revoked_at = NOW()
		WHERE user_id = $1
		AND revoked_at IS NULL
	`

	_, err := r.db.Exec(ctx, query, userID)

	return err
}

// ListActive devuelve las sesiones sin revocar ni vencer del usuario (DEF-063-05-09).
func (r *SessionRepository) ListActive(
	ctx context.Context,
	userID uuid.UUID,
) ([]application.Session, error) {

	const query = `
		SELECT id, user_id, COALESCE(user_agent, ''), COALESCE(host(ip_address), ''),
		       created_at, expires_at
		FROM user_sessions
		WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > NOW()
		ORDER BY created_at DESC
	`

	rows, err := r.db.Query(ctx, query, userID)
	if err != nil {
		return nil, err
	}

	defer rows.Close()

	sessions := []application.Session{}

	for rows.Next() {
		var s application.Session

		if err := rows.Scan(&s.ID, &s.UserID, &s.UserAgent, &s.IPAddress, &s.CreatedAt, &s.ExpiresAt); err != nil {
			return nil, err
		}

		sessions = append(sessions, s)
	}

	return sessions, rows.Err()
}

// DeleteActive borra una sesion activa del usuario. Se borra en lugar de revocarse: un
// refresh token revocado que vuelve a usarse se trata como robo y cierra todas las
// sesiones, mientras que uno que ya no existe solo recibe 401 (DEF-063-05-09).
func (r *SessionRepository) DeleteActive(
	ctx context.Context,
	userID uuid.UUID,
	id uuid.UUID,
) (bool, error) {

	const query = `
		DELETE FROM user_sessions
		WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > NOW()
	`

	tag, err := r.db.Exec(ctx, query, id, userID)
	if err != nil {
		return false, err
	}

	return tag.RowsAffected() == 1, nil
}

// DeleteActiveExcept borra las sesiones activas del usuario salvo keep.
func (r *SessionRepository) DeleteActiveExcept(
	ctx context.Context,
	userID uuid.UUID,
	keep uuid.UUID,
) (int, error) {

	const query = `
		DELETE FROM user_sessions
		WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL AND expires_at > NOW()
	`

	tag, err := r.db.Exec(ctx, query, userID, keep)
	if err != nil {
		return 0, err
	}

	return int(tag.RowsAffected()), nil
}

// DeleteStale borra hasta limit sesiones que vencieron o se revocaron antes de cutoff y
// devuelve cuantas borro. Se llama en lotes para no bloquear la tabla mucho tiempo.
func (r *SessionRepository) DeleteStale(
	ctx context.Context,
	cutoff time.Time,
	limit int,
) (int64, error) {

	const query = `
		DELETE FROM user_sessions
		WHERE id IN (
			SELECT id
			FROM user_sessions
			WHERE expires_at < $1
			   OR revoked_at < $1
			LIMIT $2
		)
	`

	tag, err := r.db.Exec(ctx, query, cutoff, limit)
	if err != nil {
		return 0, err
	}

	return tag.RowsAffected(), nil
}
