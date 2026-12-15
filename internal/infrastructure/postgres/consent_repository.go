package postgres

import (
	"context"
	"fmt"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ConsentRepository guarda el historial de aceptaciones y permisos (user_consents).
type ConsentRepository struct {
	db *pgxpool.Pool
}

var _ application.ConsentRepository = (*ConsentRepository)(nil)

func NewConsentRepository(db *pgxpool.Pool) *ConsentRepository {
	return &ConsentRepository{db: db}
}

// Latest devuelve la decision mas reciente de cada tipo.
func (r *ConsentRepository) Latest(
	ctx context.Context,
	userID uuid.UUID,
) ([]application.Consent, error) {

	rows, err := r.db.Query(
		ctx,
		`SELECT DISTINCT ON (consent_type) consent_type, version, granted, created_at
		 FROM user_consents
		 WHERE user_id = $1
		 ORDER BY consent_type, id DESC`,
		userID,
	)
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (application.Consent, error) {
		var c application.Consent

		err := row.Scan(&c.Type, &c.Version, &c.Granted, &c.CreatedAt)

		return c, err
	})
}

// Record agrega las decisiones al historial en una transaccion.
func (r *ConsentRepository) Record(
	ctx context.Context,
	userID uuid.UUID,
	consents []application.Consent,
) error {

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin consents transaction: %w", err)
	}

	defer func() {
		_ = tx.Rollback(ctx)
	}()

	if err := insertConsents(ctx, tx, userID, consents); err != nil {
		return err
	}

	return tx.Commit(ctx)
}

// insertConsents agrega filas al historial dentro de una transaccion existente (tambien
// la usa el registro de cuentas).
func insertConsents(
	ctx context.Context,
	tx pgx.Tx,
	userID uuid.UUID,
	consents []application.Consent,
) error {

	for _, c := range consents {
		if _, err := tx.Exec(
			ctx,
			`INSERT INTO user_consents (user_id, consent_type, version, granted)
			 VALUES ($1, $2, $3, $4)`,
			userID,
			c.Type,
			c.Version,
			c.Granted,
		); err != nil {
			return fmt.Errorf("insert consent %s: %w", c.Type, err)
		}
	}

	return nil
}
