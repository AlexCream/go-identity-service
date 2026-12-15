package postgres

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/AlexCream/go-identity-service/internal/outbox"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// OutboxRepository entrega los avisos para otros servicios.
type OutboxRepository struct {
	db *pgxpool.Pool
}

var _ outbox.Store = (*OutboxRepository)(nil)

func NewOutboxRepository(db *pgxpool.Pool) *OutboxRepository {
	return &OutboxRepository{db: db}
}

// enqueueOutbox guarda un aviso dentro de la transaccion del cambio que lo provoca.
func enqueueOutbox(ctx context.Context, tx pgx.Tx, eventType string, userID uuid.UUID) error {
	_, err := tx.Exec(ctx,
		`INSERT INTO outbox_events (event_type, user_id) VALUES ($1, $2)`,
		eventType, userID)
	if err != nil {
		return fmt.Errorf("enqueue %s: %w", eventType, err)
	}

	// PostgreSQL entrega la notificacion solo si la transaccion se confirma: el
	// despachador (Listen) envia el aviso en cuanto existe, sin esperar su intervalo.
	if _, err := tx.Exec(ctx, `SELECT pg_notify($1, '')`, outboxChannel); err != nil {
		return fmt.Errorf("notify %s: %w", eventType, err)
	}

	return nil
}

// outboxChannel es el canal de LISTEN/NOTIFY de los avisos nuevos.
const outboxChannel = "outbox_events"

// Listen escucha los avisos nuevos y deja una senal en wake por cada uno (sin bloquear:
// si ya hay una pendiente, basta con esa). Si se pierde la conexion reintenta cada 5 s;
// mientras tanto el despachador sigue revisando con su intervalo. Termina con ctx.
func (r *OutboxRepository) Listen(ctx context.Context, wake chan<- struct{}) {
	for ctx.Err() == nil {
		err := r.listenOnce(ctx, wake)
		if ctx.Err() != nil {
			return
		}

		slog.WarnContext(ctx, "outbox: se perdio la escucha de avisos nuevos", "error", err)

		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func (r *OutboxRepository) listenOnce(ctx context.Context, wake chan<- struct{}) error {
	conn, err := r.db.Acquire(ctx)
	if err != nil {
		return err
	}

	defer conn.Release()

	if _, err := conn.Exec(ctx, "LISTEN "+outboxChannel); err != nil {
		return err
	}

	for {
		if _, err := conn.Conn().WaitForNotification(ctx); err != nil {
			return err
		}

		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

// ProcessDue toma los avisos vencidos uno por uno, bloqueando cada fila mientras se
// envia (SKIP LOCKED: varias instancias no envian el mismo aviso a la vez).
func (r *OutboxRepository) ProcessDue(
	ctx context.Context,
	limit int,
	handle func(context.Context, outbox.Event) error,
) (int, error) {

	processed := 0

	for processed < limit {
		found, err := r.processOne(ctx, handle)
		if err != nil {
			return processed, err
		}

		if !found {
			break
		}

		processed++
	}

	return processed, nil
}

func (r *OutboxRepository) processOne(
	ctx context.Context,
	handle func(context.Context, outbox.Event) error,
) (bool, error) {

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return false, err
	}

	defer func() {
		_ = tx.Rollback(ctx)
	}()

	var event outbox.Event

	err = tx.QueryRow(ctx, `
		SELECT id, event_type, user_id, attempts, created_at
		FROM outbox_events
		WHERE delivered_at IS NULL AND next_attempt_at <= NOW()
		ORDER BY id
		LIMIT 1
		FOR UPDATE SKIP LOCKED`,
	).Scan(&event.ID, &event.Type, &event.UserID, &event.Attempts, &event.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}

	if err != nil {
		return false, err
	}

	if sendErr := handle(ctx, event); sendErr != nil {
		message := sendErr.Error()
		if len(message) > 1000 {
			message = message[:1000]
		}

		_, err = tx.Exec(ctx, `
			UPDATE outbox_events
			SET attempts = attempts + 1, last_error = $2,
			    next_attempt_at = NOW() + make_interval(secs => $3)
			WHERE id = $1`,
			event.ID, message, outbox.Backoff(event.Attempts).Seconds())
	} else {
		_, err = tx.Exec(ctx, `
			UPDATE outbox_events
			SET attempts = attempts + 1, last_error = NULL, delivered_at = NOW()
			WHERE id = $1`,
			event.ID)
	}

	if err != nil {
		return false, err
	}

	if err := tx.Commit(ctx); err != nil {
		return false, err
	}

	return true, nil
}

// CountStuck cuenta los avisos sin entregar que llevan mas de olderThan esperando
// (lo usa GET /health/details).
func (r *OutboxRepository) CountStuck(ctx context.Context, olderThan time.Duration) (int, error) {
	var total int

	err := r.db.QueryRow(ctx,
		`SELECT COUNT(*) FROM outbox_events
		 WHERE delivered_at IS NULL AND created_at < NOW() - make_interval(secs => $1)`,
		olderThan.Seconds(),
	).Scan(&total)

	return total, err
}
