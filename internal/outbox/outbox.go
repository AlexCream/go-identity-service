// Package outbox envia a otros servicios los avisos que este guarda en la base de datos
// (patron outbox): el aviso se escribe en la misma transaccion que el cambio que lo
// provoca y un proceso lo entrega despues, reintentando si el destino no responde.
package outbox

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"
)

// EventOwnerAccessRevoked: la cuenta se dio de baja o perdio el rol PROPIETARY; contenido
// debe retirarla de sus negocios (COM-RF-NEG-08).
const EventOwnerAccessRevoked = "owner_access_revoked"

// EventUserTokensRevoked: la cuenta se suspendio, perdio un rol o se dio de baja; los
// access tokens que se emitieron antes de CreatedAt ya no deben aceptarse aunque no hayan
// caducado (CU-09, DEF-029-05-02). El cliente renueva y recibe los roles vigentes, o
// identidad le niega la renovacion si la cuenta ya no esta activa.
const EventUserTokensRevoked = "user_tokens_revoked"

// Event es un aviso pendiente.
type Event struct {
	ID       int64
	Type     string
	UserID   uuid.UUID
	Attempts int
	// CreatedAt es cuando ocurrio el cambio (se guardo el aviso).
	CreatedAt time.Time
}

// Store entrega los avisos vencidos uno por uno a handle y guarda el resultado: si handle
// devuelve nil el aviso queda entregado; si no, se reprograma con espera creciente.
// Devuelve cuantos proceso.
type Store interface {
	ProcessDue(ctx context.Context, limit int, handle func(context.Context, Event) error) (int, error)
}

// Sender entrega un aviso a su destino.
type Sender interface {
	Send(ctx context.Context, event Event) error
}

// Dispatcher revisa periodicamente los avisos pendientes y los envia.
type Dispatcher struct {
	Store    Store
	Sender   Sender
	Interval time.Duration
	// BatchSize es el maximo de avisos por revision.
	BatchSize int
	// Wake, opcional, adelanta la siguiente revision: recibe una senal cada vez que se
	// confirma un aviso nuevo, para no esperar al siguiente Interval.
	Wake <-chan struct{}
}

// Run envia los avisos hasta que ctx termina.
func (d *Dispatcher) Run(ctx context.Context) {
	interval := d.Interval
	if interval <= 0 {
		interval = 15 * time.Second
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		d.RunOnce(ctx)

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-d.Wake:
		}
	}
}

// RunOnce envia los avisos vencidos en este momento.
func (d *Dispatcher) RunOnce(ctx context.Context) {
	batch := d.BatchSize
	if batch <= 0 {
		batch = 50
	}

	_, err := d.Store.ProcessDue(ctx, batch, func(ctx context.Context, event Event) error {
		err := d.Sender.Send(ctx, event)
		if err != nil {
			slog.WarnContext(ctx, "outbox: aviso no entregado",
				"event_id", event.ID, "type", event.Type,
				"attempt", event.Attempts+1, "error", err)
		}

		return err
	})
	if err != nil && ctx.Err() == nil {
		slog.ErrorContext(ctx, "outbox: no se pudieron procesar los avisos", "error", err)
	}
}

// Backoff es la espera antes del siguiente intento: 30 s, 1 min, 2 min... hasta 1 h.
func Backoff(attempts int) time.Duration {
	if attempts < 0 {
		attempts = 0
	}

	if attempts > 7 {
		attempts = 7
	}

	wait := (30 * time.Second) << attempts
	if wait > time.Hour {
		wait = time.Hour
	}

	return wait
}
