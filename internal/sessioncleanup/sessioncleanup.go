// Package sessioncleanup borra periodicamente las sesiones (refresh tokens) que ya no
// sirven: las vencidas y las revocadas (por rotacion, logout o cambio de contrasena).
//
// Cada renovacion de token crea una fila nueva y revoca la anterior, asi que sin esta
// limpieza user_sessions crece sin limite. Las sesiones revocadas se conservan durante
// Retention para seguir detectando la reutilizacion de un token robado: si alguien
// presenta uno revocado se cierran todas las sesiones del usuario. Pasado ese plazo, un
// token reutilizado solo se rechaza como invalido.
package sessioncleanup

import (
	"context"
	"log/slog"
	"time"
)

// Store borra hasta limit sesiones vencidas o revocadas antes de cutoff y devuelve
// cuantas borro.
type Store interface {
	DeleteStale(ctx context.Context, cutoff time.Time, limit int) (int64, error)
}

// Cleaner revisa periodicamente user_sessions y borra las sesiones que ya no sirven.
type Cleaner struct {
	Store Store
	// Interval es cada cuanto se revisa (por defecto 1 h).
	Interval time.Duration
	// Retention es cuanto se conserva una sesion despues de vencer o revocarse (por
	// defecto 7 dias). Ademas de la deteccion de reutilizacion, deja un rastro reciente de
	// los inicios de sesion para revisar una cuenta robada.
	Retention time.Duration
	// BatchSize es el maximo de filas por DELETE (por defecto 5000).
	BatchSize int
	// Now permite fijar la hora en las pruebas.
	Now func() time.Time
}

// Run limpia hasta que ctx termina.
func (c *Cleaner) Run(ctx context.Context) {
	interval := c.Interval
	if interval <= 0 {
		interval = time.Hour
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		c.RunOnce(ctx)

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// RunOnce borra por lotes todas las sesiones que ya no sirven y devuelve cuantas borro.
func (c *Cleaner) RunOnce(ctx context.Context) int64 {
	retention := c.Retention
	if retention <= 0 {
		retention = 7 * 24 * time.Hour
	}

	batch := c.BatchSize
	if batch <= 0 {
		batch = 5000
	}

	now := time.Now
	if c.Now != nil {
		now = c.Now
	}

	cutoff := now().Add(-retention)

	var total int64

	for ctx.Err() == nil {
		deleted, err := c.Store.DeleteStale(ctx, cutoff, batch)
		if err != nil {
			if ctx.Err() == nil {
				slog.ErrorContext(ctx, "sessioncleanup: no se pudieron borrar las sesiones", "error", err)
			}

			break
		}

		total += deleted

		if deleted < int64(batch) {
			break
		}
	}

	if total > 0 {
		slog.InfoContext(ctx, "sessioncleanup: sesiones vencidas o revocadas borradas", "deleted", total)
	}

	return total
}
