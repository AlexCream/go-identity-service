// Package health arma el detalle de salud (GET /health/details): comprueba en paralelo
// cada dependencia del servicio y resume el estado. No reemplaza a GET /health, que
// Docker usa como liveness y solo mira la base.
package health

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"time"
)

// Path es la ruta del detalle; el limite global y el registro la omiten igual que /health.
const Path = "/health/details"

// CheckTimeout acota cada comprobacion.
const CheckTimeout = 2 * time.Second

// Estados de un componente y del servicio.
const (
	StatusOK       = "ok"
	StatusDegraded = "degraded"
	StatusDown     = "down"
)

// Component es una dependencia comprobable. Check devuelve nil si esta bien; su error
// nunca se publica (puede traer hosts o credenciales).
type Component struct {
	Name     string
	Critical bool
	Check    func(ctx context.Context) error
}

// ComponentResult es lo que se publica de cada componente.
type ComponentResult struct {
	Status    string `json:"status"`
	LatencyMS int64  `json:"latency_ms"`
	Critical  bool   `json:"critical"`
}

// Report es la respuesta de GET /health/details.
type Report struct {
	Service    string                     `json:"service"`
	Status     string                     `json:"status"`
	CheckedAt  string                     `json:"checked_at"`
	Components map[string]ComponentResult `json:"components"`
}

// Checker ejecuta las comprobaciones.
type Checker struct {
	Service    string
	Components []Component
	// Now permite fijar la hora en pruebas; por defecto time.Now.
	Now func() time.Time
}

// Run comprueba todos los componentes en paralelo, cada uno con CheckTimeout.
func (c *Checker) Run(ctx context.Context) Report {
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}

	results := make([]ComponentResult, len(c.Components))

	var wg sync.WaitGroup

	for i, component := range c.Components {
		wg.Add(1)

		go func() {
			defer wg.Done()

			checkCtx, cancel := context.WithTimeout(ctx, CheckTimeout)
			defer cancel()

			start := time.Now()
			err := runSafely(checkCtx, component.Check)

			status := StatusOK
			if err != nil {
				status = StatusDown
			}

			results[i] = ComponentResult{
				Status:    status,
				LatencyMS: time.Since(start).Milliseconds(),
				Critical:  component.Critical,
			}
		}()
	}

	wg.Wait()

	overall := StatusOK
	components := make(map[string]ComponentResult, len(c.Components))

	for i, component := range c.Components {
		components[component.Name] = results[i]

		if results[i].Status != StatusDown {
			continue
		}

		if component.Critical {
			overall = StatusDown
		} else if overall == StatusOK {
			overall = StatusDegraded
		}
	}

	return Report{
		Service:    c.Service,
		Status:     overall,
		CheckedAt:  now().UTC().Format(time.RFC3339),
		Components: components,
	}
}

// runSafely evita que una comprobacion que entra en panico tumbe la peticion.
func runSafely(ctx context.Context, check func(context.Context) error) (err error) {
	defer func() {
		if recover() != nil {
			err = context.Canceled
		}
	}()

	return check(ctx)
}

// Handler responde 503 si el estado es down y 200 en los demas casos.
func (c *Checker) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		report := c.Run(r.Context())

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")

		if report.Status == StatusDown {
			w.WriteHeader(http.StatusServiceUnavailable)
		}

		_ = json.NewEncoder(w).Encode(report)
	}
}

// TCPCheck abre y cierra una conexion TCP a addr: no envia datos ni autentica.
func TCPCheck(addr string) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		var dialer net.Dialer

		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return err
		}

		return conn.Close()
	}
}
