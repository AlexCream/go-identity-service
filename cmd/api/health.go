package main

import (
	"context"
	"errors"
	"net"
	"os"
	"time"

	"github.com/AlexCream/go-identity-service/internal/health"
	"github.com/AlexCream/go-identity-service/internal/infrastructure/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
	goredis "github.com/redis/go-redis/v9"
)

// outboxStuckAfter es cuanto puede esperar un aviso para contenido antes de contarse atascado.
const outboxStuckAfter = 10 * time.Minute

// newHealthChecker arma las comprobaciones de GET /health/details.
//
//   - database: critico (sin base no hay cuentas ni sesiones).
//   - redis: NO critico. Los limites de peticiones fallan abiertos y el inicio de sesion y
//     la renovacion siguen funcionando; solo se degradan la verificacion de correo y la
//     recuperacion de contrasena.
//   - outbox: avisos para contenido sin entregar tras 10 minutos (no critico).
//   - smtp: conexion TCP al servidor configurado, sin enviar ni autenticar (no critico);
//     solo si SMTP_HOST esta definido.
func newHealthChecker(db *pgxpool.Pool, redisClient *goredis.Client) *health.Checker {
	outboxRepository := postgres.NewOutboxRepository(db)

	components := []health.Component{
		{Name: "database", Critical: true, Check: db.Ping},
		{Name: "redis", Critical: false, Check: func(ctx context.Context) error {
			return redisClient.Ping(ctx).Err()
		}},
		{Name: "outbox", Critical: false, Check: func(ctx context.Context) error {
			stuck, err := outboxRepository.CountStuck(ctx, outboxStuckAfter)
			if err != nil {
				return err
			}

			if stuck > 0 {
				return errors.New("outbox events pending")
			}

			return nil
		}},
	}

	if host := os.Getenv("SMTP_HOST"); host != "" {
		addr := net.JoinHostPort(host, envOrDefault("SMTP_PORT", "587"))

		components = append(components, health.Component{
			Name: "smtp", Critical: false, Check: health.TCPCheck(addr),
		})
	}

	return &health.Checker{Service: "identidad", Components: components}
}
