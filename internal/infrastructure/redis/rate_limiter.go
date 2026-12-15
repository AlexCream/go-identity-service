package redis

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/AlexCream/go-identity-service/internal/middleware"
	goredis "github.com/redis/go-redis/v9"
)

// RateLimiter cuenta intentos con una ventana fija: la primera peticion abre la
// ventana (TTL) y las siguientes incrementan el contador hasta que expira.
type RateLimiter struct {
	client *goredis.Client

	mu        sync.Mutex
	openUntil time.Time
	failing   bool
}

var _ middleware.RateLimiter = (*RateLimiter)(nil)

func NewRateLimiter(client *goredis.Client) *RateLimiter {
	return &RateLimiter{
		client: client,
	}
}

// INCR + PEXPIRE de forma atomica. Si por algun motivo la clave quedo sin TTL,
// se reasigna para que nunca bloquee de forma permanente.
var rateLimitScript = goredis.NewScript(`
local current = redis.call('INCR', KEYS[1])
if current == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('PTTL', KEYS[1])
if ttl < 0 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
  ttl = tonumber(ARGV[1])
end
return {current, ttl}
`)

// Cortacircuito (DEF-08-02): con Redis caido, cada consulta del limitador tarda lo que tarde en
// fallar (la resolucion del nombre llega a costar ~1.7 s) y una peticion pasa por varios
// limitadores. Se acota cada consulta y, tras un fallo, no se vuelve a consultar Redis durante
// breakerWindow: las peticiones siguen sin limitar (el middleware "falla abierto") pero sin
// esperar. Pasada la ventana, una sola peticion prueba de nuevo.
const (
	queryTimeout  = 300 * time.Millisecond
	breakerWindow = 5 * time.Second
)

// ErrCircuitOpen indica que no se consulto Redis porque falló hace poco.
var ErrCircuitOpen = errors.New("redis rate limiter unavailable (circuit open)")

// gate decide si se puede consultar Redis ahora.
func (l *RateLimiter) gate() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	if now.Before(l.openUntil) {
		return ErrCircuitOpen
	}

	// Si el ultimo intento fallo, solo esta peticion prueba: las demas siguen esperando la ventana.
	if l.failing {
		l.openUntil = now.Add(breakerWindow)
	}

	return nil
}

// record anota el resultado de una consulta a Redis.
func (l *RateLimiter) record(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if err != nil {
		l.failing = true
		l.openUntil = time.Now().Add(breakerWindow)

		return
	}

	l.failing = false
	l.openUntil = time.Time{}
}

func (l *RateLimiter) Allow(
	ctx context.Context,
	key string,
	limit int,
	window time.Duration,
) (middleware.RateDecision, error) {

	if err := l.gate(); err != nil {
		return middleware.RateDecision{}, err
	}

	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	values, err := rateLimitScript.Run(
		ctx,
		l.client,
		[]string{key},
		window.Milliseconds(),
	).Int64Slice()
	l.record(err)

	if err != nil {
		return middleware.RateDecision{}, err
	}

	if len(values) != 2 {
		return middleware.RateDecision{}, fmt.Errorf(
			"unexpected rate limit script result: %v",
			values,
		)
	}

	count := int(values[0])
	retryAfter := time.Duration(values[1]) * time.Millisecond

	if count > limit {
		return middleware.RateDecision{
			Allowed:    false,
			Remaining:  0,
			RetryAfter: retryAfter,
		}, nil
	}

	return middleware.RateDecision{
		Allowed:   true,
		Remaining: limit - count,
	}, nil
}
