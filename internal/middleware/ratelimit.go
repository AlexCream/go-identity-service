package middleware

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// RateDecision es el resultado de consumir un intento.
type RateDecision struct {
	Allowed    bool
	Remaining  int
	RetryAfter time.Duration
}

// RateLimiter cuenta intentos por clave dentro de una ventana de tiempo.
// Esta implementado por redis.RateLimiter.
type RateLimiter interface {
	Allow(
		ctx context.Context,
		key string,
		limit int,
		window time.Duration,
	) (RateDecision, error)
}

// KeyFunc devuelve el sujeto al que se le cuenta el intento (IP, correo,
// usuario). Si ok es false, la regla no aplica a esa peticion.
type KeyFunc func(r *http.Request) (subject string, ok bool)

// Rule es un limite: como maximo Limit peticiones por Window y por sujeto.
type Rule struct {
	Name   string
	Limit  int
	Window time.Duration
	Key    KeyFunc
}

// RateLimit aplica las reglas en orden y responde 429 con Retry-After en cuanto
// una se excede. Si el limitador falla (p. ej. Redis caido) la peticion se deja
// pasar y se registra el error: un fallo de infraestructura no debe tumbar la API.
func RateLimit(
	limiter RateLimiter,
	rules ...Rule,
) func(http.Handler) http.Handler {

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(
			w http.ResponseWriter,
			r *http.Request,
		) {
			for _, rule := range rules {
				subject, ok := rule.Key(r)
				if !ok {
					continue
				}

				decision, err := limiter.Allow(
					r.Context(),
					"ratelimit:"+rule.Name+":"+subject,
					rule.Limit,
					rule.Window,
				)
				if err != nil {
					slog.ErrorContext(
						r.Context(),
						"rate limiter failed, allowing request",
						"rule", rule.Name,
						"error", err,
					)

					continue
				}

				if !decision.Allowed {
					logRateLimited(r, rule.Name, subject)
					writeTooManyRequests(w, decision.RetryAfter)

					return
				}
			}

			next.ServeHTTP(w, r)
		})
	}
}

// logRateLimited deja en el registro cada peticion frenada por un limite, para que el
// administrador vea desde el monitoreo la fuerza bruta y el abuso (COM-RNF-SEG-07). Solo
// se anota el sujeto de las reglas por IP: en las de correo o usuario el sujeto es un
// hash o un identificador interno que no ayuda a detectar el ataque.
func logRateLimited(r *http.Request, rule string, subject string) {
	attrs := []any{"rule", rule, "method", r.Method, "path", r.URL.Path}

	if strings.HasSuffix(rule, ":ip") {
		attrs = append(attrs, "ip", subject)
	}

	slog.WarnContext(r.Context(), "security: rate limit exceeded", attrs...)
}

func writeTooManyRequests(w http.ResponseWriter, retryAfter time.Duration) {
	seconds := int(math.Ceil(retryAfter.Seconds()))

	if seconds < 1 {
		seconds = 1
	}

	w.Header().Set("Retry-After", strconv.Itoa(seconds))

	writeJSONError(
		w,
		http.StatusTooManyRequests,
		"too_many_requests",
		"Too many requests, try again later",
	)
}

// IPKey limita por IP del cliente.
func IPKey(resolver *ClientIPResolver) KeyFunc {
	return func(r *http.Request) (string, bool) {
		return resolver.ClientIP(r), true
	}
}

// UserKey limita por usuario autenticado. Debe ir despues de RequireAuth.
func UserKey() KeyFunc {
	return func(r *http.Request) (string, bool) {
		id, ok := UserIDFromContext(r.Context())
		if !ok {
			return "", false
		}

		return id.String(), true
	}
}

const maxBodyForKey = 64 << 10

// EmailBodyKey limita por el campo "email" del cuerpo JSON. El correo se guarda
// como hash para no dejar datos personales en las claves de Redis. El cuerpo se
// restituye intacto para el handler.
func EmailBodyKey() KeyFunc {
	return func(r *http.Request) (string, bool) {
		if r.Body == nil {
			return "", false
		}

		original := r.Body

		buffer, err := io.ReadAll(io.LimitReader(original, maxBodyForKey))
		if err != nil {
			return "", false
		}

		r.Body = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.MultiReader(bytes.NewReader(buffer), original),
			Closer: original,
		}

		var payload struct {
			Email string `json:"email"`
		}

		if err := json.Unmarshal(buffer, &payload); err != nil {
			return "", false
		}

		email := strings.ToLower(strings.TrimSpace(payload.Email))
		if email == "" {
			return "", false
		}

		sum := sha256.Sum256([]byte(email))

		return hex.EncodeToString(sum[:16]), true
	}
}

// Passthrough es un middleware que no hace nada (limites desactivados).
func Passthrough(next http.Handler) http.Handler {
	return next
}
