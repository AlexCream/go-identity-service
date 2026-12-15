package main

import (
	"github.com/AlexCream/go-identity-service/internal/health"
	"net/http"
	"time"

	httptransport "github.com/AlexCream/go-identity-service/internal/auth/transport/http"
	"github.com/AlexCream/go-identity-service/internal/middleware"
)

// buildRateLimits define los limites de peticiones de la API de autenticacion.
//
// Los valores buscan frenar abuso (fuerza bruta, spam de correos, inundacion) sin
// molestar a un usuario normal. Todos devuelven 429 con Retry-After.
func buildRateLimits(
	limiter middleware.RateLimiter,
	resolver *middleware.ClientIPResolver,
) (httptransport.RateLimits, func(http.Handler) http.Handler) {

	ip := middleware.IPKey(resolver)
	email := middleware.EmailBodyKey()

	limits := httptransport.RateLimits{
		SignUp: middleware.RateLimit(limiter,
			middleware.Rule{Name: "signup:ip", Limit: 20, Window: time.Hour, Key: ip},
		),

		// Por IP frena el barrido de muchas cuentas; por correo, la fuerza bruta
		// contra una sola cuenta desde muchas IPs.
		Login: middleware.RateLimit(limiter,
			middleware.Rule{Name: "login:ip", Limit: 30, Window: 15 * time.Minute, Key: ip},
			middleware.Rule{Name: "login:email", Limit: 10, Window: 15 * time.Minute, Key: email},
		),

		ForgotPassword: middleware.RateLimit(limiter,
			middleware.Rule{Name: "forgot:ip", Limit: 10, Window: time.Hour, Key: ip},
			middleware.Rule{Name: "forgot:email", Limit: 3, Window: time.Hour, Key: email},
		),

		Refresh: middleware.RateLimit(limiter,
			middleware.Rule{Name: "refresh:ip", Limit: 60, Window: time.Minute, Key: ip},
		),

		TokenAction: middleware.RateLimit(limiter,
			middleware.Rule{Name: "token:ip", Limit: 30, Window: time.Hour, Key: ip},
		),

		// Piden la contrasena actual: sin este limite, un access token robado
		// permitiria adivinarla.
		Sensitive: middleware.RateLimit(limiter,
			middleware.Rule{
				Name:   "sensitive:user",
				Limit:  5,
				Window: 15 * time.Minute,
				Key:    middleware.UserKey(),
			},
		),

		// Evita inundar al personal de solicitudes de rol (la repeticion de una
		// solicitud pendiente ya se rechaza, pero tambien las rechazadas se pueden repetir).
		RoleRequest: middleware.RateLimit(limiter,
			middleware.Rule{
				Name:   "rolerequest:user",
				Limit:  5,
				Window: time.Hour,
				Key:    middleware.UserKey(),
			},
		),
	}

	// Limite global por IP como red de seguridad. No aplica a /health (lo sondean
	// balanceadores) ni a los preflight de CORS.
	global := middleware.RateLimit(limiter,
		middleware.Rule{
			Name:   "global:ip",
			Limit:  300,
			Window: time.Minute,
			Key: func(r *http.Request) (string, bool) {
				if r.URL.Path == "/health" || r.URL.Path == health.Path || r.Method == http.MethodOptions {
					return "", false
				}

				return ip(r)
			},
		},
	)

	return limits, global
}
