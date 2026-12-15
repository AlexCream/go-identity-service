package middleware

import (
	"net/http"
	"strings"
)

// CORS habilita peticiones desde los origenes indicados ("*" permite todos).
func CORS(
	allowedOrigins []string,
) func(http.Handler) http.Handler {

	allowAll := false
	allowed := make(map[string]struct{}, len(allowedOrigins))

	for _, origin := range allowedOrigins {
		origin = strings.TrimSpace(origin)

		switch origin {
		case "":
		case "*":
			allowAll = true
		default:
			allowed[origin] = struct{}{}
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(
			w http.ResponseWriter,
			r *http.Request,
		) {
			origin := r.Header.Get("Origin")

			if origin != "" {
				w.Header().Add("Vary", "Origin")

				_, ok := allowed[origin]

				if allowAll || ok {
					w.Header().Set(
						"Access-Control-Allow-Origin",
						origin,
					)
				}
			}

			isPreflight := r.Method == http.MethodOptions &&
				r.Header.Get("Access-Control-Request-Method") != ""

			if isPreflight {
				h := w.Header()

				h.Set(
					"Access-Control-Allow-Methods",
					"GET, POST, PUT, PATCH, DELETE, OPTIONS",
				)
				h.Set(
					"Access-Control-Allow-Headers",
					"Authorization, Content-Type",
				)
				h.Set("Access-Control-Max-Age", "600")

				w.WriteHeader(http.StatusNoContent)

				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
