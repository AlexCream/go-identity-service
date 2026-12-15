package middleware

import (
	"crypto/subtle"
	"net/http"
	"strings"
)

// RequireInternalToken protege las rutas que solo usan otros servicios de TurismoApp
// (COM-RF-IDE-19): exige "Authorization: Bearer <INTERNAL_API_TOKEN>", comparado en tiempo
// constante. Estas rutas tampoco se publican en el nginx del servidor.
func RequireInternalToken(expected string) func(http.Handler) http.Handler {
	want := []byte(expected)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			scheme, token, found := strings.Cut(r.Header.Get("Authorization"), " ")

			if !found || !strings.EqualFold(scheme, "Bearer") || len(want) == 0 ||
				subtle.ConstantTimeCompare([]byte(strings.TrimSpace(token)), want) != 1 {

				writeUnauthorized(w, "invalid_service_token", "Invalid service credentials")

				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
