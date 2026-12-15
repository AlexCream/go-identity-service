package middleware

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/google/uuid"
)

// RoleChecker es implementado por postgres.RoleRepository.
type RoleChecker interface {
	UserHasAnyRole(
		ctx context.Context,
		userID uuid.UUID,
		roleNames ...string,
	) (bool, error)
}

// RequireRole exige que el usuario autenticado tenga alguno de los roles.
// Debe usarse despues de RequireAuth. Los roles se consultan en la base de
// datos en cada peticion para que una revocacion surta efecto de inmediato.
func RequireRole(
	checker RoleChecker,
	roleNames ...string,
) func(http.Handler) http.Handler {

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(
			w http.ResponseWriter,
			r *http.Request,
		) {
			userID, ok := UserIDFromContext(r.Context())
			if !ok {
				writeUnauthorized(
					w,
					"unauthorized",
					"Authentication required",
				)

				return
			}

			allowed, err := checker.UserHasAnyRole(
				r.Context(),
				userID,
				roleNames...,
			)
			if err != nil {
				slog.ErrorContext(
					r.Context(),
					"role check failed",
					"user_id", userID,
					"error", err,
				)

				writeJSONError(
					w,
					http.StatusInternalServerError,
					"internal_error",
					"Internal server error",
				)

				return
			}

			if !allowed {
				// Rastro de los intentos de usar funciones de otro rol (COM-RNF-SEG-07).
				slog.WarnContext(
					r.Context(),
					"security: forbidden",
					"user_id", userID,
					"method", r.Method,
					"path", r.URL.Path,
				)

				writeJSONError(
					w,
					http.StatusForbidden,
					"forbidden",
					"You do not have permission to perform this action",
				)

				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func writeJSONError(
	w http.ResponseWriter,
	status int,
	code string,
	message string,
) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)

	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}
