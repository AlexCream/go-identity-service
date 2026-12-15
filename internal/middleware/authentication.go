package middleware

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/logging"
	"github.com/AlexCream/go-identity-service/internal/requestinfo"
	"github.com/google/uuid"
)

type contextKey struct{}

var userIDKey contextKey

// AccessTokenValidator es implementado por security.JWTManager.
type AccessTokenValidator interface {
	ValidateAccessToken(
		token string,
	) (*application.AccessTokenClaims, error)
}

// ContextWithUserID guarda el ID del usuario autenticado en el contexto.
func ContextWithUserID(
	ctx context.Context,
	id uuid.UUID,
) context.Context {
	return context.WithValue(ctx, userIDKey, id)
}

type sessionKey struct{}

// ContextWithSessionID guarda la sesion de la que viene el access token.
func ContextWithSessionID(ctx context.Context, id uuid.UUID) context.Context {
	return context.WithValue(ctx, sessionKey{}, id)
}

// SessionIDFromContext devuelve la sesion del access token, si el token la trae.
func SessionIDFromContext(ctx context.Context) (uuid.UUID, bool) {
	id, ok := ctx.Value(sessionKey{}).(uuid.UUID)

	return id, ok
}

// UserIDFromContext devuelve el usuario autenticado, si existe.
func UserIDFromContext(
	ctx context.Context,
) (uuid.UUID, bool) {
	id, ok := ctx.Value(userIDKey).(uuid.UUID)

	return id, ok
}

// RequireAuth exige un header "Authorization: Bearer <jwt>" valido.
func RequireAuth(
	validator AccessTokenValidator,
) func(http.Handler) http.Handler {

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(
			w http.ResponseWriter,
			r *http.Request,
		) {
			scheme, token, found := strings.Cut(
				r.Header.Get("Authorization"),
				" ",
			)

			token = strings.TrimSpace(token)

			if !found ||
				!strings.EqualFold(scheme, "Bearer") ||
				token == "" {

				writeUnauthorized(
					w,
					"missing_token",
					"Missing or malformed Authorization header",
				)

				return
			}

			claims, err := validator.ValidateAccessToken(token)
			if err != nil {
				writeUnauthorized(
					w,
					"invalid_token",
					"Invalid or expired access token",
				)

				return
			}

			ctx := ContextWithUserID(
				r.Context(),
				claims.UserID,
			)
			ctx = requestinfo.WithActorID(ctx, claims.UserID.String())
			ctx = logging.WithUserID(ctx, claims.UserID.String())

			// Los tokens emitidos antes de DEF-063 traen un "jti" que no es una sesion.
			if sessionID, err := uuid.Parse(claims.TokenID); err == nil {
				ctx = ContextWithSessionID(ctx, sessionID)
			}

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func writeUnauthorized(
	w http.ResponseWriter,
	code string,
	message string,
) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("WWW-Authenticate", "Bearer")
	w.WriteHeader(http.StatusUnauthorized)

	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}
