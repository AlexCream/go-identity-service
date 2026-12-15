package httptransport

import (
	"log/slog"
	"net/http"
)

// JWKSProvider devuelve las claves publicas de firma en formato JWKS.
type JWKSProvider interface {
	JWKS() ([]byte, error)
}

// RegisterJWKS publica la clave publica con la que se verifican los access tokens.
// Es publico y cacheable: otros servicios lo consultan para validar tokens sin
// compartir ningun secreto con este.
func RegisterJWKS(mux *http.ServeMux, provider JWKSProvider) {
	mux.HandleFunc("GET /.well-known/jwks.json", func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		body, err := provider.JWKS()
		if err != nil {
			slog.Error("build JWKS failed", "error", err)

			writeError(
				w,
				http.StatusInternalServerError,
				"internal_error",
				"Internal server error",
			)

			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")

		_, _ = w.Write(body)
	})
}
