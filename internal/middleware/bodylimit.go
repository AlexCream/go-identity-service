package middleware

import (
	"net/http"
)

// DefaultMaxBodyBytes es el tamano maximo del cuerpo de una peticion a identidad. Ningun
// endpoint recibe archivos: el cuerpo mas grande (registro con todos sus campos) ocupa
// menos de 2 KiB.
const DefaultMaxBodyBytes int64 = 64 << 10

// BodyLimit evita que un cuerpo muy grande se lea completo en memoria (COM-RNF-SEG-08).
// Si Content-Length ya excede el maximo responde 413 sin leer nada; si el cuerpo llega
// sin longitud (chunked), MaxBytesReader corta la lectura al llegar al maximo y el
// handler responde 400 invalid_request.
func BodyLimit(maxBytes int64) func(http.Handler) http.Handler {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBodyBytes
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(
			w http.ResponseWriter,
			r *http.Request,
		) {
			if r.ContentLength > maxBytes {
				writeJSONError(
					w,
					http.StatusRequestEntityTooLarge,
					"payload_too_large",
					"Request body is too large",
				)

				return
			}

			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			}

			next.ServeHTTP(w, r)
		})
	}
}
