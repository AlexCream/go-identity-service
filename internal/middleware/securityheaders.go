package middleware

import "net/http"

// SecurityHeaders agrega a todas las respuestas las cabeceras de seguridad de una API JSON
// (PNF-SEG-04, SEC-52; DEF-037-06-02 y DEF-048-09-04): nada se interpreta como otro tipo
// de archivo, ninguna respuesta se incrusta en otra pagina ni ejecuta contenido, no se
// filtra la URL de origen y el navegador solo vuelve por HTTPS.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Strict-Transport-Security", "max-age=31536000")

		next.ServeHTTP(w, r)
	})
}
