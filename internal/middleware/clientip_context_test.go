package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/requestinfo"
)

func TestClientIPContext(t *testing.T) {
	resolver, err := NewClientIPResolver([]string{"10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		remoteAddr string
		forwarded  string
		want       string
	}{
		{"conexion directa", "203.0.113.7:5000", "", "203.0.113.7"},
		{"detras de proxy de confianza", "10.0.0.1:5000", "198.51.100.4", "198.51.100.4"},
		{"cabecera de un cliente sin confianza", "203.0.113.7:5000", "198.51.100.4", "203.0.113.7"},
		{"ipv6", "[2001:db8::1]:5000", "", "2001:db8::1"},
		{"direccion que no es IP", "@", "", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got string

			handler := ClientIPContext(resolver)(http.HandlerFunc(
				func(_ http.ResponseWriter, r *http.Request) {
					got = requestinfo.ClientIP(r.Context())
				},
			))

			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
			req.RemoteAddr = tc.remoteAddr

			if tc.forwarded != "" {
				req.Header.Set("X-Forwarded-For", tc.forwarded)
			}

			handler.ServeHTTP(httptest.NewRecorder(), req)

			if got != tc.want {
				t.Fatalf("IP en el contexto = %q, se esperaba %q", got, tc.want)
			}
		})
	}
}
