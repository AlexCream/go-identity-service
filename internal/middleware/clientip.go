package middleware

import (
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/AlexCream/go-identity-service/internal/requestinfo"
)

// ClientIPResolver obtiene la IP real del cliente.
//
// Detras de un proxy (nginx, balanceador) RemoteAddr es la IP del proxy. Las
// cabeceras X-Forwarded-For solo se leen cuando la conexion viene de un proxy de
// confianza; si no, cualquiera podria falsearlas para evadir los limites.
type ClientIPResolver struct {
	trusted []*net.IPNet
}

// NewClientIPResolver recibe los proxies de confianza como IPs o CIDRs
// (por ejemplo "127.0.0.1", "10.0.0.0/8"). Sin proxies, se usa siempre RemoteAddr.
func NewClientIPResolver(trustedProxies []string) (*ClientIPResolver, error) {
	resolver := &ClientIPResolver{}

	for _, entry := range trustedProxies {
		entry = strings.TrimSpace(entry)

		if entry == "" {
			continue
		}

		if !strings.Contains(entry, "/") {
			if strings.Contains(entry, ":") {
				entry += "/128"
			} else {
				entry += "/32"
			}
		}

		_, network, err := net.ParseCIDR(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy %q: %w", entry, err)
		}

		resolver.trusted = append(resolver.trusted, network)
	}

	return resolver, nil
}

func (c *ClientIPResolver) isTrusted(ip net.IP) bool {
	for _, network := range c.trusted {
		if network.Contains(ip) {
			return true
		}
	}

	return false
}

// ClientIP devuelve la IP del cliente como texto.
func (c *ClientIPResolver) ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}

	remote := net.ParseIP(host)
	if remote == nil {
		return host
	}

	if len(c.trusted) == 0 || !c.isTrusted(remote) {
		return remote.String()
	}

	// La conexion viene de un proxy de confianza: se recorre X-Forwarded-For de
	// derecha a izquierda y se toma la primera IP que no sea de un proxy propio.
	var hops []string

	for _, value := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(value, ",")...)
	}

	for i := len(hops) - 1; i >= 0; i-- {
		ip := net.ParseIP(strings.TrimSpace(hops[i]))

		if ip == nil {
			break
		}

		if !c.isTrusted(ip) {
			return ip.String()
		}
	}

	return remote.String()
}

// ClientIPContext guarda en el contexto de cada peticion la IP real del cliente (ver
// requestinfo), para registrarla en las sesiones. Si no es una IP valida no guarda nada.
func ClientIPContext(resolver *ClientIPResolver) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if ip := net.ParseIP(resolver.ClientIP(r)); ip != nil {
				r = r.WithContext(requestinfo.WithClientIP(r.Context(), ip.String()))
			}

			next.ServeHTTP(w, r)
		})
	}
}
