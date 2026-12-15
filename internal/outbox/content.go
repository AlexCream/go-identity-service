package outbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ServiceTokenIssuer emite el token con el que este servicio se identifica ante otro.
type ServiceTokenIssuer interface {
	GenerateServiceToken(audience string) (string, error)
}

// ContentAudience es el "aud" que contenido exige en los tokens de servicio.
const ContentAudience = "turismoapp-content"

// ContentSender entrega los avisos al servicio de contenido.
type ContentSender struct {
	baseURL string
	tokens  ServiceTokenIssuer
	client  *http.Client
}

// NewContentSender crea el emisor. baseURL es la direccion interna de contenido, sin
// barra final (ej. http://content:50311).
func NewContentSender(baseURL string, tokens ServiceTokenIssuer) *ContentSender {
	return &ContentSender{
		baseURL: strings.TrimRight(baseURL, "/"),
		tokens:  tokens,
		client:  &http.Client{Timeout: 10 * time.Second},
	}
}

// Send entrega el aviso. Cualquier respuesta que no sea 2xx es un error y se reintenta.
func (s *ContentSender) Send(ctx context.Context, event Event) error {
	var (
		path string
		body io.Reader
	)

	switch event.Type {
	case EventOwnerAccessRevoked:
		path = "/api/v1/internal/owners/" + event.UserID.String() + "/revoke"
	case EventUserTokensRevoked:
		path = "/api/v1/internal/users/" + event.UserID.String() + "/tokens-revoked"

		payload, err := json.Marshal(map[string]string{
			"revoked_at": event.CreatedAt.UTC().Format(time.RFC3339Nano),
		})
		if err != nil {
			return err
		}

		body = bytes.NewReader(payload)
	default:
		return fmt.Errorf("unknown event type %q", event.Type)
	}

	token, err := s.tokens.GenerateServiceToken(ContentAudience)
	if err != nil {
		return fmt.Errorf("service token: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.baseURL+path, body)
	if err != nil {
		return err
	}

	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	req.Header.Set("Authorization", "Bearer "+token)

	res, err := s.client.Do(req)
	if err != nil {
		return err
	}

	defer res.Body.Close()

	if res.StatusCode < 200 || res.StatusCode > 299 {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 512))

		return fmt.Errorf("content responded %d: %s", res.StatusCode, strings.TrimSpace(string(body)))
	}

	return nil
}
