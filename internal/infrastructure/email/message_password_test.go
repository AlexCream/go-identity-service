package email

import (
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
)

// parseMessage devuelve el asunto decodificado y las partes por tipo MIME.
func parseMessage(t *testing.T, raw []byte) (string, map[string]string) {
	t.Helper()

	msg, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatalf("parse message: %v", err)
	}

	subject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	if err != nil {
		t.Fatalf("decode subject: %v", err)
	}

	_, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}

	reader := multipart.NewReader(msg.Body, params["boundary"])
	parts := map[string]string{}

	for {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			break
		}

		if err != nil {
			t.Fatal(err)
		}

		body, err := io.ReadAll(quotedprintable.NewReader(part))
		if err != nil {
			t.Fatal(err)
		}

		partType, _, _ := mime.ParseMediaType(part.Header.Get("Content-Type"))
		parts[partType] = string(body)
	}

	return subject, parts
}

func TestBuildPasswordResetMessage(t *testing.T) {
	link := "http://localhost:5173/reset-password?token=abc_DEF-123"

	raw, err := buildPasswordResetMessage(
		"TurismoApp <no-reply@example.local>",
		application.PasswordResetEmail{
			To:        "ana@example.com",
			Name:      "Ana Pérez",
			Link:      link,
			ExpiresIn: 30 * time.Minute,
		},
	)
	if err != nil {
		t.Fatalf("build message: %v", err)
	}

	subject, parts := parseMessage(t, raw)

	if !strings.Contains(subject, "contraseña") {
		t.Fatalf("unexpected subject %q", subject)
	}

	for _, partType := range []string{"text/plain", "text/html"} {
		body := parts[partType]

		if !strings.Contains(body, "Ana Pérez") ||
			!strings.Contains(body, "30 minutos") ||
			!strings.Contains(body, "token=abc_DEF-123") {
			t.Errorf("%s part is missing name, expiration or token:\n%s", partType, body)
		}
	}
}

func TestBuildPasswordChangedMessage(t *testing.T) {
	raw, err := buildPasswordChangedMessage(
		"TurismoApp <no-reply@example.local>",
		application.PasswordChangedEmail{
			To:   "ana@example.com",
			Name: "Ana Pérez",
		},
	)
	if err != nil {
		t.Fatalf("build message: %v", err)
	}

	subject, parts := parseMessage(t, raw)

	if !strings.Contains(subject, "cambiada") {
		t.Fatalf("unexpected subject %q", subject)
	}

	for _, partType := range []string{"text/plain", "text/html"} {
		if !strings.Contains(parts[partType], "Ana Pérez") {
			t.Errorf("%s part does not contain the name", partType)
		}
	}

	// Es un aviso: nunca debe incluir enlaces ni tokens.
	if strings.Contains(parts["text/plain"], "http") {
		t.Error("password changed notice must not contain links")
	}
}
