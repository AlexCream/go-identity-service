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

func TestBuildVerificationMessage(t *testing.T) {
	link := "http://localhost:5173/verify-email?token=abc_DEF-123"

	raw, err := buildVerificationMessage(
		"TurismoApp <no-reply@example.local>",
		application.VerificationEmail{
			To:        "ana@example.com",
			Name:      "Ana Pérez",
			Link:      link,
			ExpiresIn: 30 * time.Minute,
		},
	)
	if err != nil {
		t.Fatalf("build message: %v", err)
	}

	msg, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatalf("parse message: %v", err)
	}

	if msg.Header.Get("To") != "ana@example.com" {
		t.Fatalf("unexpected To: %s", msg.Header.Get("To"))
	}

	decoder := new(mime.WordDecoder)

	subject, err := decoder.DecodeHeader(msg.Header.Get("Subject"))
	if err != nil || !strings.Contains(subject, "Verifica tu correo") {
		t.Fatalf("unexpected subject %q (%v)", subject, err)
	}

	mediaType, params, err := mime.ParseMediaType(
		msg.Header.Get("Content-Type"),
	)
	if err != nil || mediaType != "multipart/alternative" {
		t.Fatalf("unexpected content type %q (%v)", mediaType, err)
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

	for _, partType := range []string{"text/plain", "text/html"} {
		body, ok := parts[partType]
		if !ok {
			t.Fatalf("missing %s part", partType)
		}

		if !strings.Contains(body, "Ana Pérez") {
			t.Errorf("%s part does not contain the user name", partType)
		}

		if !strings.Contains(body, "30 minutos") {
			t.Errorf("%s part does not contain the expiration", partType)
		}
	}

	if !strings.Contains(parts["text/plain"], link) {
		t.Error("text part does not contain the link")
	}

	if !strings.Contains(parts["text/html"], "token=abc_DEF-123") {
		t.Error("html part does not contain the token")
	}
}

func TestHumanDuration(t *testing.T) {
	cases := map[time.Duration]string{
		30 * time.Minute: "30 minutos",
		time.Minute:      "1 minuto",
		time.Hour:        "1 hora",
		2 * time.Hour:    "2 horas",
	}

	for input, want := range cases {
		if got := humanDuration(input); got != want {
			t.Errorf("humanDuration(%v) = %q, want %q", input, got, want)
		}
	}
}

func TestValidateAddressRejectsHeaderInjection(t *testing.T) {
	if err := validateAddress("a@example.com\r\nBcc: x@example.com"); err == nil {
		t.Fatal("expected header injection to be rejected")
	}

	if err := validateAddress("no-es-un-correo"); err == nil {
		t.Fatal("expected invalid address to be rejected")
	}

	if err := validateAddress("ana@example.com"); err != nil {
		t.Fatalf("valid address rejected: %v", err)
	}
}
