package email

import (
	"strings"
	"testing"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
)

const testFrom = "TurismoApp <no-reply@example.local>"

func TestBuildEmailChangeConfirmationMessage(t *testing.T) {
	link := "http://localhost:5173/confirm-email-change?token=abc_DEF-123"

	raw, err := buildEmailChangeConfirmationMessage(
		testFrom,
		application.EmailChangeConfirmationEmail{
			To:        "nuevo@example.com",
			Name:      "Ana Pérez",
			Link:      link,
			ExpiresIn: 30 * time.Minute,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	subject, parts := parseMessage(t, raw)

	if !strings.Contains(subject, "Confirma tu nuevo correo") {
		t.Fatalf("unexpected subject %q", subject)
	}

	for _, partType := range []string{"text/plain", "text/html"} {
		body := parts[partType]

		if !strings.Contains(body, "token=abc_DEF-123") ||
			!strings.Contains(body, "30 minutos") {
			t.Errorf("%s part is missing token or expiration:\n%s", partType, body)
		}
	}
}

func TestBuildEmailChangeNoticeMessages(t *testing.T) {
	requested, err := buildEmailChangeRequestedMessage(
		testFrom,
		application.EmailChangeRequestedNotice{
			To:       "viejo@example.com",
			Name:     "Ana Pérez",
			NewEmail: "n***@example.com",
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	changed, err := buildEmailChangedMessage(
		testFrom,
		application.EmailChangedNotice{
			To:       "viejo@example.com",
			Name:     "Ana Pérez",
			NewEmail: "n***@example.com",
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	for name, raw := range map[string][]byte{
		"requested": requested,
		"changed":   changed,
	} {
		_, parts := parseMessage(t, raw)

		for _, partType := range []string{"text/plain", "text/html"} {
			body := parts[partType]

			if !strings.Contains(body, "n***@example.com") {
				t.Errorf("%s %s: must show the masked new email", name, partType)
			}

			// Los avisos nunca llevan enlaces ni tokens.
			if strings.Contains(body, "token=") {
				t.Errorf("%s %s: must not contain a token", name, partType)
			}
		}
	}
}
