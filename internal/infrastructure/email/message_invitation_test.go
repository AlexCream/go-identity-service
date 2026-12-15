package email

import (
	"strings"
	"testing"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
)

func TestBuildAccountInvitationMessage(t *testing.T) {
	link := "http://localhost:5173/reset-password?token=abc_DEF-123"

	raw, err := buildAccountInvitationMessage(
		"TurismoApp <no-reply@example.local>",
		application.AccountInvitationEmail{
			To:        "ana@example.com",
			Name:      "Ana Pérez",
			RoleLabel: "Publicador",
			Link:      link,
			ExpiresIn: 72 * time.Hour,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	subject, parts := parseMessage(t, raw)

	if !strings.Contains(subject, "Tu cuenta de TurismoApp") {
		t.Fatalf("unexpected subject %q", subject)
	}

	for _, partType := range []string{"text/plain", "text/html"} {
		body := parts[partType]

		for _, want := range []string{"Ana Pérez", "Publicador", "token=abc_DEF-123", "72 horas"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s part is missing %q:\n%s", partType, want, body)
			}
		}
	}
}
