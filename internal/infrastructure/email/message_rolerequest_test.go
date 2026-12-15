package email

import (
	"strings"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
)

func TestBuildRoleRequestApprovedMessage(t *testing.T) {
	raw, err := buildRoleRequestResultMessage(
		"TurismoApp <no-reply@example.local>",
		application.RoleRequestResultEmail{
			To:        "ana@example.com",
			Name:      "Ana Pérez",
			RoleLabel: "Propietario de negocio",
			Approved:  true,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	subject, parts := parseMessage(t, raw)

	if !strings.Contains(subject, "fue aprobada") {
		t.Fatalf("unexpected subject %q", subject)
	}

	for _, partType := range []string{"text/plain", "text/html"} {
		body := parts[partType]

		for _, want := range []string{"Ana Pérez", "Propietario de negocio", "aprobada"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s part is missing %q:\n%s", partType, want, body)
			}
		}

		if strings.Contains(body, "Motivo") {
			t.Errorf("%s part must not mention a reason:\n%s", partType, body)
		}
	}
}

func TestBuildRoleRequestRejectedMessage(t *testing.T) {
	email := application.RoleRequestResultEmail{
		To:        "ana@example.com",
		Name:      "Ana Pérez",
		RoleLabel: "Propietario de negocio",
		Approved:  false,
		Reason:    "Falta informacion del negocio",
	}

	raw, err := buildRoleRequestResultMessage("TurismoApp <no-reply@example.local>", email)
	if err != nil {
		t.Fatal(err)
	}

	subject, parts := parseMessage(t, raw)

	if !strings.Contains(subject, "no fue aprobada") {
		t.Fatalf("unexpected subject %q", subject)
	}

	for _, partType := range []string{"text/plain", "text/html"} {
		body := parts[partType]

		for _, want := range []string{"Ana Pérez", "Propietario de negocio", "no fue aprobada", "Motivo", "Falta informacion del negocio"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s part is missing %q:\n%s", partType, want, body)
			}
		}
	}

	// Sin motivo no se muestra la linea "Motivo".
	email.Reason = ""

	raw, err = buildRoleRequestResultMessage("TurismoApp <no-reply@example.local>", email)
	if err != nil {
		t.Fatal(err)
	}

	_, parts = parseMessage(t, raw)

	for partType, body := range parts {
		if strings.Contains(body, "Motivo") {
			t.Errorf("%s part must not show an empty reason:\n%s", partType, body)
		}
	}
}

// El motivo lo escribe el personal: en HTML debe escaparse.
func TestRoleRequestReasonIsEscapedInHTML(t *testing.T) {
	raw, err := buildRoleRequestResultMessage(
		"TurismoApp <no-reply@example.local>",
		application.RoleRequestResultEmail{
			To:        "ana@example.com",
			Name:      "Ana",
			RoleLabel: "Propietario de negocio",
			Reason:    `<script>alert(1)</script>`,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	_, parts := parseMessage(t, raw)

	if strings.Contains(parts["text/html"], "<script>") {
		t.Fatalf("the reason must be escaped in HTML:\n%s", parts["text/html"])
	}
}
