package email

import (
	"bytes"
	"strings"
	"testing"
)

func TestLogoURL(t *testing.T) {
	t.Cleanup(func() { SetMediaBaseURL("") })

	tests := []struct {
		name string
		base string
		want string
	}{
		{"vacia usa la de desarrollo", "", "http://localhost:50304/turismoapp-media/logos/Logo.svg"},
		{"dominio", "https://api.example.com/media", "https://api.example.com/media/logos/Logo.svg"},
		{"quita la barra final", "http://10.0.0.5:50304/media/", "http://10.0.0.5:50304/media/logos/Logo.svg"},
		{"quita espacios", "  https://cdn.example.com/m  ", "https://cdn.example.com/m/logos/Logo.svg"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			SetMediaBaseURL(tt.base)

			if got := logoURL(); got != tt.want {
				t.Fatalf("logoURL() = %q, want %q", got, tt.want)
			}
		})
	}
}

// Todas las plantillas HTML deben tomar el logo de logoURL, sin direcciones escritas a mano.
func TestTemplatesUseConfiguredLogo(t *testing.T) {
	t.Cleanup(func() { SetMediaBaseURL("") })

	SetMediaBaseURL("https://api.example.com/media")

	files, err := templatesFS.ReadDir("templates")
	if err != nil {
		t.Fatalf("read templates: %v", err)
	}

	checked := 0

	for _, file := range files {
		name := file.Name()

		if !strings.HasSuffix(name, ".html") {
			continue
		}

		raw, err := templatesFS.ReadFile("templates/" + name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}

		if strings.Contains(string(raw), "Logo.svg") {
			t.Errorf("%s tiene la URL del logo escrita a mano; usa {{logoURL}}", name)
		}

		tmpl := newTemplate("asunto", strings.TrimSuffix(name, ".html"))

		var out bytes.Buffer

		if err := tmpl.html.Execute(&out, map[string]string{}); err != nil {
			t.Fatalf("render %s: %v", name, err)
		}

		if !strings.Contains(out.String(), `src="https://api.example.com/media/logos/Logo.svg"`) {
			t.Errorf("%s no muestra el logo configurado", name)
		}

		checked++
	}

	if checked == 0 {
		t.Fatal("no se encontro ninguna plantilla HTML")
	}
}
