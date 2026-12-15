package health

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func ok(context.Context) error  { return nil }
func bad(context.Context) error { return errors.New("postgres://user:secret@host:5432 fallo") }

func checker(components ...Component) *Checker {
	return &Checker{
		Service:    "identidad",
		Components: components,
		Now:        func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
	}
}

func TestRunEstados(t *testing.T) {
	casos := []struct {
		nombre      string
		componentes []Component
		estado      string
		codigo      int
	}{
		{"todo bien", []Component{{"database", true, ok}, {"smtp", false, ok}}, StatusOK, 200},
		{"falla no critico", []Component{{"database", true, ok}, {"smtp", false, bad}}, StatusDegraded, 200},
		{"falla critico", []Component{{"database", true, bad}, {"smtp", false, ok}}, StatusDown, 503},
		{"critico y no critico", []Component{{"database", true, bad}, {"smtp", false, bad}}, StatusDown, 503},
	}

	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			rec := httptest.NewRecorder()
			checker(c.componentes...).Handler()(rec, httptest.NewRequest(http.MethodGet, Path, nil))

			if rec.Code != c.codigo {
				t.Fatalf("codigo = %d, quiero %d", rec.Code, c.codigo)
			}

			var report Report
			if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
				t.Fatal(err)
			}

			if report.Status != c.estado || report.Service != "identidad" ||
				report.CheckedAt != "2026-01-02T03:04:05Z" {
				t.Fatalf("reporte inesperado: %+v", report)
			}

			if strings.Contains(rec.Body.String(), "secret") {
				t.Fatalf("la respuesta filtra el error interno: %s", rec.Body.String())
			}

			if got := report.Components["database"].Critical; !got {
				t.Fatal("database debe marcarse critico")
			}
		})
	}
}

func TestRunEsParaleloYConTimeout(t *testing.T) {
	lento := func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}

	inicio := time.Now()
	report := checker(
		Component{"a", true, lento},
		Component{"b", false, lento},
	).Run(context.Background())

	if d := time.Since(inicio); d > CheckTimeout+time.Second {
		t.Fatalf("no corrio en paralelo ni respeto el timeout: %v", d)
	}

	if report.Status != StatusDown || report.Components["b"].Status != StatusDown {
		t.Fatalf("reporte inesperado: %+v", report)
	}
}

func TestRunPanico(t *testing.T) {
	report := checker(Component{"x", false, func(context.Context) error { panic("boom") }}).
		Run(context.Background())

	if report.Status != StatusDegraded {
		t.Fatalf("estado = %s", report.Status)
	}
}

func TestTCPCheck(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("sin sockets locales")
	}

	addr := ln.Addr().String()

	if err := TCPCheck(addr)(context.Background()); err != nil {
		t.Fatalf("debia conectar: %v", err)
	}

	ln.Close()

	if err := TCPCheck(addr)(context.Background()); err == nil {
		t.Fatal("debia fallar con el puerto cerrado")
	}
}
