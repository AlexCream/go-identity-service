package httptransport

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

type fakeJWKS struct {
	body []byte
	err  error
}

func (f fakeJWKS) JWKS() ([]byte, error) { return f.body, f.err }

func TestJWKSEndpointIsPublicAndCacheable(t *testing.T) {
	mux := http.NewServeMux()

	RegisterJWKS(mux, fakeJWKS{body: []byte(`{"keys":[]}`)})

	rec := httptest.NewRecorder()

	// Sin Authorization: es publico.
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	if rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("unexpected content type %q", rec.Header().Get("Content-Type"))
	}

	if rec.Header().Get("Cache-Control") != "public, max-age=300" {
		t.Fatalf("unexpected cache control %q", rec.Header().Get("Cache-Control"))
	}

	if rec.Body.String() != `{"keys":[]}` {
		t.Fatalf("unexpected body %s", rec.Body.String())
	}

	// Solo GET.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/.well-known/jwks.json", nil))

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
}

func TestJWKSEndpointReportsProviderErrors(t *testing.T) {
	mux := http.NewServeMux()

	RegisterJWKS(mux, fakeJWKS{err: errors.New("boom")})

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec.Code)
	}
}
