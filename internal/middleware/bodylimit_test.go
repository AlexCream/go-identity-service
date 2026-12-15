package middleware

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBodyLimitRejectsLargeContentLength(t *testing.T) {
	called := false
	handler := BodyLimit(1024)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(make([]byte, 2048)))
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rec.Code)
	}

	if called {
		t.Fatal("the handler must not run when the body is too large")
	}

	if !strings.Contains(rec.Body.String(), "payload_too_large") {
		t.Fatalf("body = %s, want payload_too_large", rec.Body.String())
	}
}

func TestBodyLimitCutsChunkedBody(t *testing.T) {
	var readErr error

	handler := BodyLimit(1024)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, readErr = io.ReadAll(r.Body)
	}))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(make([]byte, 4096)))
	req.ContentLength = -1
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if readErr == nil {
		t.Fatal("reading more than the limit must fail")
	}
}

func TestBodyLimitAllowsSmallBody(t *testing.T) {
	var got []byte

	handler := BodyLimit(1024)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
	}))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"a@b.c"}`))
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if string(got) != `{"email":"a@b.c"}` {
		t.Fatalf("body = %q", got)
	}
}
