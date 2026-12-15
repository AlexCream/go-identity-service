package middleware

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// memoryLimiter cuenta intentos en memoria (sin expiracion) para las pruebas.
type memoryLimiter struct {
	mu     sync.Mutex
	counts map[string]int
	err    error
	keys   []string
}

func newMemoryLimiter() *memoryLimiter {
	return &memoryLimiter{counts: map[string]int{}}
}

func (m *memoryLimiter) Allow(
	_ context.Context,
	key string,
	limit int,
	window time.Duration,
) (RateDecision, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.err != nil {
		return RateDecision{}, m.err
	}

	m.keys = append(m.keys, key)
	m.counts[key]++

	if m.counts[key] > limit {
		return RateDecision{Allowed: false, RetryAfter: window}, nil
	}

	return RateDecision{Allowed: true, Remaining: limit - m.counts[key]}, nil
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
}

func newIPResolver(t *testing.T, proxies ...string) *ClientIPResolver {
	t.Helper()

	resolver, err := NewClientIPResolver(proxies)
	if err != nil {
		t.Fatal(err)
	}

	return resolver
}

func requestFrom(ip string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.RemoteAddr = ip + ":4321"

	return req
}

func TestRateLimitBlocksAfterLimit(t *testing.T) {
	handler := RateLimit(
		newMemoryLimiter(),
		Rule{Name: "t", Limit: 3, Window: 90 * time.Second, Key: IPKey(newIPResolver(t))},
	)(okHandler())

	for i := 1; i <= 3; i++ {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, requestFrom("203.0.113.1"))

		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200, got %d", i, rec.Code)
		}
	}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, requestFrom("203.0.113.1"))

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec.Code)
	}

	if rec.Header().Get("Retry-After") != "90" {
		t.Fatalf("unexpected Retry-After %q", rec.Header().Get("Retry-After"))
	}

	if !strings.Contains(rec.Body.String(), `"code":"too_many_requests"`) {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}

	// Otra IP no se ve afectada.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, requestFrom("203.0.113.2"))

	if rec.Code != http.StatusOK {
		t.Fatalf("other IP must not be limited, got %d", rec.Code)
	}
}

func TestRateLimitFailsOpenWhenLimiterErrors(t *testing.T) {
	limiter := newMemoryLimiter()
	limiter.err = errors.New("redis down")

	handler := RateLimit(
		limiter,
		Rule{Name: "t", Limit: 1, Window: time.Minute, Key: IPKey(newIPResolver(t))},
	)(okHandler())

	for range 3 {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, requestFrom("203.0.113.1"))

		if rec.Code != http.StatusOK {
			t.Fatalf("must fail open, got %d", rec.Code)
		}
	}
}

func TestRateLimitSkipsRuleWithoutKeyAndStopsAtFirstDenied(t *testing.T) {
	limiter := newMemoryLimiter()

	skip := Rule{
		Name: "skip", Limit: 1, Window: time.Minute,
		Key: func(*http.Request) (string, bool) { return "", false },
	}
	first := Rule{
		Name: "first", Limit: 1, Window: time.Minute,
		Key: func(*http.Request) (string, bool) { return "x", true },
	}
	second := Rule{
		Name: "second", Limit: 100, Window: time.Minute,
		Key: func(*http.Request) (string, bool) { return "x", true },
	}

	handler := RateLimit(limiter, skip, first, second)(okHandler())

	handler.ServeHTTP(httptest.NewRecorder(), requestFrom("203.0.113.1"))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, requestFrom("203.0.113.1"))

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec.Code)
	}

	for _, key := range limiter.keys {
		if strings.Contains(key, "skip") {
			t.Fatalf("skipped rule must not be counted: %v", limiter.keys)
		}
	}

	// La segunda peticion no llego a la regla "second".
	if limiter.counts["ratelimit:second:x"] != 1 {
		t.Fatalf("second rule counted %d times, want 1", limiter.counts["ratelimit:second:x"])
	}
}

func jsonRequest(body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	req.RemoteAddr = "203.0.113.1:1000"

	return req
}

func TestEmailBodyKeyIsCaseInsensitiveHashedAndRestoresBody(t *testing.T) {
	key := EmailBodyKey()

	a, ok := key(jsonRequest(`{"email":"Ana@Example.com","password":"x"}`))
	if !ok {
		t.Fatal("expected a key")
	}

	b, _ := key(jsonRequest(`{"email":"  ana@example.com "}`))

	if a != b {
		t.Fatalf("keys must be equal ignoring case and spaces: %s vs %s", a, b)
	}

	if strings.Contains(a, "ana") {
		t.Fatalf("key must not contain the email in clear: %s", a)
	}

	// El cuerpo sigue disponible para el handler.
	req := jsonRequest(`{"email":"ana@example.com","password":"secreta"}`)

	if _, ok := key(req); !ok {
		t.Fatal("expected a key")
	}

	body, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal(err)
	}

	if string(body) != `{"email":"ana@example.com","password":"secreta"}` {
		t.Fatalf("body was not restored intact: %s", body)
	}
}

func TestEmailBodyKeyIgnoresInvalidPayloads(t *testing.T) {
	key := EmailBodyKey()

	for _, body := range []string{``, `no es json`, `{}`, `{"email":"   "}`} {
		if _, ok := key(jsonRequest(body)); ok {
			t.Errorf("body %q must not produce a key", body)
		}
	}
}

func TestRateLimitByEmailAcrossDifferentIPs(t *testing.T) {
	handler := RateLimit(
		newMemoryLimiter(),
		Rule{Name: "login:email", Limit: 2, Window: time.Minute, Key: EmailBodyKey()},
	)(okHandler())

	send := func(ip string) int {
		req := jsonRequest(`{"email":"victima@example.com"}`)
		req.RemoteAddr = ip + ":1"

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		return rec.Code
	}

	if send("198.51.100.1") != http.StatusOK || send("198.51.100.2") != http.StatusOK {
		t.Fatal("first two attempts must pass")
	}

	if code := send("198.51.100.3"); code != http.StatusTooManyRequests {
		t.Fatalf("a third attempt from a different IP must be blocked, got %d", code)
	}
}

func TestUserKey(t *testing.T) {
	key := UserKey()

	if _, ok := key(httptest.NewRequest(http.MethodGet, "/", nil)); ok {
		t.Fatal("no user in context must skip the rule")
	}

	id := uuid.New()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(ContextWithUserID(req.Context(), id))

	subject, ok := key(req)
	if !ok || subject != id.String() {
		t.Fatalf("expected %s, got %q (%v)", id, subject, ok)
	}
}

func TestClientIPResolver(t *testing.T) {
	cases := []struct {
		name    string
		proxies []string
		remote  string
		xff     []string
		want    string
	}{
		{"direct connection", nil, "203.0.113.9:5000", nil, "203.0.113.9"},
		{
			"untrusted peer cannot spoof X-Forwarded-For",
			[]string{"10.0.0.1"},
			"203.0.113.9:5000",
			[]string{"1.2.3.4"},
			"203.0.113.9",
		},
		{
			"trusted proxy: uses the forwarded client",
			[]string{"10.0.0.1"},
			"10.0.0.1:5000",
			[]string{"198.51.100.7"},
			"198.51.100.7",
		},
		{
			"client-supplied prefix is ignored (right-most untrusted hop)",
			[]string{"10.0.0.1"},
			"10.0.0.1:5000",
			[]string{"6.6.6.6, 198.51.100.7"},
			"198.51.100.7",
		},
		{
			"chain of trusted proxies by CIDR",
			[]string{"10.0.0.0/8"},
			"10.0.0.2:5000",
			[]string{"198.51.100.7", "10.1.1.1"},
			"198.51.100.7",
		},
		{
			"trusted proxy without header falls back to the proxy",
			[]string{"10.0.0.1"},
			"10.0.0.1:5000",
			nil,
			"10.0.0.1",
		},
		{
			"garbage header falls back to the proxy",
			[]string{"10.0.0.1"},
			"10.0.0.1:5000",
			[]string{"no-es-ip"},
			"10.0.0.1",
		},
		{"IPv6", nil, "[2001:db8::1]:5000", nil, "2001:db8::1"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tc.remote

			for _, value := range tc.xff {
				req.Header.Add("X-Forwarded-For", value)
			}

			got := newIPResolver(t, tc.proxies...).ClientIP(req)

			if got != tc.want {
				t.Fatalf("expected %s, got %s", tc.want, got)
			}
		})
	}
}

func TestNewClientIPResolverRejectsInvalidProxy(t *testing.T) {
	if _, err := NewClientIPResolver([]string{"no-es-ip"}); err == nil {
		t.Fatal("expected an error for an invalid trusted proxy")
	}
}
