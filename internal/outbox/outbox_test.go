package outbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
)

type fakeTokens struct {
	audience string
}

func (f *fakeTokens) GenerateServiceToken(audience string) (string, error) {
	f.audience = audience

	return "service-token", nil
}

func TestContentSenderPostsTheNotice(t *testing.T) {
	userID := uuid.New()

	var gotPath, gotAuth, gotMethod string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath, gotAuth = r.Method, r.URL.Path, r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	tokens := &fakeTokens{}
	sender := NewContentSender(server.URL+"/", tokens)

	if err := sender.Send(context.Background(), Event{Type: EventOwnerAccessRevoked, UserID: userID}); err != nil {
		t.Fatal(err)
	}

	if gotMethod != http.MethodPost || gotPath != "/api/v1/internal/owners/"+userID.String()+"/revoke" {
		t.Errorf("request: %s %s", gotMethod, gotPath)
	}

	if gotAuth != "Bearer service-token" || tokens.audience != ContentAudience {
		t.Errorf("auth: %q, audience %q", gotAuth, tokens.audience)
	}
}

func TestContentSenderFailsOnNon2xx(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer server.Close()

	sender := NewContentSender(server.URL, &fakeTokens{})

	if err := sender.Send(context.Background(), Event{Type: EventOwnerAccessRevoked, UserID: uuid.New()}); err == nil {
		t.Fatal("a 401 must be reported as an error")
	}

	if err := sender.Send(context.Background(), Event{Type: "unknown", UserID: uuid.New()}); err == nil {
		t.Fatal("an unknown event type must be an error")
	}
}

type fakeStore struct {
	events []Event
	errs   []error
}

func (f *fakeStore) ProcessDue(ctx context.Context, limit int, handle func(context.Context, Event) error) (int, error) {
	for _, event := range f.events {
		f.errs = append(f.errs, handle(ctx, event))
	}

	return len(f.events), nil
}

type fakeSender struct{ fail bool }

func (f fakeSender) Send(context.Context, Event) error {
	if f.fail {
		return errors.New("down")
	}

	return nil
}

func TestDispatcherPassesSenderResultToStore(t *testing.T) {
	store := &fakeStore{events: []Event{{ID: 1, Type: EventOwnerAccessRevoked}}}

	(&Dispatcher{Store: store, Sender: fakeSender{fail: true}}).RunOnce(context.Background())
	(&Dispatcher{Store: store, Sender: fakeSender{}}).RunOnce(context.Background())

	if len(store.errs) != 2 || store.errs[0] == nil || store.errs[1] != nil {
		t.Fatalf("results: %v", store.errs)
	}
}

func TestBackoffGrowsAndIsCapped(t *testing.T) {
	cases := map[int]time.Duration{
		0:  30 * time.Second,
		1:  time.Minute,
		2:  2 * time.Minute,
		6:  32 * time.Minute,
		7:  time.Hour,
		50: time.Hour,
	}

	for attempts, want := range cases {
		if got := Backoff(attempts); got != want {
			t.Errorf("Backoff(%d) = %s, want %s", attempts, got, want)
		}
	}
}

// DEF-029-05-02: el aviso de tokens revocados lleva el momento del cambio.
func TestContentSenderPostsTokenRevocation(t *testing.T) {
	userID := uuid.New()
	at := time.Date(2026, 11, 27, 18, 30, 15, 123000000, time.UTC)

	var gotPath, gotType string

	var body map[string]string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotType = r.URL.Path, r.Header.Get("Content-Type")
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	sender := NewContentSender(server.URL, &fakeTokens{})

	err := sender.Send(context.Background(), Event{Type: EventUserTokensRevoked, UserID: userID, CreatedAt: at})
	if err != nil {
		t.Fatal(err)
	}

	if gotPath != "/api/v1/internal/users/"+userID.String()+"/tokens-revoked" || gotType != "application/json" {
		t.Errorf("request: %s (%s)", gotPath, gotType)
	}

	if body["revoked_at"] != "2026-11-27T18:30:15.123Z" {
		t.Errorf("revoked_at = %q", body["revoked_at"])
	}
}

// Una senal en Wake adelanta la siguiente revision sin esperar el intervalo.
func TestDispatcherWakesUpOnSignal(t *testing.T) {
	store := &countingStore{calls: make(chan struct{}, 10)}
	wake := make(chan struct{}, 1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d := &Dispatcher{Store: store, Sender: &fakeSender{}, Interval: time.Hour, Wake: wake}
	go d.Run(ctx)

	<-store.calls // revision inicial

	wake <- struct{}{}

	select {
	case <-store.calls:
	case <-time.After(2 * time.Second):
		t.Fatal("the dispatcher did not wake up")
	}
}

type countingStore struct{ calls chan struct{} }

func (c *countingStore) ProcessDue(context.Context, int, func(context.Context, Event) error) (int, error) {
	c.calls <- struct{}{}

	return 0, nil
}
