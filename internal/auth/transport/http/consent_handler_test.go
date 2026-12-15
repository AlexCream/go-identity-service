package httptransport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/middleware"
	"github.com/google/uuid"
)

type fakeConsentService struct {
	listFunc   func(ctx context.Context, userID uuid.UUID) ([]application.ConsentStatus, error)
	acceptFunc func(ctx context.Context, userID uuid.UUID, types []string) ([]application.ConsentStatus, error)
}

func (f *fakeConsentService) ListConsents(
	ctx context.Context,
	userID uuid.UUID,
) ([]application.ConsentStatus, error) {
	return f.listFunc(ctx, userID)
}

func (f *fakeConsentService) AcceptConsents(
	ctx context.Context,
	userID uuid.UUID,
	types []string,
) ([]application.ConsentStatus, error) {
	return f.acceptFunc(ctx, userID, types)
}

func TestListConsentsReportsPending(t *testing.T) {
	id := uuid.New()
	accepted := "2026-11-17"

	service := &fakeConsentService{
		listFunc: func(_ context.Context, userID uuid.UUID) ([]application.ConsentStatus, error) {
			if userID != id {
				t.Errorf("unexpected user %s", userID)
			}

			return []application.ConsentStatus{
				{Type: "TERMS", CurrentVersion: "2027-01-01", AcceptedVersion: &accepted, Pending: true},
				{Type: "PRIVACY_NOTICE", CurrentVersion: "2026-11-17", AcceptedVersion: &accepted},
			}, nil
		},
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/users/me/consents", nil)
	req = req.WithContext(middleware.ContextWithUserID(req.Context(), id))
	rec := httptest.NewRecorder()

	NewConsentHandler(service).List(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var body consentListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}

	if !body.Pending || len(body.Items) != 2 || body.Items[0].CurrentVersion != "2027-01-01" {
		t.Fatalf("unexpected body %s", rec.Body.String())
	}
}

func TestAcceptConsentsAcceptsEmptyBodyAndTypes(t *testing.T) {
	id := uuid.New()

	var received [][]string

	service := &fakeConsentService{
		acceptFunc: func(_ context.Context, _ uuid.UUID, types []string) ([]application.ConsentStatus, error) {
			received = append(received, types)

			return []application.ConsentStatus{}, nil
		},
	}

	for _, body := range []string{"", `{"types":["TERMS"]}`, `{"accept_legal":true}`} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/users/me/consents", strings.NewReader(body))
		req = req.WithContext(middleware.ContextWithUserID(req.Context(), id))
		rec := httptest.NewRecorder()

		NewConsentHandler(service).Accept(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("body %q: expected 200, got %d: %s", body, rec.Code, rec.Body.String())
		}
	}

	if len(received) != 3 || received[0] != nil || !slices.Equal(received[1], []string{"TERMS"}) ||
		received[2] != nil {
		t.Fatalf("unexpected types received: %v", received)
	}

	// Campos desconocidos y accept_legal en false se rechazan sin aceptar nada.
	for _, body := range []string{`{"all":true}`, `{"accept_legal":false}`} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/users/me/consents", strings.NewReader(body))
		req = req.WithContext(middleware.ContextWithUserID(req.Context(), id))
		rec := httptest.NewRecorder()

		NewConsentHandler(service).Accept(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body %q: expected 400, got %d", body, rec.Code)
		}
	}

	if len(received) != 3 {
		t.Fatalf("rejected requests must not accept consents: %v", received)
	}
}
