package httptransport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/middleware"
	"github.com/google/uuid"
)

type fakeOwners struct {
	err error

	filter application.UserFilter
	target uuid.UUID
	calls  int
}

func (f *fakeOwners) ListOwners(
	_ context.Context,
	filter application.UserFilter,
) (*application.UserPage, error) {
	f.calls++
	f.filter = filter

	if f.err != nil {
		return nil, f.err
	}

	return &application.UserPage{
		Items: []application.AdminUser{{
			ID: uuid.New(), Email: "dueno@example.com", Status: "ACTIVE",
			Roles: []string{"PROPIETARY"},
		}},
		Total:  3,
		Limit:  filter.Limit,
		Offset: filter.Offset,
	}, nil
}

func (f *fakeOwners) GetOwner(
	_ context.Context,
	id uuid.UUID,
) (*application.AdminUser, error) {
	f.calls++
	f.target = id

	if f.err != nil {
		return nil, f.err
	}

	return &application.AdminUser{
		ID:            id,
		Name:          "Dueno",
		Username:      "dueno",
		Email:         "dueno@example.com",
		CountryCode:   "MX",
		Status:        "ACTIVE",
		EmailVerified: true,
		Roles:         []string{"PROPIETARY"},
		CreatedAt:     time.Now(),
	}, nil
}

func ownerMux(service ownerService, guard func(http.Handler) http.Handler) *http.ServeMux {
	mux := http.NewServeMux()

	NewOwnerHandler(service).RegisterRoutes(mux, guard)

	return mux
}

func TestOwnerRoutesAreGuarded(t *testing.T) {
	service := &fakeOwners{}
	mux := ownerMux(service, denyGuard)

	for _, path := range []string{"/api/v1/owners", "/api/v1/owners/" + uuid.NewString()} {
		if rec := send(mux, http.MethodGet, path, ""); rec.Code != http.StatusForbidden {
			t.Errorf("%s: the guard must run, got %d", path, rec.Code)
		}
	}

	if service.calls != 0 {
		t.Fatalf("handlers must not run when the guard denies, got %d calls", service.calls)
	}
}

func TestListOwnersParsesQuery(t *testing.T) {
	service := &fakeOwners{}
	mux := ownerMux(service, asUser(uuid.New()))

	// El rol no se toma de la consulta: lo fija el servicio.
	rec := send(mux, http.MethodGet,
		"/api/v1/owners?q=hotel&status=active&role=administrator&limit=5&offset=10", "")

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	want := application.UserFilter{Query: "hotel", Status: "active", Limit: 5, Offset: 10}

	if service.filter != want {
		t.Fatalf("unexpected filter %+v", service.filter)
	}

	body := rec.Body.String()

	for _, field := range []string{`"total":3`, `"limit":5`, `"offset":10`, `"email":"dueno@example.com"`} {
		if !strings.Contains(body, field) {
			t.Errorf("response must contain %s: %s", field, body)
		}
	}

	for _, field := range []string{`"roles"`, `"last_login_at"`} {
		if strings.Contains(body, field) {
			t.Errorf("response must not expose %s: %s", field, body)
		}
	}

	if rec := send(mux, http.MethodGet, "/api/v1/owners?limit=abc", ""); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid limit: expected 400, got %d", rec.Code)
	}
}

func TestGetOwner(t *testing.T) {
	target := uuid.New()
	service := &fakeOwners{}
	mux := ownerMux(service, asUser(uuid.New()))

	rec := send(mux, http.MethodGet, "/api/v1/owners/"+target.String(), "")

	if rec.Code != http.StatusOK || service.target != target {
		t.Fatalf("expected 200 for %s, got %d: %s", target, rec.Code, rec.Body.String())
	}

	if !strings.Contains(rec.Body.String(), `"id":"`+target.String()+`"`) {
		t.Errorf("response must contain the owner id: %s", rec.Body.String())
	}

	if rec := send(mux, http.MethodGet, "/api/v1/owners/nope", ""); rec.Code != http.StatusBadRequest {
		t.Errorf("bad id: expected 400, got %d", rec.Code)
	}
}

func TestOwnerErrorMapping(t *testing.T) {
	cases := []struct {
		err      error
		wantCode int
		wantBody string
	}{
		{application.ErrInvalidInput, 400, `"code":"invalid_input"`},
		{application.ErrOwnerNotFound, 404, `"code":"owner_not_found"`},
	}

	for _, tc := range cases {
		mux := ownerMux(&fakeOwners{err: tc.err}, asUser(uuid.New()))

		for _, path := range []string{"/api/v1/owners", "/api/v1/owners/" + uuid.NewString()} {
			rec := send(mux, http.MethodGet, path, "")

			if rec.Code != tc.wantCode || !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Errorf("%v (%s): got %d %s", tc.err, path, rec.Code, rec.Body.String())
			}
		}
	}
}

// El editor consulta las cuentas propietarias al registrar un negocio (CU-51); otros
// roles sin acceso de personal reciben 403.
func TestOwnerRoutesAccessByRole(t *testing.T) {
	cases := []struct {
		role string
		want int
	}{
		{"EDITOR", http.StatusOK},
		{"SUPPORT", http.StatusOK},
		{"ADMINISTRATOR", http.StatusOK},
		{"TOURIST", http.StatusForbidden},
		{"PUBLISHER", http.StatusForbidden},
	}

	for _, tc := range cases {
		t.Run(tc.role, func(t *testing.T) {
			guard := middleware.RequireRole(
				staffChecker{roles: []string{tc.role}},
				application.AdministratorRole,
				application.SupportRole,
				application.EditorRole,
			)
			mux := ownerMux(&fakeOwners{}, guard)

			req := httptest.NewRequest(http.MethodGet, "/api/v1/owners", nil)
			req = req.WithContext(middleware.ContextWithUserID(req.Context(), uuid.New()))
			rec := httptest.NewRecorder()

			mux.ServeHTTP(rec, req)

			if rec.Code != tc.want {
				t.Fatalf("expected %d, got %d: %s", tc.want, rec.Code, rec.Body.String())
			}
		})
	}
}
