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

type fakeAdminUsers struct {
	err error

	created application.InternalAccountInput
	sent    bool
	filter  application.UserFilter
	actor   uuid.UUID
	target  uuid.UUID
	status  string
	calls   int
}

func (f *fakeAdminUsers) CreateInternalAccount(
	_ context.Context,
	in application.InternalAccountInput,
) (*application.AdminUser, bool, error) {
	f.calls++
	f.created = in

	if f.err != nil {
		return nil, false, f.err
	}

	return &application.AdminUser{
		ID:        uuid.New(),
		Name:      in.Name,
		Username:  in.Username,
		Email:     in.Email,
		Status:    "ACTIVE",
		Roles:     []string{"EDITOR"},
		CreatedAt: time.Now(),
	}, f.sent, nil
}

func (f *fakeAdminUsers) ResendInvitation(_ context.Context, id uuid.UUID) error {
	f.calls++
	f.target = id

	return f.err
}

func (f *fakeAdminUsers) ListUsers(
	_ context.Context,
	filter application.UserFilter,
) (*application.UserPage, error) {
	f.calls++
	f.filter = filter

	if f.err != nil {
		return nil, f.err
	}

	return &application.UserPage{
		Items:  []application.AdminUser{{ID: uuid.New(), Email: "a@example.com", Status: "ACTIVE"}},
		Total:  41,
		Limit:  filter.Limit,
		Offset: filter.Offset,
	}, nil
}

func (f *fakeAdminUsers) SetUserStatus(
	_ context.Context,
	actor, target uuid.UUID,
	status string,
) error {
	f.calls++
	f.actor, f.target, f.status = actor, target, status

	return f.err
}

func adminMux(service adminUserService, guard func(http.Handler) http.Handler) *http.ServeMux {
	mux := http.NewServeMux()

	NewAdminUserHandler(service).RegisterRoutes(mux, guard)

	return mux
}

func asUser(id uuid.UUID) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(middleware.ContextWithUserID(r.Context(), id)))
		})
	}
}

func denyGuard(http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})
}

func send(mux http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	return rec
}

func TestAdminUserRoutesAreGuarded(t *testing.T) {
	id := uuid.NewString()
	service := &fakeAdminUsers{}
	mux := adminMux(service, denyGuard)

	for _, route := range []struct{ method, path string }{
		{"POST", "/api/v1/admin/users"},
		{"GET", "/api/v1/admin/users"},
		{"PATCH", "/api/v1/admin/users/" + id + "/status"},
		{"POST", "/api/v1/admin/users/" + id + "/invitation"},
	} {
		if rec := send(mux, route.method, route.path, `{}`); rec.Code != http.StatusForbidden {
			t.Errorf("%s %s: the guard must run, got %d", route.method, route.path, rec.Code)
		}
	}

	if service.calls != 0 {
		t.Fatalf("handlers must not run when the guard denies, got %d calls", service.calls)
	}
}

func TestCreateInternalAccountResponse(t *testing.T) {
	service := &fakeAdminUsers{sent: true}
	mux := adminMux(service, asUser(uuid.New()))

	rec := send(mux, http.MethodPost, "/api/v1/admin/users",
		`{"name":"Ana","username":"ana_edit","email":"ana@example.com","role":"EDITOR",
		  "country_code":"MX","residence_state_code":"MX-BCS","preferred_language":"es-MX"}`)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	body := rec.Body.String()

	for _, want := range []string{
		`"invitation_sent":true`, `"roles":["EDITOR"]`, `"email":"ana@example.com"`,
		`"email_verified":false`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("response must contain %s: %s", want, body)
		}
	}

	if strings.Contains(body, "password") {
		t.Errorf("the response must never mention passwords: %s", body)
	}

	if service.created.Role != "EDITOR" || service.created.PreferredLanguage == nil {
		t.Fatalf("request was not mapped: %+v", service.created)
	}

	// Si el correo falla, la cuenta se crea pero se avisa.
	service.sent = false

	rec = send(mux, http.MethodPost, "/api/v1/admin/users",
		`{"name":"Ana","username":"ana_edit2","email":"b@example.com","role":"EDITOR"}`)

	if !strings.Contains(rec.Body.String(), `"invitation_sent":false`) {
		t.Fatalf("a failed email must be reported: %s", rec.Body.String())
	}
}

func TestAdminUserErrorMapping(t *testing.T) {
	cases := []struct {
		err      error
		wantCode int
		wantBody string
	}{
		{application.ErrInvalidInput, 400, `"code":"invalid_input"`},
		{application.ErrEmailAlreadyExists, 409, `"code":"email_already_exists"`},
		{application.ErrUsernameAlreadyExists, 409, `"code":"username_already_exists"`},
		{application.ErrCannotChangeOwnStatus, 409, `"code":"cannot_change_own_status"`},
		{application.ErrLastAdministrator, 409, `"code":"last_administrator"`},
		{application.ErrInvitationNotNeeded, 409, `"code":"invitation_not_needed"`},
		{application.ErrInvitationCooldown, 429, `"code":"invitation_recently_sent"`},
		{application.ErrTargetUserNotFound, 404, `"code":"user_not_found"`},
	}

	id := uuid.NewString()

	for _, tc := range cases {
		mux := adminMux(&fakeAdminUsers{err: tc.err}, asUser(uuid.New()))

		for name, rec := range map[string]*httptest.ResponseRecorder{
			"create": send(mux, http.MethodPost, "/api/v1/admin/users", `{}`),
			"status": send(mux, http.MethodPatch, "/api/v1/admin/users/"+id+"/status", `{"status":"ACTIVE"}`),
			"resend": send(mux, http.MethodPost, "/api/v1/admin/users/"+id+"/invitation", ``),
		} {
			if rec.Code != tc.wantCode || !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Errorf("%v (%s): got %d %s", tc.err, name, rec.Code, rec.Body.String())
			}
		}
	}
}

func TestListUsersParsesQuery(t *testing.T) {
	service := &fakeAdminUsers{}
	mux := adminMux(service, asUser(uuid.New()))

	rec := send(mux, http.MethodGet,
		"/api/v1/admin/users?q=ana&role=editor&status=suspended&limit=10&offset=20", "")

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	want := application.UserFilter{
		Query: "ana", Role: "editor", Status: "suspended", Limit: 10, Offset: 20,
	}

	if service.filter != want {
		t.Fatalf("unexpected filter %+v", service.filter)
	}

	for _, field := range []string{`"total":41`, `"limit":10`, `"offset":20`, `"items":[`} {
		if !strings.Contains(rec.Body.String(), field) {
			t.Errorf("response must contain %s: %s", field, rec.Body.String())
		}
	}

	for _, path := range []string{
		"/api/v1/admin/users?limit=abc",
		"/api/v1/admin/users?offset=x",
	} {
		if rec := send(mux, http.MethodGet, path, ""); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %d", path, rec.Code)
		}
	}
}

func TestSetStatusUsesTheAuthenticatedActor(t *testing.T) {
	actor, target := uuid.New(), uuid.New()
	service := &fakeAdminUsers{}
	mux := adminMux(service, asUser(actor))

	rec := send(mux, http.MethodPatch, "/api/v1/admin/users/"+target.String()+"/status",
		`{"status":"SUSPENDED"}`)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}

	if service.actor != actor || service.target != target || service.status != "SUSPENDED" {
		t.Fatalf("unexpected call %+v", service)
	}

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"bad id":        send(mux, http.MethodPatch, "/api/v1/admin/users/nope/status", `{"status":"ACTIVE"}`),
		"bad body":      send(mux, http.MethodPatch, "/api/v1/admin/users/"+target.String()+"/status", `{"estado":1}`),
		"bad resend id": send(mux, http.MethodPost, "/api/v1/admin/users/nope/invitation", ``),
	} {
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %d", name, rec.Code)
		}
	}
}

func TestResendInvitationAccepted(t *testing.T) {
	target := uuid.New()
	service := &fakeAdminUsers{}
	mux := adminMux(service, asUser(uuid.New()))

	rec := send(mux, http.MethodPost, "/api/v1/admin/users/"+target.String()+"/invitation", ``)

	if rec.Code != http.StatusAccepted || service.target != target {
		t.Fatalf("expected 202 for %s, got %d", target, rec.Code)
	}
}
