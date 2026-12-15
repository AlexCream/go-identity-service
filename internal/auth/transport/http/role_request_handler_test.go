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

type fakeRoleRequestService struct {
	requestFunc func(ctx context.Context, user uuid.UUID, in application.RoleRequestInput) (*application.RoleRequest, error)
	mineFunc    func(ctx context.Context, user uuid.UUID) ([]application.RoleRequest, error)
	listFunc    func(ctx context.Context, filter application.RoleRequestFilter) (*application.RoleRequestPage, error)
	resolveFunc func(ctx context.Context, actor, id uuid.UUID, approve bool, reason string) (*application.StaffRoleRequest, error)
}

func (f *fakeRoleRequestService) RequestRole(
	ctx context.Context,
	user uuid.UUID,
	in application.RoleRequestInput,
) (*application.RoleRequest, error) {
	return f.requestFunc(ctx, user, in)
}

func (f *fakeRoleRequestService) ListMyRoleRequests(
	ctx context.Context,
	user uuid.UUID,
) ([]application.RoleRequest, error) {
	return f.mineFunc(ctx, user)
}

func (f *fakeRoleRequestService) ListRoleRequests(
	ctx context.Context,
	filter application.RoleRequestFilter,
) (*application.RoleRequestPage, error) {
	return f.listFunc(ctx, filter)
}

func (f *fakeRoleRequestService) ResolveRoleRequest(
	ctx context.Context,
	actor uuid.UUID,
	id uuid.UUID,
	approve bool,
	reason string,
) (*application.StaffRoleRequest, error) {
	return f.resolveFunc(ctx, actor, id, approve, reason)
}

func roleRequestMux(service roleRequestService) *http.ServeMux {
	mux := http.NewServeMux()

	NewRoleRequestHandler(service).RegisterRoutes(mux, passThrough, passThrough)

	return mux
}

func authedRequest(method, path, body string, actor uuid.UUID) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))

	return req.WithContext(middleware.ContextWithUserID(req.Context(), actor))
}

func sampleRoleRequest(user uuid.UUID) *application.RoleRequest {
	return &application.RoleRequest{
		ID:        uuid.New(),
		UserID:    user,
		Role:      "PROPIETARY",
		Note:      "Hotel La Paz",
		Status:    application.RoleRequestPending,
		CreatedAt: time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC),
	}
}

func TestCreateRoleRequest(t *testing.T) {
	user := uuid.New()

	service := &fakeRoleRequestService{
		requestFunc: func(
			_ context.Context,
			got uuid.UUID,
			in application.RoleRequestInput,
		) (*application.RoleRequest, error) {
			if got != user || in.Role != "propietary" || in.Note != "Hotel La Paz" {
				t.Errorf("unexpected args %s %+v", got, in)
			}

			return sampleRoleRequest(user), nil
		},
	}

	rec := httptest.NewRecorder()

	roleRequestMux(service).ServeHTTP(rec, authedRequest(
		http.MethodPost,
		"/api/v1/users/me/role-requests",
		`{"role":"propietary","note":"Hotel La Paz"}`,
		user,
	))

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	for _, want := range []string{
		`"role":"PROPIETARY"`,
		`"status":"PENDING"`,
		`"note":"Hotel La Paz"`,
		`"resolved_at":null`,
		`"resolution_reason":null`,
	} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("missing %s in %s", want, rec.Body.String())
		}
	}
}

// Sin cuerpo se pide el rol por defecto (PROPIETARY) sin nota.
func TestCreateRoleRequestAcceptsAnEmptyBody(t *testing.T) {
	user := uuid.New()

	service := &fakeRoleRequestService{
		requestFunc: func(
			_ context.Context,
			_ uuid.UUID,
			in application.RoleRequestInput,
		) (*application.RoleRequest, error) {
			if in.Role != "" || in.Note != "" {
				t.Errorf("expected empty input, got %+v", in)
			}

			return sampleRoleRequest(user), nil
		},
	}

	rec := httptest.NewRecorder()

	roleRequestMux(service).ServeHTTP(rec, authedRequest(
		http.MethodPost, "/api/v1/users/me/role-requests", "", user,
	))

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestCreateRoleRequestRejectsBadBodies(t *testing.T) {
	service := &fakeRoleRequestService{
		requestFunc: func(context.Context, uuid.UUID, application.RoleRequestInput) (*application.RoleRequest, error) {
			t.Error("the service must not be called")

			return nil, nil
		},
	}

	for name, body := range map[string]string{
		"malformed JSON": `{"role":`,
		"unknown field":  `{"role":"PROPIETARY","admin":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()

			roleRequestMux(service).ServeHTTP(rec, authedRequest(
				http.MethodPost, "/api/v1/users/me/role-requests", body, uuid.New(),
			))

			if rec.Code != http.StatusBadRequest ||
				!strings.Contains(rec.Body.String(), `"code":"invalid_request"`) {
				t.Fatalf("expected 400 invalid_request, got %d: %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestRoleRequestErrorMapping(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		wantCode int
		wantBody string
	}{
		{"pending", application.ErrRoleRequestPending, http.StatusConflict, `"code":"role_request_pending"`},
		{"already assigned", application.ErrRoleAlreadyAssigned, http.StatusConflict, `"code":"role_already_assigned"`},
		{"not allowed", application.ErrRoleRequestNotAllowed, http.StatusForbidden, `"code":"role_request_not_allowed"`},
		{"disabled account", application.ErrUserDisabled, http.StatusForbidden, `"code":"user_disabled"`},
		{"invalid input", application.ErrInvalidInput, http.StatusBadRequest, `"code":"invalid_input"`},
		{"not found", application.ErrRoleRequestNotFound, http.StatusNotFound, `"code":"role_request_not_found"`},
		{"already resolved", application.ErrRoleRequestResolved, http.StatusConflict, `"code":"role_request_already_resolved"`},
		{"inactive requester", application.ErrTargetUserNotActive, http.StatusConflict, `"code":"target_user_not_active"`},
		{"forbidden", application.ErrRoleChangeForbidden, http.StatusForbidden, `"code":"forbidden"`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			service := &fakeRoleRequestService{
				requestFunc: func(context.Context, uuid.UUID, application.RoleRequestInput) (*application.RoleRequest, error) {
					return nil, tc.err
				},
				resolveFunc: func(context.Context, uuid.UUID, uuid.UUID, bool, string) (*application.StaffRoleRequest, error) {
					return nil, tc.err
				},
			}

			for _, path := range []string{
				"/api/v1/users/me/role-requests",
				"/api/v1/role-requests/" + uuid.NewString() + "/approve",
				"/api/v1/role-requests/" + uuid.NewString() + "/reject",
			} {
				rec := httptest.NewRecorder()

				roleRequestMux(service).ServeHTTP(rec, authedRequest(
					http.MethodPost, path, `{}`, uuid.New(),
				))

				if rec.Code != tc.wantCode || !strings.Contains(rec.Body.String(), tc.wantBody) {
					t.Fatalf("%s: expected %d %s, got %d: %s",
						path, tc.wantCode, tc.wantBody, rec.Code, rec.Body.String())
				}
			}
		})
	}
}

func TestListMyRoleRequests(t *testing.T) {
	user := uuid.New()
	now := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	resolver := uuid.New()

	rejected := sampleRoleRequest(user)
	rejected.Status = application.RoleRequestRejected
	rejected.ResolvedAt = &now
	rejected.ResolvedBy = &resolver
	rejected.ResolutionReason = "Falta informacion"

	service := &fakeRoleRequestService{
		mineFunc: func(_ context.Context, got uuid.UUID) ([]application.RoleRequest, error) {
			if got != user {
				t.Errorf("unexpected user %s", got)
			}

			return []application.RoleRequest{*sampleRoleRequest(user), *rejected}, nil
		},
	}

	rec := httptest.NewRecorder()

	roleRequestMux(service).ServeHTTP(rec, authedRequest(
		http.MethodGet, "/api/v1/users/me/role-requests", "", user,
	))

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	body := rec.Body.String()

	if !strings.HasPrefix(body, "[") ||
		!strings.Contains(body, `"status":"REJECTED"`) ||
		!strings.Contains(body, `"resolution_reason":"Falta informacion"`) {
		t.Fatalf("unexpected body: %s", body)
	}

	// El usuario no ve quien lo resolvio.
	if strings.Contains(body, resolver.String()) {
		t.Fatalf("the resolver must not be exposed to the requester: %s", body)
	}
}

func TestListMyRoleRequestsReturnsAnEmptyArray(t *testing.T) {
	service := &fakeRoleRequestService{
		mineFunc: func(context.Context, uuid.UUID) ([]application.RoleRequest, error) {
			return nil, nil
		},
	}

	rec := httptest.NewRecorder()

	roleRequestMux(service).ServeHTTP(rec, authedRequest(
		http.MethodGet, "/api/v1/users/me/role-requests", "", uuid.New(),
	))

	if strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("expected [], got %s", rec.Body.String())
	}
}

func TestListRoleRequestsForStaff(t *testing.T) {
	requester := uuid.New()

	service := &fakeRoleRequestService{
		listFunc: func(
			_ context.Context,
			filter application.RoleRequestFilter,
		) (*application.RoleRequestPage, error) {
			if filter.Status != "pending" || filter.Limit != 10 || filter.Offset != 20 {
				t.Errorf("unexpected filter %+v", filter)
			}

			return &application.RoleRequestPage{
				Items: []application.StaffRoleRequest{{
					RoleRequest: *sampleRoleRequest(requester),
					Requester: application.RoleRequester{
						Name:          "Ana Perez",
						Username:      "ana",
						Email:         "ana@example.com",
						EmailVerified: true,
					},
				}},
				Total:  21,
				Limit:  10,
				Offset: 20,
			}, nil
		},
	}

	rec := httptest.NewRecorder()

	roleRequestMux(service).ServeHTTP(rec, httptest.NewRequest(
		http.MethodGet, "/api/v1/role-requests?status=pending&limit=10&offset=20", nil,
	))

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	for _, want := range []string{
		`"total":21`,
		`"email":"ana@example.com"`,
		`"email_verified":true`,
		`"id":"` + requester.String() + `"`,
		`"resolved_by":null`,
	} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("missing %s in %s", want, rec.Body.String())
		}
	}

	// Un entero mal formado en la paginacion es un error de entrada.
	rec = httptest.NewRecorder()

	roleRequestMux(service).ServeHTTP(rec, httptest.NewRequest(
		http.MethodGet, "/api/v1/role-requests?limit=abc", nil,
	))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}

func TestApproveAndRejectRoleRequest(t *testing.T) {
	actor := uuid.New()
	requestID := uuid.New()

	for _, tc := range []struct {
		action  string
		body    string
		approve bool
		reason  string
	}{
		{"approve", ``, true, ""},
		{"approve", `{"reason":"ok"}`, true, "ok"},
		{"reject", `{"reason":"Falta informacion"}`, false, "Falta informacion"},
		{"reject", ``, false, ""},
	} {
		t.Run(tc.action+" "+tc.body, func(t *testing.T) {
			service := &fakeRoleRequestService{
				resolveFunc: func(
					_ context.Context,
					gotActor, gotID uuid.UUID,
					approve bool,
					reason string,
				) (*application.StaffRoleRequest, error) {
					if gotActor != actor || gotID != requestID ||
						approve != tc.approve || reason != tc.reason {
						t.Errorf("unexpected args %s %s %v %q", gotActor, gotID, approve, reason)
					}

					resolved := sampleRoleRequest(uuid.New())

					if approve {
						resolved.Status = application.RoleRequestApproved
					} else {
						resolved.Status = application.RoleRequestRejected
					}

					now := time.Now()
					resolved.ResolvedAt = &now
					resolved.ResolvedBy = &gotActor

					return &application.StaffRoleRequest{RoleRequest: *resolved}, nil
				},
			}

			rec := httptest.NewRecorder()

			roleRequestMux(service).ServeHTTP(rec, authedRequest(
				http.MethodPost,
				"/api/v1/role-requests/"+requestID.String()+"/"+tc.action,
				tc.body,
				actor,
			))

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
			}

			wantStatus := `"status":"APPROVED"`
			if !tc.approve {
				wantStatus = `"status":"REJECTED"`
			}

			if !strings.Contains(rec.Body.String(), wantStatus) ||
				!strings.Contains(rec.Body.String(), `"resolved_by":"`+actor.String()+`"`) {
				t.Fatalf("unexpected body: %s", rec.Body.String())
			}
		})
	}
}

func TestResolveRoleRequestRejectsBadInput(t *testing.T) {
	service := &fakeRoleRequestService{
		resolveFunc: func(context.Context, uuid.UUID, uuid.UUID, bool, string) (*application.StaffRoleRequest, error) {
			t.Error("the service must not be called")

			return nil, nil
		},
	}

	for name, tc := range map[string]struct {
		path     string
		body     string
		wantCode string
	}{
		"invalid id":    {"/api/v1/role-requests/no-es-uuid/approve", `{}`, `"code":"invalid_input"`},
		"unknown field": {"/api/v1/role-requests/" + uuid.NewString() + "/reject", `{"x":1}`, `"code":"invalid_request"`},
	} {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()

			roleRequestMux(service).ServeHTTP(rec, authedRequest(
				http.MethodPost, tc.path, tc.body, uuid.New(),
			))

			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.wantCode) {
				t.Fatalf("expected 400 %s, got %d: %s", tc.wantCode, rec.Code, rec.Body.String())
			}
		})
	}
}

// Sin usuario autenticado en el contexto, ninguna ruta llega al servicio.
func TestRoleRequestRoutesRequireAnActor(t *testing.T) {
	service := &fakeRoleRequestService{}

	for _, route := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/users/me/role-requests"},
		{http.MethodGet, "/api/v1/users/me/role-requests"},
		{http.MethodPost, "/api/v1/role-requests/" + uuid.NewString() + "/approve"},
		{http.MethodPost, "/api/v1/role-requests/" + uuid.NewString() + "/reject"},
	} {
		rec := httptest.NewRecorder()

		roleRequestMux(service).ServeHTTP(rec, httptest.NewRequest(route.method, route.path, nil))

		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s: expected 401, got %d", route.method, route.path, rec.Code)
		}
	}
}

// Las rutas del viajero usan la autenticacion y las del personal, el filtro de personal.
func TestRoleRequestRoutesUseTheRightMiddleware(t *testing.T) {
	var authCalls, staffCalls int

	mark := func(counter *int) func(http.Handler) http.Handler {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				*counter++

				w.WriteHeader(http.StatusTeapot)
			})
		}
	}

	mux := http.NewServeMux()

	NewRoleRequestHandler(&fakeRoleRequestService{}).RegisterRoutes(mux, mark(&authCalls), mark(&staffCalls))

	id := uuid.NewString()

	for _, route := range []struct {
		method, path string
		wantAuth     bool
	}{
		{http.MethodPost, "/api/v1/users/me/role-requests", true},
		{http.MethodGet, "/api/v1/users/me/role-requests", true},
		{http.MethodGet, "/api/v1/role-requests", false},
		{http.MethodPost, "/api/v1/role-requests/" + id + "/approve", false},
		{http.MethodPost, "/api/v1/role-requests/" + id + "/reject", false},
	} {
		authCalls, staffCalls = 0, 0

		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(route.method, route.path, nil))

		if rec.Code != http.StatusTeapot {
			t.Fatalf("%s %s: the middleware was not applied (%d)", route.method, route.path, rec.Code)
		}

		if (route.wantAuth && authCalls != 1) || (!route.wantAuth && staffCalls != 1) ||
			authCalls+staffCalls != 1 {
			t.Errorf("%s %s: auth=%d staff=%d", route.method, route.path, authCalls, staffCalls)
		}
	}
}

// El limite de solicitudes corre despues de la autenticacion y evita ejecutar el handler.
func TestRoleRequestRateLimit(t *testing.T) {
	limit := middleware.RateLimit(denyAll{}, middleware.Rule{
		Name:   "rolerequest",
		Limit:  1,
		Window: time.Minute,
		Key:    func(*http.Request) (string, bool) { return "x", true },
	})

	mux := http.NewServeMux()

	NewRoleRequestHandler(&fakeRoleRequestService{}).
		WithRateLimits(RateLimits{RoleRequest: limit}).
		RegisterRoutes(mux, middleware.RequireAuth(acceptAllValidator{}), passThrough)

	// Autenticado: se aplica el limite (el servicio nunca se ejecuta: tiene funciones nil).
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/me/role-requests", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer valido")
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rec.Code)
	}

	// Sin token: 401, no 429.
	rec = httptest.NewRecorder()

	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/users/me/role-requests", strings.NewReader(`{}`)))

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 before rate limiting, got %d", rec.Code)
	}
}

// Todos los handlers conviven en un mismo mux: un patron repetido o ambiguo haria
// panic al registrar las rutas y el servicio no arrancaria.
func TestAllRoutesRegisterTogether(t *testing.T) {
	mux := http.NewServeMux()

	NewHandler(&fakeSessionService{}).RegisterRoutes(mux, passThrough)
	NewRoleHandler(&fakeRoleService{}).RegisterRoutes(mux, passThrough, passThrough)
	NewAdminUserHandler(nil).RegisterRoutes(mux, passThrough)
	NewRoleRequestHandler(&fakeRoleRequestService{}).RegisterRoutes(mux, passThrough, passThrough)
}
