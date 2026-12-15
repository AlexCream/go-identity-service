package httptransport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/middleware"
	"github.com/google/uuid"
)

type fakeRoleService struct {
	assignFunc func(ctx context.Context, actor, user uuid.UUID, role string) error
	revokeFunc func(ctx context.Context, actor, user uuid.UUID, role string) error
}

func (f *fakeRoleService) ListRoles(
	context.Context,
) ([]application.Role, error) {
	return []application.Role{
		{Name: "ADMINISTRATOR", Description: "Admin"},
		{Name: "TOURIST", Description: "Turista"},
	}, nil
}

func (f *fakeRoleService) GetUserRoles(
	context.Context,
	uuid.UUID,
) ([]string, error) {
	return []string{"TOURIST"}, nil
}

func (f *fakeRoleService) AssignRole(
	ctx context.Context,
	actor uuid.UUID,
	user uuid.UUID,
	role string,
) error {
	return f.assignFunc(ctx, actor, user, role)
}

func (f *fakeRoleService) RevokeRole(
	ctx context.Context,
	actor uuid.UUID,
	user uuid.UUID,
	role string,
) error {
	return f.revokeFunc(ctx, actor, user, role)
}

func passThrough(next http.Handler) http.Handler { return next }

// roleMux registra las rutas reales, sin autenticacion, para probar el
// enrutado con parametros de ruta.
func roleMux(service roleService) *http.ServeMux {
	mux := http.NewServeMux()

	NewRoleHandler(service).RegisterRoutes(mux, passThrough, passThrough)

	return mux
}

// staffChecker simula los roles de una cuenta para probar el control de acceso real.
type staffChecker struct{ roles []string }

func (c staffChecker) UserHasAnyRole(
	_ context.Context,
	_ uuid.UUID,
	names ...string,
) (bool, error) {
	for _, have := range c.roles {
		for _, want := range names {
			if have == want {
				return true, nil
			}
		}
	}

	return false, nil
}

// El catalogo de roles es solo de ADMINISTRATOR (DEF-073-05-19); las demas rutas de
// roles siguen abiertas al soporte, como dice el contrato.
func TestRoleRoutesAccessByRole(t *testing.T) {
	cases := []struct {
		name  string
		roles []string
		path  string
		want  int
	}{
		{"support lists roles", []string{"SUPPORT"}, "/api/v1/roles", http.StatusForbidden},
		{"tourist lists roles", []string{"TOURIST"}, "/api/v1/roles", http.StatusForbidden},
		{"admin lists roles", []string{"ADMINISTRATOR"}, "/api/v1/roles", http.StatusOK},
		{"support reads user roles", []string{"SUPPORT"}, "/api/v1/users/" + uuid.NewString() + "/roles", http.StatusOK},
		{"tourist reads user roles", []string{"TOURIST"}, "/api/v1/users/" + uuid.NewString() + "/roles", http.StatusForbidden},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checker := staffChecker{roles: tc.roles}

			requireAdmin := middleware.RequireRole(checker, application.AdministratorRole)
			requireStaff := middleware.RequireRole(
				checker,
				application.AdministratorRole,
				application.SupportRole,
			)

			mux := http.NewServeMux()
			NewRoleHandler(&fakeRoleService{}).RegisterRoutes(mux, requireAdmin, requireStaff)

			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req = req.WithContext(middleware.ContextWithUserID(req.Context(), uuid.New()))
			rec := httptest.NewRecorder()

			mux.ServeHTTP(rec, req)

			if rec.Code != tc.want {
				t.Fatalf("expected %d, got %d: %s", tc.want, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestRoleHandlerListRoles(t *testing.T) {
	rec := httptest.NewRecorder()

	roleMux(&fakeRoleService{}).ServeHTTP(
		rec,
		httptest.NewRequest(http.MethodGet, "/api/v1/roles", nil),
	)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	if !strings.Contains(rec.Body.String(), `"name":"ADMINISTRATOR"`) {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}
}

func TestRoleHandlerAssignRole(t *testing.T) {
	actor := uuid.New()
	target := uuid.New()

	service := &fakeRoleService{
		assignFunc: func(
			_ context.Context,
			gotActor, gotTarget uuid.UUID,
			role string,
		) error {
			if gotActor != actor || gotTarget != target || role != "EDITOR" {
				t.Errorf("unexpected args %s %s %s", gotActor, gotTarget, role)
			}

			return nil
		},
	}

	req := httptest.NewRequest(
		http.MethodPut,
		"/api/v1/users/"+target.String()+"/roles/EDITOR",
		nil,
	)
	req = req.WithContext(middleware.ContextWithUserID(req.Context(), actor))
	rec := httptest.NewRecorder()

	roleMux(service).ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}
}

func TestRoleHandlerRevokeRolePassesTheActor(t *testing.T) {
	actor := uuid.New()
	target := uuid.New()

	service := &fakeRoleService{
		revokeFunc: func(
			_ context.Context,
			gotActor, gotTarget uuid.UUID,
			role string,
		) error {
			if gotActor != actor || gotTarget != target || role != "PROPIETARY" {
				t.Errorf("unexpected args %s %s %s", gotActor, gotTarget, role)
			}

			return nil
		},
	}

	req := httptest.NewRequest(
		http.MethodDelete,
		"/api/v1/users/"+target.String()+"/roles/PROPIETARY",
		nil,
	)
	req = req.WithContext(middleware.ContextWithUserID(req.Context(), actor))
	rec := httptest.NewRecorder()

	roleMux(service).ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}
}

func TestRoleHandlerRevokeRoleRequiresAuthentication(t *testing.T) {
	service := &fakeRoleService{
		revokeFunc: func(context.Context, uuid.UUID, uuid.UUID, string) error {
			t.Error("the service must not be called without an actor")

			return nil
		},
	}

	rec := httptest.NewRecorder()

	roleMux(service).ServeHTTP(
		rec,
		httptest.NewRequest(
			http.MethodDelete,
			"/api/v1/users/"+uuid.NewString()+"/roles/PROPIETARY",
			nil,
		),
	)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestRoleHandlerErrors(t *testing.T) {
	target := uuid.New()

	cases := []struct {
		name     string
		method   string
		path     string
		err      error
		wantCode int
		wantBody string
	}{
		{
			"assign unknown role",
			http.MethodPut,
			"/api/v1/users/" + target.String() + "/roles/NOPE",
			application.ErrRoleNotFound,
			http.StatusNotFound,
			`"code":"role_not_found"`,
		},
		{
			"assign unknown user",
			http.MethodPut,
			"/api/v1/users/" + target.String() + "/roles/EDITOR",
			application.ErrTargetUserNotFound,
			http.StatusNotFound,
			`"code":"user_not_found"`,
		},
		{
			"revoke last administrator",
			http.MethodDelete,
			"/api/v1/users/" + target.String() + "/roles/ADMINISTRATOR",
			application.ErrLastAdministrator,
			http.StatusConflict,
			`"code":"last_administrator"`,
		},
		{
			"support cannot assign an internal role",
			http.MethodPut,
			"/api/v1/users/" + target.String() + "/roles/EDITOR",
			application.ErrRoleChangeForbidden,
			http.StatusForbidden,
			`"code":"forbidden"`,
		},
		{
			"support cannot revoke an internal role",
			http.MethodDelete,
			"/api/v1/users/" + target.String() + "/roles/EDITOR",
			application.ErrRoleChangeForbidden,
			http.StatusForbidden,
			`"code":"forbidden"`,
		},
		{
			"invalid user id",
			http.MethodDelete,
			"/api/v1/users/not-a-uuid/roles/EDITOR",
			nil,
			http.StatusBadRequest,
			`"code":"invalid_input"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			service := &fakeRoleService{
				assignFunc: func(context.Context, uuid.UUID, uuid.UUID, string) error {
					return tc.err
				},
				revokeFunc: func(context.Context, uuid.UUID, uuid.UUID, string) error {
					return tc.err
				},
			}

			req := httptest.NewRequest(tc.method, tc.path, nil)
			req = req.WithContext(
				middleware.ContextWithUserID(req.Context(), uuid.New()),
			)
			rec := httptest.NewRecorder()

			roleMux(service).ServeHTTP(rec, req)

			if rec.Code != tc.wantCode {
				t.Fatalf("expected %d, got %d", tc.wantCode, rec.Code)
			}

			if !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Fatalf("unexpected body: %s", rec.Body.String())
			}
		})
	}
}
