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

func TestUpdateProfileMapsOnlyTheSentFields(t *testing.T) {
	id := uuid.New()

	var received application.ProfileInput

	service := &fakeSessionService{
		updateProfileFunc: func(
			_ context.Context,
			userID uuid.UUID,
			in application.ProfileInput,
		) (*application.UserResult, error) {
			if userID != id {
				t.Errorf("unexpected user %s", userID)
			}

			received = in

			state := "MX-JAL"
			lang := "es-MX"
			year := 1990

			return &application.UserResult{
				ID: id.String(), Name: "Ana", Username: "ana", Email: "ana@example.com",
				CountryCode: "MX", ResidenceStateCode: &state, PreferredLanguage: &lang,
				BirthYear: &year, Roles: []string{"TOURIST"}, CreatedAt: time.Now(),
			}, nil
		},
	}

	req := httptest.NewRequest(
		http.MethodPatch,
		"/api/v1/users/me",
		strings.NewReader(`{"name":"Ana","birth_year":1990,"residence_state_code":""}`),
	)
	req = req.WithContext(middleware.ContextWithUserID(req.Context(), id))
	rec := httptest.NewRecorder()

	NewHandler(service).UpdateProfile(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	if received.Name == nil || *received.Name != "Ana" ||
		received.BirthYear == nil || *received.BirthYear != 1990 ||
		received.ResidenceStateCode == nil || *received.ResidenceStateCode != "" {
		t.Fatalf("sent fields were not mapped: %+v", received)
	}

	if received.Username != nil || received.CountryCode != nil || received.PreferredLanguage != nil {
		t.Fatalf("absent fields must stay nil (unchanged): %+v", received)
	}

	for _, want := range []string{
		`"residence_state_code":"MX-JAL"`, `"preferred_language":"es-MX"`,
		`"birth_year":1990`, `"created_at"`,
	} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("response must contain %s: %s", want, rec.Body.String())
		}
	}
}

// El correo y la contrasena tienen sus propios flujos con confirmacion: el perfil
// no los acepta.
func TestUpdateProfileRejectsEmailPasswordAndUnknownFields(t *testing.T) {
	service := &fakeSessionService{
		updateProfileFunc: func(
			context.Context,
			uuid.UUID,
			application.ProfileInput,
		) (*application.UserResult, error) {
			t.Error("the service must not be called")

			return nil, nil
		},
	}

	for _, body := range []string{
		`{"email":"otro@example.com"}`,
		`{"password":"Nueva12345!"}`,
		`{"roles":["ADMINISTRATOR"]}`,
		`{"status":"ACTIVE"}`,
		`no es json`,
	} {
		req := httptest.NewRequest(http.MethodPatch, "/api/v1/users/me", strings.NewReader(body))
		req = req.WithContext(middleware.ContextWithUserID(req.Context(), uuid.New()))
		rec := httptest.NewRecorder()

		NewHandler(service).UpdateProfile(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %d", body, rec.Code)
		}
	}
}

func TestUpdateProfileErrors(t *testing.T) {
	cases := []struct {
		err      error
		wantCode int
		wantBody string
	}{
		{application.ErrInvalidInput, 400, `"code":"invalid_input"`},
		{application.ErrUsernameAlreadyExists, 409, `"code":"username_already_exists"`},
		{application.ErrUserDisabled, 403, `"code":"user_disabled"`},
		{application.ErrUserNotFound, 401, `"code":"invalid_token"`},
	}

	for _, tc := range cases {
		service := &fakeSessionService{
			updateProfileFunc: func(
				context.Context,
				uuid.UUID,
				application.ProfileInput,
			) (*application.UserResult, error) {
				return nil, tc.err
			},
		}

		req := httptest.NewRequest(http.MethodPatch, "/api/v1/users/me", strings.NewReader(`{"name":"Ana"}`))
		req = req.WithContext(middleware.ContextWithUserID(req.Context(), uuid.New()))
		rec := httptest.NewRecorder()

		NewHandler(service).UpdateProfile(rec, req)

		if rec.Code != tc.wantCode || !strings.Contains(rec.Body.String(), tc.wantBody) {
			t.Errorf("%v: got %d %s", tc.err, rec.Code, rec.Body.String())
		}
	}
}

func TestDeleteAccount(t *testing.T) {
	id := uuid.New()

	cases := []struct {
		name     string
		err      error
		wantCode int
		wantBody string
	}{
		{"success", nil, http.StatusNoContent, ""},
		{"wrong password", application.ErrInvalidCurrentPassword, 400, `"code":"invalid_current_password"`},
		{"last administrator", application.ErrLastAdministrator, 409, `"code":"last_administrator"`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			service := &fakeSessionService{
				deleteAccountFunc: func(_ context.Context, userID uuid.UUID, password string) error {
					if userID != id || password != "secreta" {
						t.Errorf("unexpected args %s %q", userID, password)
					}

					return tc.err
				},
			}

			req := httptest.NewRequest(
				http.MethodDelete,
				"/api/v1/users/me",
				strings.NewReader(`{"current_password":"secreta"}`),
			)
			req = req.WithContext(middleware.ContextWithUserID(req.Context(), id))
			rec := httptest.NewRecorder()

			NewHandler(service).DeleteAccount(rec, req)

			if rec.Code != tc.wantCode || !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Fatalf("got %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}

// Las rutas existen, exigen autenticacion y la baja de cuenta usa el limite
// "sensible" (adivinar la contrasena con un token robado).
func TestProfileRoutes(t *testing.T) {
	mux := http.NewServeMux()

	NewHandler(&fakeSessionService{}).RegisterRoutes(
		mux,
		middleware.RequireAuth(rejectAllValidator{}),
	)

	for _, method := range []string{http.MethodGet, http.MethodPatch, http.MethodDelete} {
		req := httptest.NewRequest(method, "/api/v1/users/me", strings.NewReader(`{}`))
		rec := httptest.NewRecorder()

		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s /users/me: expected 401 without a token, got %d", method, rec.Code)
		}
	}

	limited := http.NewServeMux()

	NewHandler(&fakeSessionService{}).
		WithRateLimits(RateLimits{
			Sensitive: middleware.RateLimit(denyAll{}, middleware.Rule{
				Name: "s", Limit: 1, Window: time.Minute,
				Key: func(*http.Request) (string, bool) { return "x", true },
			}),
		}).
		RegisterRoutes(limited, middleware.RequireAuth(acceptAllValidator{}))

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/users/me", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer valido")
	rec := httptest.NewRecorder()

	limited.ServeHTTP(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("DELETE /users/me must use the sensitive limit, got %d", rec.Code)
	}
}
