package httptransport

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
)

type fakeAuthService struct {
	fakeSessionService

	signUpFunc func(
		context.Context,
		application.SignUpInput,
	) (*application.UserResult, error)

	loginFunc func(
		context.Context,
		application.LoginInput,
	) (*application.LoginResult, error)
}

func (f *fakeAuthService) SignUp(
	ctx context.Context,
	req application.SignUpInput,
) (*application.UserResult, error) {

	return f.signUpFunc(
		ctx,
		req,
	)
}

func (f *fakeAuthService) Login(
	ctx context.Context,
	req application.LoginInput,
) (*application.LoginResult, error) {

	return f.loginFunc(
		ctx,
		req,
	)
}

func TestHandlerSignUpSuccess(
	t *testing.T,
) {
	service := &fakeAuthService{
		signUpFunc: func(
			ctx context.Context,
			req application.SignUpInput,
		) (*application.UserResult, error) {

			return &application.UserResult{
				ID:          "test-id",
				Name:        req.Name,
				Username:    req.Username,
				Email:       req.Email,
				CountryCode: req.CountryCode,
			}, nil
		},

		loginFunc: func(
			context.Context,
			application.LoginInput,
		) (*application.LoginResult, error) {

			return nil, nil
		},
	}

	handler := NewHandler(service)

	body := `{
		"name":"Usuario HTTP",
		"username":"usuario_http",
		"email":"usuario@example.com",
		"password":"Password123!",
		"country_code":"MX",
		"residence_state_code":"MX-BCS"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/signup",
		strings.NewReader(body),
	)

	req.Header.Set(
		"Content-Type",
		"application/json",
	)

	rec := httptest.NewRecorder()

	handler.SignUp(
		rec,
		req,
	)

	if rec.Code != http.StatusCreated {
		t.Fatalf(
			"expected status %d, got %d",
			http.StatusCreated,
			rec.Code,
		)
	}

	if !strings.Contains(
		rec.Body.String(),
		`"email":"usuario@example.com"`,
	) {
		t.Fatalf(
			"unexpected response body: %s",
			rec.Body.String(),
		)
	}
}

func TestHandlerLoginSuccess(
	t *testing.T,
) {
	service := &fakeAuthService{
		signUpFunc: func(
			context.Context,
			application.SignUpInput,
		) (*application.UserResult, error) {

			return nil, nil
		},

		loginFunc: func(
			ctx context.Context,
			req application.LoginInput,
		) (*application.LoginResult, error) {

			return &application.LoginResult{
				User: application.UserResult{
					ID:          "test-user-id",
					Name:        "Usuario HTTP",
					Username:    "usuario_http",
					Email:       req.Email,
					CountryCode: "MX",
				},

				TokenResult: application.TokenResult{
					AccessToken:  "test-jwt",
					TokenType:    "Bearer",
					RefreshToken: "test-refresh",
					ExpiresAt: time.Now().
						Add(15 * time.Minute),
				},
			}, nil
		},
	}

	handler := NewHandler(service)

	body := `{
		"email":"usuario@example.com",
		"password":"Password123!"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/login",
		strings.NewReader(body),
	)

	req.Header.Set(
		"Content-Type",
		"application/json",
	)

	rec := httptest.NewRecorder()

	handler.Login(
		rec,
		req,
	)

	if rec.Code != http.StatusOK {
		t.Fatalf(
			"expected status %d, got %d",
			http.StatusOK,
			rec.Code,
		)
	}

	response := rec.Body.String()

	if !strings.Contains(
		response,
		`"access_token":"test-jwt"`,
	) {
		t.Fatalf(
			"access token not found: %s",
			response,
		)
	}

	if !strings.Contains(
		response,
		`"token_type":"Bearer"`,
	) {
		t.Fatalf(
			"token type not found: %s",
			response,
		)
	}
}

func TestHandlerSignUpDuplicateEmail(
	t *testing.T,
) {
	service := &fakeAuthService{
		signUpFunc: func(
			context.Context,
			application.SignUpInput,
		) (*application.UserResult, error) {

			return nil,
				application.ErrEmailAlreadyExists
		},

		loginFunc: func(
			context.Context,
			application.LoginInput,
		) (*application.LoginResult, error) {

			return nil, nil
		},
	}

	handler := NewHandler(service)

	body := `{
		"name":"Usuario",
		"username":"usuario",
		"email":"usuario@example.com",
		"password":"Password123!",
		"country_code":"MX",
		"residence_state_code":"MX-BCS"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/signup",
		strings.NewReader(body),
	)

	rec := httptest.NewRecorder()

	handler.SignUp(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf(
			"expected status %d, got %d",
			http.StatusConflict,
			rec.Code,
		)
	}

	if !strings.Contains(
		rec.Body.String(),
		`"code":"email_already_exists"`,
	) {
		t.Fatalf(
			"unexpected error response: %s",
			rec.Body.String(),
		)
	}
}

func TestHandlerLoginInvalidCredentials(
	t *testing.T,
) {
	service := &fakeAuthService{
		signUpFunc: func(
			context.Context,
			application.SignUpInput,
		) (*application.UserResult, error) {

			return nil, nil
		},

		loginFunc: func(
			context.Context,
			application.LoginInput,
		) (*application.LoginResult, error) {

			return nil,
				application.ErrInvalidCredentials
		},
	}

	handler := NewHandler(service)

	body := `{
		"email":"usuario@example.com",
		"password":"incorrecta"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/login",
		strings.NewReader(body),
	)

	rec := httptest.NewRecorder()

	handler.Login(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf(
			"expected status %d, got %d",
			http.StatusUnauthorized,
			rec.Code,
		)
	}

	if !strings.Contains(
		rec.Body.String(),
		`"code":"invalid_credentials"`,
	) {
		t.Fatalf(
			"unexpected error response: %s",
			rec.Body.String(),
		)
	}
}

func TestHandlerLoginInvalidJSON(
	t *testing.T,
) {
	service := &fakeAuthService{
		signUpFunc: func(
			context.Context,
			application.SignUpInput,
		) (*application.UserResult, error) {

			return nil, nil
		},

		loginFunc: func(
			context.Context,
			application.LoginInput,
		) (*application.LoginResult, error) {

			t.Fatal(
				"Login should not be called",
			)

			return nil, errors.New(
				"unexpected call",
			)
		},
	}

	handler := NewHandler(service)

	body := `{
		"emial":"usuario@example.com",
		"password":"Password123!"
	}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/login",
		strings.NewReader(body),
	)

	rec := httptest.NewRecorder()

	handler.Login(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf(
			"expected status %d, got %d",
			http.StatusBadRequest,
			rec.Code,
		)
	}
}
