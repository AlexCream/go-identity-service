package application_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/auth/security"
	"github.com/AlexCream/go-identity-service/internal/infrastructure/postgres"
	"github.com/AlexCream/go-identity-service/internal/user"
	"github.com/google/uuid"
)

func TestSignUpIntegration(t *testing.T) {
	ctx := context.Background()

	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		t.Skip("DATABASE_URL is not defined")
	}

	// PostgreSQL
	db, err := postgres.NewPool(ctx, databaseURL)
	if err != nil {
		t.Fatalf("connect to postgres: %v", err)
	}

	defer db.Close()

	authService := newTestEnv(t).service

	// Datos únicos para poder ejecutar la prueba varias veces
	suffix := uuid.NewString()[:8]

	req := application.SignUpInput{
		Name:           "Usuario de prueba",
		Username:       "test_" + suffix,
		Email:          "test_" + suffix + "@example.com",
		Password:       "Password123!",
		AgeDeclaration: application.AgeAdult,
		AcceptLegal:    true,
		CountryCode:    "MX",
	}

	state := "MX-BCS"
	req.ResidenceStateCode = &state

	language := "es-MX"
	req.PreferredLanguage = &language

	result, err := authService.SignUp(
		ctx,
		req,
	)

	if err != nil {
		t.Fatalf("signup failed: %v", err)
	}

	if result == nil {
		t.Fatal("signup returned nil result")
	}

	if result.Email != req.Email {
		t.Errorf(
			"expected email %s, got %s",
			req.Email,
			result.Email,
		)
	}

	t.Logf(
		"user successfully created: id=%s email=%s",
		result.ID,
		result.Email,
	)
}

func TestRegistrationRollbackWhenRoleDoesNotExist(
	t *testing.T,
) {
	ctx := context.Background()

	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		t.Skip("DATABASE_URL is not defined")
	}

	db, err := postgres.NewPool(ctx, databaseURL)
	if err != nil {
		t.Fatalf("connect to postgres: %v", err)
	}

	defer db.Close()

	suffix := uuid.NewString()[:8]

	state := "MX-BCS"

	u := &user.User{
		ID: uuid.New(),

		Name: "Rollback Test",

		Username: "rollback_" + suffix,

		Email: "rollback_" +
			suffix +
			"@example.com",

		PasswordHash: "not-a-real-hash",

		CountryCode: "MX",

		ResidenceStateCode: &state,

		Status: "ACTIVE",
	}

	err = postgres.NewRegistrationRepository(db).CreateUserWithRole(
		ctx,
		u,
		"ROLE_THAT_DOES_NOT_EXIST",
		nil,
	)

	if err == nil {
		t.Fatal(
			"expected signup transaction to fail",
		)
	}

	var exists bool

	err = db.QueryRow(
		ctx,
		`
		SELECT EXISTS (
			SELECT 1
			FROM users
			WHERE id = $1
		)
		`,
		u.ID,
	).Scan(&exists)

	if err != nil {
		t.Fatalf(
			"check rollback result: %v",
			err,
		)
	}

	if exists {
		t.Fatal(
			"user remained in database after rollback",
		)
	}

	t.Log(
		"transaction rolled back successfully",
	)
}

func TestLoginIntegration(t *testing.T) {
	ctx := context.Background()

	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		t.Skip("DATABASE_URL is not defined")
	}

	db, err := postgres.NewPool(
		ctx,
		databaseURL,
	)
	if err != nil {
		t.Fatalf(
			"connect to postgres: %v",
			err,
		)
	}

	defer db.Close()

	env := newTestEnv(t)
	authService := env.service
	userRepository := env.users
	jwtManager := newTestJWTManager(t)

	suffix := uuid.NewString()[:8]

	state := "MX-BCS"
	language := "es-MX"

	email :=
		"login_" +
			suffix +
			"@example.com"

	password := "Password123!"

	signUpRequest := application.SignUpInput{
		Name:               "Login Test",
		Username:           "login_" + suffix,
		Email:              email,
		Password:           password,
		AgeDeclaration:     application.AgeAdult,
		AcceptLegal:        true,
		CountryCode:        "MX",
		ResidenceStateCode: &state,
		PreferredLanguage:  &language,
	}

	_, err = authService.SignUp(
		ctx,
		signUpRequest,
	)

	if err != nil {
		t.Fatalf(
			"signup failed: %v",
			err,
		)
	}

	result, err := authService.Login(
		ctx,
		application.LoginInput{
			Email:    email,
			Password: password,
		},
	)

	if err != nil {
		t.Fatalf(
			"login failed: %v",
			err,
		)
	}

	if result == nil {
		t.Fatal("login returned nil result")
	}

	if result.User.Email != email {
		t.Errorf(
			"expected email %s, got %s",
			email,
			result.User.Email,
		)
	}

	if result.User.Email != email {
		t.Errorf(
			"expected email %s, got %s",
			email,
			result.User.Email,
		)
	}

	if result.AccessToken == "" {
		t.Fatal(
			"login returned an empty access token",
		)
	}

	if result.TokenType != "Bearer" {
		t.Fatalf(
			"expected token type Bearer, got %s",
			result.TokenType,
		)
	}

	if result.ExpiresAt.IsZero() {
		t.Fatal(
			"access token expiration was not set",
		)
	}

	storedUser, err := userRepository.FindByEmail(
		ctx,
		email,
	)

	claims, err := jwtManager.ValidateAccessToken(
		result.AccessToken,
	)

	if claims.UserID.String() != result.User.ID {
		t.Fatalf(
			"expected token subject %s, got %s",
			result.User.ID,
			claims.UserID,
		)
	}

	t.Logf(
		"JWT generated successfully for user=%s",
		result.User.ID,
	)

	if err != nil {
		t.Fatalf(
			"validate login access token: %v",
			err,
		)
	}

	if err != nil {
		t.Fatalf(
			"find logged user: %v",
			err,
		)
	}

	if storedUser.LastLoginAt == nil {
		t.Fatal(
			"last_login_at was not updated",
		)
	}

	t.Logf(
		"login successful: user=%s email=%s",
		result.User.ID,
		result.User.Email,
	)

	t.Logf(
		"last login updated: %v",
		storedUser.LastLoginAt,
	)
}

func TestLoginWithWrongPassword(
	t *testing.T,
) {
	ctx := context.Background()

	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		t.Skip("DATABASE_URL is not defined")
	}

	db, err := postgres.NewPool(
		ctx,
		databaseURL,
	)
	if err != nil {
		t.Fatalf(
			"connect to postgres: %v",
			err,
		)
	}

	defer db.Close()

	authService := newTestEnv(t).service

	suffix := uuid.NewString()[:8]

	state := "MX-BCS"

	email :=
		"wrongpassword_" +
			suffix +
			"@example.com"

	_, err = authService.SignUp(
		ctx,
		application.SignUpInput{
			Name:               "Wrong Password Test",
			Username:           "wrong_" + suffix,
			Email:              email,
			Password:           "Password123!",
			AgeDeclaration:     application.AgeAdult,
			AcceptLegal:        true,
			CountryCode:        "MX",
			ResidenceStateCode: &state,
		},
	)

	if err != nil {
		t.Fatalf(
			"signup failed: %v",
			err,
		)
	}

	_, err = authService.Login(
		ctx,
		application.LoginInput{
			Email:    email,
			Password: "IncorrectPassword!",
		},
	)

	if !errors.Is(
		err,
		application.ErrInvalidCredentials,
	) {
		t.Fatalf(
			"expected ErrInvalidCredentials, got %v",
			err,
		)
	}

	t.Log(
		"wrong password rejected correctly",
	)
}

func TestLoginWithUnknownEmail(
	t *testing.T,
) {
	ctx := context.Background()

	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		t.Skip("DATABASE_URL is not defined")
	}

	db, err := postgres.NewPool(
		ctx,
		databaseURL,
	)
	if err != nil {
		t.Fatalf(
			"connect to postgres: %v",
			err,
		)
	}

	defer db.Close()

	authService := newTestEnv(t).service

	_, err = authService.Login(
		ctx,
		application.LoginInput{
			Email:    "does-not-exist@example.com",
			Password: "Password123!",
		},
	)

	if !errors.Is(
		err,
		application.ErrInvalidCredentials,
	) {
		t.Fatalf(
			"expected ErrInvalidCredentials, got %v",
			err,
		)
	}

	t.Log(
		"unknown email rejected correctly",
	)
}

func newTestJWTManager(
	t *testing.T,
) *security.JWTManager {

	t.Helper()

	// Clave determinista: todos los managers de las pruebas validan los mismos tokens.
	seed := sha256.Sum256([]byte("turismoapp-test-signing-key"))

	manager, err := security.NewJWTManager(
		ed25519.NewKeyFromSeed(seed[:]),
		"turismoapp-api",
		15*time.Minute,
	)

	if err != nil {
		t.Fatalf(
			"create JWT manager: %v",
			err,
		)
	}

	return manager
}
