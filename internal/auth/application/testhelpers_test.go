package application_test

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/auth/security"
	"github.com/AlexCream/go-identity-service/internal/infrastructure/postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// memoryVerificationStore reemplaza a Redis en las pruebas.
type memoryVerificationStore struct {
	mu       sync.Mutex
	tokens   map[string]uuid.UUID
	byUser   map[uuid.UUID]string
	cooldown map[uuid.UUID]bool
}

func newMemoryVerificationStore() *memoryVerificationStore {
	return &memoryVerificationStore{
		tokens:   map[string]uuid.UUID{},
		byUser:   map[uuid.UUID]string{},
		cooldown: map[uuid.UUID]bool{},
	}
}

func (s *memoryVerificationStore) Save(
	_ context.Context,
	userID uuid.UUID,
	hash string,
	_ time.Duration,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if previous, ok := s.byUser[userID]; ok {
		delete(s.tokens, previous)
	}

	s.tokens[hash] = userID
	s.byUser[userID] = hash

	return nil
}

func (s *memoryVerificationStore) Consume(
	_ context.Context,
	hash string,
) (uuid.UUID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	userID, ok := s.tokens[hash]
	if !ok {
		return uuid.Nil, application.ErrTokenNotFound
	}

	delete(s.tokens, hash)
	delete(s.byUser, userID)

	return userID, nil
}

func (s *memoryVerificationStore) CooldownRemaining(
	_ context.Context,
	_ uuid.UUID,
) (time.Duration, error) {
	return 42 * time.Second, nil
}

func (s *memoryVerificationStore) AllowSend(
	_ context.Context,
	userID uuid.UUID,
	_ time.Duration,
) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.cooldown[userID] {
		return false, nil
	}

	s.cooldown[userID] = true

	return true, nil
}

func (s *memoryVerificationStore) clearCooldown(userID uuid.UUID) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.cooldown, userID)
}

// captureMailer guarda los correos enviados. El envio del signup es
// asincrono, por eso se espera por canal.
type captureMailer struct {
	sent    chan application.VerificationEmail
	resets  chan application.PasswordResetEmail
	changed chan application.PasswordChangedEmail

	emailConfirm   chan application.EmailChangeConfirmationEmail
	emailRequested chan application.EmailChangeRequestedNotice
	emailChanged   chan application.EmailChangedNotice
	invitations    chan application.AccountInvitationEmail
	roleResults    chan application.RoleRequestResultEmail
}

func newCaptureMailer() *captureMailer {
	return &captureMailer{
		sent:    make(chan application.VerificationEmail, 10),
		resets:  make(chan application.PasswordResetEmail, 10),
		changed: make(chan application.PasswordChangedEmail, 10),

		emailConfirm:   make(chan application.EmailChangeConfirmationEmail, 10),
		emailRequested: make(chan application.EmailChangeRequestedNotice, 10),
		emailChanged:   make(chan application.EmailChangedNotice, 10),
		invitations:    make(chan application.AccountInvitationEmail, 10),
		roleResults:    make(chan application.RoleRequestResultEmail, 10),
	}
}

func (m *captureMailer) SendVerificationEmail(
	_ context.Context,
	email application.VerificationEmail,
) error {
	m.sent <- email

	return nil
}

func (m *captureMailer) next(t *testing.T) application.VerificationEmail {
	t.Helper()

	select {
	case email := <-m.sent:
		return email

	case <-time.After(5 * time.Second):
		t.Fatal("no verification email was sent")

		return application.VerificationEmail{}
	}
}

type testEnv struct {
	resets  *memoryVerificationStore
	db      *pgxpool.Pool
	service *application.Service
	roles   *postgres.RoleRepository
	users   *postgres.UserRepository
	store   *memoryVerificationStore
	mailer  *captureMailer
}

// newTestEnv conecta a PostgreSQL y usa fakes para Redis y el correo.
// Se omite la prueba si DATABASE_URL no esta definido.
func newTestEnv(t *testing.T) *testEnv {
	t.Helper()

	return newTestEnvWithGrace(t, 0)
}

// newTestEnvWithGrace es newTestEnv con margen de gracia en la renovación de sesión
// (Config.RefreshReuseGrace) y un almacén de sucesores en memoria en lugar de Redis.
func newTestEnvWithGrace(t *testing.T, grace time.Duration) *testEnv {
	t.Helper()

	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		t.Skip("DATABASE_URL is not defined")
	}

	db := openTestDB(t, databaseURL)

	env := &testEnv{
		db:     db,
		roles:  postgres.NewRoleRepository(db),
		users:  postgres.NewUserRepository(db),
		store:  newMemoryVerificationStore(),
		resets: newMemoryVerificationStore(),
		mailer: newCaptureMailer(),
	}

	env.service = application.NewService(
		application.Dependencies{
			Users:          env.users,
			Registration:   postgres.NewRegistrationRepository(db),
			Sessions:       postgres.NewSessionRepository(db),
			Roles:          env.roles,
			Verifications:  env.store,
			PasswordResets: env.resets,
			EmailChanges:   postgres.NewEmailChangeRepository(db),
			AdminUsers:     postgres.NewAdminUserRepository(db),
			Accounts:       postgres.NewAccountRepository(db),
			RoleRequests:   postgres.NewRoleRequestRepository(db),
			Consents:       postgres.NewConsentRepository(db),
			Mailer:         env.mailer,
			PasswordHasher: security.NewBcryptHasher(10),
			TokenManager:   newTestJWTManager(t),

			RefreshSuccessors: newMemoryRefreshSuccessors(),
			Audit:             postgres.NewAuditRepository(db),
		},
		application.Config{
			RefreshTokenTTL:           720 * time.Hour,
			RefreshReuseGrace:         grace,
			EmailVerificationURL:      "http://localhost:5173/verify-email",
			EmailVerificationTTL:      30 * time.Minute,
			EmailVerificationCooldown: time.Minute,
			PasswordResetURL:          "http://localhost:5173/reset-password",
			PasswordResetTTL:          30 * time.Minute,
			PasswordResetCooldown:     time.Minute,
			EmailChangeURL:            "http://localhost:5173/confirm-email-change",
			EmailChangeTTL:            30 * time.Minute,
			EmailChangeCooldown:       time.Minute,
			AccountInvitationTTL:      72 * time.Hour,
		},
	)

	return env
}

func openTestDB(t *testing.T, databaseURL string) *pgxpool.Pool {
	t.Helper()

	db, err := postgres.NewPool(context.Background(), databaseURL)
	if err != nil {
		t.Fatalf("connect to postgres: %v", err)
	}

	t.Cleanup(db.Close)

	return db
}

// signUpTestUser registra un usuario unico y devuelve su resultado.
func (e *testEnv) signUpTestUser(
	t *testing.T,
	prefix string,
) (*application.UserResult, string) {
	t.Helper()

	suffix := uuid.NewString()[:8]
	state := "MX-BCS"
	email := prefix + "_" + suffix + "@example.com"

	result, err := e.service.SignUp(
		context.Background(),
		application.SignUpInput{
			Name:               "Test " + prefix,
			Username:           prefix + "_" + suffix,
			Email:              email,
			Password:           "Password123!",
			AgeDeclaration:     application.AgeAdult,
			AcceptLegal:        true,
			CountryCode:        "MX",
			ResidenceStateCode: &state,
		},
	)
	if err != nil {
		t.Fatalf("signup failed: %v", err)
	}

	return result, email
}

func (m *captureMailer) SendPasswordResetEmail(
	_ context.Context,
	email application.PasswordResetEmail,
) error {
	m.resets <- email

	return nil
}

func (m *captureMailer) SendPasswordChangedEmail(
	_ context.Context,
	email application.PasswordChangedEmail,
) error {
	m.changed <- email

	return nil
}

func (m *captureMailer) nextReset(t *testing.T) application.PasswordResetEmail {
	t.Helper()

	select {
	case email := <-m.resets:
		return email

	case <-time.After(5 * time.Second):
		t.Fatal("no password reset email was sent")

		return application.PasswordResetEmail{}
	}
}

func (m *captureMailer) nextChanged(t *testing.T) application.PasswordChangedEmail {
	t.Helper()

	select {
	case email := <-m.changed:
		return email

	case <-time.After(5 * time.Second):
		t.Fatal("no password changed email was sent")

		return application.PasswordChangedEmail{}
	}
}

// expectNoResetEmail comprueba que no se envio ningun correo de recuperacion.
// El envio es asincrono, por eso se espera un momento prudente.
func (m *captureMailer) expectNoResetEmail(t *testing.T) {
	t.Helper()

	select {
	case email := <-m.resets:
		t.Fatalf("unexpected password reset email to %s", email.To)

	case <-time.After(300 * time.Millisecond):
	}
}
