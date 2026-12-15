package application_test

import (
	"context"
	"errors"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/infrastructure/postgres"
	"github.com/google/uuid"
)

// consentServiceWithVersions crea un servicio con otras versiones vigentes de los
// documentos, como si se hubieran publicado versiones nuevas.
func consentServiceWithVersions(
	env *testEnv,
	terms string,
	privacy string,
) *application.Service {
	return application.NewService(
		application.Dependencies{
			Users:    env.users,
			Consents: postgres.NewConsentRepository(env.db),
		},
		application.Config{
			TermsVersion:         terms,
			PrivacyNoticeVersion: privacy,
		},
	)
}

func consentRows(t *testing.T, env *testEnv, userID uuid.UUID) int {
	t.Helper()

	var total int

	if err := env.db.QueryRow(
		context.Background(),
		`SELECT COUNT(*) FROM user_consents WHERE user_id = $1`,
		userID,
	).Scan(&total); err != nil {
		t.Fatal(err)
	}

	return total
}

func TestSignUpRecordsLegalAcceptance(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	result, _ := env.signUpTestUser(t, "consentsignup")
	userID := uuid.MustParse(result.ID)

	status, err := env.service.ListConsents(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}

	if len(status) != 2 {
		t.Fatalf("expected TERMS and PRIVACY_NOTICE, got %+v", status)
	}

	for _, item := range status {
		if item.Pending || item.AcceptedVersion == nil ||
			*item.AcceptedVersion != application.DefaultLegalVersion || item.AcceptedAt == nil {
			t.Fatalf("expected %s accepted at signup, got %+v", item.Type, item)
		}
	}

	if got := consentRows(t, env, userID); got != 2 {
		t.Fatalf("expected 2 consent rows, got %d", got)
	}
}

func TestSignUpRequiresLegalAcceptance(t *testing.T) {
	env := newTestEnv(t)

	suffix := uuid.NewString()[:8]

	_, err := env.service.SignUp(context.Background(), application.SignUpInput{
		Name:           "Sin aceptar",
		Username:       "noaccept_" + suffix,
		Email:          "noaccept_" + suffix + "@example.com",
		Password:       "Password123!",
		CountryCode:    "US",
		AgeDeclaration: application.AgeAdult,
	})
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("signup without accept_legal must be rejected, got %v", err)
	}
}

func TestNewLegalVersionIsPendingUntilAccepted(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	result, _ := env.signUpTestUser(t, "consentversion")
	userID := uuid.MustParse(result.ID)

	// Se publica una version nueva de los Terminos; el aviso no cambia.
	service := consentServiceWithVersions(env, "2027-01-01", application.DefaultLegalVersion)

	status, err := service.ListConsents(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}

	if !status[0].Pending || status[0].Type != application.ConsentTerms ||
		*status[0].AcceptedVersion != application.DefaultLegalVersion {
		t.Fatalf("expected TERMS pending with the old version accepted, got %+v", status[0])
	}

	if status[1].Pending {
		t.Fatalf("PRIVACY_NOTICE did not change and must not be pending, got %+v", status[1])
	}

	// Sin tipos acepta todo lo pendiente: solo agrega la fila de TERMS.
	status, err = service.AcceptConsents(ctx, userID, nil)
	if err != nil {
		t.Fatal(err)
	}

	if status[0].Pending || *status[0].AcceptedVersion != "2027-01-01" {
		t.Fatalf("expected the new TERMS version accepted, got %+v", status[0])
	}

	if got := consentRows(t, env, userID); got != 3 {
		t.Fatalf("history must keep the old acceptance plus the new one (3 rows), got %d", got)
	}

	// Aceptar otra vez lo ya aceptado no agrega filas.
	if _, err := service.AcceptConsents(ctx, userID, []string{"terms"}); err != nil {
		t.Fatal(err)
	}

	if got := consentRows(t, env, userID); got != 3 {
		t.Fatalf("accepting again must not add rows, got %d", got)
	}

	if _, err := service.AcceptConsents(ctx, userID, []string{"MARKETING"}); !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("unknown consent type must be rejected, got %v", err)
	}
}
