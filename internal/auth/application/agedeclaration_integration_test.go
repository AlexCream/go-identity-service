package application_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
)

// signUpWithAge registra una cuenta con la declaracion de edad indicada.
func signUpWithAge(
	t *testing.T,
	env *testEnv,
	prefix string,
	declaration string,
	guardianConsent bool,
) (*application.UserResult, error) {
	t.Helper()

	suffix := uuid.NewString()[:8]
	state := "MX-BCS"

	return env.service.SignUp(context.Background(), application.SignUpInput{
		Name:               "Test " + prefix,
		Username:           prefix + "_" + suffix,
		Email:              prefix + "_" + suffix + "@example.com",
		Password:           "Password123!",
		CountryCode:        "MX",
		ResidenceStateCode: &state,
		AgeDeclaration:     declaration,
		AcceptLegal:        true,
		GuardianConsent:    guardianConsent,
	})
}

func TestSignUpRecordsAgeDeclaration(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	minor, err := signUpWithAge(t, env, "agesminor", application.AgeMinor, true)
	if err != nil {
		t.Fatalf("minor with guardian consent must sign up: %v", err)
	}

	if minor.AgeDeclaration == nil || *minor.AgeDeclaration != application.AgeMinor {
		t.Fatalf("expected MINOR declaration, got %v", minor.AgeDeclaration)
	}

	stored, err := env.users.FindByID(ctx, uuid.MustParse(minor.ID))
	if err != nil {
		t.Fatal(err)
	}

	if stored.AgeDeclaration == nil || *stored.AgeDeclaration != application.AgeMinor ||
		stored.AgeDeclaredAt == nil {
		t.Fatalf("expected the declaration and its date stored, got %+v", stored)
	}

	if _, err := signUpWithAge(t, env, "agesnoconsent", application.AgeMinor, false); !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("minor without guardian consent must be rejected, got %v", err)
	}

	if _, err := signUpWithAge(t, env, "agesnone", "", false); !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("missing age declaration must be rejected, got %v", err)
	}
}

// La edad no limita los roles: un menor (con consentimiento del tutor) tambien puede ser
// propietario de un negocio.
func TestMinorCanBecomeOwner(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	minor, err := signUpWithAge(t, env, "ageowner", application.AgeMinor, true)
	if err != nil {
		t.Fatal(err)
	}

	minorID := uuid.MustParse(minor.ID)

	supportResult, _ := env.signUpTestUser(t, "agesupport")
	supportID := uuid.MustParse(supportResult.ID)
	grantRoleForTest(t, env, supportID, application.SupportRole)

	request, err := env.service.RequestRole(ctx, minorID, application.RoleRequestInput{})
	if err != nil {
		t.Fatalf("a minor must be able to request PROPIETARY: %v", err)
	}

	if _, err := env.service.ResolveRoleRequest(ctx, supportID, request.ID, true, ""); err != nil {
		t.Fatalf("approving a minor's request must work: %v", err)
	}

	roles, _ := env.roles.GetUserRoles(ctx, minorID)
	if !slices.Contains(roles, application.PropietaryRole) {
		t.Fatalf("expected PROPIETARY, got %v", roles)
	}

	t.Cleanup(func() {
		_, _ = env.db.Exec(
			context.Background(),
			"DELETE FROM user_roles WHERE user_id = $1 AND role_id = (SELECT id FROM roles WHERE name = $2)",
			minorID,
			application.PropietaryRole,
		)
	})
}

func TestProfileAgeDeclarationOnlyMovesForward(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	minor, err := signUpWithAge(t, env, "ageprofile", application.AgeMinor, true)
	if err != nil {
		t.Fatal(err)
	}

	minorID := uuid.MustParse(minor.ID)
	adult := application.AgeAdult
	minorValue := application.AgeMinor

	// Al cumplir 18 declara ser mayor de edad.
	updated, err := env.service.UpdateProfile(ctx, minorID, application.ProfileInput{
		AgeDeclaration: &adult,
	})
	if err != nil {
		t.Fatalf("MINOR to ADULT must be allowed: %v", err)
	}

	if updated.AgeDeclaration == nil || *updated.AgeDeclaration != application.AgeAdult {
		t.Fatalf("expected ADULT, got %v", updated.AgeDeclaration)
	}

	// De mayor no se vuelve a menor.
	_, err = env.service.UpdateProfile(ctx, minorID, application.ProfileInput{
		AgeDeclaration:  &minorValue,
		GuardianConsent: true,
	})
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("ADULT to MINOR must be rejected, got %v", err)
	}
}
