package application_test

import (
	"context"
	"errors"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
)

func TestListOwnersOnlyReturnsPropietaryAccounts(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	owner, _ := env.signUpTestUser(t, "owner_list")
	traveler, _ := env.signUpTestUser(t, "owner_list_traveler")

	grantRoleForTest(t, env, uuid.MustParse(owner.ID), application.PropietaryRole)

	// Busca por el sufijo compartido para que solo aparezcan las dos cuentas de la prueba.
	page, err := env.service.ListOwners(ctx, application.UserFilter{
		Query: "owner_list",
		Role:  application.AdministratorRole,
		Limit: 100,
	})
	if err != nil {
		t.Fatalf("list owners failed: %v", err)
	}

	found := map[string]bool{}

	for _, item := range page.Items {
		found[item.ID.String()] = true
	}

	if !found[owner.ID] || found[traveler.ID] {
		t.Fatalf("only the propietary account must be listed, got %+v", page.Items)
	}
}

func TestGetOwner(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	owner, email := env.signUpTestUser(t, "owner_get")
	traveler, _ := env.signUpTestUser(t, "owner_get_traveler")

	grantRoleForTest(t, env, uuid.MustParse(owner.ID), application.PropietaryRole)

	got, err := env.service.GetOwner(ctx, uuid.MustParse(owner.ID))
	if err != nil {
		t.Fatalf("get owner failed: %v", err)
	}

	if got.Email != email || got.Status != "ACTIVE" {
		t.Fatalf("unexpected owner %+v", got)
	}

	for name, id := range map[string]uuid.UUID{
		"not propietary": uuid.MustParse(traveler.ID),
		"missing":        uuid.New(),
	} {
		if _, err := env.service.GetOwner(ctx, id); !errors.Is(err, application.ErrOwnerNotFound) {
			t.Errorf("%s: expected ErrOwnerNotFound, got %v", name, err)
		}
	}
}
