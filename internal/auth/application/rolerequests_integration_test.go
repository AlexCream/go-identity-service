package application_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
)

func (m *captureMailer) SendRoleRequestResult(
	_ context.Context,
	email application.RoleRequestResultEmail,
) error {
	m.roleResults <- email

	return nil
}

// roleRequestUsers crea un viajero y un miembro del soporte (que ademas es un usuario
// registrado, con el rol SUPPORT asignado directo en la base).
func roleRequestUsers(
	t *testing.T,
	env *testEnv,
) (traveler uuid.UUID, support uuid.UUID) {
	t.Helper()

	travelerResult, _ := env.signUpTestUser(t, "rrtraveler")
	supportResult, _ := env.signUpTestUser(t, "rrsupport")

	traveler, _ = uuid.Parse(travelerResult.ID)
	support, _ = uuid.Parse(supportResult.ID)

	grantRoleForTest(t, env, support, application.SupportRole)

	return traveler, support
}

func TestRequestRoleCreatesAPendingRequest(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	traveler, _ := roleRequestUsers(t, env)

	// Sin rol indicado es PROPIETARY; la nota se recorta.
	request, err := env.service.RequestRole(ctx, traveler, application.RoleRequestInput{
		Note: "  Hotel La Paz  ",
	})
	if err != nil {
		t.Fatalf("request role failed: %v", err)
	}

	if request.Status != application.RoleRequestPending ||
		request.Role != application.PropietaryRole ||
		request.Note != "Hotel La Paz" ||
		request.UserID != traveler ||
		request.CreatedAt.IsZero() {
		t.Fatalf("unexpected request %+v", request)
	}

	mine, err := env.service.ListMyRoleRequests(ctx, traveler)
	if err != nil {
		t.Fatal(err)
	}

	if len(mine) != 1 || mine[0].ID != request.ID {
		t.Fatalf("expected the request in the user's list, got %+v", mine)
	}

	// Solicitar no concede nada: el viajero sigue siendo solo TOURIST.
	roles, _ := env.roles.GetUserRoles(ctx, traveler)
	if !slices.Equal(roles, []string{"TOURIST"}) {
		t.Fatalf("a pending request must not change the roles, got %v", roles)
	}
}

func TestRequestRoleValidatesTheInput(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	traveler, _ := roleRequestUsers(t, env)

	// Solo se puede solicitar PROPIETARY.
	for _, role := range []string{"ADMINISTRATOR", "EDITOR", "NO_EXISTE"} {
		_, err := env.service.RequestRole(ctx, traveler, application.RoleRequestInput{Role: role})
		if !errors.Is(err, application.ErrInvalidInput) {
			t.Fatalf("role %s: expected ErrInvalidInput, got %v", role, err)
		}
	}

	_, err := env.service.RequestRole(ctx, traveler, application.RoleRequestInput{
		Note: strings.Repeat("a", 501),
	})
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("long note: expected ErrInvalidInput, got %v", err)
	}

	// El rol se acepta en minusculas.
	if _, err := env.service.RequestRole(ctx, traveler, application.RoleRequestInput{
		Role: " propietary ",
	}); err != nil {
		t.Fatalf("lowercase role must be accepted: %v", err)
	}
}

func TestRequestRoleRejectsASecondPendingRequest(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	traveler, _ := roleRequestUsers(t, env)

	if _, err := env.service.RequestRole(ctx, traveler, application.RoleRequestInput{}); err != nil {
		t.Fatal(err)
	}

	_, err := env.service.RequestRole(ctx, traveler, application.RoleRequestInput{})
	if !errors.Is(err, application.ErrRoleRequestPending) {
		t.Fatalf("expected ErrRoleRequestPending, got %v", err)
	}
}

func TestRequestRoleIsOnlyForTravelers(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	// Una cuenta interna (sin TOURIST) no pide el rol.
	staff, _, err := env.service.CreateInternalAccount(ctx, newInternal("rrstaff", "EDITOR"))
	if err != nil {
		t.Fatal(err)
	}

	waitFor(t, env.mailer.invitations, "invitation")

	_, err = env.service.RequestRole(ctx, staff.ID, application.RoleRequestInput{})
	if !errors.Is(err, application.ErrRoleRequestNotAllowed) {
		t.Fatalf("expected ErrRoleRequestNotAllowed, got %v", err)
	}

	// Quien ya es propietario tampoco.
	traveler, _ := roleRequestUsers(t, env)
	grantRoleForTest(t, env, traveler, application.PropietaryRole)

	_, err = env.service.RequestRole(ctx, traveler, application.RoleRequestInput{})
	if !errors.Is(err, application.ErrRoleAlreadyAssigned) {
		t.Fatalf("expected ErrRoleAlreadyAssigned, got %v", err)
	}

	// Ni una cuenta suspendida.
	suspended, _ := roleRequestUsers(t, env)

	if _, err := env.db.Exec(ctx, "UPDATE users SET status = 'SUSPENDED' WHERE id = $1", suspended); err != nil {
		t.Fatal(err)
	}

	_, err = env.service.RequestRole(ctx, suspended, application.RoleRequestInput{})
	if !errors.Is(err, application.ErrUserDisabled) {
		t.Fatalf("expected ErrUserDisabled, got %v", err)
	}
}

func TestApproveRoleRequestAssignsTheRoleAndNotifies(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	traveler, support := roleRequestUsers(t, env)

	request, err := env.service.RequestRole(ctx, traveler, application.RoleRequestInput{Note: "Mi hotel"})
	if err != nil {
		t.Fatal(err)
	}

	resolved, err := env.service.ResolveRoleRequest(ctx, support, request.ID, true, "")
	if err != nil {
		t.Fatalf("approve failed: %v", err)
	}

	if resolved.Status != application.RoleRequestApproved ||
		resolved.ResolvedAt == nil ||
		resolved.ResolvedBy == nil || *resolved.ResolvedBy != support ||
		resolved.Requester.Email == "" {
		t.Fatalf("unexpected resolved request %+v", resolved)
	}

	roles, _ := env.roles.GetUserRoles(ctx, traveler)
	if !slices.Equal(roles, []string{"PROPIETARY", "TOURIST"}) {
		t.Fatalf("expected [PROPIETARY TOURIST], got %v", roles)
	}

	email := waitFor(t, env.mailer.roleResults, "role request result")
	if !email.Approved || email.To != resolved.Requester.Email || email.RoleLabel != "Propietario de negocio" {
		t.Fatalf("unexpected email %+v", email)
	}

	// El token que se emite despues ya lleva el rol.
	login, err := loginAs(t, env, email.To, "Password123!")
	if err != nil {
		t.Fatal(err)
	}

	if got := rolesInToken(t, login.AccessToken); !slices.Equal(got, []string{"PROPIETARY", "TOURIST"}) {
		t.Fatalf("expected the new role in the token, got %v", got)
	}
}

func TestRejectRoleRequestKeepsRolesAndAllowsRequestingAgain(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	traveler, support := roleRequestUsers(t, env)

	request, err := env.service.RequestRole(ctx, traveler, application.RoleRequestInput{})
	if err != nil {
		t.Fatal(err)
	}

	resolved, err := env.service.ResolveRoleRequest(ctx, support, request.ID, false, "  Falta informacion  ")
	if err != nil {
		t.Fatalf("reject failed: %v", err)
	}

	if resolved.Status != application.RoleRequestRejected || resolved.ResolutionReason != "Falta informacion" {
		t.Fatalf("unexpected resolved request %+v", resolved)
	}

	roles, _ := env.roles.GetUserRoles(ctx, traveler)
	if !slices.Equal(roles, []string{"TOURIST"}) {
		t.Fatalf("a rejection must not change the roles, got %v", roles)
	}

	email := waitFor(t, env.mailer.roleResults, "role request result")
	if email.Approved || email.Reason != "Falta informacion" {
		t.Fatalf("unexpected email %+v", email)
	}

	// Rechazada, puede volver a solicitarlo.
	if _, err := env.service.RequestRole(ctx, traveler, application.RoleRequestInput{}); err != nil {
		t.Fatalf("a new request after a rejection must work: %v", err)
	}

	mine, _ := env.service.ListMyRoleRequests(ctx, traveler)
	if len(mine) != 2 || mine[0].Status != application.RoleRequestPending ||
		mine[1].Status != application.RoleRequestRejected {
		t.Fatalf("expected the newest first [PENDING REJECTED], got %+v", mine)
	}
}

func TestResolveRoleRequestErrors(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	traveler, support := roleRequestUsers(t, env)

	request, err := env.service.RequestRole(ctx, traveler, application.RoleRequestInput{})
	if err != nil {
		t.Fatal(err)
	}

	// Quien no es personal no resuelve.
	_, err = env.service.ResolveRoleRequest(ctx, traveler, request.ID, true, "")
	if !errors.Is(err, application.ErrRoleChangeForbidden) {
		t.Fatalf("expected ErrRoleChangeForbidden, got %v", err)
	}

	// Inexistente.
	_, err = env.service.ResolveRoleRequest(ctx, support, uuid.New(), true, "")
	if !errors.Is(err, application.ErrRoleRequestNotFound) {
		t.Fatalf("expected ErrRoleRequestNotFound, got %v", err)
	}

	// Motivo demasiado largo.
	_, err = env.service.ResolveRoleRequest(ctx, support, request.ID, false, strings.Repeat("a", 501))
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}

	// Resuelta una vez, no se puede resolver de nuevo.
	if _, err := env.service.ResolveRoleRequest(ctx, support, request.ID, true, ""); err != nil {
		t.Fatal(err)
	}

	for _, approve := range []bool{true, false} {
		_, err = env.service.ResolveRoleRequest(ctx, support, request.ID, approve, "")
		if !errors.Is(err, application.ErrRoleRequestResolved) {
			t.Fatalf("approve=%v: expected ErrRoleRequestResolved, got %v", approve, err)
		}
	}
}

// Si dos personas resuelven a la vez, solo una lo logra.
func TestConcurrentResolutionsOnlyOneWins(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	traveler, support := roleRequestUsers(t, env)

	request, err := env.service.RequestRole(ctx, traveler, application.RoleRequestInput{})
	if err != nil {
		t.Fatal(err)
	}

	const attempts = 6

	results := make(chan error, attempts)

	var wg sync.WaitGroup

	for i := range attempts {
		wg.Add(1)

		go func() {
			defer wg.Done()

			_, err := env.service.ResolveRoleRequest(ctx, support, request.ID, i%2 == 0, "")
			results <- err
		}()
	}

	wg.Wait()
	close(results)

	succeeded := 0

	for err := range results {
		switch {
		case err == nil:
			succeeded++

		case !errors.Is(err, application.ErrRoleRequestResolved):
			t.Fatalf("unexpected error %v", err)
		}
	}

	if succeeded != 1 {
		t.Fatalf("exactly one resolution must win, got %d", succeeded)
	}
}

func TestApproveRequiresAnActiveRequester(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	traveler, support := roleRequestUsers(t, env)

	request, err := env.service.RequestRole(ctx, traveler, application.RoleRequestInput{})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := env.db.Exec(ctx, "UPDATE users SET status = 'SUSPENDED' WHERE id = $1", traveler); err != nil {
		t.Fatal(err)
	}

	_, err = env.service.ResolveRoleRequest(ctx, support, request.ID, true, "")
	if !errors.Is(err, application.ErrTargetUserNotActive) {
		t.Fatalf("expected ErrTargetUserNotActive, got %v", err)
	}

	roles, _ := env.roles.GetUserRoles(ctx, traveler)
	if slices.Contains(roles, application.PropietaryRole) {
		t.Fatalf("the role must not be assigned, got %v", roles)
	}

	// Rechazarla si es posible.
	if _, err := env.service.ResolveRoleRequest(ctx, support, request.ID, false, "Cuenta suspendida"); err != nil {
		t.Fatalf("rejecting must work for a suspended requester: %v", err)
	}
}

func TestListRoleRequestsFiltersAndPaginates(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	travelerA, support := roleRequestUsers(t, env)
	travelerB, _ := roleRequestUsers(t, env)

	pending, err := env.service.RequestRole(ctx, travelerA, application.RoleRequestInput{Note: "A"})
	if err != nil {
		t.Fatal(err)
	}

	done, err := env.service.RequestRole(ctx, travelerB, application.RoleRequestInput{Note: "B"})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := env.service.ResolveRoleRequest(ctx, support, done.ID, true, ""); err != nil {
		t.Fatal(err)
	}

	contains := func(page *application.RoleRequestPage, id uuid.UUID) bool {
		for _, item := range page.Items {
			if item.ID == id {
				return true
			}
		}

		return false
	}

	// Estado en minusculas: se normaliza.
	page, err := env.service.ListRoleRequests(ctx, application.RoleRequestFilter{
		Status: "pending",
		Limit:  100,
	})
	if err != nil {
		t.Fatal(err)
	}

	if !contains(page, pending.ID) || contains(page, done.ID) {
		t.Fatalf("the PENDING filter must include only pending requests: %+v", page.Items)
	}

	approved, err := env.service.ListRoleRequests(ctx, application.RoleRequestFilter{
		Status: "APPROVED",
		Limit:  100,
	})
	if err != nil {
		t.Fatal(err)
	}

	if !contains(approved, done.ID) || contains(approved, pending.ID) {
		t.Fatalf("the APPROVED filter must include only approved requests")
	}

	// Cada elemento identifica al solicitante.
	for _, item := range page.Items {
		if item.ID == pending.ID &&
			(item.Requester.Email == "" || item.Requester.Name == "" || item.Note != "A") {
			t.Fatalf("the requester must be identified: %+v", item)
		}
	}

	// Sin filtro y con limite 1: una sola fila, con total.
	all, err := env.service.ListRoleRequests(ctx, application.RoleRequestFilter{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}

	if len(all.Items) != 1 || all.Limit != 1 || all.Total < 2 {
		t.Fatalf("unexpected page: %d items, limit %d, total %d", len(all.Items), all.Limit, all.Total)
	}

	// Valores por defecto y limites.
	defaults, _ := env.service.ListRoleRequests(ctx, application.RoleRequestFilter{Limit: 5000, Offset: -3})
	if defaults.Limit != 100 || defaults.Offset != 0 {
		t.Fatalf("limit and offset must be clamped, got %d / %d", defaults.Limit, defaults.Offset)
	}

	_, err = env.service.ListRoleRequests(ctx, application.RoleRequestFilter{Status: "NOPE"})
	if !errors.Is(err, application.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
}

// Dar de baja la cuenta cancela la solicitud pendiente, que ya no se puede resolver.
func TestDeleteAccountCancelsThePendingRoleRequest(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	traveler, support := roleRequestUsers(t, env)

	request, err := env.service.RequestRole(ctx, traveler, application.RoleRequestInput{})
	if err != nil {
		t.Fatal(err)
	}

	if err := env.service.DeleteAccount(ctx, traveler, "Password123!"); err != nil {
		t.Fatalf("delete account failed: %v", err)
	}

	var status string

	err = env.db.QueryRow(
		ctx,
		"SELECT status FROM role_requests WHERE id = $1",
		request.ID,
	).Scan(&status)
	if err != nil {
		t.Fatal(err)
	}

	if status != application.RoleRequestCancelled {
		t.Fatalf("expected CANCELLED, got %s", status)
	}

	_, err = env.service.ResolveRoleRequest(ctx, support, request.ID, true, "")
	if !errors.Is(err, application.ErrRoleRequestResolved) {
		t.Fatalf("expected ErrRoleRequestResolved, got %v", err)
	}
}

// Al aprobar sin que ocurra nada mas, el rol aparece en el listado de usuarios filtrado por rol.
func TestApprovedPropietaryAppearsInTheRoleFilter(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	traveler, support := roleRequestUsers(t, env)

	request, err := env.service.RequestRole(ctx, traveler, application.RoleRequestInput{})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := env.service.ResolveRoleRequest(ctx, support, request.ID, true, ""); err != nil {
		t.Fatal(err)
	}

	waitFor(t, env.mailer.roleResults, "role request result")

	page, err := env.service.ListUsers(ctx, application.UserFilter{
		Role:  "propietary",
		Limit: 100,
	})
	if err != nil {
		t.Fatal(err)
	}

	found := false

	for _, item := range page.Items {
		if item.ID == traveler {
			found = true
		}
	}

	if !found {
		t.Fatal("the new propietary must appear when filtering users by role")
	}

}
