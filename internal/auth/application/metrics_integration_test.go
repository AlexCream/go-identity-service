package application_test

import (
	"context"
	"errors"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/infrastructure/postgres"
)

func newMetricsService(t *testing.T, env *testEnv, minGroupSize int) *application.MetricsService {
	t.Helper()

	service, err := application.NewMetricsService(postgres.NewMetricsRepository(env.db), minGroupSize)
	if err != nil {
		t.Fatalf("new metrics service: %v", err)
	}

	return service
}

func groupCount(metrics *application.ResidenceMetrics, code string) int64 {
	for _, group := range metrics.Groups {
		if group.Code == code {
			return group.Count
		}
	}

	return 0
}

// La base de pruebas se comparte con otras pruebas: se comparan las cifras antes y
// despues de crear las cuentas.
func TestUserMetricsCountTravelersOnly(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	metrics := newMetricsService(t, env, 1)

	today, err := metrics.ResolvePeriod("", "")
	if err != nil {
		t.Fatalf("resolve period: %v", err)
	}

	if today.Days() != application.DefaultMetricsPeriodDays {
		t.Fatalf("default period: %d days", today.Days())
	}

	before, err := metrics.Users(ctx, today, "")
	if err != nil {
		t.Fatalf("users before: %v", err)
	}

	beforeState, err := metrics.Residence(ctx, application.ResidenceActive, application.GroupByState, today)
	if err != nil {
		t.Fatalf("residence before: %v", err)
	}

	// Dos viajeros de Baja California Sur inician sesion; uno lo hace dos veces.
	for range 2 {
		_, email := env.signUpTestUser(t, "metrics")

		if _, err := env.service.Login(ctx, application.LoginInput{Email: email, Password: "Password123!"}); err != nil {
			t.Fatalf("login: %v", err)
		}
	}

	_, email := env.signUpTestUser(t, "metrics_twice")

	for range 2 {
		if _, err := env.service.Login(ctx, application.LoginInput{Email: email, Password: "Password123!"}); err != nil {
			t.Fatalf("login: %v", err)
		}
	}

	// Una cuenta interna nueva no cuenta como usuario de las aplicaciones.
	if _, _, err := env.service.CreateInternalAccount(ctx, newInternal("metrics_staff", "PUBLISHER")); err != nil {
		t.Fatalf("create internal account: %v", err)
	}

	after, err := metrics.Users(ctx, today, application.GranularityDay)
	if err != nil {
		t.Fatalf("users after: %v", err)
	}

	if got := after.Active.Total - before.Active.Total; got != 3 {
		t.Errorf("active users grew by %d, want 3", got)
	}

	if got := after.New.Total - before.New.Total; got != 3 {
		t.Errorf("new users grew by %d, want 3", got)
	}

	if got := after.Registered - before.Registered; got != 3 {
		t.Errorf("registered users grew by %d, want 3", got)
	}

	if len(after.Series) != application.DefaultMetricsPeriodDays {
		t.Errorf("series has %d points", len(after.Series))
	}

	last := after.Series[len(after.Series)-1]
	if last.Date != today.ToDate() || last.Active < 3 || last.New < 3 {
		t.Errorf("last point: %+v", last)
	}

	afterState, err := metrics.Residence(ctx, application.ResidenceActive, application.GroupByState, today)
	if err != nil {
		t.Fatalf("residence after: %v", err)
	}

	if got := groupCount(afterState, "MX-BCS") - groupCount(beforeState, "MX-BCS"); got != 3 {
		t.Errorf("MX-BCS grew by %d, want 3", got)
	}

	for _, group := range afterState.Groups {
		if group.Code == "MX-BCS" && (group.Name == nil || *group.Name != "Baja California Sur") {
			t.Errorf("state name: %+v", group)
		}
	}

	country, err := metrics.Residence(ctx, application.ResidenceRegistered, application.GroupByCountry, today)
	if err != nil {
		t.Fatalf("residence by country: %v", err)
	}

	if country.Period != nil || groupCount(country, "MX") < 3 {
		t.Errorf("registered by country: %+v", country)
	}

	// Con un minimo enorme, todos los grupos se ocultan y las cifras, redondeadas hacia
	// abajo a ese minimo, quedan en cero (ataque por diferencia, COM-RN-47).
	hidden, err := newMetricsService(t, env, 1_000_000).Residence(ctx, application.ResidenceRegistered, application.GroupByCountry, today)
	if err != nil {
		t.Fatalf("hidden residence: %v", err)
	}

	if len(hidden.Groups) != 0 || hidden.Suppressed.Groups == 0 || hidden.Suppressed.Count != 0 || hidden.Total != 0 || hidden.RoundedTo != 1_000_000 {
		t.Errorf("suppressed groups: %+v", hidden)
	}
}

func TestUserMetricsValidateInput(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	metrics := newMetricsService(t, env, 0)

	for _, period := range [][2]string{
		{"ayer", ""},
		{"", "2026-13-01"},
		{"2026-02-01", "2026-01-01"},
		{"2024-01-01", "2026-01-01"},
	} {
		if _, err := metrics.ResolvePeriod(period[0], period[1]); !errors.Is(err, application.ErrInvalidInput) {
			t.Errorf("period %v: %v", period, err)
		}
	}

	period, err := metrics.ResolvePeriod("2026-01-01", "2026-03-31")
	if err != nil {
		t.Fatalf("resolve period: %v", err)
	}

	monthly, err := metrics.Users(ctx, period, application.GranularityMonth)
	if err != nil || len(monthly.Series) != 3 || monthly.Series[0].Date != "2026-01-01" {
		t.Errorf("monthly series: %+v %v", monthly, err)
	}

	if _, err := metrics.Users(ctx, period, "hour"); !errors.Is(err, application.ErrInvalidInput) {
		t.Errorf("granularity: %v", err)
	}

	if _, err := metrics.Residence(ctx, "visits", "", period); !errors.Is(err, application.ErrInvalidInput) {
		t.Errorf("metric: %v", err)
	}

	if _, err := metrics.Residence(ctx, "", "city", period); !errors.Is(err, application.ErrInvalidInput) {
		t.Errorf("group_by: %v", err)
	}

	defaults, err := metrics.Residence(ctx, "", "", period)
	if err != nil || defaults.Metric != application.ResidenceActive || defaults.GroupBy != application.GroupByCountry || defaults.MinGroupSize != application.DefaultMinGroupSize {
		t.Errorf("defaults: %+v %v", defaults, err)
	}
}
