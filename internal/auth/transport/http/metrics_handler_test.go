package httptransport

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
)

// fakeMetrics es un repositorio con cifras fijas, para probar el handler con el
// servicio real.
type fakeMetrics struct {
	calls int

	metric  string
	groupBy string
}

func (f *fakeMetrics) ActiveUsers(context.Context, application.Period) (int64, error) {
	f.calls++

	return 12, nil
}

func (f *fakeMetrics) NewUsers(context.Context, application.Period) (int64, error) {
	return 4, nil
}

func (f *fakeMetrics) RegisteredUsers(context.Context) (int64, error) {
	return 90, nil
}

func (f *fakeMetrics) UserSeries(_ context.Context, _ string, period application.Period) ([]application.UserPoint, error) {
	return []application.UserPoint{{Date: period.FromDate(), Active: 12, New: 4}}, nil
}

func (f *fakeMetrics) ByResidence(_ context.Context, metric, groupBy string, _ application.Period) ([]application.ResidenceGroup, error) {
	f.calls++
	f.metric, f.groupBy = metric, groupBy

	return []application.ResidenceGroup{
		{Code: "MX", Count: 40},
		{Code: "US", Count: 7},
		{Code: "CA", Count: 2},
		{Code: "", Count: 1},
	}, nil
}

func metricsMux(t *testing.T, repo *fakeMetrics, guard func(http.Handler) http.Handler) *http.ServeMux {
	t.Helper()

	service, err := application.NewMetricsService(repo, 5)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()

	NewMetricsHandler(service).RegisterRoutes(mux, guard)

	return mux
}

func TestMetricsRoutesAreGuarded(t *testing.T) {
	repo := &fakeMetrics{}
	mux := metricsMux(t, repo, denyGuard)

	for _, path := range []string{"/api/v1/admin/users/metrics", "/api/v1/admin/users/metrics/residence"} {
		if rec := send(mux, http.MethodGet, path, ""); rec.Code != http.StatusForbidden {
			t.Errorf("%s: the guard must run, got %d", path, rec.Code)
		}
	}

	if repo.calls != 0 {
		t.Fatalf("handlers must not run when the guard denies, got %d calls", repo.calls)
	}
}

func TestUserMetrics(t *testing.T) {
	mux := metricsMux(t, &fakeMetrics{}, passthroughGuard)

	rec := send(mux, http.MethodGet, "/api/v1/admin/users/metrics?from=2026-10-01&to=2026-10-30", "")

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	if rec.Header().Get("Cache-Control") != "private, no-store" {
		t.Errorf("cache control: %q", rec.Header().Get("Cache-Control"))
	}

	body := rec.Body.String()

	for _, field := range []string{
		`"period":{"from":"2026-10-01","to":"2026-10-30","days":30}`,
		`"previous_period":{"from":"2026-09-01","to":"2026-09-30","days":30}`,
		`"active":{"total":12,"previous":12}`,
		`"registered":90`,
		`"granularity":"day"`,
	} {
		if !strings.Contains(body, field) {
			t.Errorf("response must contain %s: %s", field, body)
		}
	}

	for _, path := range []string{
		"/api/v1/admin/users/metrics?from=ayer",
		"/api/v1/admin/users/metrics?from=2026-02-01&to=2026-01-01",
		"/api/v1/admin/users/metrics?granularity=hour",
	} {
		if rec := send(mux, http.MethodGet, path, ""); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %d", path, rec.Code)
		}
	}
}

func TestResidenceMetricsHidesSmallGroups(t *testing.T) {
	repo := &fakeMetrics{}
	mux := metricsMux(t, repo, passthroughGuard)

	rec := send(mux, http.MethodGet, "/api/v1/admin/users/metrics/residence?metric=new&group_by=country", "")

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	if repo.metric != "new" || repo.groupBy != "country" {
		t.Errorf("unexpected query %s/%s", repo.metric, repo.groupBy)
	}

	body := rec.Body.String()

	// CA (2) queda por debajo del minimo de 5 y se suma a los ocultos. Todas las cifras se
	// redondean hacia abajo a multiplos de 5 (US 7 -> 5, desconocidos 1 -> 0, ocultos 2 -> 0).
	for _, field := range []string{
		`"total":50`,
		`"groups":[{"code":"MX","name":null,"count":40},{"code":"US","name":null,"count":5}]`,
		`"unknown":0`,
		`"suppressed":{"groups":1,"count":0}`,
		`"min_group_size":5`,
		`"rounded_to":5`,
	} {
		if !strings.Contains(body, field) {
			t.Errorf("response must contain %s: %s", field, body)
		}
	}

	if strings.Contains(body, `"CA"`) {
		t.Errorf("a small group must not be listed: %s", body)
	}

	for _, path := range []string{
		"/api/v1/admin/users/metrics/residence?metric=visits",
		"/api/v1/admin/users/metrics/residence?group_by=city",
	} {
		if rec := send(mux, http.MethodGet, path, ""); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %d", path, rec.Code)
		}
	}
}

func passthroughGuard(next http.Handler) http.Handler {
	return next
}
