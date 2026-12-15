package httptransport

import (
	"context"
	"net/http"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
)

type metricsService interface {
	ResolvePeriod(
		from string,
		to string,
	) (application.Period, error)

	Users(
		ctx context.Context,
		period application.Period,
		granularity string,
	) (*application.UserMetrics, error)

	Residence(
		ctx context.Context,
		metric string,
		groupBy string,
		period application.Period,
	) (*application.ResidenceMetrics, error)
}

// MetricsHandler expone las metricas de usuarios para el tablero del panel (CU-37):
// usuarios activos (COM-RF-MET-01) y su residencia (COM-RF-MET-02). Solo devuelve
// cifras agregadas.
type MetricsHandler struct {
	service metricsService
}

func NewMetricsHandler(service metricsService) *MetricsHandler {
	return &MetricsHandler{service: service}
}

// RegisterRoutes registra los endpoints. requireMetrics debe incluir la autenticacion y
// el rol ADMINISTRATOR. Cuelgan de /admin/users para que el proxy los envie
// a identidad con la misma regla que la administracion de cuentas.
func (h *MetricsHandler) RegisterRoutes(
	mux *http.ServeMux,
	requireMetrics func(http.Handler) http.Handler,
) {
	mux.Handle("GET /api/v1/admin/users/metrics", requireMetrics(http.HandlerFunc(h.Users)))
	mux.Handle("GET /api/v1/admin/users/metrics/residence", requireMetrics(http.HandlerFunc(h.Residence)))
}

func (h *MetricsHandler) Users(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()

	period, err := h.service.ResolvePeriod(query.Get("from"), query.Get("to"))
	if err != nil {
		handleAuthError(w, err)

		return
	}

	metrics, err := h.service.Users(r.Context(), period, query.Get("granularity"))
	if err != nil {
		handleAuthError(w, err)

		return
	}

	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, metrics)
}

func (h *MetricsHandler) Residence(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()

	period, err := h.service.ResolvePeriod(query.Get("from"), query.Get("to"))
	if err != nil {
		handleAuthError(w, err)

		return
	}

	metrics, err := h.service.Residence(
		r.Context(),
		query.Get("metric"),
		query.Get("group_by"),
		period,
	)
	if err != nil {
		handleAuthError(w, err)

		return
	}

	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, metrics)
}
