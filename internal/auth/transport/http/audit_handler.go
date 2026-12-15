package httptransport

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
)

type auditService interface {
	ListAuditLog(ctx context.Context, filter application.AuditFilter) (*application.AuditPage, error)
}

type auditEntryResponse struct {
	ID         int64          `json:"id"`
	ActorID    *string        `json:"actor_id"`
	Action     string         `json:"action"`
	TargetType string         `json:"target_type"`
	TargetID   *string        `json:"target_id"`
	Details    map[string]any `json:"details"`
	IPAddress  *string        `json:"ip_address"`
	CreatedAt  time.Time      `json:"created_at"`
}

type auditPageResponse struct {
	Items  []auditEntryResponse `json:"items"`
	Total  int                  `json:"total"`
	Limit  int                  `json:"limit"`
	Offset int                  `json:"offset"`
}

func optionalUUID(id *uuid.UUID) *string {
	if id == nil {
		return nil
	}

	value := id.String()

	return &value
}

// AuditHandler expone al administrador el registro de auditoria de las acciones sobre
// cuentas y roles (COM-RNF-SEG-12, SEC-92).
type AuditHandler struct {
	service auditService
}

func NewAuditHandler(service auditService) *AuditHandler {
	return &AuditHandler{service: service}
}

// RegisterRoutes registra la consulta. requireAdmin debe exigir el rol ADMINISTRATOR. Va
// bajo /admin/users porque es el prefijo que el nginx del servidor ya envia a identidad.
func (h *AuditHandler) RegisterRoutes(mux *http.ServeMux, requireAdmin func(http.Handler) http.Handler) {
	mux.Handle("GET /api/v1/admin/users/audit-log", requireAdmin(http.HandlerFunc(h.List)))
}

func (h *AuditHandler) List(w http.ResponseWriter, r *http.Request) {
	filter, err := parseAuditFilter(r)
	if err != nil {
		handleAuthError(w, err)

		return
	}

	page, err := h.service.ListAuditLog(r.Context(), filter)
	if err != nil {
		handleAuthError(w, err)

		return
	}

	items := make([]auditEntryResponse, 0, len(page.Items))

	for _, e := range page.Items {
		item := auditEntryResponse{
			ID:         e.ID,
			ActorID:    optionalUUID(e.ActorID),
			Action:     e.Action,
			TargetType: e.TargetType,
			TargetID:   optionalUUID(e.TargetID),
			Details:    e.Details,
			CreatedAt:  e.CreatedAt,
		}

		if e.IPAddress != "" {
			ip := e.IPAddress
			item.IPAddress = &ip
		}

		if item.Details == nil {
			item.Details = map[string]any{}
		}

		items = append(items, item)
	}

	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, auditPageResponse{
		Items: items, Total: page.Total, Limit: page.Limit, Offset: page.Offset,
	})
}

func parseAuditFilter(r *http.Request) (application.AuditFilter, error) {
	var filter application.AuditFilter

	limit, err := queryInt(r, "limit")
	if err != nil {
		return filter, err
	}

	offset, err := queryInt(r, "offset")
	if err != nil {
		return filter, err
	}

	filter.Limit, filter.Offset = limit, offset

	query := r.URL.Query()
	filter.Action = query.Get("action")

	for name, target := range map[string]**uuid.UUID{"actor_id": &filter.ActorID, "target_id": &filter.TargetID} {
		if value := query.Get(name); value != "" {
			id, err := uuid.Parse(value)
			if err != nil {
				return filter, fmt.Errorf("%w: %s must be a UUID", application.ErrInvalidInput, name)
			}

			*target = &id
		}
	}

	for name, target := range map[string]**time.Time{"from": &filter.From, "to": &filter.To} {
		if value := query.Get(name); value != "" {
			at, err := time.Parse(time.RFC3339, value)
			if err != nil {
				return filter, fmt.Errorf("%w: %s must be an RFC 3339 date", application.ErrInvalidInput, name)
			}

			*target = &at
		}
	}

	return filter, nil
}
