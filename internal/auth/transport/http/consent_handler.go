package httptransport

import (
	"context"
	"net/http"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
)

type consentService interface {
	ListConsents(
		ctx context.Context,
		userID uuid.UUID,
	) ([]application.ConsentStatus, error)

	AcceptConsents(
		ctx context.Context,
		userID uuid.UUID,
		types []string,
	) ([]application.ConsentStatus, error)
}

// acceptConsentsRequest indica que documentos se aceptan; sin types se aceptan todos
// los pendientes. accept_legal: true (lo que envia el cliente) equivale a aceptar todos;
// en false no acepta nada y se rechaza.
type acceptConsentsRequest struct {
	Types       []string `json:"types"`
	AcceptLegal *bool    `json:"accept_legal"`
}

type consentResponse struct {
	Type            string     `json:"type"`
	CurrentVersion  string     `json:"current_version"`
	AcceptedVersion *string    `json:"accepted_version"`
	AcceptedAt      *time.Time `json:"accepted_at"`
	Pending         bool       `json:"pending"`
}

type consentListResponse struct {
	Items []consentResponse `json:"items"`
	// Pending es true si falta aceptar al menos un documento vigente.
	Pending bool `json:"pending"`
}

func newConsentListResponse(items []application.ConsentStatus) consentListResponse {
	out := consentListResponse{Items: make([]consentResponse, 0, len(items))}

	for _, item := range items {
		out.Items = append(out.Items, consentResponse{
			Type:            item.Type,
			CurrentVersion:  item.CurrentVersion,
			AcceptedVersion: item.AcceptedVersion,
			AcceptedAt:      item.AcceptedAt,
			Pending:         item.Pending,
		})

		out.Pending = out.Pending || item.Pending
	}

	return out
}

// ConsentHandler expone las aceptaciones de documentos legales de la cuenta propia
// (COM-RN-59).
type ConsentHandler struct {
	service consentService
}

func NewConsentHandler(service consentService) *ConsentHandler {
	return &ConsentHandler{service: service}
}

// RegisterRoutes registra los endpoints. requireAuth exige una sesion valida.
func (h *ConsentHandler) RegisterRoutes(
	mux *http.ServeMux,
	requireAuth func(http.Handler) http.Handler,
) {
	mux.Handle("GET /api/v1/users/me/consents", requireAuth(http.HandlerFunc(h.List)))
	mux.Handle("POST /api/v1/users/me/consents", requireAuth(http.HandlerFunc(h.Accept)))
}

// List devuelve la situacion de cada documento obligatorio.
func (h *ConsentHandler) List(w http.ResponseWriter, r *http.Request) {
	userID, ok := userIDOrUnauthorized(w, r)
	if !ok {
		return
	}

	items, err := h.service.ListConsents(r.Context(), userID)
	if err != nil {
		handleAuthError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, newConsentListResponse(items))
}

// Accept registra la aceptacion de la version vigente de los documentos indicados.
func (h *ConsentHandler) Accept(w http.ResponseWriter, r *http.Request) {
	userID, ok := userIDOrUnauthorized(w, r)
	if !ok {
		return
	}

	var req acceptConsentsRequest

	if err := decodeOptionalJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid request body")

		return
	}

	if req.AcceptLegal != nil && !*req.AcceptLegal {
		writeError(w, http.StatusBadRequest, "invalid_input", "accept_legal must be true")

		return
	}

	items, err := h.service.AcceptConsents(r.Context(), userID, req.Types)
	if err != nil {
		handleAuthError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, newConsentListResponse(items))
}
