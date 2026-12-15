package httptransport

import (
	"context"
	"net/http"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
)

type internalService interface {
	GetAccountStatus(ctx context.Context, id uuid.UUID) (*application.AccountStatus, error)
}

type accountStatusResponse struct {
	ID     string   `json:"id"`
	Status string   `json:"status"`
	Roles  []string `json:"roles"`
}

// InternalHandler atiende las consultas de otros servicios (COM-RF-IDE-19). El servicio
// de contenido la usa para no vincular a un negocio o a una guia una cuenta que no existe,
// no esta activa o no tiene el rol necesario (DEF-033-05-06).
type InternalHandler struct {
	service internalService
}

func NewInternalHandler(service internalService) *InternalHandler {
	return &InternalHandler{service: service}
}

// RegisterRoutes registra las rutas. requireInternal debe exigir el token de servicio.
func (h *InternalHandler) RegisterRoutes(
	mux *http.ServeMux,
	requireInternal func(http.Handler) http.Handler,
) {
	mux.Handle("GET /api/v1/internal/users/{id}", requireInternal(http.HandlerFunc(h.GetUser)))
}

func (h *InternalHandler) GetUser(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_input", "Invalid user id")

		return
	}

	account, err := h.service.GetAccountStatus(r.Context(), id)
	if err != nil {
		handleAuthError(w, err)

		return
	}

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, accountStatusResponse{
		ID:     account.ID.String(),
		Status: account.Status,
		Roles:  account.Roles,
	})
}
