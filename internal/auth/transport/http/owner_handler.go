package httptransport

import (
	"context"
	"net/http"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
)

type ownerService interface {
	ListOwners(
		ctx context.Context,
		filter application.UserFilter,
	) (*application.UserPage, error)

	GetOwner(
		ctx context.Context,
		id uuid.UUID,
	) (*application.AdminUser, error)
}

// ownerResponse es lo que ve el personal de una cuenta propietaria: lo necesario para
// identificarla, sin roles ni actividad de la cuenta.
type ownerResponse struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Username      string    `json:"username"`
	Email         string    `json:"email"`
	CountryCode   *string   `json:"country_code"`
	Status        string    `json:"status"`
	EmailVerified bool      `json:"email_verified"`
	CreatedAt     time.Time `json:"created_at"`
}

type ownerPageResponse struct {
	Items  []ownerResponse `json:"items"`
	Total  int             `json:"total"`
	Limit  int             `json:"limit"`
	Offset int             `json:"offset"`
}

func newOwnerResponse(u application.AdminUser) ownerResponse {
	return ownerResponse{
		ID:            u.ID.String(),
		Name:          u.Name,
		Username:      u.Username,
		Email:         u.Email,
		CountryCode:   nullableString(u.CountryCode),
		Status:        u.Status,
		EmailVerified: u.EmailVerified,
		CreatedAt:     u.CreatedAt,
	}
}

// OwnerHandler permite al personal (soporte, administrador o editor) consultar las cuentas
// propietarias, para vincularlas a un negocio o verificar su titularidad.
type OwnerHandler struct {
	service ownerService
}

func NewOwnerHandler(service ownerService) *OwnerHandler {
	return &OwnerHandler{service: service}
}

// RegisterRoutes registra los endpoints. requireStaff debe incluir la
// autenticacion y el rol ADMINISTRATOR, SUPPORT o EDITOR.
func (h *OwnerHandler) RegisterRoutes(
	mux *http.ServeMux,
	requireStaff func(http.Handler) http.Handler,
) {
	mux.Handle("GET /api/v1/owners", requireStaff(http.HandlerFunc(h.List)))
	mux.Handle("GET /api/v1/owners/{id}", requireStaff(http.HandlerFunc(h.Get)))
}

func (h *OwnerHandler) List(w http.ResponseWriter, r *http.Request) {
	limit, err := queryInt(r, "limit")
	if err != nil {
		handleAuthError(w, err)

		return
	}

	offset, err := queryInt(r, "offset")
	if err != nil {
		handleAuthError(w, err)

		return
	}

	query := r.URL.Query()

	page, err := h.service.ListOwners(r.Context(), application.UserFilter{
		Query:  query.Get("q"),
		Status: query.Get("status"),
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		handleAuthError(w, err)

		return
	}

	items := make([]ownerResponse, 0, len(page.Items))

	for _, item := range page.Items {
		items = append(items, newOwnerResponse(item))
	}

	writeJSON(w, http.StatusOK, ownerPageResponse{
		Items:  items,
		Total:  page.Total,
		Limit:  page.Limit,
		Offset: page.Offset,
	})
}

func (h *OwnerHandler) Get(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_input", "Invalid user id")

		return
	}

	owner, err := h.service.GetOwner(r.Context(), id)
	if err != nil {
		handleAuthError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, newOwnerResponse(*owner))
}
