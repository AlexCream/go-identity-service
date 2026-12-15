package httptransport

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/middleware"
	"github.com/google/uuid"
)

type adminUserService interface {
	CreateInternalAccount(
		ctx context.Context,
		in application.InternalAccountInput,
	) (*application.AdminUser, bool, error)

	ResendInvitation(
		ctx context.Context,
		targetID uuid.UUID,
	) error

	ListUsers(
		ctx context.Context,
		filter application.UserFilter,
	) (*application.UserPage, error)

	SetUserStatus(
		ctx context.Context,
		actorID uuid.UUID,
		targetID uuid.UUID,
		status string,
	) error
}

type createInternalAccountRequest struct {
	Name               string  `json:"name"`
	Username           string  `json:"username"`
	Email              string  `json:"email"`
	Role               string  `json:"role"`
	CountryCode        string  `json:"country_code"`
	ResidenceStateCode *string `json:"residence_state_code"`
	PreferredLanguage  *string `json:"preferred_language"`
}

type setStatusRequest struct {
	Status string `json:"status"`
}

type adminUserResponse struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Username      string     `json:"username"`
	Email         string     `json:"email"`
	CountryCode   *string    `json:"country_code"`
	Status        string     `json:"status"`
	EmailVerified bool       `json:"email_verified"`
	Roles         []string   `json:"roles"`
	CreatedAt     time.Time  `json:"created_at"`
	LastLoginAt   *time.Time `json:"last_login_at"`
}

type createInternalAccountResponse struct {
	adminUserResponse

	// InvitationSent es false si el correo fallo: la cuenta existe y se puede
	// reenviar la invitacion.
	InvitationSent bool `json:"invitation_sent"`
}

type userPageResponse struct {
	Items  []adminUserResponse `json:"items"`
	Total  int                 `json:"total"`
	Limit  int                 `json:"limit"`
	Offset int                 `json:"offset"`
}

func newAdminUserResponse(u application.AdminUser) adminUserResponse {
	roles := u.Roles

	if roles == nil {
		roles = []string{}
	}

	return adminUserResponse{
		ID:            u.ID.String(),
		Name:          u.Name,
		Username:      u.Username,
		Email:         u.Email,
		CountryCode:   nullableString(u.CountryCode),
		Status:        u.Status,
		EmailVerified: u.EmailVerified,
		Roles:         roles,
		CreatedAt:     u.CreatedAt,
		LastLoginAt:   u.LastLoginAt,
	}
}

// AdminUserHandler administra las cuentas (solo ADMINISTRATOR).
type AdminUserHandler struct {
	service adminUserService
}

func NewAdminUserHandler(service adminUserService) *AdminUserHandler {
	return &AdminUserHandler{service: service}
}

// RegisterRoutes registra los endpoints. requireAdmin debe incluir la
// autenticacion y el rol ADMINISTRATOR.
func (h *AdminUserHandler) RegisterRoutes(
	mux *http.ServeMux,
	requireAdmin func(http.Handler) http.Handler,
) {
	mux.Handle("POST /api/v1/admin/users", requireAdmin(http.HandlerFunc(h.Create)))
	mux.Handle("GET /api/v1/admin/users", requireAdmin(http.HandlerFunc(h.List)))
	mux.Handle("PATCH /api/v1/admin/users/{id}/status", requireAdmin(http.HandlerFunc(h.SetStatus)))
	mux.Handle("POST /api/v1/admin/users/{id}/invitation", requireAdmin(http.HandlerFunc(h.ResendInvitation)))
}

func (h *AdminUserHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req createInternalAccountRequest

	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid request body")

		return
	}

	account, sent, err := h.service.CreateInternalAccount(
		r.Context(),
		application.InternalAccountInput{
			Name:               req.Name,
			Username:           req.Username,
			Email:              req.Email,
			Role:               req.Role,
			CountryCode:        req.CountryCode,
			ResidenceStateCode: req.ResidenceStateCode,
			PreferredLanguage:  req.PreferredLanguage,
		},
	)
	if err != nil {
		handleAuthError(w, err)

		return
	}

	writeJSON(w, http.StatusCreated, createInternalAccountResponse{
		adminUserResponse: newAdminUserResponse(*account),
		InvitationSent:    sent,
	})
}

func queryInt(r *http.Request, name string) (int, error) {
	value := r.URL.Query().Get(name)

	if value == "" {
		return 0, nil
	}

	number, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf(
			"%w: %s must be an integer",
			application.ErrInvalidInput,
			name,
		)
	}

	return number, nil
}

func (h *AdminUserHandler) List(w http.ResponseWriter, r *http.Request) {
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

	page, err := h.service.ListUsers(r.Context(), application.UserFilter{
		Query:  query.Get("q"),
		Role:   query.Get("role"),
		Status: query.Get("status"),
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		handleAuthError(w, err)

		return
	}

	items := make([]adminUserResponse, 0, len(page.Items))

	for _, item := range page.Items {
		items = append(items, newAdminUserResponse(item))
	}

	writeJSON(w, http.StatusOK, userPageResponse{
		Items:  items,
		Total:  page.Total,
		Limit:  page.Limit,
		Offset: page.Offset,
	})
}

func (h *AdminUserHandler) SetStatus(w http.ResponseWriter, r *http.Request) {
	targetID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_input", "Invalid user id")

		return
	}

	actorID, ok := middleware.UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Authentication required")

		return
	}

	var req setStatusRequest

	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid request body")

		return
	}

	if err := h.service.SetUserStatus(r.Context(), actorID, targetID, req.Status); err != nil {
		handleAuthError(w, err)

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *AdminUserHandler) ResendInvitation(w http.ResponseWriter, r *http.Request) {
	targetID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_input", "Invalid user id")

		return
	}

	if err := h.service.ResendInvitation(r.Context(), targetID); err != nil {
		handleAuthError(w, err)

		return
	}

	w.WriteHeader(http.StatusAccepted)
}
