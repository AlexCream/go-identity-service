package httptransport

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/middleware"
	"github.com/google/uuid"
)

type roleRequestService interface {
	RequestRole(
		ctx context.Context,
		userID uuid.UUID,
		in application.RoleRequestInput,
	) (*application.RoleRequest, error)

	ListMyRoleRequests(
		ctx context.Context,
		userID uuid.UUID,
	) ([]application.RoleRequest, error)

	ListRoleRequests(
		ctx context.Context,
		filter application.RoleRequestFilter,
	) (*application.RoleRequestPage, error)

	ResolveRoleRequest(
		ctx context.Context,
		actorID uuid.UUID,
		requestID uuid.UUID,
		approve bool,
		reason string,
	) (*application.StaffRoleRequest, error)
}

type createRoleRequestRequest struct {
	Role string `json:"role"`
	Note string `json:"note"`
}

type resolveRoleRequestRequest struct {
	Reason string `json:"reason"`
}

type roleRequestResponse struct {
	ID               string     `json:"id"`
	Role             string     `json:"role"`
	Note             *string    `json:"note"`
	Status           string     `json:"status"`
	CreatedAt        time.Time  `json:"created_at"`
	ResolvedAt       *time.Time `json:"resolved_at"`
	ResolutionReason *string    `json:"resolution_reason"`
}

type roleRequesterResponse struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Username      string `json:"username"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
}

// staffRoleRequestResponse es lo que ve el personal: la solicitud y quien la hizo.
type staffRoleRequestResponse struct {
	roleRequestResponse

	ResolvedBy *string               `json:"resolved_by"`
	User       roleRequesterResponse `json:"user"`
}

type roleRequestPageResponse struct {
	Items  []staffRoleRequestResponse `json:"items"`
	Total  int                        `json:"total"`
	Limit  int                        `json:"limit"`
	Offset int                        `json:"offset"`
}

func newRoleRequestResponse(r application.RoleRequest) roleRequestResponse {
	return roleRequestResponse{
		ID:               r.ID.String(),
		Role:             r.Role,
		Note:             nullableString(r.Note),
		Status:           r.Status,
		CreatedAt:        r.CreatedAt,
		ResolvedAt:       r.ResolvedAt,
		ResolutionReason: nullableString(r.ResolutionReason),
	}
}

func newStaffRoleRequestResponse(
	r application.StaffRoleRequest,
) staffRoleRequestResponse {

	var resolvedBy *string

	if r.ResolvedBy != nil {
		id := r.ResolvedBy.String()
		resolvedBy = &id
	}

	return staffRoleRequestResponse{
		roleRequestResponse: newRoleRequestResponse(r.RoleRequest),
		ResolvedBy:          resolvedBy,
		User: roleRequesterResponse{
			ID:            r.UserID.String(),
			Name:          r.Requester.Name,
			Username:      r.Requester.Username,
			Email:         r.Requester.Email,
			EmailVerified: r.Requester.EmailVerified,
		},
	}
}

// RoleRequestHandler maneja las solicitudes de cambio de rol: el viajero las crea y
// consulta; el personal (soporte o administrador) las lista y resuelve.
type RoleRequestHandler struct {
	service roleRequestService
	limits  RateLimits
}

func NewRoleRequestHandler(service roleRequestService) *RoleRequestHandler {
	return &RoleRequestHandler{service: service}
}

// WithRateLimits activa el limite de solicitudes por usuario (RateLimits.RoleRequest).
func (h *RoleRequestHandler) WithRateLimits(limits RateLimits) *RoleRequestHandler {
	h.limits = limits

	return h
}

// RegisterRoutes registra los endpoints. requireAuth exige una sesion valida;
// requireStaff, ademas, el rol ADMINISTRATOR o SUPPORT.
func (h *RoleRequestHandler) RegisterRoutes(
	mux *http.ServeMux,
	requireAuth func(http.Handler) http.Handler,
	requireStaff func(http.Handler) http.Handler,
) {
	mux.Handle(
		"POST /api/v1/users/me/role-requests",
		requireAuth(limited(h.limits.RoleRequest, h.Create)),
	)

	mux.Handle(
		"GET /api/v1/users/me/role-requests",
		requireAuth(http.HandlerFunc(h.ListMine)),
	)

	mux.Handle(
		"GET /api/v1/role-requests",
		requireStaff(http.HandlerFunc(h.List)),
	)

	mux.Handle(
		"POST /api/v1/role-requests/{id}/approve",
		requireStaff(http.HandlerFunc(h.Approve)),
	)

	mux.Handle(
		"POST /api/v1/role-requests/{id}/reject",
		requireStaff(http.HandlerFunc(h.Reject)),
	)
}

// decodeOptionalJSON lee un cuerpo JSON que puede venir vacio.
func decodeOptionalJSON(r *http.Request, dst any) error {
	if err := decodeJSON(r, dst); err != nil && !errors.Is(err, io.EOF) {
		return err
	}

	return nil
}

func (h *RoleRequestHandler) Create(w http.ResponseWriter, r *http.Request) {
	userID, ok := middleware.UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Authentication required")

		return
	}

	var req createRoleRequestRequest

	if err := decodeOptionalJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid request body")

		return
	}

	request, err := h.service.RequestRole(
		r.Context(),
		userID,
		application.RoleRequestInput{Role: req.Role, Note: req.Note},
	)
	if err != nil {
		handleAuthError(w, err)

		return
	}

	writeJSON(w, http.StatusCreated, newRoleRequestResponse(*request))
}

func (h *RoleRequestHandler) ListMine(w http.ResponseWriter, r *http.Request) {
	userID, ok := middleware.UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Authentication required")

		return
	}

	requests, err := h.service.ListMyRoleRequests(r.Context(), userID)
	if err != nil {
		handleAuthError(w, err)

		return
	}

	items := make([]roleRequestResponse, 0, len(requests))

	for _, request := range requests {
		items = append(items, newRoleRequestResponse(request))
	}

	writeJSON(w, http.StatusOK, items)
}

func (h *RoleRequestHandler) List(w http.ResponseWriter, r *http.Request) {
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

	page, err := h.service.ListRoleRequests(r.Context(), application.RoleRequestFilter{
		Status: r.URL.Query().Get("status"),
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		handleAuthError(w, err)

		return
	}

	items := make([]staffRoleRequestResponse, 0, len(page.Items))

	for _, item := range page.Items {
		items = append(items, newStaffRoleRequestResponse(item))
	}

	writeJSON(w, http.StatusOK, roleRequestPageResponse{
		Items:  items,
		Total:  page.Total,
		Limit:  page.Limit,
		Offset: page.Offset,
	})
}

func (h *RoleRequestHandler) Approve(w http.ResponseWriter, r *http.Request) {
	h.resolve(w, r, true)
}

func (h *RoleRequestHandler) Reject(w http.ResponseWriter, r *http.Request) {
	h.resolve(w, r, false)
}

func (h *RoleRequestHandler) resolve(
	w http.ResponseWriter,
	r *http.Request,
	approve bool,
) {
	requestID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_input", "Invalid role request id")

		return
	}

	actorID, ok := middleware.UserIDFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Authentication required")

		return
	}

	var req resolveRoleRequestRequest

	if err := decodeOptionalJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid request body")

		return
	}

	resolved, err := h.service.ResolveRoleRequest(
		r.Context(),
		actorID,
		requestID,
		approve,
		req.Reason,
	)
	if err != nil {
		handleAuthError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, newStaffRoleRequestResponse(*resolved))
}
