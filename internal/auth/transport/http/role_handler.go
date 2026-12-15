package httptransport

import (
	"context"
	"net/http"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/middleware"
	"github.com/google/uuid"
)

type roleService interface {
	ListRoles(ctx context.Context) ([]application.Role, error)

	GetUserRoles(
		ctx context.Context,
		userID uuid.UUID,
	) ([]string, error)

	AssignRole(
		ctx context.Context,
		actorID uuid.UUID,
		userID uuid.UUID,
		roleName string,
	) error

	RevokeRole(
		ctx context.Context,
		actorID uuid.UUID,
		userID uuid.UUID,
		roleName string,
	) error
}

type RoleHandler struct {
	service roleService
}

func NewRoleHandler(
	service roleService,
) *RoleHandler {
	return &RoleHandler{
		service: service,
	}
}

// RegisterRoutes registra los endpoints de administracion de roles.
// requireStaff debe incluir autenticacion y el rol ADMINISTRATOR o SUPPORT. El servicio
// decide ademas que rol puede gestionar cada uno: el soporte solo PROPIETARY.
func (h *RoleHandler) RegisterRoutes(
	mux *http.ServeMux,
	requireAdmin func(http.Handler) http.Handler,
	requireStaff func(http.Handler) http.Handler,
) {
	// El catalogo de roles es solo del administrador; el resto de rutas las usa
	// tambien el soporte (asigna PROPIETARY y consulta los roles de un usuario).
	mux.Handle(
		"GET /api/v1/roles",
		requireAdmin(http.HandlerFunc(h.ListRoles)),
	)

	mux.Handle(
		"GET /api/v1/users/{id}/roles",
		requireStaff(http.HandlerFunc(h.GetUserRoles)),
	)

	mux.Handle(
		"PUT /api/v1/users/{id}/roles/{role}",
		requireStaff(http.HandlerFunc(h.AssignRole)),
	)

	mux.Handle(
		"DELETE /api/v1/users/{id}/roles/{role}",
		requireStaff(http.HandlerFunc(h.RevokeRole)),
	)
}

func parseUserID(
	w http.ResponseWriter,
	r *http.Request,
) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(
			w,
			http.StatusBadRequest,
			"invalid_input",
			"Invalid user id",
		)

		return uuid.Nil, false
	}

	return id, true
}

func (h *RoleHandler) ListRoles(
	w http.ResponseWriter,
	r *http.Request,
) {
	roles, err := h.service.ListRoles(r.Context())
	if err != nil {
		handleAuthError(w, err)

		return
	}

	response := make([]roleResponse, 0, len(roles))

	for _, role := range roles {
		response = append(response, roleResponse{
			Name:        role.Name,
			Description: role.Description,
		})
	}

	writeJSON(w, http.StatusOK, response)
}

func (h *RoleHandler) GetUserRoles(
	w http.ResponseWriter,
	r *http.Request,
) {
	userID, ok := parseUserID(w, r)
	if !ok {
		return
	}

	roles, err := h.service.GetUserRoles(r.Context(), userID)
	if err != nil {
		handleAuthError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, userRolesResponse{
		UserID: userID.String(),
		Roles:  roles,
	})
}

func (h *RoleHandler) AssignRole(
	w http.ResponseWriter,
	r *http.Request,
) {
	userID, ok := parseUserID(w, r)
	if !ok {
		return
	}

	actorID, ok := middleware.UserIDFromContext(r.Context())
	if !ok {
		writeError(
			w,
			http.StatusUnauthorized,
			"unauthorized",
			"Authentication required",
		)

		return
	}

	if err := h.service.AssignRole(
		r.Context(),
		actorID,
		userID,
		r.PathValue("role"),
	); err != nil {
		handleAuthError(w, err)

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *RoleHandler) RevokeRole(
	w http.ResponseWriter,
	r *http.Request,
) {
	userID, ok := parseUserID(w, r)
	if !ok {
		return
	}

	actorID, ok := middleware.UserIDFromContext(r.Context())
	if !ok {
		writeError(
			w,
			http.StatusUnauthorized,
			"unauthorized",
			"Authentication required",
		)

		return
	}

	if err := h.service.RevokeRole(
		r.Context(),
		actorID,
		userID,
		r.PathValue("role"),
	); err != nil {
		handleAuthError(w, err)

		return
	}

	w.WriteHeader(http.StatusNoContent)
}
