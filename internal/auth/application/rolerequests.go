package application

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/AlexCream/go-identity-service/internal/user"
	"github.com/google/uuid"
)

const maxRoleRequestTextLength = 500

// normalizeRoleRequestText recorta el texto libre (nota o motivo) y limita su longitud.
func normalizeRoleRequestText(text string, field string) (string, error) {
	text = strings.TrimSpace(text)

	if utf8.RuneCountInString(text) > maxRoleRequestTextLength {
		return "", fmt.Errorf(
			"%w: %s must be at most %d characters",
			ErrInvalidInput,
			field,
			maxRoleRequestTextLength,
		)
	}

	return text, nil
}

// RequestRole registra la solicitud de un viajero para obtener un rol (COM-RF-IDE-22).
// Hoy solo se puede solicitar PROPIETARY. Queda pendiente hasta que el soporte o un
// administrador la apruebe o la rechace.
func (s *Service) RequestRole(
	ctx context.Context,
	userID uuid.UUID,
	in RoleRequestInput,
) (*RoleRequest, error) {

	role := strings.ToUpper(strings.TrimSpace(in.Role))

	if role == "" {
		role = PropietaryRole
	}

	if role != PropietaryRole {
		return nil, fmt.Errorf(
			"%w: role must be %s",
			ErrInvalidInput,
			PropietaryRole,
		)
	}

	note, err := normalizeRoleRequestText(in.Note, "note")
	if err != nil {
		return nil, err
	}

	u, err := s.users.FindByID(ctx, userID)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return nil, ErrUserNotFound
		}

		return nil, fmt.Errorf("find user: %w", err)
	}

	if u.Status != "ACTIVE" {
		return nil, ErrUserDisabled
	}

	roles, err := s.roles.GetUserRoles(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("get user roles: %w", err)
	}

	if slices.Contains(roles, role) {
		return nil, ErrRoleAlreadyAssigned
	}

	// Solo los viajeros piden el rol: el personal interno no es propietario.
	if !slices.Contains(roles, DefaultUserRole) {
		return nil, ErrRoleRequestNotAllowed
	}

	request := &RoleRequest{
		ID:     uuid.New(),
		UserID: u.ID,
		Role:   role,
		Note:   note,
		Status: RoleRequestPending,
	}

	if err := s.roleRequests.Create(ctx, request); err != nil {
		if errors.Is(err, ErrRoleRequestPending) {
			return nil, err
		}

		return nil, fmt.Errorf("create role request: %w", err)
	}

	return request, nil
}

// ListMyRoleRequests devuelve las solicitudes de rol del usuario, la mas reciente primero.
func (s *Service) ListMyRoleRequests(
	ctx context.Context,
	userID uuid.UUID,
) ([]RoleRequest, error) {

	requests, err := s.roleRequests.ListByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("list role requests: %w", err)
	}

	return requests, nil
}

// ListRoleRequests devuelve una pagina de solicitudes para el personal (IDE-23).
// Sin filtro de estado devuelve todas.
func (s *Service) ListRoleRequests(
	ctx context.Context,
	filter RoleRequestFilter,
) (*RoleRequestPage, error) {

	filter.Status = strings.ToUpper(strings.TrimSpace(filter.Status))

	if filter.Status != "" && !validRoleRequestStatuses[filter.Status] {
		return nil, fmt.Errorf(
			"%w: status must be PENDING, APPROVED, REJECTED or CANCELLED",
			ErrInvalidInput,
		)
	}

	if filter.Limit <= 0 {
		filter.Limit = 20
	}

	if filter.Limit > 100 {
		filter.Limit = 100
	}

	if filter.Offset < 0 {
		filter.Offset = 0
	}

	page, err := s.roleRequests.List(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("list role requests: %w", err)
	}

	return page, nil
}

// ResolveRoleRequest aprueba o rechaza una solicitud pendiente (COM-RF-IDE-23). Al
// aprobar se asigna el rol; en ambos casos se avisa al solicitante por correo. Solo
// puede resolverla quien puede gestionar ese rol (soporte o administrador para
// PROPIETARY).
func (s *Service) ResolveRoleRequest(
	ctx context.Context,
	actorID uuid.UUID,
	requestID uuid.UUID,
	approve bool,
	reason string,
) (*StaffRoleRequest, error) {

	reason, err := normalizeRoleRequestText(reason, "reason")
	if err != nil {
		return nil, err
	}

	request, err := s.roleRequests.FindByID(ctx, requestID)
	if err != nil {
		if errors.Is(err, ErrRoleRequestNotFound) {
			return nil, err
		}

		return nil, fmt.Errorf("find role request: %w", err)
	}

	if err := authorizeRoleChange(ctx, s.roles, actorID, request.Role); err != nil {
		return nil, err
	}

	resolved, err := s.roleRequests.Resolve(ctx, requestID, actorID, approve, reason)
	if err != nil {
		switch {
		case errors.Is(err, ErrRoleRequestNotFound),
			errors.Is(err, ErrRoleRequestResolved),
			errors.Is(err, ErrTargetUserNotActive):
			return nil, err
		}

		return nil, fmt.Errorf("resolve role request: %w", err)
	}

	action := AuditRoleRequestRejected
	if approve {
		action = AuditRoleRequestApproved
	}

	recordAudit(ctx, s.audit, &actorID, action, resolved.UserID, map[string]any{
		"request_id": requestID.String(),
		"role":       resolved.Role,
		"reason":     reason,
	})

	runAsync("role request result email", resolved.UserID, func(ctx context.Context) error {
		return s.mailer.SendRoleRequestResult(ctx, RoleRequestResultEmail{
			To:        resolved.Requester.Email,
			Name:      resolved.Requester.Name,
			RoleLabel: roleLabel(resolved.Role),
			Approved:  approve,
			Reason:    reason,
		})
	})

	return resolved, nil
}
