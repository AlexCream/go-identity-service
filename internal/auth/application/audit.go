package application

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/AlexCream/go-identity-service/internal/requestinfo"
	"github.com/google/uuid"
)

// Acciones del registro de auditoria (COM-RNF-SEG-12, DEF-038-06-03).
const (
	AuditRoleAssigned           = "role.assigned"
	AuditRoleRevoked            = "role.revoked"
	AuditUserStatusChanged      = "user.status_changed"
	AuditAccountInvited         = "account.invited"
	AuditInvitationResent       = "account.invitation_resent"
	AuditRoleRequestApproved    = "role_request.approved"
	AuditRoleRequestRejected    = "role_request.rejected"
	AuditAccountDeleted         = "account.deleted"
	auditTargetUser             = "user"
	maxAuditLimit, defAuditPage = 100, 20
)

// AuditEntry es una accion registrada.
type AuditEntry struct {
	ID         int64
	ActorID    *uuid.UUID
	Action     string
	TargetType string
	TargetID   *uuid.UUID
	Details    map[string]any
	IPAddress  string
	CreatedAt  time.Time
}

// AuditFilter filtra la consulta del registro. Los campos vacios no filtran.
type AuditFilter struct {
	ActorID  *uuid.UUID
	TargetID *uuid.UUID
	Action   string
	From     *time.Time
	To       *time.Time
	Limit    int
	Offset   int
}

type AuditPage struct {
	Items  []AuditEntry
	Total  int
	Limit  int
	Offset int
}

// AuditRepository guarda y consulta el registro de auditoria.
type AuditRepository interface {
	Record(ctx context.Context, entry AuditEntry) error
	List(ctx context.Context, filter AuditFilter) (*AuditPage, error)
}

// recordAudit anota una accion ya hecha. Si actorID es nil se toma el usuario autenticado
// de la peticion. Un fallo al anotar se registra como error pero no deshace ni interrumpe
// la accion, que ya se confirmo.
func recordAudit(
	ctx context.Context,
	repo AuditRepository,
	actorID *uuid.UUID,
	action string,
	targetID uuid.UUID,
	details map[string]any,
) {
	if repo == nil {
		return
	}

	if actorID == nil {
		if id, err := uuid.Parse(requestinfo.ActorID(ctx)); err == nil {
			actorID = &id
		}
	}

	if details == nil {
		details = map[string]any{}
	}

	entry := AuditEntry{
		ActorID:    actorID,
		Action:     action,
		TargetType: auditTargetUser,
		TargetID:   &targetID,
		Details:    details,
		IPAddress:  requestinfo.ClientIP(ctx),
	}

	if err := repo.Record(ctx, entry); err != nil {
		slog.ErrorContext(ctx, "audit: no se pudo registrar la accion",
			"action", action, "target_id", targetID.String(), "error", err)
	}
}

// ListAuditLog consulta el registro de auditoria, del mas reciente al mas antiguo.
func (s *Service) ListAuditLog(ctx context.Context, filter AuditFilter) (*AuditPage, error) {
	if s.audit == nil {
		return &AuditPage{Items: []AuditEntry{}, Limit: defAuditPage}, nil
	}

	filter.Action = strings.ToLower(strings.TrimSpace(filter.Action))
	if len(filter.Action) > 60 {
		return nil, fmt.Errorf("%w: action is too long", ErrInvalidInput)
	}

	if filter.From != nil && filter.To != nil && filter.To.Before(*filter.From) {
		return nil, fmt.Errorf("%w: to must not be before from", ErrInvalidInput)
	}

	switch {
	case filter.Limit <= 0:
		filter.Limit = defAuditPage
	case filter.Limit > maxAuditLimit:
		filter.Limit = maxAuditLimit
	}

	if filter.Offset < 0 {
		filter.Offset = 0
	}

	return s.audit.List(ctx, filter)
}
