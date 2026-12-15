package application

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/AlexCream/go-identity-service/internal/user"
	"github.com/google/uuid"
)

// RoleService administra los roles de los usuarios.
// La capa HTTP exige que el actor sea personal (administrador o soporte); aqui se aplica
// ademas la politica de que rol puede gestionar cada uno.
type RoleService struct {
	users user.Repository
	roles RoleRepository
	audit AuditRepository
}

// WithAudit activa el registro de auditoria de los cambios de rol (COM-RNF-SEG-12).
func (s *RoleService) WithAudit(audit AuditRepository) *RoleService {
	s.audit = audit

	return s
}

func NewRoleService(
	users user.Repository,
	roles RoleRepository,
) *RoleService {
	return &RoleService{
		users: users,
		roles: roles,
	}
}

func normalizeRoleName(name string) (string, error) {
	name = strings.ToUpper(strings.TrimSpace(name))

	if name == "" || len(name) > 50 {
		return "", fmt.Errorf(
			"%w: invalid role name",
			ErrInvalidInput,
		)
	}

	return name, nil
}

func (s *RoleService) ListRoles(
	ctx context.Context,
) ([]Role, error) {

	roles, err := s.roles.ListRoles(ctx)
	if err != nil {
		return nil, fmt.Errorf("list roles: %w", err)
	}

	return roles, nil
}

func (s *RoleService) ensureUserExists(
	ctx context.Context,
	userID uuid.UUID,
) error {

	if _, err := s.users.FindByID(ctx, userID); err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return ErrTargetUserNotFound
		}

		return fmt.Errorf("find user: %w", err)
	}

	return nil
}

func (s *RoleService) GetUserRoles(
	ctx context.Context,
	userID uuid.UUID,
) ([]string, error) {

	if err := s.ensureUserExists(ctx, userID); err != nil {
		return nil, err
	}

	roles, err := s.roles.GetUserRoles(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("get user roles: %w", err)
	}

	return roles, nil
}

// authorizeRoleChange aplica la politica de quien puede asignar o quitar cada rol
// (COM-RF-IDE-14 e IDE-23): PROPIETARY lo gestionan el soporte y los administradores;
// todos los demas roles, solo los administradores. Los roles del actor se consultan en
// la base de datos para que perder el rol surta efecto de inmediato.
func authorizeRoleChange(
	ctx context.Context,
	roles RoleRepository,
	actorID uuid.UUID,
	roleName string,
) error {

	allowed := []string{AdministratorRole}

	if roleName == PropietaryRole {
		allowed = append(allowed, SupportRole)
	}

	ok, err := roles.UserHasAnyRole(ctx, actorID, allowed...)
	if err != nil {
		return fmt.Errorf("check actor roles: %w", err)
	}

	if !ok {
		return ErrRoleChangeForbidden
	}

	return nil
}

// AssignRole asigna un rol. Es idempotente.
func (s *RoleService) AssignRole(
	ctx context.Context,
	actorID uuid.UUID,
	userID uuid.UUID,
	roleName string,
) error {

	roleName, err := normalizeRoleName(roleName)
	if err != nil {
		return err
	}

	if err := authorizeRoleChange(ctx, s.roles, actorID, roleName); err != nil {
		return err
	}

	if err := s.ensureUserExists(ctx, userID); err != nil {
		return err
	}

	if err := s.roles.AssignRole(ctx, userID, roleName, &actorID); err != nil {
		return err
	}

	recordAudit(ctx, s.audit, &actorID, AuditRoleAssigned, userID, map[string]any{"role": roleName})

	return nil
}

// RevokeRole quita un rol. Nunca deja a la plataforma sin administradores.
func (s *RoleService) RevokeRole(
	ctx context.Context,
	actorID uuid.UUID,
	userID uuid.UUID,
	roleName string,
) error {

	roleName, err := normalizeRoleName(roleName)
	if err != nil {
		return err
	}

	if err := authorizeRoleChange(ctx, s.roles, actorID, roleName); err != nil {
		return err
	}

	if err := s.ensureUserExists(ctx, userID); err != nil {
		return err
	}

	if err := s.roles.RevokeRole(ctx, userID, roleName); err != nil {
		return err
	}

	recordAudit(ctx, s.audit, &actorID, AuditRoleRevoked, userID, map[string]any{"role": roleName})

	return nil
}
