package application

import (
	"context"
	"errors"
	"fmt"

	"github.com/AlexCream/go-identity-service/internal/user"
	"github.com/google/uuid"
)

// AccountStatus es lo que otro servicio necesita saber de una cuenta para vincularla
// (COM-RF-IDE-19): si existe, su estado y sus roles. Sin datos personales.
type AccountStatus struct {
	ID     uuid.UUID
	Status string
	Roles  []string
}

// GetAccountStatus devuelve el estado y los roles de la cuenta. Las cuentas dadas de baja
// (anonimizadas) cuentan como inexistentes: ErrTargetUserNotFound.
func (s *Service) GetAccountStatus(
	ctx context.Context,
	id uuid.UUID,
) (*AccountStatus, error) {

	account, err := s.users.FindByID(ctx, id)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return nil, ErrTargetUserNotFound
		}

		return nil, fmt.Errorf("find user: %w", err)
	}

	roles, err := s.roles.GetUserRoles(ctx, account.ID)
	if err != nil {
		return nil, fmt.Errorf("get user roles: %w", err)
	}

	if roles == nil {
		roles = []string{}
	}

	return &AccountStatus{ID: account.ID, Status: account.Status, Roles: roles}, nil
}
