package application

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/AlexCream/go-identity-service/internal/user"
	"github.com/google/uuid"
)

// ListOwners busca cuentas con el rol PROPIETARY para que el personal sepa a quien
// vincular un negocio al registrarlo o al verificar su titularidad. Acepta los
// mismos filtros que ListUsers, salvo el rol, que queda fijo.
func (s *Service) ListOwners(
	ctx context.Context,
	filter UserFilter,
) (*UserPage, error) {

	filter.Role = PropietaryRole

	return s.ListUsers(ctx, filter)
}

// GetOwner devuelve la cuenta propietaria con ese id (por ejemplo, la que el
// servicio de contenido tiene vinculada a un negocio). Devuelve ErrOwnerNotFound si
// la cuenta no existe o no tiene el rol PROPIETARY.
func (s *Service) GetOwner(
	ctx context.Context,
	id uuid.UUID,
) (*AdminUser, error) {

	account, err := s.users.FindByID(ctx, id)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return nil, ErrOwnerNotFound
		}

		return nil, fmt.Errorf("find user: %w", err)
	}

	roles, err := s.roles.GetUserRoles(ctx, account.ID)
	if err != nil {
		return nil, fmt.Errorf("get user roles: %w", err)
	}

	if !slices.Contains(roles, PropietaryRole) {
		return nil, ErrOwnerNotFound
	}

	return &AdminUser{
		ID:            account.ID,
		Name:          account.Name,
		Username:      account.Username,
		Email:         account.Email,
		CountryCode:   account.CountryCode,
		Status:        account.Status,
		EmailVerified: account.EmailVerifiedAt != nil,
		Roles:         roles,
		CreatedAt:     account.CreatedAt,
		LastLoginAt:   account.LastLoginAt,
	}, nil
}
