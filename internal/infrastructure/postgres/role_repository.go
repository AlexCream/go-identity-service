package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/outbox"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type RoleRepository struct {
	db *pgxpool.Pool
}

var _ application.RoleRepository = (*RoleRepository)(nil)

func NewRoleRepository(
	db *pgxpool.Pool,
) *RoleRepository {
	return &RoleRepository{
		db: db,
	}
}

func (r *RoleRepository) ListRoles(
	ctx context.Context,
) ([]application.Role, error) {

	const query = `
		SELECT name, COALESCE(description, '')
		FROM roles
		ORDER BY name
	`

	rows, err := r.db.Query(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	roles := []application.Role{}

	for rows.Next() {
		var role application.Role

		if err := rows.Scan(&role.Name, &role.Description); err != nil {
			return nil, err
		}

		roles = append(roles, role)
	}

	return roles, rows.Err()
}

func (r *RoleRepository) GetUserRoles(
	ctx context.Context,
	userID uuid.UUID,
) ([]string, error) {

	const query = `
		SELECT r.name
		FROM user_roles ur
		JOIN roles r ON r.id = ur.role_id
		WHERE ur.user_id = $1
		ORDER BY r.name
	`

	rows, err := r.db.Query(ctx, query, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	roles := []string{}

	for rows.Next() {
		var name string

		if err := rows.Scan(&name); err != nil {
			return nil, err
		}

		roles = append(roles, name)
	}

	return roles, rows.Err()
}

func (r *RoleRepository) roleID(
	ctx context.Context,
	q interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	},
	roleName string,
) (uuid.UUID, error) {

	var id uuid.UUID

	err := q.QueryRow(
		ctx,
		`SELECT id FROM roles WHERE name = $1`,
		roleName,
	).Scan(&id)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, application.ErrRoleNotFound
		}

		return uuid.Nil, err
	}

	return id, nil
}

func (r *RoleRepository) AssignRole(
	ctx context.Context,
	userID uuid.UUID,
	roleName string,
	assignedBy *uuid.UUID,
) error {

	roleID, err := r.roleID(ctx, r.db, roleName)
	if err != nil {
		return err
	}

	const query = `
		INSERT INTO user_roles (user_id, role_id, assigned_by)
		VALUES ($1, $2, $3)
		ON CONFLICT (user_id, role_id) DO NOTHING
	`

	_, err = r.db.Exec(ctx, query, userID, roleID, assignedBy)

	return err
}

func (r *RoleRepository) RevokeRole(
	ctx context.Context,
	userID uuid.UUID,
	roleName string,
) error {

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin revoke role transaction: %w", err)
	}

	defer func() {
		_ = tx.Rollback(ctx)
	}()

	roleID, err := r.roleID(ctx, tx, roleName)
	if err != nil {
		return err
	}

	if roleName == application.AdministratorRole {
		// Bloquea las filas de administradores para que dos revocaciones
		// simultaneas no dejen la plataforma sin ninguno.
		rows, err := tx.Query(
			ctx,
			`SELECT user_id FROM user_roles WHERE role_id = $1 FOR UPDATE`,
			roleID,
		)
		if err != nil {
			return err
		}

		count := 0
		isTarget := false

		for rows.Next() {
			var id uuid.UUID

			if err := rows.Scan(&id); err != nil {
				rows.Close()

				return err
			}

			count++

			if id == userID {
				isTarget = true
			}
		}

		rows.Close()

		if err := rows.Err(); err != nil {
			return err
		}

		if isTarget && count == 1 {
			return application.ErrLastAdministrator
		}
	}

	tag, err := tx.Exec(
		ctx,
		`DELETE FROM user_roles WHERE user_id = $1 AND role_id = $2`,
		userID,
		roleID,
	)
	if err != nil {
		return err
	}

	// Sin el rol PROPIETARY, contenido debe retirar la cuenta de sus negocios
	// (COM-RF-NEG-08).
	if roleName == application.PropietaryRole && tag.RowsAffected() > 0 {
		if err := enqueueOutbox(ctx, tx, outbox.EventOwnerAccessRevoked, userID); err != nil {
			return err
		}
	}

	// Los tokens ya emitidos llevan el rol retirado: contenido deja de aceptarlos y el
	// cliente renueva con los roles vigentes (DEF-029-05-02).
	if tag.RowsAffected() > 0 {
		if err := enqueueOutbox(ctx, tx, outbox.EventUserTokensRevoked, userID); err != nil {
			return err
		}
	}

	return tx.Commit(ctx)
}

func (r *RoleRepository) UserHasAnyRole(
	ctx context.Context,
	userID uuid.UUID,
	roleNames ...string,
) (bool, error) {

	const query = `
		SELECT EXISTS (
			SELECT 1
			FROM user_roles ur
			JOIN roles r ON r.id = ur.role_id
			JOIN users u ON u.id = ur.user_id
			WHERE ur.user_id = $1
			  AND r.name = ANY($2)
			  AND u.status = 'ACTIVE'
			  AND u.deleted_at IS NULL
		)
	`

	var exists bool

	err := r.db.QueryRow(ctx, query, userID, roleNames).Scan(&exists)

	return exists, err
}
