package postgres

import (
	"context"
	"fmt"
	"strings"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/outbox"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type AdminUserRepository struct {
	db *pgxpool.Pool
}

var _ application.AdminUserRepository = (*AdminUserRepository)(nil)

func NewAdminUserRepository(
	db *pgxpool.Pool,
) *AdminUserRepository {
	return &AdminUserRepository{
		db: db,
	}
}

// likePattern escapa los comodines de LIKE para buscar el texto literalmente.
func likePattern(text string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

	return "%" + replacer.Replace(text) + "%"
}

const userFilterWhere = `
	u.deleted_at IS NULL
	AND ($1 = '' OR u.name ILIKE $1 ESCAPE '\'
		OR u.username ILIKE $1 ESCAPE '\'
		OR u.email ILIKE $1 ESCAPE '\')
	AND ($2 = '' OR u.status = $2)
	AND ($3 = '' OR EXISTS (
		SELECT 1
		FROM user_roles fur
		JOIN roles fr ON fr.id = fur.role_id
		WHERE fur.user_id = u.id AND fr.name = $3
	))
`

func (r *AdminUserRepository) List(
	ctx context.Context,
	filter application.UserFilter,
) (*application.UserPage, error) {

	pattern := ""

	if filter.Query != "" {
		pattern = likePattern(filter.Query)
	}

	page := &application.UserPage{
		Items:  []application.AdminUser{},
		Limit:  filter.Limit,
		Offset: filter.Offset,
	}

	err := r.db.QueryRow(
		ctx,
		`SELECT COUNT(*) FROM users u WHERE `+userFilterWhere,
		pattern, filter.Status, filter.Role,
	).Scan(&page.Total)
	if err != nil {
		return nil, err
	}

	rows, err := r.db.Query(
		ctx,
		`SELECT
			u.id, u.name, u.username, u.email, COALESCE(u.country_code::text, ''), u.status,
			u.email_verified_at IS NOT NULL,
			u.created_at, u.last_login_at,
			COALESCE(
				array_agg(r.name ORDER BY r.name) FILTER (WHERE r.name IS NOT NULL),
				'{}'
			)
		 FROM users u
		 LEFT JOIN user_roles ur ON ur.user_id = u.id
		 LEFT JOIN roles r ON r.id = ur.role_id
		 WHERE `+userFilterWhere+`
		 GROUP BY u.id
		 ORDER BY u.created_at DESC, u.id
		 LIMIT $4 OFFSET $5`,
		pattern, filter.Status, filter.Role, filter.Limit, filter.Offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var item application.AdminUser

		if err := rows.Scan(
			&item.ID,
			&item.Name,
			&item.Username,
			&item.Email,
			&item.CountryCode,
			&item.Status,
			&item.EmailVerified,
			&item.CreatedAt,
			&item.LastLoginAt,
			&item.Roles,
		); err != nil {
			return nil, err
		}

		page.Items = append(page.Items, item)
	}

	return page, rows.Err()
}

func (r *AdminUserRepository) SetStatus(
	ctx context.Context,
	id uuid.UUID,
	status string,
) error {

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin set status transaction: %w", err)
	}

	defer func() {
		_ = tx.Rollback(ctx)
	}()

	if status != "ACTIVE" {
		if err := guardLastAdministrator(ctx, tx, id); err != nil {
			return err
		}
	}

	tag, err := tx.Exec(
		ctx,
		`UPDATE users
		 SET status = $2, updated_at = NOW()
		 WHERE id = $1 AND deleted_at IS NULL`,
		id, status,
	)
	if err != nil {
		return err
	}

	if tag.RowsAffected() == 0 {
		return application.ErrTargetUserNotFound
	}

	// Suspendida o deshabilitada: contenido deja de aceptar los tokens ya emitidos
	// (CU-09, DEF-029-05-02).
	if status != "ACTIVE" {
		if err := enqueueOutbox(ctx, tx, outbox.EventUserTokensRevoked, id); err != nil {
			return err
		}
	}

	return tx.Commit(ctx)
}

// guardLastAdministrator devuelve ErrLastAdministrator si el usuario es el unico
// administrador activo. Bloquea las filas de los administradores activos durante la
// transaccion para que dos cambios simultaneos no dejen la plataforma sin ninguno.
func guardLastAdministrator(
	ctx context.Context,
	tx pgx.Tx,
	id uuid.UUID,
) error {

	rows, err := tx.Query(
		ctx,
		`SELECT u.id
		 FROM users u
		 JOIN user_roles ur ON ur.user_id = u.id
		 JOIN roles r ON r.id = ur.role_id
		 WHERE r.name = $1
		   AND u.status = 'ACTIVE'
		   AND u.deleted_at IS NULL
		 FOR UPDATE OF u`,
		application.AdministratorRole,
	)
	if err != nil {
		return err
	}

	active := 0
	isTarget := false

	for rows.Next() {
		var adminID uuid.UUID

		if err := rows.Scan(&adminID); err != nil {
			rows.Close()

			return err
		}

		active++

		if adminID == id {
			isTarget = true
		}
	}

	rows.Close()

	if err := rows.Err(); err != nil {
		return err
	}

	if isTarget && active == 1 {
		return application.ErrLastAdministrator
	}

	return nil
}
