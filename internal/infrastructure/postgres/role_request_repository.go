package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type RoleRequestRepository struct {
	db *pgxpool.Pool
}

var _ application.RoleRequestRepository = (*RoleRequestRepository)(nil)

func NewRoleRequestRepository(
	db *pgxpool.Pool,
) *RoleRequestRepository {
	return &RoleRequestRepository{
		db: db,
	}
}

// roleRequestColumns y roleRequestFrom devuelven una solicitud con su rol y los datos
// de quien la hizo; scanStaffRoleRequest lee ese mismo orden de columnas.
const roleRequestColumns = `
	rr.id, rr.user_id, r.name, COALESCE(rr.note, ''), rr.status, rr.created_at,
	rr.resolved_at, rr.resolved_by, COALESCE(rr.resolution_reason, ''),
	u.name, u.username, u.email, (u.email_verified_at IS NOT NULL)
`

const roleRequestFrom = `
	FROM role_requests rr
	JOIN roles r ON r.id = rr.role_id
	JOIN users u ON u.id = rr.user_id
`

func scanStaffRoleRequest(
	row pgx.Row,
) (*application.StaffRoleRequest, error) {

	var item application.StaffRoleRequest

	err := row.Scan(
		&item.ID,
		&item.UserID,
		&item.Role,
		&item.Note,
		&item.Status,
		&item.CreatedAt,
		&item.ResolvedAt,
		&item.ResolvedBy,
		&item.ResolutionReason,
		&item.Requester.Name,
		&item.Requester.Username,
		&item.Requester.Email,
		&item.Requester.EmailVerified,
	)
	if err != nil {
		return nil, err
	}

	return &item, nil
}

func (r *RoleRequestRepository) Create(
	ctx context.Context,
	request *application.RoleRequest,
) error {

	err := r.db.QueryRow(
		ctx,
		`INSERT INTO role_requests (id, user_id, role_id, note)
		 SELECT $1::uuid, $2::uuid, ro.id, NULLIF($4::text, '')
		 FROM roles ro
		 WHERE ro.name = $3
		 RETURNING created_at`,
		request.ID,
		request.UserID,
		request.Role,
		request.Note,
	).Scan(&request.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return application.ErrRoleNotFound
		}

		code, constraint := pgCode(err)

		if code == "23505" && constraint == "uq_role_requests_pending_user_role" {
			return application.ErrRoleRequestPending
		}

		return err
	}

	return nil
}

func (r *RoleRequestRepository) FindByID(
	ctx context.Context,
	id uuid.UUID,
) (*application.RoleRequest, error) {

	var request application.RoleRequest

	err := r.db.QueryRow(
		ctx,
		`SELECT rr.id, rr.user_id, ro.name, COALESCE(rr.note, ''), rr.status,
		        rr.created_at, rr.resolved_at, rr.resolved_by,
		        COALESCE(rr.resolution_reason, '')
		 FROM role_requests rr
		 JOIN roles ro ON ro.id = rr.role_id
		 WHERE rr.id = $1`,
		id,
	).Scan(
		&request.ID,
		&request.UserID,
		&request.Role,
		&request.Note,
		&request.Status,
		&request.CreatedAt,
		&request.ResolvedAt,
		&request.ResolvedBy,
		&request.ResolutionReason,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, application.ErrRoleRequestNotFound
		}

		return nil, err
	}

	return &request, nil
}

func (r *RoleRequestRepository) ListByUser(
	ctx context.Context,
	userID uuid.UUID,
) ([]application.RoleRequest, error) {

	rows, err := r.db.Query(
		ctx,
		`SELECT rr.id, rr.user_id, ro.name, COALESCE(rr.note, ''), rr.status,
		        rr.created_at, rr.resolved_at, rr.resolved_by,
		        COALESCE(rr.resolution_reason, '')
		 FROM role_requests rr
		 JOIN roles ro ON ro.id = rr.role_id
		 WHERE rr.user_id = $1
		 ORDER BY rr.created_at DESC`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	requests := []application.RoleRequest{}

	for rows.Next() {
		var request application.RoleRequest

		if err := rows.Scan(
			&request.ID,
			&request.UserID,
			&request.Role,
			&request.Note,
			&request.Status,
			&request.CreatedAt,
			&request.ResolvedAt,
			&request.ResolvedBy,
			&request.ResolutionReason,
		); err != nil {
			return nil, err
		}

		requests = append(requests, request)
	}

	return requests, rows.Err()
}

func (r *RoleRequestRepository) List(
	ctx context.Context,
	filter application.RoleRequestFilter,
) (*application.RoleRequestPage, error) {

	page := &application.RoleRequestPage{
		Items:  []application.StaffRoleRequest{},
		Limit:  filter.Limit,
		Offset: filter.Offset,
	}

	err := r.db.QueryRow(
		ctx,
		`SELECT COUNT(*) FROM role_requests rr WHERE ($1 = '' OR rr.status = $1)`,
		filter.Status,
	).Scan(&page.Total)
	if err != nil {
		return nil, fmt.Errorf("count role requests: %w", err)
	}

	rows, err := r.db.Query(
		ctx,
		`SELECT `+roleRequestColumns+roleRequestFrom+`
		 WHERE ($1 = '' OR rr.status = $1)
		 ORDER BY (CASE WHEN rr.status = 'PENDING' THEN 0 ELSE 1 END),
		          (CASE WHEN rr.status = 'PENDING' THEN rr.created_at END) ASC,
		          rr.created_at DESC
		 LIMIT $2 OFFSET $3`,
		filter.Status,
		filter.Limit,
		filter.Offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		item, err := scanStaffRoleRequest(rows)
		if err != nil {
			return nil, err
		}

		page.Items = append(page.Items, *item)
	}

	return page, rows.Err()
}

func (r *RoleRequestRepository) Resolve(
	ctx context.Context,
	id uuid.UUID,
	resolverID uuid.UUID,
	approve bool,
	reason string,
) (*application.StaffRoleRequest, error) {

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin resolve role request transaction: %w", err)
	}

	defer func() {
		_ = tx.Rollback(ctx)
	}()

	var (
		roleID        uuid.UUID
		accountStatus string
		accountGone   bool
	)

	// Bloquea la solicitud para que dos resoluciones simultaneas no choquen.
	item, err := scanStaffRoleRequestWithAccount(
		tx.QueryRow(
			ctx,
			`SELECT `+roleRequestColumns+`, rr.role_id, u.status, (u.deleted_at IS NOT NULL)`+
				roleRequestFrom+`
			 WHERE rr.id = $1
			 FOR UPDATE OF rr`,
			id,
		),
		&roleID,
		&accountStatus,
		&accountGone,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, application.ErrRoleRequestNotFound
		}

		return nil, err
	}

	if item.Status != application.RoleRequestPending {
		return nil, application.ErrRoleRequestResolved
	}

	status := application.RoleRequestRejected

	if approve {
		if accountGone || accountStatus != "ACTIVE" {
			return nil, application.ErrTargetUserNotActive
		}

		status = application.RoleRequestApproved

		if _, err := tx.Exec(
			ctx,
			`INSERT INTO user_roles (user_id, role_id, assigned_by)
			 VALUES ($1, $2, $3)
			 ON CONFLICT (user_id, role_id) DO NOTHING`,
			item.UserID,
			roleID,
			resolverID,
		); err != nil {
			return nil, err
		}
	}

	err = tx.QueryRow(
		ctx,
		`UPDATE role_requests
		 SET status = $2,
		     resolved_at = NOW(),
		     resolved_by = $3,
		     resolution_reason = NULLIF($4::text, '')
		 WHERE id = $1
		 RETURNING resolved_at`,
		id,
		status,
		resolverID,
		reason,
	).Scan(&item.ResolvedAt)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	item.Status = status
	item.ResolvedBy = &resolverID
	item.ResolutionReason = reason

	return item, nil
}

// scanStaffRoleRequestWithAccount lee una solicitud y, ademas, el rol y el estado de la
// cuenta del solicitante (para decidir si se puede aprobar).
func scanStaffRoleRequestWithAccount(
	row pgx.Row,
	roleID *uuid.UUID,
	accountStatus *string,
	accountGone *bool,
) (*application.StaffRoleRequest, error) {

	var item application.StaffRoleRequest

	err := row.Scan(
		&item.ID,
		&item.UserID,
		&item.Role,
		&item.Note,
		&item.Status,
		&item.CreatedAt,
		&item.ResolvedAt,
		&item.ResolvedBy,
		&item.ResolutionReason,
		&item.Requester.Name,
		&item.Requester.Username,
		&item.Requester.Email,
		&item.Requester.EmailVerified,
		roleID,
		accountStatus,
		accountGone,
	)
	if err != nil {
		return nil, err
	}

	return &item, nil
}
