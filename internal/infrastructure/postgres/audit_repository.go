package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/jackc/pgx/v5/pgxpool"
)

// AuditRepository guarda el registro de auditoria (migracion 000017).
type AuditRepository struct {
	db *pgxpool.Pool
}

var _ application.AuditRepository = (*AuditRepository)(nil)

func NewAuditRepository(db *pgxpool.Pool) *AuditRepository {
	return &AuditRepository{db: db}
}

func (r *AuditRepository) Record(ctx context.Context, e application.AuditEntry) error {
	details, err := json.Marshal(e.Details)
	if err != nil {
		return fmt.Errorf("encode audit details: %w", err)
	}

	_, err = r.db.Exec(ctx, `
		INSERT INTO audit_log (actor_id, action, target_type, target_id, details, ip_address)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, '')::inet)`,
		e.ActorID, e.Action, e.TargetType, e.TargetID, details, e.IPAddress)

	return err
}

func (r *AuditRepository) List(
	ctx context.Context,
	f application.AuditFilter,
) (*application.AuditPage, error) {

	var (
		where []string
		args  []any
	)

	add := func(condition string, value any) {
		args = append(args, value)
		where = append(where, fmt.Sprintf(condition, len(args)))
	}

	if f.ActorID != nil {
		add("actor_id = $%d", *f.ActorID)
	}

	if f.TargetID != nil {
		add("target_id = $%d", *f.TargetID)
	}

	if f.Action != "" {
		add("action = $%d", f.Action)
	}

	if f.From != nil {
		add("created_at >= $%d", *f.From)
	}

	if f.To != nil {
		add("created_at < $%d", *f.To)
	}

	clause := ""
	if len(where) > 0 {
		clause = "WHERE " + strings.Join(where, " AND ")
	}

	page := &application.AuditPage{Items: []application.AuditEntry{}, Limit: f.Limit, Offset: f.Offset}

	if err := r.db.QueryRow(ctx, "SELECT COUNT(*) FROM audit_log "+clause, args...).
		Scan(&page.Total); err != nil {
		return nil, err
	}

	args = append(args, f.Limit, f.Offset)

	rows, err := r.db.Query(ctx, fmt.Sprintf(`
		SELECT id, actor_id, action, target_type, target_id, details,
		       COALESCE(host(ip_address), ''), created_at
		FROM audit_log %s
		ORDER BY created_at DESC, id DESC
		LIMIT $%d OFFSET $%d`, clause, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, err
	}

	defer rows.Close()

	for rows.Next() {
		var (
			e       application.AuditEntry
			details []byte
		)

		if err := rows.Scan(&e.ID, &e.ActorID, &e.Action, &e.TargetType, &e.TargetID,
			&details, &e.IPAddress, &e.CreatedAt); err != nil {
			return nil, err
		}

		if err := json.Unmarshal(details, &e.Details); err != nil {
			return nil, fmt.Errorf("decode audit details: %w", err)
		}

		page.Items = append(page.Items, e)
	}

	return page, rows.Err()
}
