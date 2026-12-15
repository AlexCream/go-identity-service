package postgres

import (
	"context"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/jackc/pgx/v5/pgxpool"
)

type MetricsRepository struct {
	db *pgxpool.Pool
}

var _ application.MetricsRepository = (*MetricsRepository)(nil)

func NewMetricsRepository(
	db *pgxpool.Pool,
) *MetricsRepository {
	return &MetricsRepository{
		db: db,
	}
}

// appUser limita las cifras a las cuentas de las aplicaciones: las que no tienen un rol
// de personal interno. Una cuenta dada de baja ya no tiene roles y sigue contando en
// los periodos en que estuvo activa.
const appUser = `NOT EXISTS (
	SELECT 1
	FROM user_roles sur
	JOIN roles sr ON sr.id = sur.role_id
	WHERE sur.user_id = u.id
	  AND sr.name IN ('ADMINISTRATOR', 'EDITOR', 'PUBLISHER', 'SUPPORT', 'CERTIFIER')
)`

func (r *MetricsRepository) count(
	ctx context.Context,
	sql string,
	args ...any,
) (int64, error) {

	var total int64

	err := r.db.QueryRow(ctx, sql, args...).Scan(&total)

	return total, err
}

// ActiveUsers cuenta las cuentas distintas que usaron las aplicaciones en el periodo.
func (r *MetricsRepository) ActiveUsers(
	ctx context.Context,
	period application.Period,
) (int64, error) {

	return r.count(ctx, `
		SELECT COUNT(DISTINCT a.user_id)
		FROM user_activity_days a
		JOIN users u ON u.id = a.user_id
		WHERE a.day BETWEEN $1::date AND $2::date AND `+appUser,
		period.FromDate(), period.ToDate())
}

// NewUsers cuenta las cuentas creadas en el periodo.
func (r *MetricsRepository) NewUsers(
	ctx context.Context,
	period application.Period,
) (int64, error) {

	return r.count(ctx, `
		SELECT COUNT(*)
		FROM users u
		WHERE u.created_at >= $1 AND u.created_at < $2 AND `+appUser,
		period.From, period.End())
}

// RegisteredUsers cuenta las cuentas vigentes.
func (r *MetricsRepository) RegisteredUsers(
	ctx context.Context,
) (int64, error) {

	return r.count(ctx,
		`SELECT COUNT(*) FROM users u WHERE u.deleted_at IS NULL AND `+appUser)
}

// UserSeries devuelve, por tramo del periodo, las cuentas activas distintas y las
// creadas, con cero donde no hay datos.
func (r *MetricsRepository) UserSeries(
	ctx context.Context,
	granularity string,
	period application.Period,
) ([]application.UserPoint, error) {

	rows, err := r.db.Query(ctx, `
		WITH active AS (
			SELECT date_trunc($1, a.day::timestamp)::date AS bucket, COUNT(DISTINCT a.user_id) AS value
			FROM user_activity_days a
			JOIN users u ON u.id = a.user_id
			WHERE a.day BETWEEN $2::date AND $3::date AND `+appUser+`
			GROUP BY 1
		), created AS (
			SELECT date_trunc($1, u.created_at AT TIME ZONE $6)::date AS bucket, COUNT(*) AS value
			FROM users u
			WHERE u.created_at >= $4 AND u.created_at < $5 AND `+appUser+`
			GROUP BY 1
		)
		SELECT to_char(g, 'YYYY-MM-DD'), COALESCE(a.value, 0), COALESCE(c.value, 0)
		FROM generate_series(
		         date_trunc($1, $2::date::timestamp),
		         date_trunc($1, $3::date::timestamp),
		         ('1 ' || $1)::interval) AS g
		LEFT JOIN active a ON a.bucket = g::date
		LEFT JOIN created c ON c.bucket = g::date
		ORDER BY g`,
		granularity, period.FromDate(), period.ToDate(),
		period.From, period.End(), application.MetricsTimeZone,
	)
	if err != nil {
		return nil, err
	}

	defer rows.Close()

	points := []application.UserPoint{}

	for rows.Next() {
		var point application.UserPoint

		if err := rows.Scan(&point.Date, &point.Active, &point.New); err != nil {
			return nil, err
		}

		points = append(points, point)
	}

	return points, rows.Err()
}

// ByResidence cuenta las cuentas de la metrica por pais o, para los residentes de
// Mexico, por estado. La residencia desconocida llega con codigo vacio.
func (r *MetricsRepository) ByResidence(
	ctx context.Context,
	metric string,
	groupBy string,
	period application.Period,
) ([]application.ResidenceGroup, error) {

	var (
		population string
		args       []any
	)

	switch metric {
	case application.ResidenceActive:
		population = `EXISTS (
			SELECT 1 FROM user_activity_days a
			WHERE a.user_id = u.id AND a.day BETWEEN $1::date AND $2::date
		)`
		args = []any{period.FromDate(), period.ToDate()}
	case application.ResidenceNew:
		population = "u.created_at >= $1 AND u.created_at < $2"
		args = []any{period.From, period.End()}
	default:
		population = "u.deleted_at IS NULL"
	}

	sql := `
		SELECT COALESCE(u.country_code::text, ''), NULL::text, COUNT(*)
		FROM users u
		WHERE ` + population + ` AND ` + appUser + `
		GROUP BY 1
		ORDER BY 3 DESC, 1`

	if groupBy == application.GroupByState {
		sql = `
			SELECT COALESCE(u.residence_state_code, ''), MAX(ms.name), COUNT(*)
			FROM users u
			LEFT JOIN mexican_states ms ON ms.code = u.residence_state_code
			WHERE u.country_code = 'MX' AND ` + population + ` AND ` + appUser + `
			GROUP BY 1
			ORDER BY 3 DESC, 1`
	}

	rows, err := r.db.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}

	defer rows.Close()

	groups := []application.ResidenceGroup{}

	for rows.Next() {
		var group application.ResidenceGroup

		if err := rows.Scan(&group.Code, &group.Name, &group.Count); err != nil {
			return nil, err
		}

		groups = append(groups, group)
	}

	return groups, rows.Err()
}
