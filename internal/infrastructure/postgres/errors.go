package postgres

import (
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
)

// pgCode devuelve el codigo SQLSTATE y el nombre de la restriccion de un error de
// PostgreSQL ("" si el error no viene de la base de datos).
func pgCode(err error) (code string, constraint string) {
	var pgErr *pgconn.PgError

	if errors.As(err, &pgErr) {
		return pgErr.Code, pgErr.ConstraintName
	}

	return "", ""
}
