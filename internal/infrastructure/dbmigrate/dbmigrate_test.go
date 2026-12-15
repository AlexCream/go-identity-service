package dbmigrate

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/AlexCream/go-identity-service/migrations"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestDriverURL(t *testing.T) {
	cases := map[string]string{
		"postgres://u:p@host:5432/db?sslmode=disable":   "pgx5://u:p@host:5432/db?sslmode=disable",
		"postgresql://u:p@host:5432/db?sslmode=require": "pgx5://u:p@host:5432/db?sslmode=require",
		"pgx5://ya-listo": "pgx5://ya-listo",
	}

	for input, want := range cases {
		if got := driverURL(input); got != want {
			t.Errorf("driverURL(%q) = %q, want %q", input, got, want)
		}
	}
}

// Cada version debe tener su .up y su .down, sin huecos, y el nombre bien formado:
// un archivo mal nombrado se ignoraria en silencio al migrar.
func TestEmbeddedMigrationsAreWellFormed(t *testing.T) {
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		t.Fatal(err)
	}

	pattern := regexp.MustCompile(`^(\d{6})_[a-z0-9_]+\.(up|down)\.sql$`)

	versions := map[int]map[string]bool{}

	for _, entry := range entries {
		match := pattern.FindStringSubmatch(entry.Name())
		if match == nil {
			t.Errorf("unexpected migration file name %q", entry.Name())

			continue
		}

		version, _ := strconv.Atoi(match[1])

		if versions[version] == nil {
			versions[version] = map[string]bool{}
		}

		versions[version][match[2]] = true

		content, err := fs.ReadFile(migrations.FS, entry.Name())
		if err != nil || strings.TrimSpace(string(content)) == "" {
			t.Errorf("%s must not be empty (%v)", entry.Name(), err)
		}
	}

	if len(versions) == 0 {
		t.Fatal("no embedded migrations found")
	}

	for version := 1; version <= len(versions); version++ {
		pair, ok := versions[version]

		if !ok {
			t.Fatalf("version %d is missing (versions must be consecutive from 1)", version)
		}

		if !pair["up"] || !pair["down"] {
			t.Errorf("version %d needs both .up.sql and .down.sql", version)
		}
	}
}

// newScratchDatabase crea una base temporal y devuelve su URL. Se omite si no hay
// DATABASE_URL o el usuario no puede crear bases de datos.
func newScratchDatabase(t *testing.T) string {
	t.Helper()

	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		t.Skip("DATABASE_URL is not defined")
	}

	ctx := context.Background()

	config, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}

	config.Database = "postgres"

	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Skipf("cannot connect as administrator: %v", err)
	}

	name := "migrate_test_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")

	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		_ = admin.Close(ctx)

		t.Skipf("cannot create a scratch database: %v", err)
	}

	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
		_ = admin.Close(ctx)
	})

	scratch := *config
	scratch.Database = name

	return fmt.Sprintf(
		"postgres://%s:%s@%s:%d/%s?sslmode=disable",
		scratch.User, scratch.Password, scratch.Host, scratch.Port, name,
	)
}

func countTables(t *testing.T, url string) int {
	t.Helper()

	ctx := context.Background()

	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}

	defer conn.Close(ctx)

	var count int

	err = conn.QueryRow(
		ctx,
		`SELECT COUNT(*) FROM information_schema.tables
		 WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
		   AND table_name <> 'schema_migrations'`,
	).Scan(&count)
	if err != nil {
		t.Fatal(err)
	}

	return count
}

func TestUpDownUpOnAFreshDatabase(t *testing.T) {
	url := newScratchDatabase(t)

	entries, _ := fs.Glob(migrations.FS, "*.up.sql")
	latest := uint(len(entries))

	version, applied, err := Up(url)
	if err != nil {
		t.Fatalf("up failed: %v", err)
	}

	if !applied || version != latest {
		t.Fatalf("expected version %d applied, got %d (applied=%v)", latest, version, applied)
	}

	if tables := countTables(t, url); tables != 11 {
		t.Fatalf("expected the 11 identity tables, got %d", tables)
	}

	// Idempotente: una segunda llamada no cambia nada ni falla.
	version, applied, err = Up(url)
	if err != nil || applied || version != latest {
		t.Fatalf("second up must be a no-op: %d %v %v", version, applied, err)
	}

	current, dirty, err := Version(url)
	if err != nil || dirty || current != latest {
		t.Fatalf("version = %d dirty=%v err=%v", current, dirty, err)
	}

	if err := Down(url, int(latest)); err != nil {
		t.Fatalf("down failed: %v", err)
	}

	if tables := countTables(t, url); tables != 0 {
		t.Fatalf("down must remove every table, %d left", tables)
	}

	if _, _, err := Up(url); err != nil {
		t.Fatalf("up after down failed: %v", err)
	}
}

func TestDownRejectsNonPositiveSteps(t *testing.T) {
	if err := Down("postgres://x", 0); err == nil {
		t.Fatal("zero steps must be rejected")
	}
}
