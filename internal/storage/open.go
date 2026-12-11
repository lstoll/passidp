package storage

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"

	"lds.li/passidp/internal/storage/migrations"
)

// OpenDriver opens a database through an already registered database/sql
// driver, runs pending migrations, and returns the raw *sql.DB handle. The
// SQLite file backend uses it through Open; other backends register their own
// driver and call it directly.
func OpenDriver(driverName, dsn string) (*sql.DB, error) {
	sqlDB, err := sql.Open(driverName, dsn)
	if err != nil {
		return nil, fmt.Errorf("open %s database: %w", driverName, err)
	}

	if err := sqlDB.Ping(); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("ping %s database: %w", driverName, err)
	}

	if err := migrations.Apply(context.Background(), sqlDB); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("apply migrations: %w", err)
	}

	return sqlDB, nil
}

const sqliteTestOpenPragmas = "mode=memory&cache=shared&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)"

// OpenTest opens an in-memory SQLite database with migrations applied. It
// needs the SQLite driver, which js/wasm builds do not register.
// The database is closed automatically when the test finishes.
func OpenTest(t testing.TB) *sql.DB {
	t.Helper()

	name := sanitizeTestDBName(t.Name())
	dsn := fmt.Sprintf("file:%s?%s", name, sqliteTestOpenPragmas)
	sqlDB, err := OpenDriver("sqlite", dsn)
	if err != nil {
		t.Fatalf("open test sqlite: %v", err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	return sqlDB
}

func sanitizeTestDBName(name string) string {
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	return b.String()
}
