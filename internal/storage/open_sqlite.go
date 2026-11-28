//go:build !js

package storage

import (
	"database/sql"
	"fmt"

	_ "modernc.org/sqlite"
)

const sqliteOpenPragmas = "_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"

// Open opens (or creates) a SQLite database at path, runs pending migrations,
// and returns the raw *sql.DB handle.
func Open(path string) (*sql.DB, error) {
	dsn := fmt.Sprintf("file:%s?%s", path, sqliteOpenPragmas)
	sqlDB, err := OpenDriver("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	ReportStateFileSize(path)
	return sqlDB, nil
}
