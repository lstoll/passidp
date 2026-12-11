//go:build js

package storage

import (
	"database/sql"
	"errors"
)

// Open is unavailable on js/wasm, which has no SQLite file driver. Register a
// database/sql driver for the host's storage and use OpenDriver instead.
func Open(string) (*sql.DB, error) {
	return nil, errors.New("storage: SQLite file storage is not available on js/wasm")
}
