package storage

import (
	"database/sql"

	"lds.li/session/sqlstore"
)

const sessionTableName = "sessions"

// NewSessionStore returns a SQL-backed session store using the shared SQLite database.
func NewSessionStore(sqlDB *sql.DB) (*sqlstore.Store, error) {
	return sqlstore.New(sqlDB, &sqlstore.Opts{
		Dialect:   sqlstore.SQLite,
		TableName: sessionTableName,
	})
}
