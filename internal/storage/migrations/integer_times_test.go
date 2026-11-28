package migrations

import (
	"crypto/rand"
	"database/sql"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// dbAtVersion returns a database with migrations up to and including version
// applied and recorded, as an older binary would have left it.
func dbAtVersion(t *testing.T, version int) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+rand.Text()+"?mode=memory&cache=shared&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.ExecContext(t.Context(), bootstrapSQL); err != nil {
		t.Fatal(err)
	}
	migrations, err := loadMigrations(migrationFS)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range migrations {
		if m.version > version {
			break
		}
		for _, statement := range m.stmts {
			if _, err := db.ExecContext(t.Context(), statement); err != nil {
				t.Fatalf("migration %d: %v", m.version, err)
			}
		}
		if _, err := db.ExecContext(t.Context(), `INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, 'before')`, m.version, m.name); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func TestMigrateIntegerTimes(t *testing.T) {
	db := dbAtVersion(t, 7)

	cet := time.FixedZone("CET", 3600)
	pdt := time.FixedZone("PDT", -7*3600)
	ref := time.Date(2026, 11, 28, 14, 3, 56, 858780123, time.UTC)

	// Values are bound as time.Time, so the SQLite driver writes them in its
	// own text format, exactly as the stores did before this migration.
	// time.Now() also carries a monotonic reading the driver writes out.
	now := time.Now()
	cases := []struct {
		name string
		at   any
		want int64
	}{
		{"utc", ref, ref.UnixMicro()},
		{"positive offset", ref.In(cet), ref.UnixMicro()},
		{"negative offset", ref.In(pdt), ref.UnixMicro()},
		{"whole seconds", ref.Truncate(time.Second).In(cet), ref.Truncate(time.Second).UnixMicro()},
		{"monotonic", now, now.UnixMicro()},
		{"sqlite datetime", "2026-11-28 14:03:56", ref.Truncate(time.Second).UnixMicro()},
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range cases {
		exec(`INSERT INTO pending_enrollments (id, user_id, enrollment_key, created_at, expires_at) VALUES (?, 'user', ?, ?, ?)`, c.name, c.name, c.at, c.at)
		exec(`INSERT INTO dynamic_clients (id, active, expires_at, created_at, client_secret, registration_blob) VALUES (?, true, ?, ?, '', '{}')`, c.name, c.at, c.at)
		exec(`INSERT INTO dpop_replay (proof_key, until) VALUES (?, ?)`, []byte(c.name), c.at)
	}
	exec(`INSERT INTO pending_enrollments (id, user_id, enrollment_key, created_at, expires_at) VALUES ('no expiry', 'user', 'no expiry', ?, NULL)`, ref)
	exec(`INSERT INTO dpop_replay (proof_key, until) VALUES (X'00', 'garbage')`)

	if err := Apply(t.Context(), db); err != nil {
		t.Fatal(err)
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var created, expires int64
			if err := db.QueryRowContext(t.Context(), `SELECT created_at, expires_at FROM pending_enrollments WHERE id = ?`, c.name).Scan(&created, &expires); err != nil {
				t.Fatal(err)
			}
			if created != c.want || expires != c.want {
				t.Errorf("enrollment times = %d, %d, want %d", created, expires, c.want)
			}
			if err := db.QueryRowContext(t.Context(), `SELECT created_at, expires_at FROM dynamic_clients WHERE id = ?`, c.name).Scan(&created, &expires); err != nil {
				t.Fatal(err)
			}
			if created != c.want || expires != c.want {
				t.Errorf("dynamic client times = %d, %d, want %d", created, expires, c.want)
			}
			var until int64
			if err := db.QueryRowContext(t.Context(), `SELECT until FROM dpop_replay WHERE proof_key = ?`, []byte(c.name)).Scan(&until); err != nil {
				t.Fatal(err)
			}
			if until != c.want {
				t.Errorf("dpop until = %d, want %d", until, c.want)
			}
		})
	}

	var count int
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM pending_enrollments WHERE id = 'no expiry'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Error("enrollment without an expiry survived the migration")
	}
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM dpop_replay WHERE proof_key = X'00'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Error("unparseable dpop deadline survived the migration")
	}
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name IN (
		'idx_pending_enrollments_user_id', 'idx_pending_enrollments_expires_at',
		'idx_dynamic_clients_expires_at', 'idx_dynamic_clients_created_at', 'idx_dpop_replay_until')`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 5 {
		t.Errorf("rebuilt tables have %d of 5 indexes", count)
	}
}
