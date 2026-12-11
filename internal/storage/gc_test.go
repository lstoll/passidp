package storage_test

import (
	"context"
	"testing"
	"time"
	"uuid"

	"lds.li/passidp/internal/oauth2as"
	"lds.li/passidp/internal/storage"
)

func TestGarbageCollectorCollect(t *testing.T) {
	ctx := context.Background()
	sqlDB := storage.OpenTest(t)
	past := time.Now().Add(-time.Hour)

	enrollments := storage.NewEnrollmentStore(sqlDB)
	if _, err := enrollments.CreatePendingEnrollment(uuid.New(), time.Minute); err != nil {
		t.Fatal(err)
	}
	dpop := storage.NewDPoPReplayStore(sqlDB)
	if err := dpop.CheckAndRecord(ctx, "thumb", "jti", time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	dynamic := storage.NewDynamicClientStore(sqlDB)
	if err := dynamic.CreateDynamicClient(ctx, "client", "secret", "{}", time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	sessions, err := storage.NewSessionStore(sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.Add(ctx, "session", time.Now().Add(time.Minute), []byte("data")); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`UPDATE pending_enrollments SET expires_at = ?`,
		`UPDATE dpop_replay SET until = ?`,
		`UPDATE dynamic_clients SET expires_at = ?`,
	} {
		if _, err := sqlDB.ExecContext(ctx, q, past.UnixMicro()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := sqlDB.ExecContext(ctx, `UPDATE sessions SET expires_at = ?`, past.UTC().Format("2006-01-02T15:04:05.000000000Z")); err != nil {
		t.Fatal(err)
	}
	oauth2Store, err := oauth2as.NewSQLStorage(sqlDB)
	if err != nil {
		t.Fatal(err)
	}

	gc := &storage.GarbageCollector{
		OAuth2: oauth2Store, Sessions: sessions, Enrollments: enrollments,
		DynamicClients: dynamic, DPoPReplay: dpop,
	}
	gc.Collect(ctx)

	for _, table := range []string{"pending_enrollments", "dpop_replay", "dynamic_clients", "sessions"} {
		var n int
		if err := sqlDB.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Errorf("%s has %d rows after collection, want 0", table, n)
		}
	}

	// Stores left nil are skipped.
	(&storage.GarbageCollector{}).Collect(ctx)
}
