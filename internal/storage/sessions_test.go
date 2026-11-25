package storage_test

import (
	"context"
	"testing"
	"time"

	"lds.li/passidp/internal/storage"
)

func TestSessionStoreGC(t *testing.T) {
	sqlDB := storage.OpenTest(t)
	store, err := storage.NewSessionStore(sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO sessions (id, data, expires_at) VALUES (?, ?, ?)`,
		"expired", []byte("expired"), time.Now().Add(-time.Hour).UTC().Format("2006-01-02T15:04:05.000000000Z")); err != nil {
		t.Fatalf("insert expired session: %v", err)
	}
	if added, err := store.Add(ctx, "valid", time.Now().Add(time.Hour), []byte("valid")); err != nil || !added {
		t.Fatalf("add valid session: added=%v err=%v", added, err)
	}

	deleted, err := store.GC(ctx)
	if err != nil {
		t.Fatalf("gc: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("expected 1 deleted session, got %d", deleted)
	}

	items, err := store.Get(ctx, "valid")
	if err != nil {
		t.Fatalf("get valid session: %v", err)
	}
	if !items[0].Found {
		t.Fatal("expected valid session to remain")
	}
}
