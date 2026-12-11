package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"time"

	"lds.li/oauth2ext/dpop"
	"lds.li/passidp/internal/storage/dbsql"
)

// DPoPReplayStore records accepted DPoP proofs in SQLite so replay checks
// survive process restarts and work across replicas sharing the database.
type DPoPReplayStore struct {
	db *sql.DB
}

var _ dpop.ReplayStore = (*DPoPReplayStore)(nil)

// NewDPoPReplayStore returns a SQL-backed DPoP replay store.
func NewDPoPReplayStore(sqlDB *sql.DB) *DPoPReplayStore {
	return &DPoPReplayStore{db: sqlDB}
}

// CheckAndRecord atomically records a verified DPoP proof until its acceptance
// deadline. It returns [dpop.ErrProofReplay] when the same thumbprint and jti
// are still recorded.
func (s *DPoPReplayStore) CheckAndRecord(ctx context.Context, thumbprint, jti string, until time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// One statement records the proof or takes over an expired record, so the
	// check and the write are atomic with respect to other proofs and GC.
	key := dpopReplayKey(thumbprint, jti)
	rows, err := dbsql.New(s.db).RecordDPoPProof(ctx, dbsql.RecordDPoPProofParams{
		ProofKey: key[:], Until: until.UnixMicro(), Cutoff: time.Now().UnixMicro(),
	})
	if err != nil {
		return fmt.Errorf("record dpop proof: %w", err)
	}
	if rows == 0 {
		return dpop.ErrProofReplay
	}
	return nil
}

func (s *DPoPReplayStore) GarbageCollectExpiredProofs() (int, error) {
	deleted, err := dbsql.New(s.db).GarbageCollectDPoPProofs(context.Background(), time.Now().UnixMicro())
	if err != nil {
		return 0, fmt.Errorf("delete expired dpop proofs: %w", err)
	}
	return int(deleted), nil
}

func dpopReplayKey(thumbprint, jti string) [sha256.Size]byte {
	// Match oauth2ext's in-memory store: jti is attacker controlled, so keep
	// only a fixed-size digest. A JWK thumbprint is base64url and cannot
	// contain NUL, so this framing is unambiguous.
	return sha256.Sum256([]byte(thumbprint + "\x00" + jti))
}
