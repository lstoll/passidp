package storage

import (
	"context"
	"log/slog"
	"time"

	"lds.li/passidp/internal/oauth2as"
	"lds.li/session/sqlstore"
)

// GarbageCollector removes expired state from the stores it is given. Nil
// stores are skipped. Expiry is also enforced on read, so collection only
// bounds storage growth and can safely run late.
type GarbageCollector struct {
	OAuth2         *oauth2as.Storage
	Sessions       *sqlstore.Store
	Enrollments    *EnrollmentStore
	DynamicClients *DynamicClientStore
	DPoPReplay     *DPoPReplayStore
}

// Collect runs one pass over every store, logging failures and continuing.
// Hosts without a long-running process call it from a scheduler.
func (c *GarbageCollector) Collect(ctx context.Context) {
	if c.OAuth2 != nil {
		runOAuth2GC(ctx, c.OAuth2)
	}
	if c.Sessions != nil {
		report("sessions", func() (int, error) { return c.Sessions.GC(ctx) })
	}
	if c.Enrollments != nil {
		report("pending enrollments", c.Enrollments.GarbageCollectPendingEnrollments)
	}
	if c.DynamicClients != nil {
		report("dynamic clients", c.DynamicClients.CleanupExpiredDynamicClients)
	}
	if c.DPoPReplay != nil {
		report("dpop replay records", c.DPoPReplay.GarbageCollectExpiredProofs)
	}
}

// Run returns a run.Group actor that collects immediately and then every
// interval until interrupted.
func (c *GarbageCollector) Run(interval time.Duration) (execute func() error, interrupt func(error)) {
	ctx, cancel := context.WithCancel(context.Background())
	return func() error {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				c.Collect(ctx)
				select {
				case <-ticker.C:
				case <-ctx.Done():
					return nil
				}
			}
		},
		func(error) {
			cancel()
		}
}

func report(what string, collect func() (int, error)) {
	deleted, err := collect()
	if err != nil {
		slog.Error("garbage collect "+what, slog.String("error", err.Error()))
	} else if deleted > 0 {
		slog.Info("garbage collected "+what, slog.Int("deleted", deleted))
	}
}

func runOAuth2GC(ctx context.Context, store *oauth2as.Storage) {
	var deleted int
	for {
		result, err := store.Cleanup(ctx, oauth2as.CleanupOptions{})
		if err != nil {
			slog.Error("garbage collect oauth2 state", slog.String("error", err.Error()))
			return
		}
		deleted += result.Deleted
		if !result.More {
			break
		}
	}
	if deleted > 0 {
		slog.Info("garbage collected oauth2 state", slog.Int("records_deleted", deleted))
	}
}
