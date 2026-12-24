package storage_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage/postgres"
)

// Use SQLite's dynamic typing to force a readback failure after the conditional
// update. Both adapters can execute these statements against a local fixture;
// the PostgreSQL adapter subtest exercises its transaction, not a live PG server.
func TestReviewDecisionClaimRollsBackOnScanError(t *testing.T) {
	for _, adapter := range []string{"sqlite", "postgres-adapter"} {
		t.Run(adapter, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			path := filepath.Join(t.TempDir(), "review.db")
			store, err := storage.OpenSQLite(path)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			if err = store.Migrate(ctx); err != nil {
				t.Fatal(err)
			}
			// PG completion binds time.Time; use a representation accepted by
			// its dbTime scanner instead of the SQLite driver's time.String.
			db, err := sql.Open("sqlite", path+"?_time_format=sqlite")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			db.SetMaxOpenConns(1)

			var reviews storage.ReviewStore = store
			item := &storage.ReviewItem{SiteID: "catalog", URI: "/items", Status: "pending"}
			if adapter == "postgres-adapter" {
				reviews, err = postgres.New(db)
				if err != nil {
					t.Fatal(err)
				}
				// SQLite uses an empty string for unset timestamps; the PG
				// adapter expects NULL. Use a valid previous decision instead.
				item.Status = "blocked"
				item.Decision = "block_payload"
				item.DecidedAt = time.Now().UTC()
			}
			if err := store.CreateReviewItem(ctx, item); err != nil {
				t.Fatal(err)
			}
			if _, err := db.ExecContext(ctx, "UPDATE review_items SET protection_level='invalid' WHERE id=?", item.ID); err != nil {
				t.Fatal(err)
			}
			claim, err := reviews.ClaimReviewItem(ctx, item.ID, "block_uri")
			if claim != nil || err == nil || !strings.Contains(err.Error(), "protection_level") {
				t.Fatalf("expected scan failure without a claim, got claim=%+v err=%v", claim, err)
			}

			// Repair only the unreadable column: no token was returned that
			// would allow the caller to release a stale claim.
			if _, err := db.ExecContext(ctx, "UPDATE review_items SET protection_level=2 WHERE id=?", item.ID); err != nil {
				t.Fatal(err)
			}
			retry, err := reviews.ClaimReviewItem(ctx, item.ID, "block_uri")
			if err != nil || retry == nil || retry.Token == "" || retry.Item == nil || retry.Item.ID != item.ID || retry.Item.ProtectionLevel != 2 || retry.Item.Status != item.Status {
				t.Fatalf("retry after scan failure: claim=%+v err=%v", retry, err)
			}

			// The result must be readable before the decision and token removal
			// become visible. A failed scan must leave the same claim retryable.
			decision := storage.ReviewDecision{Decision: "block_uri", AppliedRuleID: "uri-rule"}
			if _, err := db.ExecContext(ctx, "UPDATE review_items SET protection_level='invalid' WHERE id=?", item.ID); err != nil {
				t.Fatal(err)
			}
			if got, err := reviews.CompleteReviewItem(ctx, item.ID, retry.Token, decision); got != nil || err == nil || !strings.Contains(err.Error(), "protection_level") {
				t.Fatalf("expected completion scan failure, got item=%+v err=%v", got, err)
			}
			if _, err := db.ExecContext(ctx, "UPDATE review_items SET protection_level=2 WHERE id=?", item.ID); err != nil {
				t.Fatal(err)
			}
			previous, err := reviews.GetReviewItem(ctx, item.ID)
			if err != nil || previous == nil || previous.Status != item.Status || previous.Decision != item.Decision || previous.AppliedRuleID != item.AppliedRuleID {
				t.Fatalf("completion changed the item on scan failure: item=%+v err=%v", previous, err)
			}
			completed, err := reviews.CompleteReviewItem(ctx, item.ID, retry.Token, decision)
			if err != nil || completed == nil || completed.Status != "blocked" || completed.Decision != decision.Decision || completed.AppliedRuleID != decision.AppliedRuleID {
				t.Fatalf("retry with original claim: item=%+v err=%v", completed, err)
			}
			if duplicate, err := reviews.CompleteReviewItem(ctx, item.ID, retry.Token, decision); err != nil || duplicate != nil {
				t.Fatalf("completed token was reusable: item=%+v err=%v", duplicate, err)
			}
		})
	}
}
