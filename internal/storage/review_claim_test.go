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

func TestReviewDecisionClaimRecoveryFencesStaleWorker(t *testing.T) {
	for _, adapter := range []string{"sqlite", "postgres-adapter"} {
		t.Run(adapter, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "review-lease.db")
			store, err := storage.OpenSQLite(path)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			if err := store.Migrate(ctx); err != nil {
				t.Fatal(err)
			}
			db, err := sql.Open("sqlite", path+"?_time_format=sqlite")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			var reviews storage.ReviewStore = store
			var claims storage.ReviewAutomaticClaimStore = store
			var recovery storage.ReviewClaimRecoveryStore = store
			if adapter == "postgres-adapter" {
				pg, err := postgres.New(db)
				if err != nil {
					t.Fatal(err)
				}
				reviews, claims, recovery = pg, pg, pg
			}
			item := &storage.ReviewItem{SiteID: "site-a", URI: "/lease", Payload: "probe", Status: "pending", DecidedAt: time.Now().UTC()}
			if err := store.CreateReviewItem(ctx, item); err != nil {
				t.Fatal(err)
			}
			old, err := claims.ClaimReviewItemForAutomation(ctx, item.ID, "block_payload")
			if err != nil || old == nil {
				t.Fatalf("claim: %+v %v", old, err)
			}
			if _, err := db.ExecContext(ctx, "UPDATE review_items SET decision_claim_expires_at=? WHERE id=?", "2000-01-01T00:00:00Z", item.ID); err != nil {
				t.Fatal(err)
			}
			recovered, err := recovery.ListExpiredReviewClaims(ctx, time.Now().UTC(), "", 10)
			if err != nil || len(recovered) != 1 || recovered[0].ID != item.ID {
				t.Fatalf("recover: %+v %v", recovered, err)
			}
			// Discovery and queue admission have no durable side effects. Even if
			// the process exits here, the item must still be recoverable.
			if err := reviews.ReleaseReviewItem(ctx, item.ID, old.Token); err == nil {
				t.Fatal("abandoned worker released its expired automatic claim")
			}
			if got, err := recovery.ListExpiredReviewClaims(ctx, time.Now().UTC(), "", 10); err != nil || len(got) != 1 || got[0].ID != item.ID || got[0].SiteID != item.SiteID {
				t.Fatalf("interrupted discovery lost claim: %+v %v", got, err)
			}
			if got, err := recovery.ListExpiredReviewClaims(ctx, time.Now().UTC(), item.ID, 10); err != nil || len(got) != 0 {
				t.Fatalf("exclusive cursor repeated item: %+v %v", got, err)
			}
			if got, err := claims.ClaimReviewItemForAutomation(ctx, item.ID, "block_payload"); err != nil || got != nil {
				t.Fatalf("ordinary worker took over recovery: %+v %v", got, err)
			}
			if manual, err := reviews.ClaimReviewItem(ctx, item.ID, "allow"); err != nil || manual != nil {
				t.Fatalf("manual decision discarded unreconciled automatic claim: %+v %v", manual, err)
			}
			newClaim, err := recovery.ReclaimExpiredReviewItem(ctx, item.ID)
			if err != nil || newClaim == nil || newClaim.Token == old.Token {
				t.Fatalf("reclaim: old=%+v new=%+v err=%v", old, newClaim, err)
			}
			if completed, err := reviews.CompleteReviewItem(ctx, item.ID, old.Token, storage.ReviewDecision{Decision: "block_payload", AppliedRuleID: "stale"}); err != nil || completed != nil {
				t.Fatalf("stale worker completed after fencing: item=%+v err=%v", completed, err)
			}
			if conflict, err := recovery.ReclaimExpiredReviewItem(ctx, item.ID); err != nil || conflict != nil {
				t.Fatalf("live recovery lease was stolen: %+v %v", conflict, err)
			}
			if got, err := recovery.ListExpiredReviewClaims(ctx, time.Now().UTC(), "", 10); err != nil || len(got) != 0 {
				t.Fatalf("live claim appeared expired: %+v %v", got, err)
			}
			// Recover again after a second process also stops before completion.
			if _, err := db.ExecContext(ctx, "UPDATE review_items SET decision_claim_expires_at=? WHERE id=?", "2000-01-01T00:00:00Z", item.ID); err != nil {
				t.Fatal(err)
			}
			next, err := recovery.ReclaimExpiredReviewItem(ctx, item.ID)
			if err != nil || next == nil || next.Token == newClaim.Token || next.Item == nil || next.Item.URI != item.URI {
				t.Fatalf("lost recovery token or current item: %+v %v", next, err)
			}
			if err := reviews.ReleaseReviewItem(ctx, item.ID, next.Token); err != nil {
				t.Fatal(err)
			}
			if stale, err := recovery.ReclaimExpiredReviewItem(ctx, item.ID); err != nil || stale != nil {
				t.Fatalf("stale queued copy reclaimed released item: %+v %v", stale, err)
			}
			manual, err := reviews.ClaimReviewItem(ctx, item.ID, "allow")
			if err != nil || manual == nil || manual.Item.Status != "pending" {
				t.Fatalf("manual decision still unavailable after cleanup: %+v %v", manual, err)
			}
			if err := reviews.ReleaseReviewItem(ctx, item.ID, manual.Token); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestReviewDecisionClaimRecoveryIgnoresExpiredManualClaims(t *testing.T) {
	for _, adapter := range []string{"sqlite", "postgres-adapter"} {
		t.Run(adapter, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "review-manual-lease.db")
			store, err := storage.OpenSQLite(path)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			if err := store.Migrate(ctx); err != nil {
				t.Fatal(err)
			}
			db, err := sql.Open("sqlite", path+"?_time_format=sqlite")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			var reviews storage.ReviewStore = store
			var recovery storage.ReviewClaimRecoveryStore = store
			if adapter == "postgres-adapter" {
				pg, err := postgres.New(db)
				if err != nil {
					t.Fatal(err)
				}
				reviews = pg
				recovery = pg
			}
			item := &storage.ReviewItem{SiteID: "site-a", URI: "/manual", Payload: "probe", Status: "pending", AIVerdict: `{"ai_used":true,"risk":"high"}`, DecidedAt: time.Now().UTC()}
			if err := store.CreateReviewItem(ctx, item); err != nil {
				t.Fatal(err)
			}
			manual, err := reviews.ClaimReviewItem(ctx, item.ID, "allow")
			if err != nil || manual == nil {
				t.Fatalf("manual claim: %+v %v", manual, err)
			}
			if _, err := db.ExecContext(ctx, "UPDATE review_items SET decision_claim_expires_at=? WHERE id=?", "2000-01-01T00:00:00Z", item.ID); err != nil {
				t.Fatal(err)
			}
			recovered, err := recovery.ListExpiredReviewClaims(ctx, time.Now().UTC(), "", 10)
			if err != nil || len(recovered) != 0 {
				t.Fatalf("manual claim must not enter automatic recovery: %+v %v", recovered, err)
			}
			if got, err := recovery.ReclaimExpiredReviewItem(ctx, item.ID); err != nil || got != nil {
				t.Fatalf("expired manual reservation reclaimed by recovery: %+v %v", got, err)
			}
			if got, err := reviews.(storage.ReviewAutomaticClaimStore).ClaimReviewItemForAutomation(ctx, item.ID, "block_payload"); err != nil || got != nil {
				t.Fatalf("expired manual reservation reclaimed by auto-agree: %+v %v", got, err)
			}
			var token string
			var automatic bool
			if err := db.QueryRowContext(ctx, "SELECT decision_claim,decision_claim_auto FROM review_items WHERE id=?", item.ID).Scan(&token, &automatic); err != nil {
				t.Fatal(err)
			}
			if token != manual.Token || automatic {
				t.Fatalf("manual claim provenance changed: token=%q automatic=%t", token, automatic)
			}
			// Expired manual claims remain reclaimable by a later manual request.
			retry, err := reviews.ClaimReviewItem(ctx, item.ID, "allow")
			if err != nil || retry == nil || retry.Token == manual.Token {
				t.Fatalf("expired manual claim was not reclaimable: old=%+v retry=%+v err=%v", manual, retry, err)
			}
			if err := reviews.ReleaseReviewItem(ctx, item.ID, retry.Token); err != nil {
				t.Fatal(err)
			}

			// Old workers could leave an automatic reservation on a blocked
			// item. It cannot enter pending recovery or prevent follow-up.
			if _, err := db.ExecContext(ctx, "UPDATE review_items SET status='blocked',decision='block_payload',decision_claim='legacy',decision_claim_auto=TRUE,decision_claim_expires_at=? WHERE id=?", "2000-01-01T00:00:00Z", item.ID); err != nil {
				t.Fatal(err)
			}
			followUp, err := reviews.ClaimReviewItem(ctx, item.ID, "block_uri")
			if err != nil || followUp == nil || followUp.Item.Status != "blocked" {
				t.Fatalf("blocked follow-up unavailable: %+v %v", followUp, err)
			}
			if err := reviews.ReleaseReviewItem(ctx, item.ID, followUp.Token); err != nil {
				t.Fatal(err)
			}
			if automatic, err := reviews.(storage.ReviewAutomaticClaimStore).ClaimReviewItemForAutomation(ctx, item.ID, "block_uri"); err != nil || automatic != nil {
				t.Fatalf("automatic worker claimed blocked item: %+v %v", automatic, err)
			}
		})
	}
}
