package review

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/ai"
	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

// Simulate a crash between publication and durable decision completion.
func abandonedReview(t *testing.T) (*storage.SQLiteStore, *storage.ReviewItem, func()) {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "abandoned.db")
	store, err := storage.OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	site := &storage.Site{ID: "catalog", Name: "catalog", Domains: []string{"catalog.test"}, Enabled: true}
	if err := store.CreateSite(ctx, site); err != nil {
		t.Fatal(err)
	}
	item := &storage.ReviewItem{SiteID: site.ID, URI: "/catalog", Payload: "sample", AIVerdict: formatVerdict(&ai.AttackAnalysis{AIUsed: true, Risk: "high"})}
	if err := store.CreateReviewItem(ctx, item); err != nil {
		t.Fatal(err)
	}
	old, err := store.ClaimReviewItemForAutomation(ctx, item.ID, "block_payload")
	if err != nil || old == nil {
		t.Fatalf("claim: %+v %v", old, err)
	}
	applied := *item
	applied.AppliedRuleID = "review-auto-" + item.ID
	if _, err := AddPayloadRule(ctx, store, &applied); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	expire := func() {
		t.Helper()
		if _, err := db.ExecContext(ctx, "UPDATE review_items SET decision_claim_expires_at=? WHERE id=?", "2000-01-01T00:00:00Z", item.ID); err != nil {
			t.Fatal(err)
		}
		got, err := store.ListExpiredReviewClaims(ctx, time.Now(), "", 100)
		if err != nil || len(got) != 1 || got[0].ID != item.ID {
			t.Fatalf("lost automatic claim: %+v %v", got, err)
		}
	}
	expire()
	return store, item, expire
}

func TestRecoverySurvivesFullQueueAndShutdownBeforeWorker(t *testing.T) {
	for _, mode := range []string{"full", "site quota", "admitted but not started"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			store, item, _ := abandonedReview(t)
			started := make(chan struct{})
			busy := &Queue{Store: store, Workers: 1, MaxQueued: 1, AnalyzeItem: func(ctx context.Context, _ *storage.ReviewItem) *ai.AttackAnalysis {
				close(started)
				<-ctx.Done()
				return nil
			}}
			defer busy.Stop()
			if mode == "site quota" {
				busy.PerSiteQuota = 1
			}
			busy.Enqueue(ctx, &storage.ReviewItem{SiteID: item.SiteID, URI: "/first"})
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("worker not started")
			}
			if mode == "full" {
				busy.Enqueue(ctx, &storage.ReviewItem{SiteID: item.SiteID, URI: "/second"})
			}
			if err := busy.RecoverExpiredClaims(ctx); err != nil {
				t.Fatal(err)
			}
			busy.mu.Lock()
			_, queued := busy.pendingKeys[reviewAnalysisJob{item: item, recovery: store}.key()]
			busy.mu.Unlock()
			if queued != (mode == "admitted but not started") {
				t.Fatalf("unexpected recovery admission: %t", queued)
			}
			busy.Stop()

			done := make(chan struct{}, 1)
			rules := &PayloadRules{Store: store, Publish: func([]config.SiteConfig) (bool, error) { return true, nil }}
			restarted := &Queue{
				Store: store, AutoAgree: func(context.Context, string) (bool, error) { return true, nil },
				ApplyBlock: rules.Apply, RollbackBlock: rules.Rollback, FinalizeBlock: rules.Finalize,
				Notify: func(context.Context, string, string, string) { done <- struct{}{} },
			}
			defer restarted.Stop()
			restarted.StartClaimRecovery(ctx)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("recovery lost during restart")
			}
			restarted.Stop()
			got, err := store.GetReviewItem(ctx, item.ID)
			if err != nil || got == nil || got.Status != "blocked" || got.AppliedRuleID != "review-auto-"+item.ID {
				t.Fatalf("decision: %+v %v", got, err)
			}
			site, err := store.GetSite(ctx, item.SiteID)
			if err != nil || site == nil || len(site.Advanced.CustomRules) != 1 || site.Advanced.CustomRules[0].ID != got.AppliedRuleID {
				t.Fatalf("replay duplicated existing rule: %+v %v", site, err)
			}
		})
	}
}

func TestRecoveryRetainsClaimUntilReplayOrCleanupSucceeds(t *testing.T) {
	for _, mode := range []string{"policy read error", "policy canceled", "apply failure", "completion failure", "rollback failure", "admin edit"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			store, item, expire := abandonedReview(t)
			rules := &PayloadRules{Store: store, Publish: func([]config.SiteConfig) (bool, error) { return true, nil }}
			q := &Queue{
				Store: store, AutoAgree: func(context.Context, string) (bool, error) { return true, nil },
				ApplyBlock: rules.Apply, RollbackBlock: rules.Rollback, FinalizeBlock: rules.Finalize,
			}
			attempt, cancel := context.WithCancel(ctx)
			defer cancel()
			switch mode {
			case "policy read error", "policy canceled":
				q.AutoAgree = func(ctx context.Context, _ string) (bool, error) {
					if mode == "policy canceled" {
						cancel()
						if ctx.Err() == nil {
							t.Fatal("lookup did not inherit cancellation")
						}
						return false, nil
					}
					return false, errors.New("configuration temporarily unavailable")
				}
				q.RollbackBlock = func(context.Context, *storage.ReviewItem, string) error {
					t.Fatal("unavailable site policy treated as disabled")
					return nil
				}
			case "apply failure":
				q.ApplyBlock = func(context.Context, *storage.ReviewItem) (string, error) { return "", errors.New("temporary failure") }
			case "completion failure":
				q.Store = &failingDecisionReviewStore{store}
			case "rollback failure":
				q.AutoAgree = func(context.Context, string) (bool, error) { return false, nil }
				q.RollbackBlock = func(context.Context, *storage.ReviewItem, string) error { return errors.New("cleanup failed") }
			case "admin edit":
				site, err := store.GetSite(ctx, item.SiteID)
				if err != nil {
					t.Fatal(err)
				}
				site.Advanced.CustomRules[0].Pattern = "operator edit"
				if err := store.UpdateSite(ctx, site); err != nil {
					t.Fatal(err)
				}
			}
			q.recoverExpiredClaim(attempt, store, item.ID)
			if len(rules.owned) != 0 {
				t.Fatal("failed replay retained process-local ownership")
			}
			expire() // failed attempt must leave another durable automatic lease

			q.Store = store
			q.AutoAgree = func(context.Context, string) (bool, error) { return false, nil }
			q.RollbackBlock = rules.Rollback
			q.recoverExpiredClaim(ctx, store, item.ID)
			site, err := store.GetSite(ctx, item.SiteID)
			if err != nil || site == nil {
				t.Fatalf("site: %+v %v", site, err)
			}
			if mode == "admin edit" {
				if len(site.Advanced.CustomRules) != 1 || site.Advanced.CustomRules[0].Pattern != "operator edit" {
					t.Fatal("recovery deleted admin edit")
				}
			} else if len(site.Advanced.CustomRules) != 0 {
				t.Fatal("disabled auto-agree left a published rule")
			}
			manual, err := store.ClaimReviewItem(ctx, item.ID, "allow")
			if err != nil || manual == nil || manual.Item.Status != "pending" {
				t.Fatalf("review not returned to operator: %+v %v", manual, err)
			}
		})
	}
}

type periodicRecoveryStore struct {
	shutdownReviewStore
	scans, reclaims atomic.Int32
}

func (s *periodicRecoveryStore) ListExpiredReviewClaims(context.Context, time.Time, string, int) ([]storage.ReviewItem, error) {
	if s.scans.Add(1) == 1 {
		return nil, nil
	}
	return []storage.ReviewItem{{ID: "previously-live"}}, nil
}
func (s *periodicRecoveryStore) ReclaimExpiredReviewItem(context.Context, string) (*storage.ReviewDecisionClaim, error) {
	s.reclaims.Add(1)
	return nil, nil
}

func TestRecoveryRechecksLeasesExpiringAfterStartupAndStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &periodicRecoveryStore{}
		q := &Queue{Store: store, AutoAgree: func(context.Context, string) (bool, error) { return true, nil }}
		q.StartClaimRecovery(t.Context())
		q.StartClaimRecovery(t.Context())
		synctest.Wait()
		if store.scans.Load() != 1 || store.reclaims.Load() != 0 {
			t.Fatalf("startup scans=%d reclaims=%d", store.scans.Load(), store.reclaims.Load())
		}
		time.Sleep(storage.ReviewDecisionClaimLease / 2)
		synctest.Wait()
		q.Stop()
		time.Sleep(storage.ReviewDecisionClaimLease)
		if store.scans.Load() != 2 || store.reclaims.Load() != 1 {
			t.Fatalf("retry scans=%d reclaims=%d", store.scans.Load(), store.reclaims.Load())
		}
	})
}
