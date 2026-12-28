package review

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/ai"
	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

func TestHighConfidenceRequiresModelAndHighRisk(t *testing.T) {
	if HighConfidence("high", false) {
		t.Fatal("heuristic-only must not auto-agree")
	}
	if HighConfidence("low", true) {
		t.Fatal("low risk must not auto-agree")
	}
	if !HighConfidence("high", true) || !HighConfidence("critical", true) {
		t.Fatal("high/critical model verdict should auto-agree")
	}
}

func TestAutoAgreeSkipsExpiredReviewItems(t *testing.T) {
	store, err := storage.OpenSQLite(filepath.Join(t.TempDir(), "cheesewaf.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	site := &storage.Site{Name: "site-stale", Domains: []string{"stale.test"}, Upstreams: []string{"127.0.0.1:9"}, Enabled: true}
	if err := store.CreateSite(ctx, site); err != nil {
		t.Fatal(err)
	}
	item := &storage.ReviewItem{SiteID: site.ID, URI: "/x", Category: "sqli", Payload: "union select", Source: "query", Status: "pending", CreatedAt: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)}
	if err := store.CreateReviewItem(ctx, item); err != nil {
		t.Fatal(err)
	}
	called := false
	q := &Queue{Store: store, AutoAgree: func(context.Context, string) (bool, error) { return true, nil }, Now: func() time.Time { return time.Date(2020, 1, 2, 0, 0, 0, 0, time.UTC) }, ApplyBlock: func(context.Context, *storage.ReviewItem) (string, error) { called = true; return "rule", nil }}
	q.maybeAutoAgree(ctx, item, &ai.AttackAnalysis{Risk: "high", AIUsed: true})
	if called {
		t.Fatal("expired review item was auto-agreed")
	}
}

func TestAddPayloadRuleAndAutoAgree(t *testing.T) {
	store, err := storage.OpenSQLite(filepath.Join(t.TempDir(), "cheesewaf.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	site := &storage.Site{Name: "site-a", Domains: []string{"a.test"}, Upstreams: []string{"127.0.0.1:9"}, Enabled: true}
	if err := store.CreateSite(ctx, site); err != nil {
		t.Fatal(err)
	}
	item := &storage.ReviewItem{
		SiteID:   site.ID,
		URI:      "/search",
		Category: "webshell",
		Payload:  "eval($_GET[cmd])",
		Source:   "query",
		Status:   "pending",
	}
	if err := store.CreateReviewItem(ctx, item); err != nil {
		t.Fatal(err)
	}
	q := &Queue{
		Store:     store,
		AutoAgree: func(context.Context, string) (bool, error) { return true, nil },
		ApplyBlock: func(ctx context.Context, item *storage.ReviewItem) (string, error) {
			return AddPayloadRule(ctx, store, item)
		},
	}
	q.maybeAutoAgree(ctx, item, &ai.AttackAnalysis{Risk: "high", AIUsed: true, Summary: "php gadget"})
	got, err := store.GetReviewItem(ctx, item.ID)
	if err != nil || got == nil || got.Status != "blocked" || got.Decision != "block_payload" {
		t.Fatalf("auto-agree: %+v err=%v", got, err)
	}
	updated, err := store.GetSite(ctx, site.ID)
	if err != nil || updated == nil || len(updated.Advanced.CustomRules) != 1 {
		t.Fatalf("expected live rule, site=%+v err=%v", updated, err)
	}
}

func TestRecoverExpiredClaimReusesStoredHighVerdictAndRule(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "recover-applied-rule.db")
	store, err := storage.OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	site := &storage.Site{ID: "site-recover", Name: "recover", Domains: []string{"recover.test"}, Enabled: true}
	if err := store.CreateSite(ctx, site); err != nil {
		t.Fatal(err)
	}
	item := &storage.ReviewItem{SiteID: site.ID, URI: "/search", Category: "webshell", Payload: "eval", Source: "query", Status: "pending"}
	if err := store.CreateReviewItem(ctx, item); err != nil {
		t.Fatal(err)
	}
	if err := store.SetReviewAIVerdict(ctx, item.ID, formatVerdict(&ai.AttackAnalysis{Risk: "high", AIUsed: true, Summary: "persisted high verdict"})); err != nil {
		t.Fatal(err)
	}
	old, err := store.ClaimReviewItemForAutomation(ctx, item.ID, "block_payload")
	if err != nil || old == nil {
		t.Fatalf("claim: %+v %v", old, err)
	}
	applyItem := *old.Item
	applyItem.AppliedRuleID = "review-auto-" + item.ID
	if id, err := AddPayloadRule(ctx, store, &applyItem); err != nil || id != applyItem.AppliedRuleID {
		t.Fatalf("simulate pre-crash applied rule id=%q err=%v", id, err)
	}
	db, err := sql.Open("sqlite", path+"?_time_format=sqlite")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, "UPDATE review_items SET decision_claim_expires_at=? WHERE id=?", "2000-01-01T00:00:00Z", item.ID); err != nil {
		t.Fatal(err)
	}

	var modelCalls int
	done := make(chan struct{}, 1)
	rules := &PayloadRules{Store: store, Publish: func([]config.SiteConfig) (bool, error) { return true, nil }}
	q := &Queue{
		Store: store, AutoAgree: func(context.Context, string) (bool, error) { return true, nil },
		AnalyzeItem: func(context.Context, *storage.ReviewItem) *ai.AttackAnalysis {
			modelCalls++
			return &ai.AttackAnalysis{Risk: "low", AIUsed: true, Summary: "changed model answer"}
		},
		ApplyBlock: rules.Apply, RollbackBlock: rules.Rollback, FinalizeBlock: rules.Finalize,
		Notify: func(context.Context, string, string, string) { done <- struct{}{} },
	}
	if err := q.RecoverExpiredClaims(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		q.Stop()
		t.Fatal("recovered auto-review decision did not complete")
	}
	q.Stop()
	if modelCalls != 0 {
		t.Fatalf("recovery called model %d times; want persisted verdict", modelCalls)
	}
	decided, err := store.GetReviewItem(ctx, item.ID)
	if err != nil || decided == nil || decided.Status != "blocked" || decided.AppliedRuleID != applyItem.AppliedRuleID {
		t.Fatalf("recovered decision=%+v err=%v", decided, err)
	}
	updated, err := store.GetSite(ctx, site.ID)
	if err != nil || updated == nil || len(updated.Advanced.CustomRules) != 1 || updated.Advanced.CustomRules[0].ID != applyItem.AppliedRuleID {
		t.Fatalf("rules after recovery=%+v err=%v", updated, err)
	}
}

type failingDecisionReviewStore struct{ *storage.SQLiteStore }

func (s *failingDecisionReviewStore) CompleteReviewItem(context.Context, string, string, storage.ReviewDecision) (*storage.ReviewItem, error) {
	return nil, errors.New("forced decision failure")
}

type rollbackWriteStore struct {
	storage.Store
	update func(context.Context, *storage.Site) error
}

func (s *rollbackWriteStore) UpdateSite(ctx context.Context, site *storage.Site) error {
	return s.update(ctx, site)
}

func TestAutoAgreeRollsBackAppliedRuleWhenDecisionFails(t *testing.T) {
	store, err := storage.OpenSQLite(filepath.Join(t.TempDir(), "cheesewaf.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	site := &storage.Site{Name: "site-rollback", Domains: []string{"rollback.test"}, Upstreams: []string{"127.0.0.1:9"}, Enabled: true}
	if err := store.CreateSite(ctx, site); err != nil {
		t.Fatal(err)
	}
	item := &storage.ReviewItem{SiteID: site.ID, URI: "/search", Category: "webshell", Payload: "eval", Source: "query", Status: "pending"}
	if err := store.CreateReviewItem(ctx, item); err != nil {
		t.Fatal(err)
	}
	const manualID = "review-manual"
	writes, reloads := 0, 0
	conflict := &rollbackWriteStore{Store: store, update: func(ctx context.Context, candidate *storage.Site) error {
		writes++
		if writes == 1 {
			// A manual rule with the same payload lands after rollback read the site.
			current, err := store.GetSite(ctx, candidate.ID)
			if err != nil {
				return err
			}
			manual := current.Advanced.CustomRules[0]
			manual.ID = manualID
			current.Advanced.CustomRules = append(current.Advanced.CustomRules, manual)
			if err := store.UpdateSite(ctx, current); err != nil {
				return err
			}
			return fmt.Errorf("manual edit: %w", storage.ErrSiteConflict)
		}
		return store.UpdateSite(ctx, candidate)
	}}
	rules := &PayloadRules{Store: conflict, Publish: func(sites []config.SiteConfig) (bool, error) {
		reloads++
		if len(sites) != 1 || len(sites[0].WAF.CustomRules) != 1 || sites[0].WAF.CustomRules[0].ID != manualID {
			t.Fatalf("wrong site snapshot after rollback: %+v", sites)
		}
		return true, nil
	}}
	q := &Queue{
		Store:     &failingDecisionReviewStore{store},
		AutoAgree: func(context.Context, string) (bool, error) { return true, nil },
		ApplyBlock: func(ctx context.Context, item *storage.ReviewItem) (string, error) {
			return AddPayloadRule(ctx, store, item)
		},
		RollbackBlock: rules.Rollback,
	}
	q.maybeAutoAgree(ctx, item, &ai.AttackAnalysis{Risk: "high", AIUsed: true})
	if writes != 2 || reloads != 1 {
		t.Fatalf("rollback writes=%d reloads=%d, want 2 and 1", writes, reloads)
	}
	claim, err := store.ClaimReviewItem(ctx, item.ID, "allow")
	if err != nil || claim == nil || claim.Item == nil || claim.Item.Status != "pending" {
		t.Fatalf("did not release pending review: claim=%+v err=%v", claim, err)
	}
}

func TestPayloadRollbackStopsOnFinalErrorOrCancellation(t *testing.T) {
	db, err := storage.OpenSQLite(filepath.Join(t.TempDir(), "review.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	site := &storage.Site{Name: "example", Domains: []string{"example.test"}, Enabled: true}
	const id = "review-target"
	site.Advanced.CustomRules = []storage.SiteCustomRule{{ID: id, Pattern: "sample", Action: "block", Enabled: true}}
	if err := db.CreateSite(t.Context(), site); err != nil {
		t.Fatal(err)
	}
	last := fmt.Errorf("last write: %w", storage.ErrSiteConflict)
	failed := errors.New("store unavailable")
	for _, tc := range []struct {
		name   string
		want   error
		writes int
	}{
		{"persistent conflict", last, 3},
		{"other error", failed, 1},
		{"canceled after conflict", context.Canceled, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			writes := 0
			store := &rollbackWriteStore{Store: db, update: func(context.Context, *storage.Site) error {
				writes++
				if tc.want == context.Canceled {
					cancel()
					return storage.ErrSiteConflict
				}
				if writes < tc.writes {
					return storage.ErrSiteConflict
				}
				return tc.want
			}}
			rules := &PayloadRules{Store: store, Publish: func([]config.SiteConfig) (bool, error) {
				t.Fatal("failed rollback must not reload")
				return true, nil
			}}
			err := rules.Rollback(ctx, &storage.ReviewItem{SiteID: site.ID}, id)
			if !errors.Is(err, tc.want) || writes != tc.writes {
				t.Fatalf("rollback err=%v writes=%d, want %v after %d writes", err, writes, tc.want, tc.writes)
			}
		})
	}
}

func TestPayloadRollbackDeadlineIncludesWaitingForWriter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rules := &PayloadRules{Store: &rollbackWriteStore{}, Publish: func([]config.SiteConfig) (bool, error) { return true, nil }}
		if err := rules.siteLock().LockContext(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer rules.siteLock().Unlock()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		err := rules.Rollback(ctx, &storage.ReviewItem{SiteID: "example"}, "review-target")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("rollback waiting for writer: %v", err)
		}
	})
}

func TestAutoAgreeSkipsPromptInjectionSuspectedAnalysis(t *testing.T) {
	store, err := storage.OpenSQLite(filepath.Join(t.TempDir(), "cheesewaf.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	site := &storage.Site{Name: "site-inject", Domains: []string{"inject.test"}, Upstreams: []string{"127.0.0.1:9"}, Enabled: true}
	if err := store.CreateSite(ctx, site); err != nil {
		t.Fatal(err)
	}
	item := &storage.ReviewItem{SiteID: site.ID, URI: "/search", Category: "webshell", Payload: "eval", Source: "query", Status: "pending"}
	if err := store.CreateReviewItem(ctx, item); err != nil {
		t.Fatal(err)
	}
	called := false
	q := &Queue{
		Store:     store,
		AutoAgree: func(context.Context, string) (bool, error) { return true, nil },
		ApplyBlock: func(context.Context, *storage.ReviewItem) (string, error) {
			called = true
			return "rule", nil
		},
	}
	q.maybeAutoAgree(ctx, item, &ai.AttackAnalysis{
		Risk: "critical", AIUsed: true, PromptInjectionSuspected: true,
		PromptInjectionSignals: []string{"ignore-previous-instructions"},
	})
	if called {
		t.Fatal("prompt-injection-suspected analysis must not auto-apply a rule")
	}
	got, err := store.GetReviewItem(ctx, item.ID)
	if err != nil || got == nil || got.Status != "pending" {
		t.Fatalf("item should remain pending, got=%+v err=%v", got, err)
	}
}
