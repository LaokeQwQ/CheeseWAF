package review

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/ai"
	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

type decisionStore struct {
	*storage.SQLiteStore
	mode string
}

func (s *decisionStore) UpdateSite(ctx context.Context, site *storage.Site) error {
	if s.mode == "site conflict" {
		return errors.Join(errors.New("manual edit"), storage.ErrSiteConflict)
	}
	return s.SQLiteStore.UpdateSite(ctx, site)
}

func (s *decisionStore) SetReviewAIVerdict(ctx context.Context, id, verdict string) error {
	if s.mode == "verdict failure" {
		return errors.New("verdict write failed")
	}
	return s.SQLiteStore.SetReviewAIVerdict(ctx, id, verdict)
}

func (s *decisionStore) CompleteReviewItem(ctx context.Context, id, token string, d storage.ReviewDecision) (*storage.ReviewItem, error) {
	if s.mode == "empty completion" || s.mode == "reused rule" {
		return nil, nil
	}
	item, err := s.SQLiteStore.CompleteReviewItem(ctx, id, token, d)
	if s.mode == "read after commit" && err == nil {
		return nil, errors.New("lost response after commit")
	}
	return item, err
}

func TestAutoAgreeDecisionLifecycle(t *testing.T) {
	for _, tc := range []struct {
		mode      string
		reloads   []int
		committed bool
	}{
		{"success", []int{2}, true},
		{"manual claim", nil, false},
		{"already blocked", nil, false},
		{"verdict failure", nil, false},
		{"reload failure", []int{2, 1}, false},
		{"rejected before publish", []int{2}, false},
		{"site conflict", nil, false},
		{"empty completion", []int{2, 1}, false},
		{"read after commit", []int{2}, true},
		{"reused rule", nil, false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			ctx := t.Context()
			db, err := storage.OpenSQLite(filepath.Join(t.TempDir(), "reviews.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := db.Migrate(ctx); err != nil {
				t.Fatal(err)
			}
			store := &decisionStore{SQLiteStore: db, mode: tc.mode}
			site := &storage.Site{ID: "example", Name: "example", Domains: []string{"example.test"}, Enabled: true}
			const savedID = "review-existing"
			site.Advanced.CustomRules = []storage.SiteCustomRule{{ID: savedID, Pattern: "sample", Action: "block", Location: "body", Enabled: true}}
			if err := store.CreateSite(ctx, site); err != nil {
				t.Fatal(err)
			}
			item := &storage.ReviewItem{SiteID: site.ID, URI: "/report", Payload: "sample", Status: "pending"}
			if tc.mode == "reused rule" {
				item.AppliedRuleID = savedID
			}
			if err := store.CreateReviewItem(ctx, item); err != nil {
				t.Fatal(err)
			}

			var manual *storage.ReviewDecisionClaim
			switch tc.mode {
			case "manual claim":
				manual, err = store.ClaimReviewItem(ctx, item.ID, "allow")
				if err != nil || manual == nil {
					t.Fatalf("manual claim: %v %v", manual, err)
				}
			case "already blocked":
				// The queued copy is stale; the store accepts a different
				// manual follow-up decision for an already-blocked row.
				if _, err := store.DecideReviewItem(ctx, item.ID, storage.ReviewDecision{Decision: "block_uri"}); err != nil {
					t.Fatal(err)
				}
			}
			var reloads []int
			rules := &PayloadRules{Store: store, Publish: func(sites []config.SiteConfig) (bool, error) {
				reloads = append(reloads, len(sites[0].WAF.CustomRules))
				if tc.mode == "rejected before publish" {
					return false, errors.New("configuration not readable")
				}
				if tc.mode == "site conflict" || tc.mode == "reload failure" && len(reloads) == 1 {
					return true, errors.New("reload failed")
				}
				return true, nil
			}}
			notifications := 0
			q := &Queue{
				Store: store, AutoAgree: func(context.Context, string) (bool, error) { return true, nil },
				ApplyBlock: rules.Apply, RollbackBlock: rules.Rollback,
				FinalizeBlock: rules.Finalize,
				AnalyzeItem: func(context.Context, *storage.ReviewItem) *ai.AttackAnalysis {
					return &ai.AttackAnalysis{Summary: "reviewed", Risk: "high", AIUsed: true}
				},
				Notify: func(context.Context, string, string, string) { notifications++ },
			}
			if tc.mode == "reused rule" {
				q.ApplyBlock = func(context.Context, *storage.ReviewItem) (string, error) { return savedID, nil }
			}
			q.analyze(ctx, item)
			if !slices.Equal(reloads, tc.reloads) {
				t.Fatalf("rule counts on reload: %v, want %v", reloads, tc.reloads)
			}
			if (tc.mode == "success" && notifications != 1) || (tc.mode != "success" && notifications != 0) {
				t.Fatalf("unexpected notifications: %d", notifications)
			}
			rules.ownershipMu.Lock()
			ownershipCount := len(rules.owned)
			rules.ownershipMu.Unlock()
			if ownershipCount != 0 {
				t.Fatalf("decision lifecycle retained %d transient ownership records", ownershipCount)
			}
			now, err := store.GetReviewItem(ctx, item.ID)
			if err != nil || now == nil {
				t.Fatalf("item: %v %v", now, err)
			}
			updated, err := store.GetSite(ctx, site.ID)
			if err != nil || updated == nil {
				t.Fatalf("site: %v %v", updated, err)
			}
			current := updated.Advanced.CustomRules
			if len(current) == 0 || current[0].ID != savedID {
				t.Fatalf("existing rule changed: %v", current)
			}
			if tc.committed {
				if len(current) != 2 || now.Status != "blocked" || now.Decision != "block_payload" || now.AppliedRuleID != current[1].ID || now.DecidedByName != "auto-agree" {
					t.Fatalf("decision not committed: item=%+v rules=%v", now, current)
				}
				return
			}
			if len(current) != 1 {
				t.Fatalf("unexpected leftover rule: %v", current)
			}
			if manual != nil {
				if err := store.ReleaseReviewItem(ctx, item.ID, manual.Token); err != nil {
					t.Fatalf("manual claim was disturbed: %v", err)
				}
			}
			if tc.mode == "already blocked" {
				if now.Decision != "block_uri" || now.Status != "blocked" {
					t.Fatalf("existing decision changed: %v", now)
				}
			} else if now.Status != "pending" {
				t.Fatalf("expected pending: %v", now)
			}
			if claim, err := store.ClaimReviewItem(ctx, item.ID, "block_payload"); err != nil || claim == nil {
				t.Fatalf("claim not released: %v %v", claim, err)
			}
		})
	}
}

func TestAutoAgreeCleansUpWithIndependentDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store := &cleanupStore{}
	q := &Queue{
		Store: store, AutoAgree: func(context.Context, string) (bool, error) { return true, nil },
		ApplyBlock: func(context.Context, *storage.ReviewItem) (string, error) {
			cancel()
			return "review-new", context.Canceled
		},
		RollbackBlock: func(cleanup context.Context, _ *storage.ReviewItem, id string) error {
			if _, ok := cleanup.Deadline(); !ok || cleanup.Err() != nil || id != "review-new" {
				t.Fatalf("invalid rollback context or ID: %v %q", cleanup, id)
			}
			store.steps = append(store.steps, "rollback")
			return nil
		},
	}
	q.maybeAutoAgree(ctx, &storage.ReviewItem{ID: "one", Status: "pending"}, &ai.AttackAnalysis{Risk: "high", AIUsed: true})
	if !slices.Equal(store.steps, []string{"rollback", "release"}) {
		t.Fatalf("cleanup order: %v", store.steps)
	}
}

type cleanupStore struct {
	shutdownReviewStore
	steps []string
}

func (s *cleanupStore) ReleaseReviewItem(ctx context.Context, id, token string) error {
	if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil || id != "one" || token != "claim-1" {
		return errors.New("invalid release context or token")
	}
	s.steps = append(s.steps, "release")
	return nil
}
