package handler

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/ai"
	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/review"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
	"github.com/go-chi/chi/v5"
)

type uncertainReviewStore struct {
	storage.Store
	committed bool
	cancel    context.CancelFunc
}

func (s *uncertainReviewStore) CompleteReviewItem(ctx context.Context, id, token string, d storage.ReviewDecision) (*storage.ReviewItem, error) {
	if s.committed {
		if _, err := s.Store.CompleteReviewItem(ctx, id, token, d); err != nil {
			return nil, err
		}
	}
	if s.cancel != nil {
		s.cancel()
	}
	return nil, errors.New("completion interrupted")
}

func TestReviewDecisionConfirmsCommitBeforeUndo(t *testing.T) {
	for _, tc := range []struct {
		name, decision              string
		committed, cancel, existing bool
	}{
		{"lost acknowledgment", "block_payload", true, false, false},
		{"canceled before commit", "block_payload", false, true, false},
		{"canceled after commit", "block_payload", true, true, false},
		{"new list entry", "allow_whitelist", false, false, false},
		{"existing list entry", "allow_whitelist", false, false, true},
		{"existing fingerprint", "block_fingerprint", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, store, site := newSiteTestHandler(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			item := &storage.ReviewItem{SiteID: site.ID, Status: "pending", URI: "/catalog", ParamName: "query", Fingerprint: "client", Payload: "sample"}
			if tc.existing {
				site.Advanced.SemanticPolicy.ParamAllowlist = []string{"Query"}
				site.Advanced.SemanticPolicy.FingerprintDeny = []string{"client"}
				if err := store.UpdateSite(ctx, &site); err != nil {
					t.Fatal(err)
				}
			}
			if err := store.CreateReviewItem(ctx, item); err != nil {
				t.Fatal(err)
			}
			wrapper := &uncertainReviewStore{Store: store, committed: tc.committed}
			if tc.cancel {
				wrapper.cancel = cancel
			}
			h.Store = wrapper
			router := chi.NewRouter()
			router.Post("/review/{id}/decide", h.DecideReviewItem)
			rr := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/review/"+item.ID+"/decide", bytes.NewBufferString("{\"decision\":\""+tc.decision+"\"}"))
			req.Header.Set("Content-Type", "application/json")
			router.ServeHTTP(rr, req)
			got, err := store.GetSite(t.Context(), site.ID)
			if err != nil || got == nil {
				t.Fatalf("missing site: %v", err)
			}
			current, err := store.GetReviewItem(t.Context(), item.ID)
			if err != nil || current == nil {
				t.Fatalf("missing review: %v", err)
			}
			rules := got.Advanced.CustomRules
			if tc.committed {
				if rr.Code != http.StatusOK || current.Status != "blocked" || len(rules) != 1 || current.AppliedRuleID != rules[0].ID {
					t.Fatalf("lost committed decision: status=%d review=%+v rules=%+v", rr.Code, current, rules)
				}
				return
			}
			policy := got.Advanced.SemanticPolicy
			if rr.Code != http.StatusInternalServerError || current.Status != "pending" || len(rules) != 0 || len(policy.ParamAllowlist) != len(site.Advanced.SemanticPolicy.ParamAllowlist) || len(policy.FingerprintDeny) != len(site.Advanced.SemanticPolicy.FingerprintDeny) {
				t.Fatalf("unexpected compensation: status=%d review=%+v rules=%v policy=%+v", rr.Code, current, rules, policy)
			}
			if claim, err := store.ClaimReviewItem(t.Context(), item.ID, "allow"); err != nil || claim == nil {
				t.Fatalf("claim not released: %v", err)
			}
		})
	}
}

func TestReviewPayloadRulesWaitForSiteWriter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &Handler{Store: &uncertainReviewStore{}}
		rules := h.ReviewPayloadRules()
		h.siteMutationMu.Lock()
		defer h.siteMutationMu.Unlock()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if id, err := rules.Apply(ctx, &storage.ReviewItem{SiteID: "example", Payload: "sample"}); !errors.Is(err, context.DeadlineExceeded) || id != "" {
			t.Fatalf("review passed busy writer: id=%q err=%v", id, err)
		}
	})
}

func TestReviewPayloadRulesPublishAndRollback(t *testing.T) {
	h, store, site := newSiteTestHandler(t)
	ctx := t.Context()
	calls := 0
	h.OnSitesChanged = func(sites []config.SiteConfig) error {
		calls++
		if len(sites) != 1 || len(sites[0].WAF.CustomRules) != calls%2 {
			t.Fatalf("callback %d: inconsistent site", calls)
		}
		return nil
	}
	item := &storage.ReviewItem{SiteID: site.ID, Payload: "sample", Source: "query"}
	rules := h.ReviewPayloadRules()
	if id, err := rules.Apply(ctx, item); err == nil || id != "" || calls != 0 {
		t.Fatalf("expected disabled: id=%q err=%v callbacks=%d", id, err, calls)
	}
	site.Advanced.SemanticPolicy.AutoAgree = true
	if err := store.UpdateSite(ctx, &site); err != nil {
		t.Fatal(err)
	}
	check := func(id string) {
		t.Helper()
		persisted, err := config.Load(h.ConfigPath)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []*config.Config{persisted, h.currentConfig()} {
			if len(c.Sites) != 1 || c.Sites[0].ID != site.ID {
				t.Fatal("lost site on publication")
			}
			live := c.Sites[0].WAF.CustomRules
			if id == "" && len(live) != 0 || id != "" && (len(live) != 1 || live[0].ID != id) {
				t.Fatalf("published %v, want rule %q", live, id)
			}
		}
	}
	id, err := rules.Apply(ctx, item)
	if err != nil || id == "" {
		t.Fatalf("apply id=%q err=%v", id, err)
	}
	check(id)
	if err := rules.Rollback(ctx, item, id); err != nil {
		t.Fatal(err)
	}
	check("")
	if calls != 2 {
		t.Fatalf("callbacks=%d", calls)
	}
}

func TestReviewFailedPublicationRestoresStore(t *testing.T) {
	h, store, site := newSiteTestHandler(t)
	h.OnSitesChanged = func(sites []config.SiteConfig) error {
		if len(sites[0].WAF.CustomRules) > 0 {
			return errors.New("publication failed")
		}
		return nil
	}
	item := &storage.ReviewItem{SiteID: site.ID, Status: "pending", Payload: "sample"}
	if err := store.CreateReviewItem(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/review", nil)
	if _, failure := h.completeReviewDecision(r, item.ID, "block_payload", nil); failure == nil || failure.code != "REVIEW_APPLY_ERROR" {
		t.Fatalf("expected apply failure, got %v", failure)
	}
	after, err := store.GetSite(t.Context(), site.ID)
	if err != nil || after == nil || len(after.Advanced.CustomRules) != 0 || h.configWriteFrozen {
		t.Fatalf("store not restored: site=%+v frozen=%v err=%v", after, h.configWriteFrozen, err)
	}
	if claim, err := store.ClaimReviewItem(t.Context(), item.ID, "allow"); err != nil || claim == nil {
		t.Fatalf("claim not released: %v", err)
	}
}

func TestReviewPayloadRulesRejectedBeforePublication(t *testing.T) {
	h, store, site := newSiteTestHandler(t)
	ctx := t.Context()
	site.Advanced.SemanticPolicy.AutoAgree = true
	if err := store.UpdateSite(ctx, &site); err != nil {
		t.Fatal(err)
	}
	h.OnSitesChanged = func([]config.SiteConfig) error { t.Fatal("frozen configuration reached publication"); return nil }
	h.configWriteFrozen = true
	item := &storage.ReviewItem{SiteID: site.ID, Payload: "sample"}
	id, err := h.ReviewPayloadRules().Apply(ctx, item)
	if id != "" || err == nil {
		t.Fatalf("rejected change requested a second publication: id=%q err=%v", id, err)
	}
	got, err := store.GetSite(ctx, site.ID)
	if err != nil || got == nil || len(got.Advanced.CustomRules) != 0 || !got.UpdatedAt.Equal(site.UpdatedAt) {
		t.Fatalf("unpublished rule left behind: site=%+v err=%v", got, err)
	}
}

// A persistent history write failure must not force a second publication
// after the file and runtime have already been restored. Exercise the queue,
// not just Apply: it owns the claim until compensation is confirmed.
func TestReviewHistoryFailureReleasesAfterRestore(t *testing.T) {
	h, store, site := newSiteTestHandler(t)
	ctx := t.Context()
	site.Advanced.SemanticPolicy.AutoAgree = true
	if err := store.UpdateSite(ctx, &site); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(h.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Setup.RuntimeDir = t.TempDir()
	if err := config.Save(h.ConfigPath, cfg); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{filepath.Dir(h.ConfigPath), cfg.Setup.RuntimeDir} {
		if err := os.WriteFile(filepath.Join(dir, "versions"), []byte("not a directory"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var published []int
	h.OnSitesChanged = func(sites []config.SiteConfig) error {
		published = append(published, len(sites[0].WAF.CustomRules))
		return nil
	}
	rules := h.ReviewPayloadRules()
	applied := make(chan struct{})
	q := &review.Queue{
		Store: store, Workers: 1,
		AnalyzeItem: func(context.Context, *storage.ReviewItem) *ai.AttackAnalysis {
			return &ai.AttackAnalysis{AIUsed: true, Risk: "high"}
		},
		AutoAgree: func(context.Context, string) (bool, error) { return true, nil },
		ApplyBlock: func(ctx context.Context, item *storage.ReviewItem) (string, error) {
			defer close(applied)
			return rules.Apply(ctx, item)
		},
		RollbackBlock: rules.Rollback,
	}
	t.Cleanup(q.Stop)
	item := &storage.ReviewItem{SiteID: site.ID, Payload: "sample", Status: "pending", Source: "query"}
	q.Enqueue(ctx, item)
	select {
	case <-applied:
	case <-time.After(15 * time.Second):
		t.Fatal("automatic decision never reached publication")
	}
	q.Stop()
	if !slices.Equal(published, []int{1, 0}) || h.configWriteFrozen {
		t.Fatalf("publication history=%v frozen=%t", published, h.configWriteFrozen)
	}
	got, err := store.GetSite(ctx, site.ID)
	if err != nil || got == nil || len(got.Advanced.CustomRules) != 0 {
		t.Fatalf("store not restored: %v err=%v", got, err)
	}
	disk, err := config.Load(h.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, snapshot := range []*config.Config{disk, h.currentConfig()} {
		if len(snapshot.Sites) != 1 || len(snapshot.Sites[0].WAF.CustomRules) != 0 {
			t.Fatal("unconfirmed rule still published")
		}
	}
	if claim, err := store.ClaimReviewItem(ctx, item.ID, "allow"); err != nil || claim == nil {
		t.Fatalf("claim not released after confirmed restore: %v", err)
	}
}

func TestReviewUnconfirmedRuntimeRollbackKeepsClaim(t *testing.T) {
	h, store, site := newSiteTestHandler(t)
	h.OnSitesChanged = func([]config.SiteConfig) error { return errors.New("runtime unavailable") }
	item := &storage.ReviewItem{SiteID: site.ID, Payload: "sample", Status: "pending"}
	if err := store.CreateReviewItem(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/review", nil)
	if _, failure := h.completeReviewDecision(r, item.ID, "block_payload", nil); failure == nil || failure.code != "REVIEW_CLEANUP_ERROR" || !h.configWriteFrozen {
		t.Fatalf("expected uncertain publication and freeze; failure=%v frozen=%v", failure, h.configWriteFrozen)
	}
	got, err := store.GetSite(t.Context(), site.ID)
	if err != nil || got == nil || len(got.Advanced.CustomRules) != 0 {
		t.Fatalf("database should be restored despite runtime failure: site=%v err=%v", got, err)
	}
	if claim, err := store.ClaimReviewItem(t.Context(), item.ID, "allow"); err != nil || claim != nil {
		t.Fatalf("unconfirmed change should retain claim: %v err=%v", claim, err)
	}
}

func TestReviewRollbackRefreshesWhenProvisionalChangeIsAlreadyAbsent(t *testing.T) {
	h, store, site := newSiteTestHandler(t)
	peer := site
	peer.ID, peer.Name, peer.Domains = "remaining", "remaining", []string{"remaining.test"}
	if err := store.CreateSite(t.Context(), &peer); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteSite(t.Context(), site.ID); err != nil {
		t.Fatal(err)
	}
	var published []config.SiteConfig
	h.OnSitesChanged = func(sites []config.SiteConfig) error {
		published = slices.Clone(sites)
		return nil
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/review", nil)
	if err := h.rollbackSiteDecision(r, site.ID, func(*storage.Site) bool {
		t.Fatal("a deleted site must not be mutated")
		return false
	}); err != nil {
		t.Fatal(err)
	}
	if len(published) != 1 || published[0].ID != peer.ID {
		t.Fatalf("published sites = %#v; want only %q", published, peer.ID)
	}
}

func TestReviewRollbackRefreshesWhenProvisionalRuleIsAlreadyAbsent(t *testing.T) {
	h, _, site := newSiteTestHandler(t)
	called := false
	h.OnSitesChanged = func(sites []config.SiteConfig) error {
		called = true
		if len(sites) != 1 || sites[0].ID != site.ID {
			t.Fatalf("unexpected site snapshot: %#v", sites)
		}
		return nil
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/review", nil)
	if err := h.rollbackSiteDecision(r, site.ID, func(*storage.Site) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("must republish even when the provisional rule is already absent")
	}
}

type uncertainSiteUpdateStore struct {
	storage.Store
	write, failRead, attempted bool
}

func (s *uncertainSiteUpdateStore) UpdateSite(ctx context.Context, site *storage.Site) error {
	s.attempted = true
	if s.write {
		if err := s.Store.UpdateSite(ctx, site); err != nil {
			return err
		}
	}
	return errors.New("site update interrupted")
}

func (s *uncertainSiteUpdateStore) GetSite(ctx context.Context, id string) (*storage.Site, error) {
	if s.attempted && s.failRead {
		return nil, errors.New("read interrupted")
	}
	return s.Store.GetSite(ctx, id)
}

func TestReviewSiteUpdateConfirmsFailureBeforeRelease(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		write, failRead, release bool
	}{
		{"unchanged", false, false, true},
		{"lost acknowledgement", true, false, false},
		{"unavailable", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, store, site := newSiteTestHandler(t)
			item := &storage.ReviewItem{SiteID: site.ID, Payload: "sample", Status: "pending"}
			if err := store.CreateReviewItem(t.Context(), item); err != nil {
				t.Fatal(err)
			}
			h.Store = &uncertainSiteUpdateStore{Store: store, write: tc.write, failRead: tc.failRead}
			h.OnSitesChanged = func([]config.SiteConfig) error { t.Fatal("published an unconfirmed write"); return nil }
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/review", nil)
			_, failure := h.completeReviewDecision(r, item.ID, "block_payload", nil)
			if failure == nil || !tc.release && failure.code != "REVIEW_CLEANUP_ERROR" {
				t.Fatalf("unexpected result: %+v", failure)
			}
			if claim, err := store.ClaimReviewItem(t.Context(), item.ID, "allow"); err != nil || (claim != nil) != tc.release {
				t.Fatalf("claim=%v err=%v, want available=%v", claim, err, tc.release)
			}
		})
	}
}
