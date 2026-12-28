package review

import (
	"context"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/ai"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

func TestQueueBoundsConcurrentAnalysisByQueueAndSiteQuota(t *testing.T) {
	ctx := context.Background()
	store, err := storage.OpenSQLite(filepath.Join(t.TempDir(), "reviews.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	site := &storage.Site{ID: "site-a", Name: "site-a", Domains: []string{"a.test"}, Upstreams: []string{"127.0.0.1:9"}, Enabled: true}
	if err := store.CreateSite(ctx, site); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{}, 4)
	release := make(chan struct{})
	var calls atomic.Int32
	q := &Queue{
		Store:        store,
		Workers:      1,
		MaxQueued:    2,
		PerSiteQuota: 2,
		AnalyzeItem: func(ctx context.Context, _ *storage.ReviewItem) *ai.AttackAnalysis {
			calls.Add(1)
			started <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
			}
			return nil
		},
	}
	defer q.Stop()
	for i := 0; i < 4; i++ {
		q.Enqueue(ctx, &storage.ReviewItem{SiteID: site.ID, Category: "sqli", Payload: "payload-" + string(rune('a'+i)), URI: "/search", Status: "pending"})
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("bounded worker did not start")
	}
	q.mu.Lock()
	inFlight := q.queued + q.runningBySite[site.ID]
	q.mu.Unlock()
	if inFlight > 2 {
		t.Fatalf("in-flight site analysis exceeded quota: %d", inFlight)
	}
	if got := calls.Load(); got > 1 {
		t.Fatalf("one worker should have at most one active analysis while blocked, got %d", got)
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		q.mu.Lock()
		remaining := q.queued + q.runningBySite[site.ID]
		q.mu.Unlock()
		if remaining == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	q.mu.Lock()
	remaining := q.queued + q.runningBySite[site.ID]
	q.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("analysis workers did not drain: %d", remaining)
	}
}

type shutdownReviewStore struct {
	storage.ReviewStore
	allowInsert chan struct{}
	created     []string
	verdicts    int
	decided     bool
}

func (*shutdownReviewStore) HasSimilarReview(context.Context, string, string, string, string) (bool, error) {
	return false, nil
}

func (s *shutdownReviewStore) CreateReviewItem(_ context.Context, item *storage.ReviewItem) error {
	if s.allowInsert != nil {
		<-s.allowInsert
	}
	s.created = append(s.created, item.ID)
	return nil
}

func (s *shutdownReviewStore) SetReviewAIVerdict(context.Context, string, string) error {
	s.verdicts++
	return nil
}

func (*shutdownReviewStore) ClaimReviewItem(_ context.Context, id, _ string) (*storage.ReviewDecisionClaim, error) {
	return &storage.ReviewDecisionClaim{Item: &storage.ReviewItem{ID: id, Status: "pending"}, Token: "claim-1"}, nil
}

func (s *shutdownReviewStore) CompleteReviewItem(ctx context.Context, id, token string, decision storage.ReviewDecision) (*storage.ReviewItem, error) {
	s.decided = ctx.Err() == nil && token == "claim-1"
	return &storage.ReviewItem{ID: id, Status: "blocked", Decision: decision.Decision, AppliedRuleID: decision.AppliedRuleID}, ctx.Err()
}

func TestQueueStopCancelsActiveAnalysisAndRetainsPendingItems(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &shutdownReviewStore{}
		release := make(chan struct{})
		calls := 0
		canceled := false
		q := &Queue{Store: store, Workers: 1, AnalyzeItem: func(ctx context.Context, _ *storage.ReviewItem) *ai.AttackAnalysis {
			calls++
			<-ctx.Done()
			canceled = ctx.Err() == context.Canceled
			<-release
			return &ai.AttackAnalysis{Summary: "fallback"}
		}}
		q.Enqueue(t.Context(), &storage.ReviewItem{ID: "active", URI: "/one"})
		synctest.Wait()
		q.Enqueue(t.Context(), &storage.ReviewItem{ID: "queued", URI: "/two"})

		done := make(chan struct{}, 2)
		for range 2 {
			go func() {
				q.Stop()
				done <- struct{}{}
			}()
		}
		synctest.Wait()
		if len(done) != 0 || !canceled {
			t.Errorf("Stop must cancel and wait for the active worker: done=%d canceled=%v", len(done), canceled)
		}
		close(release)
		synctest.Wait()
		q.Enqueue(t.Context(), &storage.ReviewItem{ID: "late", URI: "/three"})
		q.Stop()
		if len(done) != 2 || calls != 1 || store.verdicts != 0 || !slices.Equal(store.created, []string{"active", "queued"}) {
			t.Fatalf("done=%d calls=%d verdicts=%d created=%v", len(done), calls, store.verdicts, store.created)
		}
		if q.queued != 0 || len(q.pendingKeys) != 0 || q.runningBySite[""] != 0 {
			t.Fatal("worker bookkeeping was not drained")
		}
	})
}

func TestQueueStopWaitsForAcceptedInsertBeforeWorkerStartup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &shutdownReviewStore{allowInsert: make(chan struct{})}
		q := &Queue{Store: store}
		go q.Enqueue(t.Context(), &storage.ReviewItem{ID: "accepted"})
		synctest.Wait()
		done := make(chan struct{}, 1)
		go func() {
			q.Stop()
			done <- struct{}{}
		}()
		synctest.Wait()
		if len(done) != 0 {
			t.Error("Stop returned while the store write was blocked")
		}
		close(store.allowInsert)
		synctest.Wait()
		if len(done) != 1 || !slices.Equal(store.created, []string{"accepted"}) || q.jobs != nil {
			t.Fatalf("done=%d created=%v worker queue started=%v", len(done), store.created, q.jobs != nil)
		}
	})
}

func TestQueueStopFinishesDecisionAlreadyBeingApplied(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &shutdownReviewStore{}
		release := make(chan struct{})
		q := &Queue{
			Store: store,
			AnalyzeItem: func(context.Context, *storage.ReviewItem) *ai.AttackAnalysis {
				return &ai.AttackAnalysis{AIUsed: true, Risk: "high"}
			},
			AutoAgree: func(context.Context, string) (bool, error) { return true, nil },
			ApplyBlock: func(ctx context.Context, _ *storage.ReviewItem) (string, error) {
				if _, ok := ctx.Deadline(); !ok {
					t.Error("missing original decision deadline")
				}
				<-release
				return "rule-1", ctx.Err()
			},
		}
		q.Enqueue(t.Context(), &storage.ReviewItem{ID: "in-progress"})
		synctest.Wait()
		go q.Stop()
		synctest.Wait()
		close(release)
		q.Stop()
		if !store.decided || store.verdicts != 1 {
			t.Fatalf("decision interrupted after applying the rule: decided=%v verdicts=%d", store.decided, store.verdicts)
		}
	})
}
