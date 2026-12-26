package review

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/ai"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

// Queue writes detected-but-not-blocked items and asks the configured model later.
type Queue struct {
	Store          storage.ReviewStore
	Client         *ai.Client
	AutoAgree      func(siteID string) bool
	PromoteSeconds func(siteID string) int
	// ApplyBlock returns the new rule ID even when a later reload fails.
	// RollbackBlock must remove only that specific change.
	ApplyBlock    func(ctx context.Context, item *storage.ReviewItem) (string, error)
	RollbackBlock func(ctx context.Context, item *storage.ReviewItem, ruleID string) error
	// FinalizeBlock releases transient apply/rollback bookkeeping after the
	// durable review decision is confirmed.
	FinalizeBlock func(item *storage.ReviewItem, ruleID string)
	Notify        func(ctx context.Context, title, message, target string)
	// AnalyzeItem is an optional test/integration hook. Production uses the
	// bounded AI client path below.
	AnalyzeItem func(context.Context, *storage.ReviewItem) *ai.AttackAnalysis
	// Workers, MaxQueued, and PerSiteQuota are optional operational limits. Zero
	// values use conservative defaults so a literal Queue remains bounded.
	Workers      int
	MaxQueued    int
	PerSiteQuota int
	Now          func() time.Time
	AutoAgreeTTL time.Duration

	mu            sync.Mutex
	wg            sync.WaitGroup // admitted Enqueue calls and worker lifetimes
	stopped       bool
	stopWorkers   context.CancelFunc
	jobs          chan reviewAnalysisJob
	queued        int
	queuedBySite  map[string]int
	runningBySite map[string]int
	pendingKeys   map[string]struct{}
}

type reviewAnalysisJob struct {
	item           *storage.ReviewItem
	storedAnalysis *ai.AttackAnalysis
}

const (
	defaultReviewWorkers   = 2
	defaultReviewQueue     = 128
	defaultReviewSiteQuota = 16
	defaultReviewTimeout   = 5 * time.Minute
	defaultAutoAgreeTTL    = 15 * time.Minute
)

func (q *Queue) Enqueue(ctx context.Context, item *storage.ReviewItem) {
	if q == nil || q.Store == nil || item == nil {
		return
	}
	// Register before touching the store so shutdown cannot close it while
	// an accepted request is still persisting its review item.
	q.mu.Lock()
	if q.stopped {
		q.mu.Unlock()
		return
	}
	q.wg.Add(1)
	q.mu.Unlock()
	defer q.wg.Done()

	exists, err := q.Store.HasSimilarReview(ctx, item.SiteID, item.Category, item.Payload, item.URI)
	if err != nil {
		log.Printf("review pending check failed: %v", err)
		return
	}
	if exists {
		return
	}
	if err := q.Store.CreateReviewItem(ctx, item); err != nil {
		log.Printf("review enqueue failed: %v", err)
		return
	}
	if item.ProtectionLevel == 4 && item.Shape == "embedded" && q.Notify != nil && q.PromoteSeconds != nil {
		if seconds := q.PromoteSeconds(item.SiteID); seconds > 0 {
			q.Notify(ctx, "站点短时按 5 档待审", item.SiteID, "/review")
		}
	}
	q.submitAnalysis(item)
}

// RecoverExpiredClaims releases automatic-review reservations left by a
// crashed process and resubmits the associated pending items. The store clears
// the old token in the same transaction, so a stale worker is fenced from
// completing after recovery.
func (q *Queue) RecoverExpiredClaims(ctx context.Context) error {
	if q == nil || q.Store == nil {
		return nil
	}
	recovery, ok := q.Store.(storage.ReviewClaimRecoveryStore)
	if !ok {
		return nil
	}
	for {
		items, err := recovery.RecoverExpiredReviewClaims(ctx, q.now().UTC(), 100)
		if err != nil {
			return err
		}
		for i := range items {
			item := items[i]
			if analysis := decodeStoredVerdict(item.AIVerdict); analysis != nil && HighConfidence(analysis.Risk, analysis.AIUsed) {
				if q.AutoAgree == nil || !q.AutoAgree(item.SiteID) || analysis.PromptInjectionSuspected || q.reviewItemTooOld(&item) {
					q.rollbackRecoveredAutoRule(ctx, &item)
					continue
				}
				q.submitAnalysisWithVerdict(&item, analysis)
				continue
			}
			q.submitAnalysis(&item)
		}
		if len(items) < 100 {
			break
		}
	}
	return nil
}

func (q *Queue) now() time.Time {
	if q != nil && q.Now != nil {
		return q.Now()
	}
	return time.Now()
}

// Stop rejects new work, cancels analysis and waits for accepted writes and
// workers. Items without a verdict remain in the store for manual review.
// Call Stop from the queue owner, not from an Enqueue or analysis callback.
func (q *Queue) Stop() {
	if q == nil {
		return
	}
	q.mu.Lock()
	if !q.stopped {
		q.stopped = true
		if q.stopWorkers != nil {
			q.stopWorkers()
			close(q.jobs)
		}
	}
	q.mu.Unlock()
	q.wg.Wait()
}

func (q *Queue) initWorkersLocked() {
	workers := q.Workers
	if workers <= 0 {
		workers = defaultReviewWorkers
	}
	queueSize := q.MaxQueued
	if queueSize <= 0 {
		queueSize = defaultReviewQueue
	}
	q.jobs = make(chan reviewAnalysisJob, queueSize)
	q.queuedBySite = make(map[string]int)
	q.runningBySite = make(map[string]int)
	q.pendingKeys = make(map[string]struct{})
	ctx, cancel := context.WithCancel(context.Background())
	q.stopWorkers = cancel
	q.wg.Add(workers)
	for i := 0; i < workers; i++ {
		go q.worker(ctx)
	}
}

func (q *Queue) submitAnalysis(item *storage.ReviewItem) {
	q.submitAnalysisWithVerdict(item, nil)
}

func (q *Queue) submitAnalysisWithVerdict(item *storage.ReviewItem, storedAnalysis *ai.AttackAnalysis) {
	if q == nil || item == nil {
		return
	}
	siteID := strings.TrimSpace(item.SiteID)
	key := reviewAnalysisKey(item)
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stopped {
		return
	}
	if q.jobs == nil {
		q.initWorkersLocked()
	}
	if _, exists := q.pendingKeys[key]; exists {
		return
	}
	quota := q.PerSiteQuota
	if quota <= 0 {
		quota = defaultReviewSiteQuota
	}
	if q.MaxQueued > 0 && q.queued >= q.MaxQueued {
		log.Printf("review analysis queue full; retaining item %s for manual review", item.ID)
		return
	}
	if q.queuedBySite[siteID]+q.runningBySite[siteID] >= quota {
		log.Printf("review analysis site quota reached site=%s; retaining item %s for manual review", siteID, item.ID)
		return
	}
	select {
	case q.jobs <- reviewAnalysisJob{item: item, storedAnalysis: storedAnalysis}:
		q.pendingKeys[key] = struct{}{}
		q.queued++
		q.queuedBySite[siteID]++
	default:
		log.Printf("review analysis queue full; retaining item %s for manual review", item.ID)
	}
}

func (q *Queue) worker(ctx context.Context) {
	defer q.wg.Done()
	for job := range q.jobs {
		item := job.item
		if item == nil {
			continue
		}
		siteID := strings.TrimSpace(item.SiteID)
		key := reviewAnalysisKey(item)
		q.mu.Lock()
		q.queued--
		q.queuedBySite[siteID]--
		if q.stopped {
			delete(q.pendingKeys, key)
			q.mu.Unlock()
			continue
		}
		q.runningBySite[siteID]++
		q.mu.Unlock()

		q.analyzeWithStoredVerdict(ctx, item, job.storedAnalysis)

		q.mu.Lock()
		q.runningBySite[siteID]--
		delete(q.pendingKeys, key)
		q.mu.Unlock()
	}
}

func reviewAnalysisKey(item *storage.ReviewItem) string {
	if item == nil {
		return ""
	}
	key := strings.Join([]string{
		strings.TrimSpace(item.SiteID), strings.TrimSpace(item.Category),
		strings.TrimSpace(item.Payload), strings.TrimSpace(item.URI),
	}, "\x00")
	sum := sha256.Sum256([]byte(key))
	return string(sum[:])
}

func (q *Queue) analyze(parent context.Context, item *storage.ReviewItem) {
	q.analyzeWithStoredVerdict(parent, item, nil)
}

func (q *Queue) analyzeWithStoredVerdict(parent context.Context, item *storage.ReviewItem, stored *ai.AttackAnalysis) {
	if q == nil || q.Store == nil || item == nil || item.ID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(parent, defaultReviewTimeout)
	defer cancel()
	if ctx.Err() != nil {
		return
	}
	analysis := stored
	if analysis != nil {
		// A recovered pending claim may have already published its deterministic
		// rule. Reuse the persisted verdict instead of asking a nondeterministic
		// model whether to reconcile that committed side effect.
	} else if q.AnalyzeItem != nil {
		analysis = q.AnalyzeItem(ctx, item)
	} else {
		analysis = ai.AnalyzeLogBestEffortWithLanguage(ctx, q.Client, storage.LogEntry{
			ID:       item.ID,
			TraceID:  item.TraceID,
			SiteID:   item.SiteID,
			ClientIP: item.ClientIP,
			Method:   item.Method,
			URI:      item.URI,
			Action:   "log",
			Category: item.Category,
			Severity: item.Severity,
			Payload:  item.Payload,
		}, "")
	}
	// A canceled model call can return a fallback. Do not publish it as a
	// completed verdict or start an automatic decision during shutdown.
	if ctx.Err() != nil {
		return
	}
	if stored == nil {
		if err := q.Store.SetReviewAIVerdict(ctx, item.ID, formatVerdict(analysis)); err != nil {
			log.Printf("review verdict write failed id=%s: %v", item.ID, err)
			return
		}
	}
	if ctx.Err() == nil {
		if stored != nil && HighConfidence(stored.Risk, stored.AIUsed) &&
			(q.AutoAgree == nil || !q.AutoAgree(item.SiteID) || stored.PromptInjectionSuspected || q.reviewItemTooOld(item)) {
			q.rollbackRecoveredAutoRule(ctx, item)
			return
		}
		q.maybeAutoAgree(ctx, item, analysis)
	}
}

func (q *Queue) maybeAutoAgree(ctx context.Context, item *storage.ReviewItem, analysis *ai.AttackAnalysis) {
	if q == nil || q.Store == nil || item == nil || analysis == nil || q.AutoAgree == nil || q.ApplyBlock == nil {
		return
	}
	if !HighConfidence(analysis.Risk, analysis.AIUsed) || !q.AutoAgree(item.SiteID) {
		return
	}
	// A hostile log field must never be able to steer the model into an
	// automatic block. The AI path skips model calls when it detects
	// instruction-like text; this second guard covers injected analysis
	// objects from alternate/custom analyzers.
	if analysis.PromptInjectionSuspected {
		log.Printf("review auto-agree skipped prompt-injection-suspected item id=%s", item.ID)
		return
	}
	if ctx.Err() != nil || (item.Status != "" && item.Status != "pending") {
		return
	}
	// Once claimed, finish or undo the mutation under the original deadline.
	// Stop waits rather than canceling halfway through a store update.
	if deadline, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(context.WithoutCancel(ctx), deadline)
		defer cancel()
	}
	const decision = "block_payload"
	claim, err := q.claimAutomaticReviewItem(ctx, item.ID, decision)
	if err != nil {
		log.Printf("review auto-agree claim failed id=%s: %v", item.ID, err)
		return
	}
	if claim == nil || claim.Token == "" {
		return
	}
	// The shared claim API also accepts some already-blocked items for
	// manual follow-up. Automatic decisions are restricted to pending items.
	latest := claim.Item
	if latest == nil || latest.ID != item.ID || latest.Status != "pending" || latest.SiteID != item.SiteID {
		q.undoAutoAgree(ctx, item, claim.Token, "", false)
		return
	}
	// Stable per-item identity makes replay after crash recovery idempotent:
	// if the previous worker committed the rule but not the DB decision, the
	// retry finds and reuses the same rule rather than leaving an orphan.
	applyItem := *latest
	applyItem.AppliedRuleID = "review-auto-" + item.ID
	maxAge := q.AutoAgreeTTL
	if maxAge <= 0 {
		maxAge = defaultAutoAgreeTTL
	}
	if !latest.CreatedAt.IsZero() {
		now := time.Now().UTC()
		if q.Now != nil {
			now = q.Now().UTC()
		}
		if now.Before(latest.CreatedAt) || now.Sub(latest.CreatedAt) > maxAge {
			log.Printf("review auto-agree skipped stale item id=%s", item.ID)
			q.undoAutoAgree(ctx, latest, claim.Token, "review-auto-"+item.ID, false)
			return
		}
	}
	stopRenew := q.renewClaim(ctx, item.ID, claim.Token)
	defer stopRenew()
	ruleID, err := q.ApplyBlock(ctx, &applyItem)
	if err != nil || ruleID == "" {
		log.Printf("review auto-agree apply failed id=%s rule=%s: %v", item.ID, ruleID, err)
		q.undoAutoAgree(ctx, latest, claim.Token, ruleID, false)
		return
	}
	decided, err := q.Store.CompleteReviewItem(ctx, item.ID, claim.Token, storage.ReviewDecision{
		Decision:      decision,
		AppliedRuleID: ruleID,
		DecidedByName: "auto-agree",
		DecidedByRole: "system",
	})
	if err != nil || decided == nil || decided.ID != item.ID || decided.Status != "blocked" ||
		decided.Decision != decision || decided.AppliedRuleID != ruleID {
		log.Printf("review auto-agree completion unconfirmed id=%s rule=%s: %v", item.ID, ruleID, err)
		q.undoAutoAgree(ctx, latest, claim.Token, ruleID, true)
		return
	}
	if q.FinalizeBlock != nil {
		q.FinalizeBlock(latest, ruleID)
	}
	if q.Notify != nil {
		q.Notify(ctx, "待确认已自动转拦截", latest.URI+" "+latest.Category, "/review")
	}
}

func (q *Queue) reviewItemTooOld(item *storage.ReviewItem) bool {
	if q == nil || item == nil || item.CreatedAt.IsZero() {
		return false
	}
	maxAge := q.AutoAgreeTTL
	if maxAge <= 0 {
		maxAge = defaultAutoAgreeTTL
	}
	now := q.now().UTC()
	return now.Before(item.CreatedAt) || now.Sub(item.CreatedAt) > maxAge
}

func (q *Queue) rollbackRecoveredAutoRule(ctx context.Context, item *storage.ReviewItem) {
	if q == nil || q.Store == nil || item == nil || q.RollbackBlock == nil {
		return
	}
	claim, err := q.claimAutomaticReviewItem(ctx, item.ID, "block_payload")
	if err != nil || claim == nil || claim.Item == nil {
		if err != nil {
			log.Printf("review auto-agree recovery claim failed id=%s: %v", item.ID, err)
		}
		return
	}
	q.undoAutoAgree(ctx, claim.Item, claim.Token, "review-auto-"+item.ID, false)
}

func (q *Queue) claimAutomaticReviewItem(ctx context.Context, id, decision string) (*storage.ReviewDecisionClaim, error) {
	if automatic, ok := q.Store.(storage.ReviewAutomaticClaimStore); ok {
		return automatic.ClaimReviewItemForAutomation(ctx, id, decision)
	}
	// Preserve support for lightweight ReviewStore adapters that do not
	// implement the optional claim provenance capability.
	return q.Store.ClaimReviewItem(ctx, id, decision)
}

func decodeStoredVerdict(raw string) *ai.AttackAnalysis {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var v storedVerdict
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return nil
	}
	return &ai.AttackAnalysis{
		AIUsed:                   v.AIUsed,
		PromptInjectionSignals:   append([]string(nil), v.Signals...),
		PromptInjectionSuspected: v.Suspected,
		Risk:                     v.Risk,
		Summary:                  v.Summary,
	}
}

func (q *Queue) renewClaim(parent context.Context, id, token string) func() {
	if q == nil {
		return func() {}
	}
	return StartReviewClaimRenewal(parent, q.Store, id, token)
}

func (q *Queue) undoAutoAgree(parent context.Context, item *storage.ReviewItem, token, ruleID string, verifyCompletion bool) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer cancel()
	if verifyCompletion {
		// The commit acknowledgment can be lost. A failed call does not
		// prove that the write failed. Never undo a completed decision.
		current, err := q.Store.GetReviewItem(ctx, item.ID)
		if err == nil && current != nil && current.Status != "pending" && q.FinalizeBlock != nil {
			q.FinalizeBlock(item, ruleID)
		}
		if err != nil || current == nil || current.Status != "pending" {
			log.Printf("review auto-agree left rule intact: decision no longer pending or unavailable id=%s rule=%s: %v", item.ID, ruleID, err)
			return
		}
	}
	if ruleID != "" && ruleID != item.AppliedRuleID {
		if ownership, ok := q.Store.(storage.ReviewClaimOwnershipStore); ok {
			owns, err := ownership.OwnsReviewItemClaim(ctx, item.ID, token, q.now().UTC())
			if err != nil || !owns {
				log.Printf("review auto-agree left rule intact: claim was lost or expired id=%s rule=%s: %v", item.ID, ruleID, err)
				return
			}
		}
		// Keep the reservation until rollback succeeds, just as for a
		// manual decision. Releasing it sooner could permit a second rule.
		if q.RollbackBlock == nil {
			log.Printf("review auto-agree rollback unavailable id=%s rule=%s", item.ID, ruleID)
			return
		}
		if err := q.RollbackBlock(ctx, item, ruleID); err != nil {
			log.Printf("review auto-agree rollback failed id=%s rule=%s: %v", item.ID, ruleID, err)
			return
		}
	}
	if err := q.Store.ReleaseReviewItem(ctx, item.ID, token); err != nil {
		log.Printf("review auto-agree release failed id=%s: %v", item.ID, err)
	}
}

// SQLite and PostgreSQL both cap review verdicts at 2,000 bytes.
const maxVerdictBytes = 2000

type storedVerdict struct {
	AIUsed    bool     `json:"ai_used"`
	Signals   []string `json:"prompt_injection_signals"`
	Suspected bool     `json:"prompt_injection_suspected"`
	Risk      string   `json:"risk"`
	Summary   string   `json:"summary"`
}

func (v storedVerdict) encode() []byte {
	// Only strings, booleans and a string slice are serialized.
	data, _ := json.Marshal(v)
	return data
}

func formatVerdict(analysis *ai.AttackAnalysis) string {
	if analysis == nil {
		return ""
	}
	summary := strings.TrimSpace(analysis.Summary)
	v := storedVerdict{
		AIUsed:    analysis.AIUsed,
		Signals:   analysis.PromptInjectionSignals,
		Suspected: analysis.PromptInjectionSuspected,
		Risk:      strings.TrimSpace(analysis.Risk),
		Summary:   summary[:min(len(summary), maxVerdictBytes)],
	}
	if data := v.encode(); len(data) <= maxVerdictBytes {
		return string(data)
	}

	// Keep the longest whole-rune prefix that fits *after* JSON escaping.
	// Bound the search even when an integration supplies a very long summary.
	runes := []rune(v.Summary)
	v.Summary = ""
	if len(v.encode()) > maxVerdictBytes {
		// Nonstandard metadata alone exceeded the storage limit.
		v.Signals = nil
		if len(v.encode()) > maxVerdictBytes {
			v.Risk = "unknown"
		}
	}
	n := sort.Search(len(runes), func(i int) bool {
		v.Summary = string(runes[:i+1])
		return len(v.encode()) > maxVerdictBytes
	})
	v.Summary = string(runes[:n])
	return string(v.encode())
}
