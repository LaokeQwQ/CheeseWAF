package review

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
	"github.com/google/uuid"
)

// SiteMutationLock serializes the read, mutation and publication of a
// site's configuration across the management API and the review queue.
// Its zero value is ready to use. Cleanup can time out waiting for a writer.
type SiteMutationLock struct {
	once sync.Once
	busy chan struct{}
}

func (m *SiteMutationLock) Lock()   { _ = m.LockContext(context.Background()) }
func (m *SiteMutationLock) Unlock() { <-m.busy }

func (m *SiteMutationLock) LockContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.once.Do(func() { m.busy = make(chan struct{}, 1) })
	select {
	case m.busy <- struct{}{}:
		if err := ctx.Err(); err != nil {
			m.Unlock()
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// PayloadRules uses stable IDs for automatic decisions and fresh IDs otherwise.
// Standalone queues without a management API use a local lock.
type PayloadRules struct {
	Store storage.Store
	// Publish reports whether the change may still be visible. On error,
	// false means publication never began or was fully rolled back.
	Publish          func([]config.SiteConfig) (mayBeVisible bool, err error)
	CheckWrite       func() error
	SiteLock         *SiteMutationLock
	RequireAutoAgree bool
	local            SiteMutationLock
	ownershipMu      sync.Mutex
	owned            map[string]bool
}

func (p *PayloadRules) siteLock() *SiteMutationLock {
	if p.SiteLock != nil {
		return p.SiteLock
	}
	return &p.local
}

func (p *PayloadRules) Apply(ctx context.Context, item *storage.ReviewItem) (string, error) {
	if p == nil || p.Store == nil || p.Publish == nil {
		return "", fmt.Errorf("review rule application requires a store and publish callback")
	}
	lock := p.siteLock()
	if err := lock.LockContext(ctx); err != nil {
		return "", err
	}
	defer lock.Unlock()
	if p.CheckWrite != nil {
		if err := p.CheckWrite(); err != nil {
			return "", err
		}
	}
	id, created, err := addPayloadRuleResult(ctx, p.Store, item, p.RequireAutoAgree)
	if err != nil {
		return id, err
	}
	p.setOwnership(item.ID, id, created)
	mayBeVisible, err := p.reload(ctx)
	if err != nil && !mayBeVisible {
		// Only the store needs undo. Do it before unlocking: a persistent
		// failure (e.g. unwritable history) would reject a second reload.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if created {
			if undoErr := p.removeRule(cleanup, item, id); undoErr != nil {
				return id, errors.Join(err, undoErr)
			}
		}
		p.forgetOwnership(item.ID, id)
		return "", err
	}
	return id, err
}

func (p *PayloadRules) Rollback(ctx context.Context, item *storage.ReviewItem, id string) error {
	if p == nil || p.Store == nil || p.Publish == nil || item == nil || !strings.HasPrefix(id, "review-") || id == item.AppliedRuleID {
		return fmt.Errorf("expected a new review rule")
	}
	p.ownershipMu.Lock()
	owned, known := p.owned[ownershipKey(item.ID, id)]
	p.ownershipMu.Unlock()
	if known && !owned {
		p.forgetOwnership(item.ID, id)
		return nil
	}
	lock := p.siteLock()
	if err := lock.LockContext(ctx); err != nil {
		return err
	}
	defer lock.Unlock()

	if err := p.removeRule(ctx, item, id); err != nil {
		return err
	}
	_, err := p.reload(ctx)
	if err == nil {
		p.forgetOwnership(item.ID, id)
	}
	return err
}

// Finalize forgets process-local rollback bookkeeping without mutating rules.
func (p *PayloadRules) Finalize(item *storage.ReviewItem, id string) {
	if p == nil || item == nil || id == "" {
		return
	}
	p.forgetOwnership(item.ID, id)
}

func (p *PayloadRules) forgetOwnership(itemID, ruleID string) {
	p.ownershipMu.Lock()
	defer p.ownershipMu.Unlock()
	delete(p.owned, ownershipKey(itemID, ruleID))
}

// Other processes need not share this lock. Rebase on the newest site
// after a version conflict; never re-submit a stale rules slice.
func (p *PayloadRules) removeRule(ctx context.Context, item *storage.ReviewItem, id string) error {
	const maxAttempts = 3
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		site, err := p.Store.GetSite(ctx, item.SiteID)
		if err != nil {
			return err
		}
		if site == nil {
			break
		}
		rules := site.Advanced.CustomRules
		i := slices.IndexFunc(rules, func(r storage.SiteCustomRule) bool { return r.ID == id })
		if i < 0 {
			break
		}
		// An administrator may have edited the rule between the original
		// publication and recovery. A deterministic ID alone is not proof
		// that the current contents are still ours to undo.
		if id == "review-auto-"+item.ID && rules[i] != payloadRule(item, id) {
			break
		}
		site.Advanced.CustomRules = slices.Delete(slices.Clone(rules), i, i+1)
		err = p.Store.UpdateSite(ctx, site)
		if err == nil {
			break
		}
		if attempt >= maxAttempts || !errors.Is(err, storage.ErrSiteConflict) {
			return err
		}
	}
	return nil
}

func (p *PayloadRules) reload(ctx context.Context) (bool, error) {
	sites, err := p.Store.ListSites(ctx)
	if err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return p.Publish(storage.SitesToConfig(sites))
}

func AddPayloadRule(ctx context.Context, store storage.Store, item *storage.ReviewItem) (string, error) {
	return addPayloadRule(ctx, store, item, false)
}

func addPayloadRule(ctx context.Context, store storage.Store, item *storage.ReviewItem, requireAutoAgree bool) (string, error) {
	id, _, err := addPayloadRuleResult(ctx, store, item, requireAutoAgree)
	return id, err
}

func addPayloadRuleResult(ctx context.Context, store storage.Store, item *storage.ReviewItem, requireAutoAgree bool) (string, bool, error) {
	if store == nil || item == nil {
		return "", false, fmt.Errorf("review apply requires store and item")
	}
	payload := strings.TrimSpace(item.Payload)
	if payload == "" {
		return "", false, fmt.Errorf("payload is empty")
	}
	if strings.TrimSpace(item.SiteID) == "" {
		return "", false, fmt.Errorf("site_id is required")
	}
	site, err := store.GetSite(ctx, item.SiteID)
	if err != nil {
		return "", false, err
	}
	if site == nil {
		return "", false, fmt.Errorf("site not found")
	}
	// The setting may have changed while the worker waited for the lock.
	if requireAutoAgree && !site.Advanced.SemanticPolicy.AutoAgree {
		return "", false, fmt.Errorf("site auto-agree disabled")
	}
	rule := payloadRule(item, "review-"+uuid.NewString())
	if strings.HasPrefix(item.AppliedRuleID, "review-auto-") {
		rule.ID = item.AppliedRuleID
		for _, existing := range site.Advanced.CustomRules {
			if existing.ID == rule.ID {
				if existing != rule {
					return "", false, fmt.Errorf("auto-review rule id already belongs to different content")
				}
				return rule.ID, false, nil
			}
		}
	}
	site.Advanced.CustomRules = append(append([]storage.SiteCustomRule(nil), site.Advanced.CustomRules...), rule)
	if err := store.UpdateSite(ctx, site); err != nil {
		// A version conflict means no write occurred. A speculative
		// rollback could reload a different writer's changes and strand
		// the claim if that unrelated reload fails. Other errors may
		// still represent an ambiguous commit: preserve the ID for undo.
		if errors.Is(err, storage.ErrSiteConflict) {
			return "", false, err
		}
		return rule.ID, true, err
	}
	return rule.ID, true, nil
}

func payloadRule(item *storage.ReviewItem, id string) storage.SiteCustomRule {
	rule := storage.SiteCustomRule{
		ID:       id,
		Name:     "待确认转拦截（payload）",
		Pattern:  regexp.QuoteMeta(strings.TrimSpace(item.Payload)),
		Location: ruleLocation(item.Source),
		Action:   "block",
		Severity: "high",
		Enabled:  true,
		Priority: 20,
	}
	if strings.TrimSpace(item.Severity) != "" {
		rule.Severity = item.Severity
	}
	return rule
}

func ownershipKey(itemID, ruleID string) string { return itemID + "\x00" + ruleID }

func (p *PayloadRules) setOwnership(itemID, ruleID string, owned bool) {
	p.ownershipMu.Lock()
	defer p.ownershipMu.Unlock()
	if p.owned == nil {
		p.owned = make(map[string]bool)
	}
	p.owned[ownershipKey(itemID, ruleID)] = owned
}

func HighConfidence(risk string, aiUsed bool) bool {
	if !aiUsed {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(risk)) {
	case "high", "critical":
		return true
	default:
		return false
	}
}

func ruleLocation(source string) string {
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "cookie":
		return "cookie"
	case "header":
		return "header"
	case "uri", "query":
		return "uri"
	default:
		return "body"
	}
}
