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

// PayloadRules creates a fresh ID per application. Rollback never matches
// by payload. Standalone queues without a management API use a local lock.
type PayloadRules struct {
	Store storage.Store
	// Publish reports whether runtime application or persistence was
	// attempted. Only a known pre-publication failure can be undone by
	// removing the store entry alone.
	Publish          func([]config.SiteConfig) (attempted bool, err error)
	CheckWrite       func() error
	SiteLock         *SiteMutationLock
	RequireAutoAgree bool
	local            SiteMutationLock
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
	id, err := addPayloadRule(ctx, p.Store, item, p.RequireAutoAgree)
	if err != nil {
		return id, err
	}
	attempted, err := p.reload(ctx)
	if err != nil && !attempted {
		// No reader of the shared publication lock has seen this rule.
		// Undo it before unlocking: a rejected configuration (for example
		// an unreadable file) would reject a redundant second reload too.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if undoErr := p.removeRule(cleanup, item.SiteID, id); undoErr != nil {
			return id, errors.Join(err, undoErr)
		}
		return "", err
	}
	return id, err
}

func (p *PayloadRules) Rollback(ctx context.Context, item *storage.ReviewItem, id string) error {
	if p == nil || p.Store == nil || p.Publish == nil || item == nil || !strings.HasPrefix(id, "review-") || id == item.AppliedRuleID {
		return fmt.Errorf("expected a new review rule")
	}
	lock := p.siteLock()
	if err := lock.LockContext(ctx); err != nil {
		return err
	}
	defer lock.Unlock()

	if err := p.removeRule(ctx, item.SiteID, id); err != nil {
		return err
	}
	_, err := p.reload(ctx)
	return err
}

// Other processes need not share this lock. Rebase on the newest site
// after a version conflict; never re-submit a stale rules slice.
func (p *PayloadRules) removeRule(ctx context.Context, siteID, id string) error {
	const maxAttempts = 3
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		site, err := p.Store.GetSite(ctx, siteID)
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
	if store == nil || item == nil {
		return "", fmt.Errorf("review apply requires store and item")
	}
	payload := strings.TrimSpace(item.Payload)
	if payload == "" {
		return "", fmt.Errorf("payload is empty")
	}
	if strings.TrimSpace(item.SiteID) == "" {
		return "", fmt.Errorf("site_id is required")
	}
	site, err := store.GetSite(ctx, item.SiteID)
	if err != nil {
		return "", err
	}
	if site == nil {
		return "", fmt.Errorf("site not found")
	}
	// The setting may have changed while the worker waited for the lock.
	if requireAutoAgree && !site.Advanced.SemanticPolicy.AutoAgree {
		return "", fmt.Errorf("site auto-agree disabled")
	}
	rule := storage.SiteCustomRule{
		ID:       "review-" + uuid.NewString(),
		Name:     "待确认转拦截（payload）",
		Pattern:  regexp.QuoteMeta(payload),
		Location: ruleLocation(item.Source),
		Action:   "block",
		Severity: "high",
		Enabled:  true,
		Priority: 20,
	}
	if strings.TrimSpace(item.Severity) != "" {
		rule.Severity = item.Severity
	}
	site.Advanced.CustomRules = append(append([]storage.SiteCustomRule(nil), site.Advanced.CustomRules...), rule)
	if err := store.UpdateSite(ctx, site); err != nil {
		// A version conflict means no write occurred. A speculative
		// rollback could reload a different writer's changes and strand
		// the claim if that unrelated reload fails. Other errors may
		// still represent an ambiguous commit: preserve the ID for undo.
		if errors.Is(err, storage.ErrSiteConflict) {
			return "", err
		}
		return rule.ID, err
	}
	return rule.ID, nil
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
