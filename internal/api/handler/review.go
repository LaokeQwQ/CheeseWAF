package handler

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/api/middleware"
	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/review"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

type reviewDecideRequest struct {
	Decision string `json:"decision"`
}

type reviewDecisionApplication struct {
	appliedRuleID string
	rollback      func(*http.Request) error
}

func (h *Handler) ListReviewItems(w http.ResponseWriter, r *http.Request) {
	if h.Store == nil {
		writeData(w, map[string]any{"items": []storage.ReviewItem{}, "total": 0})
		return
	}
	query := r.URL.Query()
	limit, _ := strconv.Atoi(query.Get("limit"))
	offset, _ := strconv.Atoi(query.Get("offset"))
	startTime, ok := parseLogTimeQuery(w, query, "start")
	if !ok {
		return
	}
	endTime, ok := parseLogTimeQuery(w, query, "end")
	if !ok {
		return
	}
	afterTime, ok := parseLogTimeQuery(w, query, "after")
	if !ok {
		return
	}
	beforeTime, ok := parseLogTimeQuery(w, query, "before")
	if !ok {
		return
	}
	watermarkTime, ok := parseLogTimeQuery(w, query, "watermark")
	if !ok {
		return
	}
	items, total, err := h.Store.ListReviewItems(r.Context(), storage.ReviewFilter{
		SiteID:        query.Get("site_id"),
		Category:      query.Get("category"),
		Status:        query.Get("status"),
		Search:        query.Get("search"),
		Start:         startTime,
		End:           endTime,
		AfterTime:     afterTime,
		AfterID:       query.Get("after_id"),
		BeforeTime:    beforeTime,
		BeforeID:      query.Get("before_id"),
		WatermarkTime: watermarkTime,
		WatermarkID:   query.Get("watermark_id"),
		Limit:         limit,
		Offset:        offset,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "REVIEW_QUERY_ERROR", err.Error())
		return
	}
	writeData(w, map[string]any{"items": items, "total": total})
}

func (h *Handler) GetReviewItem(w http.ResponseWriter, r *http.Request) {
	if h.Store == nil {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "review item not found")
		return
	}
	item, err := h.Store.GetReviewItem(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "REVIEW_QUERY_ERROR", err.Error())
		return
	}
	if item == nil {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "review item not found")
		return
	}
	writeData(w, item)
}

func (h *Handler) DecideReviewItem(w http.ResponseWriter, r *http.Request) {
	if h.rejectClusterConfigWriteIfFrozen(w, r) {
		return
	}
	if h.Store == nil {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "review item not found")
		return
	}
	var req reviewDecideRequest
	if !decode(w, r, &req) {
		return
	}
	decision := strings.ToLower(strings.TrimSpace(req.Decision))
	if !validReviewDecision(decision) {
		writeError(w, http.StatusBadRequest, "REVIEW_DECISION_INVALID", "decision must be block_payload, block_uri, block_ip, block_fingerprint, allow, or allow_whitelist")
		return
	}
	item, err := h.Store.GetReviewItem(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "REVIEW_QUERY_ERROR", err.Error())
		return
	}
	if item == nil {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "review item not found")
		return
	}
	if !reviewAllowsDecision(item.Status, decision) {
		if item.Status == "blocked" {
			writeError(w, http.StatusConflict, "REVIEW_ALREADY_DECIDED", "blocked items only accept a lasting intercept")
			return
		}
		writeError(w, http.StatusConflict, "REVIEW_ALREADY_DECIDED", "review item is already decided")
		return
	}
	claims, _ := r.Context().Value(middleware.UserContextKey).(*middleware.Claims)
	decided, failure := h.completeReviewDecision(r, item.ID, decision, claims)
	if failure != nil {
		writeError(w, failure.status, failure.code, failure.message)
		return
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	h.writeReviewAudit(r.WithContext(auditCtx), claims, decided)
	writeData(w, decided)
}

type reviewFailure struct {
	status        int
	code, message string
}

func (h *Handler) completeReviewDecision(r *http.Request, id, decision string, claims *middleware.Claims) (*storage.ReviewItem, *reviewFailure) {
	// Keep the lock through confirmation or undo. In particular another
	// review must not reuse a provisional list entry we may still remove.
	// Release before audit and response I/O.
	if decision != "allow" && decision != "block_ip" {
		if err := h.siteMutationMu.LockContext(r.Context()); err != nil {
			return nil, &reviewFailure{http.StatusInternalServerError, "REVIEW_CLAIM_ERROR", err.Error()}
		}
		defer h.siteMutationMu.Unlock()
	}
	claim, err := h.Store.ClaimReviewItem(r.Context(), id, decision)
	if err != nil {
		return nil, &reviewFailure{http.StatusInternalServerError, "REVIEW_CLAIM_ERROR", err.Error()}
	}
	if claim == nil || claim.Item == nil {
		return nil, &reviewFailure{http.StatusConflict, "REVIEW_ALREADY_DECIDED", "review item is already being decided"}
	}
	stopRenew := review.StartReviewClaimRenewal(r.Context(), h.Store, id, claim.Token)
	defer stopRenew()
	item := claim.Item
	application, err := h.applyReviewDecision(r, item, decision)
	if err != nil {
		if needsConfigReconciliation(err) {
			// As for a failed undo after Complete, avoid admitting a
			// second decision while the first may still be visible.
			return nil, &reviewFailure{http.StatusInternalServerError, "REVIEW_CLEANUP_ERROR", err.Error()}
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer cancel()
		if releaseErr := h.Store.ReleaseReviewItem(cleanup, item.ID, claim.Token); releaseErr != nil {
			return nil, &reviewFailure{http.StatusInternalServerError, "REVIEW_CLEANUP_ERROR", fmt.Sprintf("%v; release decision claim: %v", err, releaseErr)}
		}
		return nil, &reviewFailure{http.StatusBadRequest, "REVIEW_APPLY_ERROR", err.Error()}
	}
	expected := storage.ReviewDecision{
		Decision:         decision,
		AppliedRuleID:    application.appliedRuleID,
		DecidedBySubject: reviewSubject(claims),
		DecidedByName:    reviewUser(claims),
		DecidedByRole:    reviewRole(claims),
	}
	decided, err := h.Store.CompleteReviewItem(r.Context(), item.ID, claim.Token, expected)
	if err != nil || decided == nil {
		// A lost commit acknowledgment is not a failed write. A canceled
		// request must not prevent either confirmation or compensation.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer cancel()
		r = r.WithContext(cleanup)
		current, readErr := h.Store.GetReviewItem(cleanup, item.ID)
		if readErr != nil || current == nil || current.ID != item.ID || current.SiteID != item.SiteID {
			return nil, &reviewFailure{http.StatusInternalServerError, "REVIEW_DECIDE_ERROR", "review completion could not be confirmed"}
		}
		switch {
		case matchesReviewDecision(current, expected):
			decided = current
		case current.Status == item.Status && current.Decision == item.Decision &&
			current.AppliedRuleID == item.AppliedRuleID && current.DecidedAt.Equal(item.DecidedAt):
			// Includes an unsuccessful manual follow-up on a blocked item.
			if undoErr := h.rollbackReviewDecision(r, item, application, claim.Token); undoErr != nil {
				return nil, &reviewFailure{http.StatusInternalServerError, "REVIEW_CLEANUP_ERROR", undoErr.Error()}
			}
			if err != nil {
				return nil, &reviewFailure{http.StatusInternalServerError, "REVIEW_DECIDE_ERROR", err.Error()}
			}
			return nil, &reviewFailure{http.StatusConflict, "REVIEW_ALREADY_DECIDED", "review decision claim is no longer available"}
		default:
			// The item has moved on. Never remove a rule belonging to a
			// confirmed or superseded decision.
			return nil, &reviewFailure{http.StatusConflict, "REVIEW_ALREADY_DECIDED", "review item is already decided"}
		}
	}
	return decided, nil
}

func matchesReviewDecision(item *storage.ReviewItem, d storage.ReviewDecision) bool {
	status := "blocked"
	if d.Decision == "allow" || d.Decision == "allow_whitelist" {
		status = "allowed"
	}
	return item.Status == status && item.Decision == d.Decision && item.AppliedRuleID == d.AppliedRuleID &&
		item.DecidedBySubject == d.DecidedBySubject && item.DecidedByName == d.DecidedByName && item.DecidedByRole == d.DecidedByRole
}

func (h *Handler) applyReviewDecision(r *http.Request, item *storage.ReviewItem, decision string) (reviewDecisionApplication, error) {
	switch decision {
	case "allow":
		return reviewDecisionApplication{}, nil
	case "block_payload":
		payload := strings.TrimSpace(item.Payload)
		if payload == "" {
			return reviewDecisionApplication{}, fmt.Errorf("payload is empty")
		}
		id, err := h.addSiteCustomRule(r, item, storage.SiteCustomRule{
			Name:     "待确认转拦截（payload）",
			Pattern:  regexp.QuoteMeta(payload),
			Location: reviewRuleLocation(item.Source),
			Action:   "block",
			Severity: reviewSeverity(item.Severity),
			Enabled:  true,
			Priority: 20,
		})
		return h.reviewCustomRuleApplication(item.SiteID, id, err)
	case "block_uri":
		path := reviewPath(item.URI)
		if path == "" {
			return reviewDecisionApplication{}, fmt.Errorf("uri is empty")
		}
		id, err := h.addSiteCustomRule(r, item, storage.SiteCustomRule{
			Name:     "待确认转拦截（URL）",
			Pattern:  "^" + regexp.QuoteMeta(path) + `(\?|$)`,
			Location: "uri",
			Action:   "block",
			Severity: reviewSeverity(item.Severity),
			Enabled:  true,
			Priority: 20,
		})
		return h.reviewCustomRuleApplication(item.SiteID, id, err)
	case "block_ip":
		id, err := h.addIPBlockRule(r, item)
		if err != nil {
			return reviewDecisionApplication{}, err
		}
		return reviewDecisionApplication{appliedRuleID: id, rollback: func(r *http.Request) error { return h.rollbackIPRule(r, id) }}, nil
	case "block_fingerprint":
		fp := strings.TrimSpace(item.Fingerprint)
		if fp == "" {
			return reviewDecisionApplication{}, fmt.Errorf("fingerprint is empty")
		}
		return h.addReviewListValue(r, item.SiteID, "fingerprint:"+fp, fp, func(s *storage.Site) *[]string { return &s.Advanced.SemanticPolicy.FingerprintDeny })
	case "allow_whitelist":
		if param := strings.TrimSpace(item.ParamName); param != "" {
			return h.addReviewListValue(r, item.SiteID, "param:"+param, param, func(s *storage.Site) *[]string { return &s.Advanced.SemanticPolicy.ParamAllowlist })
		}
		path := reviewPath(item.URI)
		if path == "" {
			return reviewDecisionApplication{}, fmt.Errorf("uri is empty")
		}
		return h.addReviewListValue(r, item.SiteID, "path:"+path, path, func(s *storage.Site) *[]string { return &s.Advanced.SemanticPolicy.PathAllowlist })
	default:
		return reviewDecisionApplication{}, fmt.Errorf("unsupported decision")
	}
}

func (h *Handler) reviewCustomRuleApplication(siteID, id string, err error) (reviewDecisionApplication, error) {
	if err != nil {
		return reviewDecisionApplication{}, err
	}
	return reviewDecisionApplication{appliedRuleID: id, rollback: func(r *http.Request) error {
		return h.rollbackSiteDecision(r, siteID, func(site *storage.Site) bool {
			rules := site.Advanced.CustomRules
			i := slices.IndexFunc(rules, func(rule storage.SiteCustomRule) bool { return rule.ID == id })
			if i < 0 {
				return false
			}
			site.Advanced.CustomRules = slices.Delete(slices.Clone(rules), i, i+1)
			return true
		})
	}}, nil
}

func (h *Handler) rollbackReviewDecision(r *http.Request, item *storage.ReviewItem, application reviewDecisionApplication, claimToken string) error {
	if application.rollback != nil {
		if err := application.rollback(r); err != nil {
			return err
		}
	}
	return h.Store.ReleaseReviewItem(r.Context(), item.ID, claimToken)
}

func (h *Handler) rollbackSiteDecision(r *http.Request, siteID string, mutate func(*storage.Site) bool) error {
	site, err := h.Store.GetSite(r.Context(), siteID)
	if err != nil {
		return err
	}
	if site != nil && mutate(site) {
		if err := h.Store.UpdateSite(r.Context(), site); err != nil {
			return err
		}
	}
	// A concurrent writer may already have removed the provisional change, or
	// deleted the site entirely. In either case the persisted state is not proof
	// that this process has published it; refresh the complete site snapshot
	// before releasing the review claim.
	return h.syncSites(r)
}

func (h *Handler) rollbackIPRule(r *http.Request, ruleID string) error {
	_, err := h.commitConfigMutation(func(candidate *config.Config) error {
		filtered := candidate.Protection.IP.AccessRules[:0]
		for _, rule := range candidate.Protection.IP.AccessRules {
			if rule.ID != ruleID {
				filtered = append(filtered, rule)
			}
		}
		candidate.Protection.IP.AccessRules = filtered
		return nil
	}, func(candidate *config.Config) error {
		return h.ApplyProtectionRuntime(candidate)
	})
	return err
}

func (h *Handler) addSiteCustomRule(r *http.Request, item *storage.ReviewItem, rule storage.SiteCustomRule) (string, error) {
	if strings.TrimSpace(item.SiteID) == "" {
		return "", fmt.Errorf("site_id is required")
	}
	if rule.ID == "" {
		rule.ID = "review-" + uuid.NewString()
	}
	site, err := h.Store.GetSite(r.Context(), item.SiteID)
	if err != nil {
		return "", err
	}
	if site == nil {
		return "", fmt.Errorf("site not found")
	}
	existingRules := slices.Clone(site.Advanced.CustomRules)
	existing := *site
	existing.Advanced.CustomRules = existingRules
	site.Advanced.CustomRules = append(append([]storage.SiteCustomRule(nil), existingRules...), rule)
	if err := h.saveReviewSite(r, site, existing); err != nil {
		return "", err
	}
	return rule.ID, nil
}

// Membership is shared. If the value is already present, this decision
// owns no change and must not remove it on failure.
func (h *Handler) addReviewListValue(r *http.Request, siteID, id, value string, list func(*storage.Site) *[]string) (reviewDecisionApplication, error) {
	if strings.TrimSpace(siteID) == "" {
		return reviewDecisionApplication{}, fmt.Errorf("site_id is required")
	}
	site, err := h.Store.GetSite(r.Context(), siteID)
	if err != nil {
		return reviewDecisionApplication{}, err
	}
	if site == nil {
		return reviewDecisionApplication{}, fmt.Errorf("site not found")
	}
	current := list(site)
	if slices.ContainsFunc(*current, func(s string) bool { return strings.EqualFold(s, value) }) {
		return reviewDecisionApplication{appliedRuleID: id}, nil
	}
	existing := *site
	*current = append(slices.Clone(*current), value)
	if err := h.saveReviewSite(r, site, existing); err != nil {
		return reviewDecisionApplication{}, err
	}
	return reviewDecisionApplication{appliedRuleID: id, rollback: func(r *http.Request) error {
		return h.rollbackSiteDecision(r, siteID, func(s *storage.Site) bool {
			entries := list(s)
			i := slices.Index(*entries, value)
			if i < 0 {
				return false
			}
			*entries = slices.Delete(slices.Clone(*entries), i, i+1)
			return true
		})
	}}, nil
}

// saveReviewSite runs under the decision's site lock. The old contents
// must be restored against the version returned by our own successful
// write, never against the stale version we initially read.
func (h *Handler) saveReviewSite(r *http.Request, site *storage.Site, existing storage.Site) error {
	if err := h.validateCandidateSites(r, func(sites []storage.Site) []storage.Site {
		for i := range sites {
			if sites[i].ID == site.ID {
				sites[i] = *site
				return sites
			}
		}
		return append(sites, *site)
	}); err != nil {
		return err
	}
	if err := h.Store.UpdateSite(r.Context(), site); err != nil {
		if errors.Is(err, storage.ErrSiteConflict) {
			return err
		}
		// A failed acknowledgment can still mean the store committed. Do
		// not publish an unconfirmed write or admit a duplicate decision.
		check, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer cancel()
		current, readErr := h.Store.GetSite(check, site.ID)
		if readErr != nil || current == nil || !current.UpdatedAt.Equal(existing.UpdatedAt) ||
			!reflect.DeepEqual(current.Advanced, existing.Advanced) {
			return &configReconciliationError{fmt.Errorf("review site update could not be confirmed: %w", err)}
		}
		return err
	}
	return h.syncSitesOrRollback(r, func() error {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer cancel()
		existing.UpdatedAt = site.UpdatedAt
		return h.Store.UpdateSite(cleanup, &existing)
	})
}

func (h *Handler) addIPBlockRule(r *http.Request, item *storage.ReviewItem) (string, error) {
	ip := strings.TrimSpace(item.ClientIP)
	if net.ParseIP(ip) == nil {
		return "", fmt.Errorf("client ip is invalid")
	}
	ruleID := "review-ip-" + uuid.NewString()
	rule := config.IPAccessRuleConfig{
		ID:      ruleID,
		Name:    "待确认转拦截（IP）",
		Action:  "block",
		Scope:   "global",
		Entries: []string{ip},
		Enabled: true,
	}
	if siteID := strings.TrimSpace(item.SiteID); siteID != "" {
		rule.Scope = "site"
		rule.SiteID = siteID
	}
	_, err := h.commitConfigMutation(func(candidate *config.Config) error {
		candidate.Protection.IP.AccessRules = append(append([]config.IPAccessRuleConfig(nil), candidate.Protection.IP.AccessRules...), rule)
		return nil
	}, func(candidate *config.Config) error {
		return h.ApplyProtectionRuntime(candidate)
	})
	if err != nil {
		return "", err
	}
	return rule.ID, nil
}

func (h *Handler) writeReviewAudit(r *http.Request, claims *middleware.Claims, item *storage.ReviewItem) {
	if h == nil || h.Auditor == nil || item == nil {
		return
	}
	entry := middleware.AuditEntry{
		User:     reviewUser(claims),
		Role:     reviewRole(claims),
		Method:   r.Method,
		Path:     r.URL.Path,
		Status:   http.StatusOK,
		RemoteIP: r.RemoteAddr,
		Target:   item.SiteID,
		Message: fmt.Sprintf(
			"review decide=%s site=%s level=%d shape=%s category=%s uri=%s payload=%s ai=%s",
			item.Decision, item.SiteID, item.ProtectionLevel, item.Shape, item.Category, item.URI, truncateReview(item.Payload, 200), truncateReview(item.AIVerdict, 200),
		),
	}
	if claims != nil {
		entry.Subject = claims.Subject
	}
	_ = h.Auditor.Write(r.Context(), entry)
}

func validReviewDecision(decision string) bool {
	switch decision {
	case "block_payload", "block_uri", "block_ip", "block_fingerprint", "allow", "allow_whitelist":
		return true
	default:
		return false
	}
}

func reviewAllowsDecision(status, decision string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "pending":
		return validReviewDecision(decision)
	case "blocked":
		switch decision {
		case "block_payload", "block_uri", "block_ip", "block_fingerprint":
			return true
		}
	}
	return false
}

func reviewRuleLocation(source string) string {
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

func reviewPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if parsed, err := url.Parse(raw); err == nil && parsed.Path != "" {
		return parsed.Path
	}
	if i := strings.Index(raw, "?"); i >= 0 {
		return raw[:i]
	}
	return raw
}

func reviewSeverity(value string) string {
	if strings.TrimSpace(value) != "" {
		return value
	}
	return "high"
}

func truncateReview(value string, limit int) string {
	if limit <= 0 || len(value) <= limit {
		return value
	}
	return value[:limit]
}

func reviewSubject(claims *middleware.Claims) string {
	if claims == nil {
		return ""
	}
	return claims.Subject
}

func reviewUser(claims *middleware.Claims) string {
	if claims == nil {
		return ""
	}
	return claims.Username
}

func reviewRole(claims *middleware.Claims) string {
	if claims == nil {
		return ""
	}
	return claims.Role
}
