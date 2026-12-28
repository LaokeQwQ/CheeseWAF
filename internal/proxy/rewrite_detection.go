package proxy

import (
	"context"
	"net/http"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
)

// Decide once per identity, before review evidence from another view is
// copied into the audit record. That evidence must not change an action or
// cause a route override to be evaluated against the wrong path/parameter.
type identityDecision struct {
	result   *engine.DetectionResult
	policy   webAttackPolicyDecision
	promoted *engine.DetectionResult
}

func (s *Server) decideIdentity(site *config.SiteConfig, level string, view *engine.RequestContext, result *engine.DetectionResult) identityDecision {
	d := identityDecision{result: result}
	if result != nil && result.Detected {
		d.policy = evaluateWebAttackPolicyForSite(level, result, view.Results, *site, view)
		// Preserve enforcement (including operational challenges) and explicit
		// custom passes. A log-only finding must not suppress a review candidate.
		if d.policy.Action != engine.ActionLog.String() {
			return d
		}
	}
	// The deadline can outlive a mode or sensitivity change on reload.
	waf := &site.WAF
	if (waf.Mode != "" && waf.Mode != "block") || waf.ParanoiaLevel != 4 || waf.SemanticPolicy.PromoteSeconds <= 0 {
		return d
	}
	candidate, _ := view.Metadata["review_candidate"].(map[string]any)
	if anyString(candidate["shape"]) != "embedded" || anyInt(candidate["protection_level"]) != 4 || !s.promotes.Active(site.ID, s.wallNow()) {
		return d
	}
	promoted := detectionFromReviewCandidate(view)
	if promoted == nil {
		return d
	}
	// Promotion bypasses ordinary confidence thresholds, not an operator's
	// explicit observe/challenge action on this particular request identity.
	if len(waf.SemanticPolicy.RouteOverrides) > 0 {
		pinned := evaluateWebAttackPolicyForSite(level, promoted, nil, *site, view)
		if pinned.ActionOverride != config.SemanticActionInherit {
			if pinned.Action == engine.ActionChallenge.String() {
				d.result, d.policy = promoted, pinned
			}
			return d
		}
	}
	d.promoted = promoted
	return d
}

const (
	rankPass = iota
	rankLog
	rankPromotion
	rankChallenge
	rankBlock
)

func (d *identityDecision) rank() int {
	if d.promoted != nil {
		return rankPromotion
	}
	switch d.policy.Action {
	case engine.ActionBlock.String():
		return rankBlock
	case engine.ActionChallenge.String():
		return rankChallenge
	case engine.ActionLog.String():
		return rankLog
	default:
		return rankPass
	}
}

func (s *Server) detectRequestIdentities(ctx context.Context, pipeline requestDetectionPipeline, owner *engine.RequestContext, public *http.Request, rewritten bool, policy config.ProtectionPolicyConfig, site config.SiteConfig) (identityDecision, error) {
	if !rewritten {
		result, err := pipeline.Detect(ctx, owner)
		if err != nil {
			return identityDecision{}, err
		}
		return s.decideIdentity(&site, policy.WebAttack, owner, result), nil
	}
	// Fork both identities before detection so one view's semantic skips,
	// evidence, and incomplete-analysis markers cannot contaminate the other.
	publicView, err := owner.DetectionView(public)
	if err != nil {
		return identityDecision{}, err
	}
	targetView, err := owner.DetectionView(owner.Request)
	if err != nil {
		return identityDecision{}, err
	}
	var defaultPipeline engine.Pipeline
	budget := defaultPipeline.DetectionBudget(owner)
	if resolver, ok := pipeline.(interface {
		DetectionBudget(*engine.RequestContext) time.Duration
	}); ok {
		budget = resolver.DetectionBudget(owner)
	}
	started := time.Now()
	var selected *engine.RequestContext
	var reviewView *engine.RequestContext
	var selectedDecision identityDecision
	selectedRank := -1
	incompleteAudit := map[string]any{}
	for _, view := range []*engine.RequestContext{publicView, targetView} {
		remaining := budget - time.Since(started)
		if remaining <= 0 {
			// Zero/negative would reset Pipeline to its default budget. A tiny
			// positive budget invokes its existing open/observe/closed finalizer.
			remaining = time.Nanosecond
		}
		view.Metadata["detection_budget"] = remaining
		result, err := pipeline.Detect(ctx, view)
		if err != nil {
			return identityDecision{}, err
		}
		decision := s.decideIdentity(&site, policy.WebAttack, view, result)
		rank := decision.rank()
		for _, key := range []string{"detection_budget_exhausted", "detection_input_incomplete", "detection_analysis_incomplete", "detection_analysis_incomplete_reason", "semantic_input_incomplete", "semantic_input_incomplete_reason", "semantic_analysis_incomplete", "semantic_analysis_incomplete_reason"} {
			switch value := view.Metadata[key].(type) {
			case bool:
				if value {
					incompleteAudit[key] = true
				}
			case string:
				if value != "" && incompleteAudit[key] == nil {
					incompleteAudit[key] = value
				}
			}
		}
		selectedResult := selectedDecision.result
		selectedOperational := selectedResult != nil && (selectedResult.Category == "detection_budget" || selectedResult.Category == "detection_incomplete")
		actualFinding := result != nil && result.Detected && result.Category != "detection_budget" && result.Category != "detection_incomplete"
		candidate := detectionFromReviewCandidate(view) != nil
		if candidate && reviewView == nil {
			reviewView = view
		}
		selectedCandidate := selected != nil && detectionFromReviewCandidate(selected) != nil
		if rank > selectedRank || (rank == selectedRank && ((selectedOperational && actualFinding) || (candidate && !selectedCandidate))) {
			selected, selectedDecision, selectedRank = view, decision, rank
		}
		if rank == rankBlock {
			break
		}
	}
	// Keep the original body owner and transport request alive. Enforcement
	// evidence comes from one view, without accumulating duplicate body results.
	owner.Metadata = selected.Metadata
	owner.Results = selected.Results
	owner.Metadata[selectedInspectionURIKey] = selected.Request.URL.RequestURI()
	if detectionFromReviewCandidate(selected) != nil {
		reviewView = selected
	}
	if reviewView != nil {
		// Review evidence follows its own identity even when another view's
		// log result wins enforcement selection.
		owner.Metadata["review_candidate"] = reviewView.Metadata["review_candidate"]
		owner.Metadata[reviewCandidateURIKey] = reviewView.Request.URL.RequestURI()
	}
	for key, value := range incompleteAudit {
		if flag, ok := value.(bool); ok && flag {
			owner.Metadata[key] = true
		} else if _, exists := owner.Metadata[key]; !exists {
			owner.Metadata[key] = value
		}
	}
	return selectedDecision, nil
}
