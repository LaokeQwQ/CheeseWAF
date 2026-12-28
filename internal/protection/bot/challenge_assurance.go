package bot

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/captcha"
)

// Use the strongest configured interaction first. A second stage is only
// meaningful when the operator enabled a different family of interaction.
func interactionFamily(kind captcha.BehaviorType) string {
	switch kind {
	case captcha.BehaviorTextClick, captcha.BehaviorIconClick:
		return "select"
	case captcha.BehaviorAngle, captcha.BehaviorRotate:
		return "rotate"
	case captcha.BehaviorShapeSlider, captcha.BehaviorRestoreSlider, captcha.BehaviorCurveSlider:
		return "align"
	case captcha.BehaviorCurveDraw, captcha.BehaviorScratch:
		return "trace"
	}
	return ""
}

func (p *Policy) stepUpKind() captcha.BehaviorType {
	if p.captcha {
		for i := len(p.escalationTypes) - 1; i >= 0; i-- {
			if kind := p.escalationTypes[i]; interactionFamily(kind) != "" {
				return kind
			}
		}
	}
	return ""
}

func (p *Policy) complementaryKinds(first captcha.BehaviorType) []captcha.BehaviorType {
	var choices []captcha.BehaviorType
	for _, kind := range p.escalationTypes {
		if family := interactionFamily(kind); family != "" && family != interactionFamily(first) {
			choices = append(choices, kind)
		}
	}
	return choices
}

func (p *Policy) verificationPlan(selected string, level int, risk riskBand) (first, next captcha.BehaviorType) {
	first = p.behaviorTypeForSelection(selected, level)
	if risk < riskHigh {
		return first, ""
	}
	strongest := p.stepUpKind()
	if strongest == "" {
		return first, ""
	}
	choices := p.complementaryKinds(strongest)
	if len(choices) == 0 {
		return strongest, ""
	}
	index, err := randomNumber(len(choices) - 1)
	if err != nil {
		index = 0
	}
	return strongest, choices[index]
}

func (p *Policy) meetsStepUp(method string) bool {
	first := p.stepUpKind()
	if first == "" {
		return true
	}
	start, finish, paired := strings.Cut(method, "+")
	if start != string(first) {
		return false
	}
	choices := p.complementaryKinds(first)
	if len(choices) == 0 {
		return !paired
	}
	for _, kind := range choices {
		if finish == string(kind) {
			return true
		}
	}
	return false
}

// A claims check must never translate a rise in traffic pressure into a
// longer grant. The configured lifetime is always an upper bound.
func (p *Policy) clearanceLifetime(band riskBand) time.Duration {
	switch {
	case band >= riskHigh:
		return min(p.ttl, 2*time.Minute)
	case band >= riskLow:
		return min(p.ttl, lowRiskClearanceTTL)
	default:
		return p.ttl
	}
}

func (pending behaviorPending) verificationMethod() string {
	if pending.prior != "" {
		return string(pending.prior) + "+" + string(pending.kind)
	}
	return string(pending.kind)
}

func (pending behaviorPending) validTiming(response captcha.BehaviorResponse, now time.Time) bool {
	if pending.kind == captcha.BehaviorPOW {
		return true
	}
	elapsed := now.Sub(pending.issued)
	// Includes time in transit. No mouse-only dynamics, device fingerprint,
	// or upper limit on the user's thinking time beyond challenge expiry.
	minimum := 120 * time.Millisecond
	if pending.kind == captcha.BehaviorTextClick && pending.level >= int(riskHigh) {
		minimum *= 3
	}
	return elapsed >= minimum && response.DurationMS >= 0 &&
		int64(response.DurationMS) <= elapsed.Milliseconds()+250
}

const minBehaviorGenerationTTL = time.Second

// A successful handoff spends the first proof exactly once. Generation
// failures restore the original, owner-bound claim before advertising retry.
func (p *Policy) continueVerification(w http.ResponseWriter, r *http.Request, clientIP, site, jti string, pending behaviorPending) {
	if pending.prior != "" || pending.next == "" || pending.expires.Sub(p.now()) < minBehaviorGenerationTTL {
		p.behaviorPending.Finalize(jti)
		writeBehaviorVerifyError(w, http.StatusConflict)
		return
	}
	release, ok := p.tryAcquireChallengeWorker()
	if !ok {
		p.releaseForRetry(w, jti)
		return
	}
	defer release()
	reservation, err := p.behaviorPending.reserve(pending.owner, pending.peer, pending.expires, jti)
	if err != nil {
		p.releaseForRetry(w, jti)
		return
	}
	challenge, ok := p.generateNextStage(r, clientIP, site, pending, reservation)
	if !ok {
		p.behaviorPending.Rollback(reservation)
		if r.Context().Err() != nil {
			return
		}
		p.writeBehaviorRetry(w, jti)
		return
	}
	delivered := false
	defer func() {
		if !delivered {
			p.behaviorPending.Revoke(behaviorTokenJTI(challenge.Token))
		}
	}()
	challenge, title := localizeBehaviorChallenge(behaviorLocale("", r.Header.Get("Accept-Language")), challenge)
	data := map[string]any{"valid": false, "clearance": false, "next": map[string]any{
		"challenge": challenge, "challengeTitle": title,
	}}
	w.WriteHeader(http.StatusAccepted)
	if err = json.NewEncoder(w).Encode(map[string]any{"data": data}); err != nil || r.Context().Err() != nil {
		return
	}
	delivered = true
	p.recordChallengeMetric(ChallengeMetricIssued, site, string(challenge.Type), clientIP)
}

// Use the first stage's site, method, path, risk and absolute deadline. Once
// committed, even a failed response write cannot resurrect a spent proof.
func (p *Policy) generateNextStage(r *http.Request, clientIP, site string, pending behaviorPending, reservation *behaviorPendingReservation) (captcha.BehaviorChallenge, bool) {
	if r.Context().Err() != nil || p.behaviorPending.Start(reservation) != nil {
		return captcha.BehaviorChallenge{}, false
	}
	opts := p.behaviorOptions(r, clientIP, site, pending.next, pending.path)
	opts.TTL = pending.expires.Sub(p.now())
	if opts.TTL < minBehaviorGenerationTTL {
		return captcha.BehaviorChallenge{}, false
	}
	opts.OrderedText = pending.next == captcha.BehaviorTextClick
	challenge, err := p.issueBehaviorChallenge(opts)
	if err != nil || challenge.Type != pending.next || challenge.Token == "" || r.Context().Err() != nil {
		return captcha.BehaviorChallenge{}, false
	}
	expires, err := time.Parse(time.RFC3339, challenge.ExpiresAt)
	if err != nil {
		return captcha.BehaviorChallenge{}, false
	}
	if expires.Before(pending.expires) {
		pending.expires = expires
	}
	pending.prior, pending.kind, pending.next = pending.kind, challenge.Type, ""
	pending.issued = p.now()
	if err := p.behaviorPending.Commit(reservation, behaviorTokenJTI(challenge.Token), pending); err != nil {
		return captcha.BehaviorChallenge{}, false
	}
	return challenge, true
}
