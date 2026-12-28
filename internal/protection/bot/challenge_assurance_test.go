package bot

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/captcha"
	"github.com/LaokeQwQ/CheeseWAF/internal/config"
)

const (
	assuranceIP   = "192.0.2.11"
	assuranceSite = "stories.example"
)

func assurancePolicy(t *testing.T) *Policy {
	t.Helper()
	return newBehaviorPolicy(t, func(cfg *config.BotProtectionConfig) {
		cfg.CAPTCHAType = "pow"
		cfg.CAPTCHAEscalationTypes = []string{"shape_slider", "rotate", "text_click"}
		cfg.ClearanceMethodScope = true
	})
}

func TestConfiguredVerificationPlan(t *testing.T) {
	p := assurancePolicy(t)
	if first, next := p.verificationPlan("pow", 0, riskMedium); first != captcha.BehaviorPOW || next != "" {
		t.Fatal("routine visit received extra work")
	}
	first, next := p.verificationPlan("pow", 0, riskHigh)
	if first != captcha.BehaviorTextClick || (next != captcha.BehaviorRotate && next != captcha.BehaviorShapeSlider) ||
		!p.meetsStepUp(string(first)+"+"+string(next)) {
		t.Fatalf("unexpected plan: %s then %s", first, next)
	}
	for _, method := range []string{"pow", "text_click", "text_click+icon_click", "text_click+scratch", "rotate+shape_slider", "text_click+rotate+rotate"} {
		if p.meetsStepUp(method) {
			t.Fatalf("unexpected assurance from %q", method)
		}
	}
	p.escalationTypes = behaviorTypes([]string{"pow", "icon_click", "text_click"})
	if first, next = p.verificationPlan("pow", 0, riskHigh); first != captcha.BehaviorTextClick || next != "" || !p.meetsStepUp("text_click") {
		t.Fatal("same-family tasks should not be chained")
	}
	if first, next = p.verificationPlan("shape_slider", 1, riskMedium); first != captcha.BehaviorIconClick || next != "" {
		t.Fatal("visual failure downgraded to background work")
	}
	p.escalationTypes = nil
	if first, next = p.verificationPlan("rotate", 0, riskHigh); first != captcha.BehaviorRotate || next != "" {
		t.Fatal("empty pool added a new interaction")
	}
	p.ttl = 30 * time.Second
	for _, risk := range []riskBand{riskTrusted, riskLow, riskMedium, riskHigh} {
		if p.clearanceLifetime(risk) != p.ttl {
			t.Fatal("configured lifetime was extended")
		}
	}
}

func TestBehaviorStageServerTiming(t *testing.T) {
	now := time.Unix(1800000000, 0)
	pending := behaviorPending{kind: captcha.BehaviorTextClick, issued: now}
	for _, tc := range []struct {
		elapsed, claimed int
		ok               bool
	}{{119, 0, false}, {120, 0, true}, {300, -1, false}, {300, 550, true}, {300, 551, false}, {23000, 1000, true}} {
		if pending.validTiming(captcha.BehaviorResponse{DurationMS: tc.claimed}, now.Add(time.Duration(tc.elapsed)*time.Millisecond)) != tc.ok {
			t.Fatalf("timing %+v", tc)
		}
	}
	pending.level = int(riskHigh)
	if pending.validTiming(captcha.BehaviorResponse{}, now.Add(200*time.Millisecond)) || !pending.validTiming(captcha.BehaviorResponse{}, now.Add(time.Second)) {
		t.Fatal("ordered selections must have time to display")
	}
	pending.kind = captcha.BehaviorPOW
	if !pending.validTiming(captcha.BehaviorResponse{}, now) {
		t.Fatal("background work required a gesture")
	}
}

func TestHighRiskBehaviorHandoffKeepsScopeAndDeadline(t *testing.T) {
	p := assurancePolicy(t)
	key := p.failureKey(assuranceIP, assuranceSite)
	for range 2 {
		if _, err := p.failureTracker.RecordFailure(key); err != nil {
			t.Fatal(err)
		}
	}
	r := navigationTestRequest()
	r.Host = assuranceSite
	w := httptest.NewRecorder()
	p.ServeChallengeForSite(w, r, assuranceIP, assuranceSite)
	m := behaviorStatePattern.FindStringSubmatch(w.Body.String())
	if w.Code != 403 || len(m) != 2 {
		t.Fatalf("missing first stage (%d)", w.Code)
	}
	var page behaviorPageTestState
	if err := json.Unmarshal([]byte(m[1]), &page); err != nil {
		t.Fatal(err)
	}
	if page.Challenge.Type != captcha.BehaviorTextClick || page.Challenge.Presentation.ClickCount != 3 || page.Challenge.Presentation.Piece == "" {
		t.Fatalf("wrong first stage %s", page.Challenge.Type)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == p.cookieName {
			t.Fatal("challenge included a clearance")
		}
		r.AddCookie(c)
	}
	owner, _, err := p.behaviorOwner(r, assuranceSite, false)
	if err != nil {
		t.Fatal(err)
	}
	firstID := behaviorTokenJTI(page.Challenge.Token)
	first, ok := p.behaviorPending.Claim(firstID, owner)
	if !ok || first.level != int(riskHigh) || first.next == "" || first.prior != "" {
		t.Fatal("incorrect initial state")
	}

	// Test only the post-validation state transitions, not a simulated answer.
	nextW := httptest.NewRecorder()
	p.completeBehaviorStage(nextW, r, assuranceIP, assuranceSite, firstID, first)
	if nextW.Code != 202 || len(nextW.Result().Cookies()) != 0 || p.failureTracker.Check(key).Failures != 2 || p.behaviorPending.Len() != 1 {
		t.Fatalf("wrong intermediate grant, accounting or pending count: %d", nextW.Code)
	}
	if _, ok := p.behaviorPending.Claim(firstID, owner); ok {
		t.Fatal("first stage remained available")
	}
	var response struct {
		Data struct {
			Valid, Clearance bool
			Next             struct {
				Challenge      captcha.BehaviorChallenge
				ChallengeTitle string
			}
		}
	}
	if err := json.Unmarshal(nextW.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	data := response.Data
	if data.Valid || data.Clearance || data.Next.ChallengeTitle == "" || data.Next.Challenge.Type != first.next {
		t.Fatal("invalid handoff payload")
	}
	id := behaviorTokenJTI(data.Next.Challenge.Token)
	if _, ok := p.behaviorPending.Claim(id, "other"); ok {
		t.Fatal("owner scope lost")
	}
	next, ok := p.behaviorPending.Claim(id, owner)
	if !ok || next.prior != first.kind || next.kind != first.next || next.next != "" || next.path != first.path || next.method != first.method ||
		next.peer != first.peer || next.level != first.level || next.expires.After(first.expires) || next.issued.Before(first.issued) {
		t.Fatal("stage lost its original scope or deadline")
	}
	finalW := httptest.NewRecorder()
	p.completeBehaviorStage(finalW, r, assuranceIP, assuranceSite, id, next)
	cookies := finalW.Result().Cookies()
	if finalW.Code != 200 || len(cookies) != 1 || cookies[0].MaxAge > 120 || cookies[0].MaxAge <= 0 || p.behaviorPending.Len() != 0 || p.failureTracker.Check(key).Failures != 0 {
		t.Fatalf("final state, status=%d", finalW.Code)
	}
	r.AddCookie(cookies[0])
	if !p.hasClearanceForRisk(r, assuranceIP, assuranceSite, riskHigh) || p.hasClearanceForRisk(r, assuranceIP, assuranceSite, riskExtreme) {
		t.Fatal("grant not bound to risk")
	}
	r.Method = http.MethodPost
	if p.hasClearanceForRisk(r, assuranceIP, assuranceSite, riskHigh) {
		t.Fatal("grant not bound to original method")
	}
}

func TestBehaviorStageCanResumeAfterTemporaryFailure(t *testing.T) {
	for _, scenario := range []string{"worker", "rate", "generation", "invalid-expiry", "duplicate-id"} {
		t.Run(scenario, func(t *testing.T) {
			p := assurancePolicy(t)
			// A continuation must work even when the first stage fills the last slot.
			p.behaviorPending = newBehaviorPendingStore(1, 1, p.now)
			p.challengeWorkers = NewChallengeWorkerPool(1)
			r := navigationTestRequest()
			r.Method = http.MethodPost
			now := p.now()
			first := behaviorPending{path: r.URL.Path, method: r.Method, kind: captcha.BehaviorTextClick, next: captcha.BehaviorShapeSlider,
				issued: now.Add(-time.Second), expires: now.Add(time.Minute), owner: "one", peer: assuranceSite + "\x00" + assuranceIP, level: int(riskHigh)}
			const firstToken = "test-first"
			id := behaviorTokenJTI(firstToken)
			store := p.behaviorPending
			if err := store.Add(id, first); err != nil {
				t.Fatal(err)
			}
			issue := p.issueBehaviorChallenge
			var reset func()
			switch scenario {
			case "worker":
				release, ok := p.tryAcquireChallengeWorker()
				if !ok {
					t.Fatal("setup worker")
				}
				reset = release
			case "rate":
				limit := store.rates.ownerLimit
				store.rates.ownerLimit = 1
				reset = func() { store.rates.ownerLimit = limit }
			default:
				p.issueBehaviorChallenge = func(opts captcha.BehaviorOptions) (captcha.BehaviorChallenge, error) {
					if _, ok := store.Claim(id, first.owner); ok {
						t.Error("first stage available during generation")
					}
					if err := store.Add("another", first); !errors.Is(err, ErrChallengeCapacity) {
						t.Errorf("lost slot: %v", err)
					}
					switch scenario {
					case "invalid-expiry":
						return captcha.BehaviorChallenge{Type: first.next, Token: "test-second", ExpiresAt: "invalid"}, nil
					case "duplicate-id":
						return captcha.BehaviorChallenge{Type: first.next, Token: firstToken, ExpiresAt: first.expires.Format(time.RFC3339)}, nil
					}
					return captcha.BehaviorChallenge{}, errors.New("temporarily unavailable")
				}
				reset = func() { p.issueBehaviorChallenge = issue }
			}
			submit := func() *httptest.ResponseRecorder {
				claimed, ok := store.Claim(id, first.owner)
				if !ok || claimed != first {
					t.Fatal("original scope, ownership or deadline changed")
				}
				w := httptest.NewRecorder()
				p.completeBehaviorStage(w, r, assuranceIP, assuranceSite, id, claimed)
				return w
			}
			w := submit()
			reset()
			if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" || len(w.Result().Cookies()) != 0 ||
				!strings.Contains(w.Body.String(), `"retryable":true`) || store.Len() != 1 || len(store.reservations) != 0 || len(store.expirations) != 1 {
				t.Fatalf("no recoverable failure: status=%d pending=%d", w.Code, store.Len())
			}
			if _, ok := store.Claim(id, "other"); ok {
				t.Fatal("retry lost owner binding")
			}
			if got := p.failureTracker.Check(p.failureKey(assuranceIP, assuranceSite)).Failures; got != 0 {
				t.Fatalf("charged service failure: %d", got)
			}
			w = submit()
			if w.Code != http.StatusAccepted || len(w.Result().Cookies()) != 0 || store.Len() != 1 || len(store.reservations) != 0 || len(store.expirations) != 1 {
				t.Fatalf("retry failed: status=%d pending=%d", w.Code, store.Len())
			}
			if _, ok := store.Claim(id, first.owner); ok {
				t.Fatal("first stage remained after successful continuation")
			}
		})
	}
}

func TestHandoffFailureDoesNotOfferAnImpossibleRetry(t *testing.T) {
	for _, scenario := range []string{"near-deadline", "stale-lease"} {
		t.Run(scenario, func(t *testing.T) {
			p := assurancePolicy(t)
			now := time.Unix(1000, 0)
			p.now = func() time.Time { return now }
			s := newBehaviorPendingStore(1, 1, p.now)
			p.behaviorPending = s
			first := pendingFixture("one", now.Add(time.Minute))
			first.next = captcha.BehaviorRotate
			first.peer = assuranceSite + "\x00" + assuranceIP
			if err := s.Add("first", first); err != nil {
				t.Fatal(err)
			}
			if _, ok := s.Claim("first", first.owner); !ok {
				t.Fatal("fixture")
			}
			p.issueBehaviorChallenge = func(captcha.BehaviorOptions) (captcha.BehaviorChallenge, error) {
				if scenario == "near-deadline" {
					now = first.expires.Add(-2500 * time.Millisecond)
				} else {
					now = now.Add(generationReservationTTL)
					if s.Len() != 1 {
						t.Fatal("lease was not rolled back")
					}
					if _, ok := s.Claim("first", first.owner); !ok {
						t.Fatal("fixture retry")
					}
				}
				return captcha.BehaviorChallenge{}, errors.New("generation interrupted")
			}
			w := httptest.NewRecorder()
			p.completeBehaviorStage(w, navigationTestRequest(), assuranceIP, assuranceSite, "first", first)
			if w.Code != http.StatusConflict || w.Header().Get("Retry-After") != "" || strings.Contains(w.Body.String(), "retryable") {
				t.Fatalf("misleading retry: %d", w.Code)
			}
			if scenario == "stale-lease" && !s.Finalize("first") {
				t.Fatal("stale generation touched the newer claim")
			}
			if s.Len() != 0 {
				t.Fatal("unusable stage still occupies capacity")
			}
		})
	}
}

func TestUnfinishedStageNeverIssuesClearance(t *testing.T) {
	for _, tc := range []string{"delivery-error", "stale", "block", "deadline", "missing-followup"} {
		t.Run(tc, func(t *testing.T) {
			p := assurancePolicy(t)
			r := navigationTestRequest()
			w := httptest.NewRecorder()
			now := p.now()
			pending := behaviorPending{path: r.URL.Path, method: r.Method, kind: captcha.BehaviorTextClick, next: captcha.BehaviorShapeSlider,
				issued: now.Add(-time.Second), expires: now.Add(time.Minute), owner: "one", peer: assuranceSite + "\x00" + assuranceIP, level: int(riskHigh)}
			key := p.failureKey(assuranceIP, assuranceSite)
			want, failures := http.StatusConflict, 0
			var writer http.ResponseWriter = w
			switch tc {
			case "delivery-error":
				writer = interruptedChallengeWriter{ResponseWriter: w}
				want = http.StatusAccepted
			case "stale":
				pending.level = int(riskLow)
				pending.next = ""
				failures = 2
			case "block":
				failures = p.captchaMaxAttempts
				want = http.StatusTooManyRequests
			case "deadline":
				pending.expires = now.Add(500 * time.Millisecond)
			case "missing-followup":
				pending.next = ""
			}
			for range failures {
				if _, err := p.failureTracker.RecordFailure(key); err != nil {
					t.Fatal(err)
				}
			}
			if err := p.behaviorPending.Add("sample", pending); err != nil {
				t.Fatal(err)
			}
			claimed, ok := p.behaviorPending.Claim("sample", pending.owner)
			if !ok {
				t.Fatal("fixture claim")
			}
			p.completeBehaviorStage(writer, r, assuranceIP, assuranceSite, "sample", claimed)
			if w.Code != want || len(w.Result().Cookies()) != 0 || p.behaviorPending.Len() != 0 || p.failureTracker.Check(key).Failures != failures {
				t.Fatalf("wrong failure transition: status=%d pending=%d", w.Code, p.behaviorPending.Len())
			}
		})
	}
}

func TestSiteClearanceTracksDocumentPressure(t *testing.T) {
	p := assurancePolicy(t)
	r := navigationTestRequest()
	r.Host = assuranceSite
	token, _, err := p.issueClearanceForRiskAndSite(r, assuranceIP, assuranceSite, riskLow, "pow")
	if err != nil {
		t.Fatal(err)
	}
	r.AddCookie(&http.Cookie{Name: p.cookieName, Value: token})
	if !p.hasClearanceForRisk(r, assuranceIP, assuranceSite, riskLow) || p.hasClearanceForRisk(r, assuranceIP, assuranceSite, riskHigh) {
		t.Fatal("incorrect baseline assurance")
	}
	now := p.now()
	p.now = func() time.Time { return now }
	for range navigationElevatedViews * 2 {
		if got := p.SnapshotRisk(r, assuranceIP, assuranceSite); slices.Contains(got.Flags, "navigation_burst") {
			t.Fatal("snapshot counted as navigation")
		}
	}
	for range navigationElevatedViews - 1 {
		if p.EvaluateForSite(r, assuranceIP, assuranceSite) != nil {
			t.Fatal("unexpected escalation before threshold")
		}
	}
	if p.EvaluateForSite(r, assuranceIP, assuranceSite) == nil {
		t.Fatal("old clearance still accepted after risk increased")
	}
	if got := p.SnapshotRisk(r, assuranceIP, assuranceSite); got.Band != "medium" || !slices.Contains(got.Flags, "navigation_burst") {
		t.Fatalf("burst: %+v", got)
	}
	r.URL.Path = "/assets/main.js"
	if got := p.SnapshotRisk(r, assuranceIP, assuranceSite); slices.Contains(got.Flags, "navigation_burst") {
		t.Fatal("asset inherited document pressure")
	}
	r.URL.Path = "/stories"
	now = now.Add(navigationSeconds * time.Second)
	if p.EvaluateForSite(r, assuranceIP, assuranceSite) != nil {
		t.Fatal("pressure not released after quiet window")
	}

	r.Header.Set("User-Agent", "GPTBot")
	for range navigationElevatedViews {
		p.EvaluateForSite(r, assuranceIP, assuranceSite)
	}
	if got := p.SnapshotRisk(r, assuranceIP, assuranceSite); got.Band != "high" || !slices.Contains(got.Flags, "unverified_ai_crawler") {
		t.Fatalf("combined pressure: %+v", got)
	}
}

func TestSiteChallengeAdmission(t *testing.T) {
	p := assurancePolicy(t)
	for _, tc := range []struct {
		method, source string
		want           int
	}{{http.MethodGet, "", 405}, {http.MethodPost, "cross-site", 403}} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(tc.method, "/verify", nil)
		r.Header.Set("Sec-Fetch-Site", tc.source)
		p.VerifyBehaviorChallenge(w, r, assuranceIP, assuranceSite)
		if w.Code != tc.want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("request guard %d", w.Code)
		}
	}
	for _, size := range []int64{maxBehaviorResponseBytes + 1, -1} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/stories", strings.NewReader(strings.Repeat("a", maxBehaviorResponseBytes+1)))
		r.ContentLength = size
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		p.ServeChallengeForSite(w, r, assuranceIP, assuranceSite)
		if w.Code != 413 {
			t.Fatalf("form size limit: %d", w.Code)
		}
	}
	if p.failureTracker.Len() != 0 || p.behaviorPending.Len() != 0 {
		t.Fatal("malformed request consumed a challenge or failure quota")
	}
}
