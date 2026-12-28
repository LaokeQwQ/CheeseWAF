package bot

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/captcha"
	"github.com/LaokeQwQ/CheeseWAF/internal/config"
)

func TestFailureTrackerFixedCooldownAndBoundedWindow(t *testing.T) {
	now := time.Unix(100, 0)
	f, err := NewFailureTracker(FailureTrackerConfig{
		Window: time.Minute, BlockAt: 2, BlockDuration: 5 * time.Second,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	key := FailureKey{"client", "site", "policy"}
	if _, err := f.RecordFailure(key); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		blocked, err := f.RecordFailure(key)
		if err != nil || !blocked.Blocked || blocked.Failures != 2 {
			t.Fatalf("unexpected threshold: %+v err=%v", blocked, err)
		}
		now = now.Add(time.Second)
		if got, err := f.RecordFailure(key); err != nil || got != blocked {
			t.Fatalf("cooldown changed: %+v err=%v", got, err)
		}
		now = blocked.BlockedUntil
		if f.Check(key).Blocked {
			t.Fatal("cooldown did not expire on time")
		}
	}
}

func TestChallengeCooldownBeforeVerificationAndIdleCleanup(t *testing.T) {
	p := newBehaviorPolicy(t, nil)
	const ip, site = "203.0.113.24", "site-a"
	now := time.Unix(100, 0)
	p.now = func() time.Time { return now }
	f, err := NewFailureTracker(FailureTrackerConfig{
		Window: time.Second, IdleTTL: time.Second, BlockAt: 1, BlockDuration: 5 * time.Second, Now: p.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	p.failureTracker = f
	key := p.failureKey(ip, site)
	d, err := f.RecordFailure(key)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2500 * time.Millisecond)
	if f.Len() != 1 || !f.Check(key).Blocked {
		t.Fatal("idle cleanup removed an active cooldown")
	}
	for _, other := range []FailureKey{p.failureKey(ip, "site-b"), p.failureKey("203.0.113.25", site), {ip, site, "other-policy"}} {
		if f.Check(other).Blocked {
			t.Fatal("cooldown crossed client, site, or policy")
		}
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, "/login", nil)
		if method == http.MethodPost {
			p.VerifyBehaviorChallenge(rec, req, ip, site)
		} else {
			p.ServeChallengeForSite(rec, req, ip, site)
		}
		if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "3" || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s cooldown status=%d retry=%q", method, rec.Code, rec.Header().Get("Retry-After"))
		}
		if got := f.Check(key); got.Failures != 0 || got.BlockedUntil != d.BlockedUntil {
			t.Fatalf("%s charged or prolonged cooldown: %+v", method, got)
		}
	}
	now = d.BlockedUntil
	if f.Len() != 0 || f.Check(key).Blocked {
		t.Fatal("expired cooldown did not clear")
	}
}

type interruptedChallengeWriter struct {
	http.ResponseWriter
	cancel context.CancelFunc
}

func (w interruptedChallengeWriter) Write(b []byte) (int, error) {
	if w.cancel == nil {
		return 0, io.ErrClosedPipe
	}
	w.cancel()
	return w.ResponseWriter.Write(b)
}

func TestClassicChallengeDeliveryAccounting(t *testing.T) {
	for _, kind := range []string{"image", "slider", "pow", "cap"} {
		t.Run(kind, func(t *testing.T) {
			p := NewPolicy(config.BotProtectionConfig{Enabled: true, CAPTCHA: true, CAPTCHAType: kind, PoWAcceptLegacy: true})
			if kind == "cap" {
				// Render only: no provider client, credentials, or network access.
				p.captchaProvider = "cap"
				p.captchaType = "pow"
				p.capVerifier = &captcha.CapVerifier{}
				p.capAPIEndpoint = "https://cap.example/api/"
				p.capWidgetURL = "https://cap.example/widget.js"
				p.capWASMURL = "https://cap.example/widget.wasm"
				p.capHashWXURL = "https://cap.example/hash.js"
			}
			now := p.now()
			p.metrics = NewChallengeMetrics(32, p.now)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			for i := range 3 {
				req := httptest.NewRequest(http.MethodGet, "/login", nil)
				rec := httptest.NewRecorder()
				var w http.ResponseWriter = rec
				switch i {
				case 0:
					w = interruptedChallengeWriter{ResponseWriter: rec}
				case 1:
					req = req.WithContext(ctx)
					w = interruptedChallengeWriter{ResponseWriter: rec, cancel: cancel}
				}
				p.ServeChallengeForSite(w, req, "203.0.113.24", "site-a")
				if rec.Code != http.StatusForbidden || rec.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("delivery %d: status=%d cache=%q", i, rec.Code, rec.Header().Get("Cache-Control"))
				}
				want := 0
				if i == 2 {
					want = 1
				}
				stores := []*ChallengeStore{p.challengeStore}
				if kind == "pow" {
					stores = append(stores, p.powManager.store)
				}
				for _, s := range stores {
					if s.Len() != want || len(s.rates.records) != i+1 {
						t.Fatalf("delivery %d: pending=%d rate=%d", i, s.Len(), len(s.rates.records))
					}
				}
				stats := p.metrics.Snapshot(ChallengeMetricQuery{Start: now.Add(-time.Minute), End: now.Add(time.Minute), Bucket: time.Minute})
				if stats.Totals.Challenges != int64(want) {
					t.Fatalf("delivery %d: issued=%d want=%d", i, stats.Totals.Challenges, want)
				}
			}
		})
	}
}

func TestImageChallengeLengthPolicyDefault(t *testing.T) {
	for _, configured := range []int{0, 4, 5, 6, 7, 8} {
		p := NewPolicy(config.BotProtectionConfig{Enabled: true, CAPTCHA: true, CAPTCHAType: "image", ImageCAPTCHALength: configured})
		req := httptest.NewRequest(http.MethodGet, "/login", nil)
		got := p.imageOptions(req, "203.0.113.24").Length
		if got != max(4, configured) {
			t.Errorf("image length with setting %d: %d", configured, got)
		}
	}
}

func TestClassicChallengeScopeAndAtomicConsumption(t *testing.T) {
	const ip, site = "203.0.113.24", "app.example"
	for _, kind := range []string{"image", "slider"} {
		t.Run(kind, func(t *testing.T) {
			p := NewPolicy(config.BotProtectionConfig{Enabled: true, CAPTCHA: true, CAPTCHAType: kind})
			req := httptest.NewRequest(http.MethodGet, "https://app.example/login?theme=dark", nil)
			req.Header.Set("User-Agent", "browser")
			var token string
			if kind == "image" {
				c, err := p.newImageChallenge(req, ip)
				if err != nil {
					t.Fatal(err)
				}
				token = c.Token
			} else {
				c, err := p.newSliderChallenge(req, ip)
				if err != nil {
					t.Fatal(err)
				}
				token = c.Token
			}
			if p.captchaLocked(req, ip, kind, token) {
				t.Fatal("issued question is not pending")
			}
			post := httptest.NewRequest(http.MethodPost, "https://app.example/login", nil)
			post.Header.Set("User-Agent", req.UserAgent())
			start := make(chan struct{})
			taken := make(chan bool, 8)
			for range cap(taken) {
				go func() {
					<-start
					taken <- p.consumeClassicChallenge(post, ip, site, kind, token)
				}()
			}
			close(start)
			count := 0
			for range cap(taken) {
				if <-taken {
					count++
				}
			}
			if count != 1 || !p.captchaLocked(req, ip, kind, token) {
				t.Fatalf("got %d consumers, want exactly one and no pending entry", count)
			}
		})
	}
}

func TestClassicChallengeIdentityAndSharedQuota(t *testing.T) {
	const ip, site = "203.0.113.24", "site-a"
	p := NewPolicy(config.BotProtectionConfig{CAPTCHAPolicyVersion: "v1"})
	base := httptest.NewRequest(http.MethodGet, "/login", nil)
	base.Header.Set("User-Agent", "browser")
	other := httptest.NewRequest(http.MethodGet, "/checkout", nil)
	other.Header.Set("User-Agent", base.UserAgent())
	owner, peer := classicChallengeScope(base, ip, site)
	if o, k := classicChallengeScope(other, ip, site); o != owner || k != peer {
		t.Fatal("a new path must share the original owner and peer quotas")
	}
	id := p.classicChallengeID(base, ip, site, "image", "fixture")
	if err := p.challengeStore.AddScopedWithPeer(id, owner, peer, p.now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if p.consumeClassicChallenge(other, ip, site, "image", "fixture") ||
		p.consumeClassicChallenge(base, ip, "site-b", "image", "fixture") ||
		p.consumeClassicChallenge(base, "203.0.113.25", site, "image", "fixture") {
		t.Fatal("a different context consumed the pending question")
	}
	p.policyVersion = "v2"
	if p.consumeClassicChallenge(base, ip, site, "image", "fixture") {
		t.Fatal("old question accepted after policy change")
	}
	p.policyVersion = "v1"
	if !p.consumeClassicChallenge(base, ip, site, "image", "fixture") {
		t.Fatal("original pending question was lost")
	}
}

func TestCAPTCHAFormUsesOnlyPostBody(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/login?locale=zh", strings.NewReader("theme=dark"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if captchaFormValue(req, "locale") != "" || captchaFormValue(req, "theme") != "dark" {
		t.Fatal("challenge fields must be read from the POST body only")
	}
}

func TestBehaviorResponseSingleDocumentLimit(t *testing.T) {
	decode := func(body string) error {
		var response captcha.BehaviorResponse
		return decodeBehaviorResponse(httptest.NewRecorder(), io.NopCloser(strings.NewReader(body)), &response)
	}
	doc := `{"token":"fixture"}`
	if err := decode(doc + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := decode(doc + "\n" + doc); err == nil {
		t.Fatal("unexpected second document accepted")
	}
	whitespace := strings.Repeat(" ", maxBehaviorResponseBytes-len(doc))
	if err := decode(doc + whitespace); err != nil {
		t.Fatalf("exact size limit: %v", err)
	}
	var tooLarge *http.MaxBytesError
	if err := decode(doc + whitespace + " "); !errors.As(err, &tooLarge) {
		t.Fatalf("trailing bytes were not size limited: %v", err)
	}
}
