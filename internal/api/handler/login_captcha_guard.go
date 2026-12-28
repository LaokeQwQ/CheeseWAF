package handler

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
)

const (
	loginCAPTCHAVerifyWindow  = 10 * time.Second
	loginCAPTCHAVerifyPerPeer = 128
	loginCAPTCHAVerifyTotal   = 2048
	loginCAPTCHAFailureWindow = time.Minute
	loginCAPTCHAReceiptTTL    = time.Minute
)

// Keep the request budget independent of delivered-challenge quotas. Invalid
// bodies and aborted deliveries still cost work, but never consume a proof.
type loginCAPTCHARequestWindow struct {
	until  time.Time
	total  int
	byPeer map[string]int
}

func (s *loginCAPTCHAState) admitCAPTCHARequest(peer string, verify bool, now time.Time) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	window, interval := &s.issueRequests, loginCAPTCHAIssueRateWindow
	perPeer, total := 2*loginCAPTCHAIssueRatePerPeer, 2*loginCAPTCHAIssueRateCapacity
	if verify {
		window, interval = &s.verifyRequests, loginCAPTCHAVerifyWindow
		perPeer, total = loginCAPTCHAVerifyPerPeer, loginCAPTCHAVerifyTotal
	}
	if !window.until.After(now) {
		*window = loginCAPTCHARequestWindow{until: now.Add(interval), byPeer: make(map[string]int)}
	}
	if window.total >= total || window.byPeer[peer] >= perPeer {
		return window.until.Sub(now)
	}
	window.total++
	window.byPeer[peer]++
	return 0
}

func (h *Handler) allowLoginCAPTCHARequest(w http.ResponseWriter, r *http.Request, verify bool) bool {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.Context().Err() != nil || !h.loginOriginAllowed(w, r) {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
		writeError(w, http.StatusForbidden, "LOGIN_ORIGIN_INVALID", "login origin must match the management console")
		return false
	}
	if wait := h.loginCAPTCHATracker().admitCAPTCHARequest(socketPeerIP(r), verify, h.nowUTC()); wait > 0 {
		writeLoginCAPTCHARetry(w, http.StatusTooManyRequests, wait)
		return false
	}
	return true
}

func decodeLoginCAPTCHA(w http.ResponseWriter, r *http.Request, dest any, message string) bool {
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer controller.SetReadDeadline(time.Time{})
	return decodeOptional(w, r, dest, loginCAPTCHAJSONBodyLimit, message) && r.Context().Err() == nil
}

// Include the effective policy in both the server-side proof key and the
// receipt. A hot reload may preserve AuthState but change the required work.
func loginCAPTCHAScope(r *http.Request, clientKey string, cfg config.LoginCAPTCHAConfig, mode string) string {
	return loginCAPTCHAFingerprint("login-context-v1", clientKey, strings.ToLower(r.Host),
		loginCaptchaProvider(cfg), loginCaptchaMode(cfg), mode, strconv.Itoa(cfg.MaxNumber), cfg.TTL.String(), fmt.Sprint(cfg.Slider))
}

// A mobile preference is not evidence of device identity. Only allow the
// background fallback on a private, low-pressure console that hasn't required
// a combined slider + PoW. Re-evaluate on submission as well as issuance.
func (h *Handler) loginCAPTCHARequestMode(r *http.Request, cfg config.LoginCAPTCHAConfig, requested, owner string, issuing bool, now time.Time) string {
	mode := loginCaptchaEffectiveMode(cfg, requested)
	if mode != "pow" || loginCaptchaMode(cfg) != "slider" {
		return mode
	}
	if h.adminPublic() || cfg.Slider.PowEnabled {
		return "slider"
	}

	const fallbackLimit = 5
	source := "client:" + h.loginAuditIP(r)
	s := h.loginCAPTCHATracker()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.issuance.ownerRate[owner] >= fallbackLimit {
		s.pruneExpiredIssuanceRatesLocked(now)
	}
	issued := s.issuance.ownerRate[owner]
	// The current challenge is already counted when it's submitted.
	if issuing {
		issued++
	}
	entry := s.cooldowns[owner]
	failed := s.loginFailures[source]
	if issued > fallbackLimit || (entry.failures >= 2 && entry.expires.After(now)) ||
		(failed.Failures >= 2 && failed.WindowEnd.After(now)) {
		return "slider"
	}
	return mode
}

type loginCAPTCHACooldown struct {
	failures int
	until    time.Time
	expires  time.Time
}

// Only a claimed, completed challenge contributes. One slider + PoW pair
// counts once, irrespective of the username entered. Retries during a pause
// cannot push its deadline forward.
func (s *loginCAPTCHAState) recordCAPTCHAResultLocked(owner string, success bool, now time.Time) {
	if success {
		delete(s.cooldowns, owner)
		return
	}
	entry, exists := s.cooldowns[owner]
	if !exists && len(s.cooldowns) >= loginCAPTCHAProofCapacity {
		return
	}
	if !entry.expires.After(now) {
		entry = loginCAPTCHACooldown{}
	}
	if entry.until.After(now) {
		return
	}
	entry.failures = min(entry.failures+1, 7)
	entry.expires = now.Add(loginCAPTCHAFailureWindow)
	if entry.failures >= 3 {
		delay := min(2*time.Second<<(entry.failures-3), 30*time.Second)
		entry.until = now.Add(delay)
	}
	s.cooldowns[owner] = entry
}

func (s *loginCAPTCHAState) cooldown(owner string, now time.Time) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return max(0, s.cooldowns[owner].until.Sub(now))
}

// Transient capacity pressure and a full rolling issuance quota both use the
// existing 503 contract. For the latter, wait until every full tier has space.
func (s *loginCAPTCHAState) issueRetry(owner, peer string, now time.Time) (int, time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if wait := s.cooldowns[owner].until.Sub(now); wait > 0 {
		return http.StatusTooManyRequests, wait
	}
	state := &s.issuance
	ownerFull := state.ownerRate[owner] >= state.limits.rateOwner
	peerFull := state.peerRate[peer] >= state.limits.ratePeer
	globalFull := len(state.rates) >= state.limits.rateGlobal
	wait := time.Second
	if ownerFull || peerFull || globalFull {
		ownerWait, peerWait, globalWait := state.limits.rateWindow, state.limits.rateWindow, state.limits.rateWindow
		for _, rate := range state.rates {
			remaining := rate.expires.Sub(now)
			if !rate.committed {
				remaining = time.Second
			}
			if rate.owner == owner {
				ownerWait = min(ownerWait, remaining)
			}
			if rate.peer == peer {
				peerWait = min(peerWait, remaining)
			}
			globalWait = min(globalWait, remaining)
		}
		if ownerFull {
			wait = max(wait, ownerWait)
		}
		if peerFull {
			wait = max(wait, peerWait)
		}
		if globalFull {
			wait = max(wait, globalWait)
		}
	}
	return http.StatusServiceUnavailable, wait
}

func (s *loginCAPTCHAState) writeIssueLimit(w http.ResponseWriter, owner, peer string, now time.Time) {
	status, delay := s.issueRetry(owner, peer, now)
	writeLoginCAPTCHARetry(w, status, delay)
}

func writeLoginCAPTCHARetry(w http.ResponseWriter, status int, delay time.Duration) {
	seconds := max(1, min(60, int((delay+time.Second-1)/time.Second)))
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	code, message := "CAPTCHA_CAPACITY_REACHED", "captcha service is temporarily busy"
	if status == http.StatusTooManyRequests {
		code, message = "CAPTCHA_RATE_LIMITED", "too many captcha attempts"
	}
	writeErrorWithData(w, status, code, message, map[string]int{"retry_after_seconds": seconds})
}
