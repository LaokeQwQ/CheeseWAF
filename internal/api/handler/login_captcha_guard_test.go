package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
)

func stageGuardTestProofs(t *testing.T, s *loginCAPTCHAState, owner string, keys []string, now time.Time) uint64 {
	t.Helper()
	id, ok := s.reserveIssuance(owner, "proxy", len(keys), now)
	if !ok || !s.stageIssuance(id, keys, now.Add(time.Minute), now) {
		t.Fatal("could not stage test group")
	}
	return id
}

func TestLoginCAPTCHAAtomicProofGroup(t *testing.T) {
	now := time.Unix(1800000000, 0)
	s := newLoginCAPTCHAState()
	keys := []string{"piece", "work"}
	id := stageGuardTestProofs(t, s, "a", keys, now)
	if _, ok := s.claimProofs(keys, now); ok || !s.finalizeIssuance(id) {
		t.Fatal("staged proof became available before delivery")
	}
	other := []string{"other-piece", "other-work"}
	if !s.finalizeIssuance(stageGuardTestProofs(t, s, "b", other, now)) {
		t.Fatal("delivery failed")
	}
	for _, bad := range [][]string{{"piece"}, {"work", "work"}, {"piece", "other-work"}, {"work", "missing"}} {
		if _, ok := s.claimProofs(bad, now); ok {
			t.Fatalf("accepted incomplete group %v", bad)
		}
	}
	issued, ok := s.claimProofs([]string{"work", "piece"}, now.Add(time.Second))
	if !ok || issued != now || s.finishProofs(keys[:1], true, now.Add(time.Second)) {
		t.Fatal("claim must be order-independent; completion must be atomic")
	}
	if s.finishProofs(keys, false, now.Add(time.Second)) || s.finishProofs(keys, true, now.Add(time.Second)) || s.cooldowns["a"].failures != 1 {
		t.Fatal("incorrect result or accounting for a combined group")
	}
	if _, ok := s.claimProofs(other, now); !ok {
		t.Fatal("other owner sharing the proxy was affected")
	}
	if s.completeProofs(other, false, errors.New("unavailable"), now) || s.cooldowns["b"].failures != 0 {
		t.Fatal("service failure was counted as a user failure")
	}
	if _, ok := s.claimProofs(other, now); ok {
		t.Fatal("interrupted proof still pending")
	}
	if !s.finalizeIssuance(stageGuardTestProofs(t, s, "a", keys, now)) {
		t.Fatal("delivery failed")
	}
	if _, ok := s.claimProofs(keys, now); !ok || s.finishProofs(keys, true, now.Add(time.Minute)) {
		t.Fatal("completion after expiry was not rejected")
	}
}

func TestLoginCAPTCHACooldownAndRecovery(t *testing.T) {
	now := time.Unix(1800000000, 0)
	s := newLoginCAPTCHAState()
	for i, sec := range []int{0, 0, 2, 4, 8, 16, 30, 30, 0} {
		keys := []string{fmt.Sprint(i)}
		if !s.finalizeIssuance(stageGuardTestProofs(t, s, "one", keys, now)) {
			t.Fatal("delivery failed")
		}
		success := i == 8
		if _, ok := s.claimProofs(keys, now); !ok || s.finishProofs(keys, success, now) != success {
			t.Fatalf("round %d", i)
		}
		wait := time.Duration(sec) * time.Second
		if got := s.cooldown("one", now); got != wait || s.cooldown("other", now) != 0 {
			t.Fatalf("attempt %d wait %s, want %s", i, got, wait)
		}
		if wait > 0 {
			during := now.Add(time.Second)
			if _, ok := s.reserveIssuance("one", "proxy", 1, during); ok {
				t.Fatal("issued during cooldown")
			}
			if status, retry := s.issueRetry("one", "proxy", during); status != 429 || retry != wait-time.Second {
				t.Fatal("pause changed on retry")
			}
		}
		now = now.Add(wait)
	}
	if len(s.cooldowns) != 0 {
		t.Fatal("success did not clear owner pressure")
	}
}

func TestLoginCAPTCHARequestModeRechecked(t *testing.T) {
	now := time.Unix(1800000000, 0)
	cfg := config.Default()
	h := &Handler{Config: &cfg}
	s := h.loginCAPTCHATracker()
	r := httptest.NewRequest(http.MethodPost, "https://console.example/api/auth/captcha", nil)
	login := cfg.Console.Login.CAPTCHA
	login.Mode = "slider"
	check := func(issuing bool, want string) {
		t.Helper()
		if got := h.loginCAPTCHARequestMode(r, login, "pow", "one", issuing, now); got != want {
			t.Fatalf("mode %q, want %q", got, want)
		}
	}
	check(true, "pow")
	cfg.Server.AdminPublic = true
	check(true, "slider")
	check(false, "slider")
	cfg.Server.AdminPublic = false
	login.Slider.PowEnabled = true
	check(true, "slider")
	login.Slider.PowEnabled = false
	for i := range 5 {
		check(true, "pow")
		keys := []string{fmt.Sprint(i)}
		if !s.finalizeIssuance(stageGuardTestProofs(t, s, "one", keys, now)) {
			t.Fatal("delivery failed")
		}
		check(false, "pow")
	}
	check(true, "slider")
	now = now.Add(loginCAPTCHAIssueRateWindow)
	check(true, "pow")
	for range 2 {
		s.recordCAPTCHAResultLocked("one", false, now)
	}
	check(true, "slider")
	check(false, "slider")
	now = now.Add(loginCAPTCHAFailureWindow)
	check(true, "pow")
	for range 2 {
		s.recordLoginFailure(loginRateLimitKeys(r, "", false), now)
	}
	check(true, "slider")
	check(false, "slider")
	login.Mode = "pow"
	check(true, "pow")
	login.Provider = "cap"
	check(true, "cap")
}

func TestLoginCAPTCHARequestWindows(t *testing.T) {
	now := time.Unix(1800000000, 0)
	s := newLoginCAPTCHAState()
	for i := range loginCAPTCHAVerifyTotal {
		if s.admitCAPTCHARequest(fmt.Sprint(i/loginCAPTCHAVerifyPerPeer), true, now) != 0 {
			t.Fatalf("premature limit at %d", i)
		}
		if i == loginCAPTCHAVerifyPerPeer-1 && s.admitCAPTCHARequest("0", true, now) != loginCAPTCHAVerifyWindow {
			t.Fatal("peer window")
		}
	}
	if s.admitCAPTCHARequest("new", true, now) != loginCAPTCHAVerifyWindow ||
		s.admitCAPTCHARequest("0", false, now) != 0 || s.admitCAPTCHARequest("0", true, now.Add(loginCAPTCHAVerifyWindow)) != 0 {
		t.Fatal("global bound, independence, or window reset failed")
	}
	s.issuance.limits.rateOwner = 1
	if !s.finalizeIssuance(stageGuardTestProofs(t, s, "one", []string{"pass"}, now)) {
		t.Fatal("delivery failed")
	}
	if code, delay := s.issueRetry("one", "proxy", now.Add(2*time.Second)); code != 503 || delay != loginCAPTCHAIssueRateWindow-2*time.Second {
		t.Fatal("unexpected rate retry")
	}
}

func TestLoginCAPTCHARetryContract(t *testing.T) {
	for _, tc := range []struct {
		status int
		delay  time.Duration
		want   int
		code   string
	}{
		{429, time.Millisecond, 1, "CAPTCHA_RATE_LIMITED"},
		{429, 1500 * time.Millisecond, 2, "CAPTCHA_RATE_LIMITED"},
		{503, 2 * time.Minute, 60, "CAPTCHA_CAPACITY_REACHED"},
	} {
		w := httptest.NewRecorder()
		writeLoginCAPTCHARetry(w, tc.status, tc.delay)
		var res struct {
			Data struct {
				Wait int `json:"retry_after_seconds"`
			}
			Error struct{ Code string }
		}
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || w.Code != tc.status || res.Data.Wait != tc.want || res.Error.Code != tc.code ||
			w.Header().Get("Retry-After") != strconv.Itoa(tc.want) || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("retry response %d %s", w.Code, w.Body)
		}
	}
}

func TestLoginCAPTCHAGuardPrecedesRequestBodyAndSharesPause(t *testing.T) {
	now := time.Unix(1800000000, 0)
	cfg := config.Default()
	cfg.Console.Login.CAPTCHA.Enabled = true
	h := &Handler{Config: &cfg, Secret: "test-only", now: func() time.Time { return now }}
	request := func(body string) *http.Request {
		return httptest.NewRequest(http.MethodPost, "https://console.example/api/auth/captcha", strings.NewReader(body))
	}
	for _, handle := range []http.HandlerFunc{h.LoginCAPTCHA, h.VerifyLoginCAPTCHA} {
		for _, header := range []string{"Origin", "Sec-Fetch-Site"} {
			r, w := request("{"), httptest.NewRecorder()
			r.Header.Set(header, map[string]string{"Origin": "https://elsewhere.example", "Sec-Fetch-Site": "cross-site"}[header])
			handle(w, r)
			if w.Code != 403 || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("origin guard %s: %d", header, w.Code)
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		w := httptest.NewRecorder()
		handle(w, request("{").WithContext(ctx))
		if w.Body.Len() != 0 || h.LoginCAPTCHAState != nil {
			t.Fatal("blocked request reached decoding or allocation")
		}
	}
	w := httptest.NewRecorder()
	owner, _, ok := h.loginCaptchaQuotaIdentity(w, request(""))
	if !ok {
		t.Fatal("client identity")
	}
	cookie := w.Result().Cookies()[0]
	s := h.loginCAPTCHATracker()
	for range 3 {
		s.recordCAPTCHAResultLocked(owner, false, now)
	}
	for _, tc := range []struct {
		handle http.HandlerFunc
		body   string
	}{
		{h.LoginCAPTCHA, "{}"}, {h.VerifyLoginCAPTCHA, `{"username":"SampleUser"}`},
	} {
		r, w := request(tc.body), httptest.NewRecorder()
		r.AddCookie(cookie)
		tc.handle(w, r)
		if w.Code != 429 || w.Header().Get("Retry-After") != "2" || len(s.proofs) > 0 || len(s.receipts) > 0 {
			t.Fatalf("issue/verify did not share pause: %d %s", w.Code, w.Body)
		}
	}
	cfg.Console.Login.CAPTCHA.Enabled = false
	w = httptest.NewRecorder()
	h.VerifyLoginCAPTCHA(w, request("{}"))
	if w.Code != 401 || len(s.receipts) != 0 {
		t.Fatal("disabled verification granted a receipt")
	}
}

func TestLoginCAPTCHAContextAndReceiptOwnership(t *testing.T) {
	now := time.Unix(1800000000, 0)
	cfg := config.Default().Console.Login.CAPTCHA
	req := httptest.NewRequest(http.MethodPost, "https://console.example/api/auth/captcha", nil)
	scope := func(mode string) string { return loginCAPTCHAScope(req, "test-client", cfg, mode) }
	base := scope("slider")
	req.Host = "CONSOLE.EXAMPLE"
	if base != scope("slider") || base == scope("pow") {
		t.Fatal("host canonicalization or mode binding")
	}
	req.Host = "other.example"
	if base == scope("slider") {
		t.Fatal("host binding")
	}
	req.Host = "console.example"
	cfg.Slider.MinDrag += time.Millisecond
	if base == scope("slider") {
		t.Fatal("effective policy binding")
	}
	h := &Handler{Secret: "test-only"}
	options := h.loginCAPTCHAReceiptOptions(base, 5*time.Minute, "SampleUser")
	if options.TTL != time.Minute || options.Subject == "" || strings.Contains(options.Subject, "SampleUser") ||
		h.loginCAPTCHAReceiptOptions(base, 15*time.Second, "DifferentUser").TTL != 15*time.Second {
		t.Fatal("receipt lifetime or subject")
	}
	s := newLoginCAPTCHAState()
	for _, r := range []struct{ subject, id string }{{"a", "first"}, {"b", "other"}, {"a", "latest"}} {
		if !s.storeReceiptForSubject("one", "proxy", r.subject, r.id, now.Add(time.Minute), now) {
			t.Fatal("receipt store")
		}
	}
	for i := range loginCAPTCHAReceiptPerPeer {
		id := fmt.Sprintf("quota-%d", i)
		if !s.storeReceiptForSubject(id, "full", "a", id, now.Add(time.Minute), now) {
			t.Fatal("full-peer setup")
		}
	}
	if s.storeReceiptForSubject("one", "full", "a", "overflow", now.Add(time.Minute), now) {
		t.Fatal("accepted over capacity")
	}
	consume := func(id string) bool { return s.consumeReceiptForClient("one", "proxy", id, now) }
	for _, id := range []string{"first", "latest", "other"} {
		if !consume(id) || consume(id) {
			t.Fatalf("receipt %q was lost or could be reused", id)
		}
	}
}

func TestLoginCAPTCHAReceiptRotationIsScopedAndBounded(t *testing.T) {
	now := time.Unix(1800000000, 0)
	expires := now.Add(time.Minute)
	s := newLoginCAPTCHAState()
	for i := range loginCAPTCHAReceiptPerClient {
		subject := "a"
		if i == 0 {
			subject = "b"
		}
		if !s.storeReceiptForSubject("one", "proxy", subject, strconv.Itoa(i), expires, now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("slot %d rejected", i)
		}
	}
	at := now.Add(10 * time.Second)
	if s.storeReceiptForSubject("one", "proxy", "c", "new-subject", expires, at) || s.storeReceiptForSubject("one", "other", "a", "new-peer", expires, at) {
		t.Fatal("rotation crossed subject or peer scope")
	}
	finish, ok := s.stageReceiptForSubject("one", "proxy", "a", "replacement", expires, at)
	use := func(id string) bool { return s.consumeReceiptForClient("one", "proxy", id, at) }
	if !ok || len(s.receipts) != loginCAPTCHAReceiptPerClient || use("replacement") {
		t.Fatal("staged receipt outside quota or usable before delivery")
	}
	finish(true, at)
	finish(false, at) // A late cleanup must not undo the commit or revive the old receipt.
	if use("1") || !use("0") || !use("replacement") || use("replacement") {
		t.Fatal("only the oldest receipt of the same account should rotate")
	}
}

func TestVerifyLoginCAPTCHAReceiptDeliveryAcrossTabs(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	defer server.Close()
	h := newCapLoginHandler(t, server.URL)
	var cookie *http.Cookie
	request := func(path, body string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		if cookie != nil {
			req.AddCookie(cookie)
		}
		return req
	}
	// Use the same browser and account for all tabs. Fail delivery once
	// below the quota and once when replacing the oldest receipt.
	var saved []string
	for i := 0; i < loginCAPTCHAReceiptPerClient+2; i++ {
		issue := httptest.NewRecorder()
		h.LoginCAPTCHA(issue, request("/api/auth/captcha", `{"mode":"cap"}`))
		var challenge struct {
			Data struct {
				Cap struct {
					ID string `json:"challenge_id"`
				}
			}
		}
		if err := json.Unmarshal(issue.Body.Bytes(), &challenge); err != nil || challenge.Data.Cap.ID == "" {
			t.Fatalf("issue %d: status=%d err=%v", i, issue.Code, err)
		}
		if cookie == nil {
			cookies := issue.Result().Cookies()
			if len(cookies) != 1 {
				t.Fatalf("got %d client cookies, want 1", len(cookies))
			}
			cookie = cookies[0]
		}
		body := fmt.Sprintf(`{"mode":"cap","provider":"cap","username":"reader","challenge_id":%q,"token":%q}`, challenge.Data.Cap.ID, capLoginTestToken)
		req := request("/api/auth/captcha/verify", body)
		rec := httptest.NewRecorder()
		var writer http.ResponseWriter = rec
		fail := i == 1 || i == loginCAPTCHAReceiptPerClient+1
		if fail {
			writer = failedReceiptWriter{rec}
		}
		h.VerifyLoginCAPTCHA(writer, req)
		var result struct{ Data struct{ Receipt string } }
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil || result.Data.Receipt == "" {
			t.Fatalf("verify %d: status=%d err=%v", i, rec.Code, err)
		}
		if fail {
			if h.consumeLoginCAPTCHAReceipt(req, h.loginConfig(), "cap", result.Data.Receipt, "reader") {
				t.Fatalf("undelivered receipt %d was accepted", i)
			}
		} else {
			saved = append(saved, result.Data.Receipt)
		}
		if n := len(h.loginCAPTCHATracker().receipts); n != len(saved) {
			t.Fatalf("after delivery %d: retained %d receipts, want %d", i, n, len(saved))
		}
	}
	login := request("/api/auth/login", "")
	for i, id := range saved {
		use := func() bool { return h.consumeLoginCAPTCHAReceipt(login, h.loginConfig(), "cap", id, "reader") }
		if !use() || use() {
			t.Fatalf("delivered receipt %d was lost or reusable", i)
		}
	}
}

// Capture the intended payload for assertions while reporting a failed write.
type failedReceiptWriter struct{ *httptest.ResponseRecorder }

func (w failedReceiptWriter) Write(p []byte) (int, error) {
	_, _ = w.ResponseRecorder.Write(p)
	return 0, errors.New("receipt delivery failed")
}
