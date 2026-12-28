package proxy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/adapterapi"
	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/edge"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine/semantic"
	"github.com/LaokeQwQ/CheeseWAF/internal/protection/ip"
	"github.com/LaokeQwQ/CheeseWAF/internal/protection/tamper"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
	"github.com/coder/websocket"
)

type pipelineErrorStub struct {
	err error
}

func (p pipelineErrorStub) Detect(context.Context, *engine.RequestContext) (*engine.DetectionResult, error) {
	return nil, p.err
}

func TestRequestBodyReadErrorStatusDistinguishesOverload(t *testing.T) {
	wrapped := fmt.Errorf("body read: %w", engine.ErrRequestBodyReadOverload)
	tests := []struct {
		name     string
		err      error
		fallback int
		want     int
	}{
		{name: "wrapped overload from request path", err: wrapped, fallback: http.StatusBadRequest, want: http.StatusServiceUnavailable},
		{name: "wrapped overload from pipeline path", err: wrapped, fallback: http.StatusInternalServerError, want: http.StatusServiceUnavailable},
		{name: "ordinary read failure", err: fmt.Errorf("malformed body"), fallback: http.StatusBadRequest, want: http.StatusBadRequest},
		{name: "unsupported content encoding", err: fmt.Errorf("decode: %w", engine.ErrUnsupportedContentEncoding), fallback: http.StatusBadRequest, want: http.StatusUnsupportedMediaType},
		{name: "nil error preserves fallback", err: nil, fallback: http.StatusInternalServerError, want: http.StatusInternalServerError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := requestBodyReadErrorStatus(tc.err, tc.fallback); got != tc.want {
				t.Fatalf("requestBodyReadErrorStatus()=%d, want %d", got, tc.want)
			}
		})
	}
}

func TestServerMapsPipelineBodyLimitToRequestEntityTooLarge(t *testing.T) {
	cfg := config.Default()
	cfg.Sites[0].Upstreams = nil
	cfg.Sites[0].WAF.Enabled = true
	cfg.Sites[0].WAF.Mode = "block"
	cfg.Protection.Policy = config.ProtectionPolicyConfig{
		WebAttack:   config.ProtectionLevelSmart,
		APISecurity: config.ProtectionLevelOff,
		BotCC:       config.ProtectionLevelOff,
		ThreatIntel: config.ProtectionLevelOff,
	}
	cfg.APISec.Enabled = false
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil

	sink := &captureSink{}
	server, err := NewServer(&cfg, engine.NewPipeline(), sink)
	if err != nil {
		t.Fatal(err)
	}
	server.pipelineMu.Lock()
	server.pipeline = pipelineErrorStub{err: fmt.Errorf("pipeline body read: %w", engine.ErrRequestBodyTooLarge)}
	server.pipelineMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "http://localhost/upload", strings.NewReader("x"))
	req.ContentLength = -1
	req.TransferEncoding = []string{"chunked"}
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, req)

	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status=%d body=%q, want 413", recorder.Code, recorder.Body.String())
	}
	if len(sink.entries) != 1 || sink.entries[0].Category != "request_too_large" || sink.entries[0].StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("unexpected request limit event: %#v", sink.entries)
	}
}

func TestServerMapsPipelineBodyReadOverloadToServiceUnavailable(t *testing.T) {
	cfg := config.Default()
	cfg.Sites[0].Upstreams = nil
	cfg.Sites[0].WAF.Enabled = true
	cfg.Sites[0].WAF.Mode = "block"
	cfg.Protection.Policy = config.ProtectionPolicyConfig{
		WebAttack:   config.ProtectionLevelSmart,
		APISecurity: config.ProtectionLevelOff,
		BotCC:       config.ProtectionLevelOff,
		ThreatIntel: config.ProtectionLevelOff,
	}
	cfg.APISec.Enabled = false
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil

	sink := &captureSink{}
	server, err := NewServer(&cfg, engine.NewPipeline(), sink)
	if err != nil {
		t.Fatal(err)
	}
	server.pipelineMu.Lock()
	server.pipeline = pipelineErrorStub{err: fmt.Errorf("pipeline body read: %w", engine.ErrRequestBodyReadOverload)}
	server.pipelineMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "http://localhost/upload", strings.NewReader("x"))
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, req)

	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%q, want 503", recorder.Code, recorder.Body.String())
	}
	if len(sink.entries) != 1 {
		t.Fatalf("expected one overload event, got %d: %#v", len(sink.entries), sink.entries)
	}
	entry := sink.entries[0]
	if entry.StatusCode != http.StatusServiceUnavailable || entry.Metadata["proxy_error"] != "request body inspection temporarily unavailable" {
		t.Fatalf("unexpected pipeline overload event: %#v", entry)
	}
}

func TestServerPreservesEmptyBodyForEdgeAndFailoverEligibility(t *testing.T) {
	configurations := []struct {
		name      string
		configure func(*config.Config)
	}{
		{
			name: "waf disabled",
			configure: func(cfg *config.Config) {
				cfg.Sites[0].WAF.Enabled = false
				cfg.Sites[0].WAF.Mode = "off"
			},
		},
		{
			name: "web attack off",
			configure: func(cfg *config.Config) {
				cfg.Sites[0].WAF.Enabled = true
				cfg.Sites[0].WAF.Mode = "block"
				cfg.Protection.Policy.WebAttack = config.ProtectionLevelOff
			},
		},
	}

	for _, configuration := range configurations {
		t.Run(configuration.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.Sites[0].Upstreams = nil
			cfg.APISec.Enabled = false
			cfg.Protection.Policy = config.ProtectionPolicyConfig{
				WebAttack:   config.ProtectionLevelSmart,
				APISecurity: config.ProtectionLevelOff,
				BotCC:       config.ProtectionLevelOff,
				ThreatIntel: config.ProtectionLevelOff,
			}
			cfg.Protection.IP.Whitelist = nil
			cfg.Protection.IP.Blacklist = nil
			configuration.configure(&cfg)

			server, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
			if err != nil {
				t.Fatal(err)
			}
			edgeRT := server.edgeRuntime.Load()
			if edgeRT == nil {
				t.Fatal("missing edge runtime")
			}

			for _, method := range []string{http.MethodGet, http.MethodHead} {
				for _, nilBody := range []bool{false, true} {
					name := strings.ToLower(method)
					if nilBody {
						name += "_nil_body"
					} else {
						name += "_no_body_sentinel"
					}
					t.Run(name, func(t *testing.T) {
						req := httptest.NewRequest(method, "http://localhost/assets/app.js", nil)
						if nilBody {
							req.Body = nil
						}
						req.Header.Set("Accept-Encoding", "gzip")
						edgeRT.cache.Store(req, edge.CapturedResponse{
							Status: http.StatusOK,
							Header: http.Header{"Content-Type": []string{"text/plain; charset=utf-8"}},
							Body:   []byte(strings.Repeat("a", 2048)),
						})

						recorder := httptest.NewRecorder()
						server.Handler().ServeHTTP(recorder, req)

						if recorder.Code != http.StatusOK || recorder.Header().Get("X-CheeseWAF-Cache") != "HIT" {
							t.Fatalf("status=%d cache=%q body=%q", recorder.Code, recorder.Header().Get("X-CheeseWAF-Cache"), recorder.Body.String())
						}
						if recorder.Header().Get("Content-Encoding") != "gzip" {
							t.Fatalf("content encoding=%q, want gzip", recorder.Header().Get("Content-Encoding"))
						}
						if nilBody {
							if req.Body != nil {
								t.Fatalf("nil body was replaced with %T", req.Body)
							}
						} else if req.Body != http.NoBody {
							t.Fatalf("http.NoBody was replaced with %T", req.Body)
						}
						if !retrySafeRequest(req) {
							t.Fatal("empty GET/HEAD lost retry eligibility")
						}
						if !edgeRT.cache.CaptureCandidate(req) {
							t.Fatal("empty GET/HEAD lost cache eligibility")
						}
						if !edgeRT.compress.MayApplyRequest(req) {
							t.Fatal("empty GET/HEAD lost compression eligibility")
						}
						if !shouldRetryUpstream(&net.DNSError{Err: "temporary lookup failure", Name: "upstream.invalid", IsTemporary: true}, retrySafeRequest(req)) {
							t.Fatal("empty GET/HEAD lost failover eligibility")
						}
					})
				}
			}
		})
	}
}

func TestServerRejectsKnownLengthBodyBeforeUpstream(t *testing.T) {
	assertOversizedRequestRejected(t, false)
}

func TestServerRejectsChunkedBodyBeforeUpstream(t *testing.T) {
	assertOversizedRequestRejected(t, true)
}

func assertOversizedRequestRejected(t *testing.T, chunked bool) {
	t.Helper()
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
	cfg.Sites[0].WAF.Performance.MaxBodyBytes = 8
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil
	server, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://localhost/upload", strings.NewReader("123456789"))
	if chunked {
		req.ContentLength = -1
	}
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, req)
	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d body=%q", recorder.Code, recorder.Body.String())
	}
	if upstreamHits != 0 {
		t.Fatalf("oversized request reached upstream %d times", upstreamHits)
	}
}

func TestServerCapsUninspectedUnknownLengthBodies(t *testing.T) {
	const limit = int64(8)
	type upstreamRead struct {
		bytes int64
	}
	reads := make(chan upstreamRead, 2)
	// Bind explicitly to IPv4 so this test remains runnable in sandboxes that
	// prohibit IPv6 listeners. The request still passes through the real
	// reverse-proxy transport below.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		reads <- upstreamRead{bytes: n}
		w.WriteHeader(http.StatusNoContent)
	}))
	upstream.Listener = listener
	upstream.Start()
	defer upstream.Close()

	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
	cfg.Sites[0].WAF.Enabled = false
	cfg.Sites[0].WAF.Mode = "off"
	cfg.Sites[0].WAF.Performance.MaxBodyBytes = limit
	cfg.Protection.Policy = config.ProtectionPolicyConfig{
		WebAttack: config.ProtectionLevelOff, APISecurity: config.ProtectionLevelOff,
		BotCC: config.ProtectionLevelOff, ThreatIntel: config.ProtectionLevelOff,
	}
	cfg.APISec.Enabled = false
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil
	server, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		body       string
		protoMajor int
		wantStatus int
		wantBytes  int64
	}{
		{name: "http1 exact limit", body: "12345678", protoMajor: 1, wantStatus: http.StatusNoContent, wantBytes: limit},
		{name: "http2 unknown length over limit", body: "123456789", protoMajor: 2, wantStatus: http.StatusRequestEntityTooLarge, wantBytes: limit},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://localhost/upload", strings.NewReader(tc.body))
			req.ContentLength = -1
			req.ProtoMajor = tc.protoMajor
			req.ProtoMinor = 1
			if tc.protoMajor == 2 {
				req.Proto = "HTTP/2.0"
			}
			if violation := engine.DetectProtocolViolations(req); violation != nil {
				t.Fatalf("test request was rejected by protocol guard: %+v headers=%v transfer=%v", violation, req.Header, req.TransferEncoding)
			}
			rec := httptest.NewRecorder()
			server.Handler().ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status=%d body=%q, want %d", rec.Code, rec.Body.String(), tc.wantStatus)
			}
			if tc.wantStatus == http.StatusRequestEntityTooLarge {
				select {
				case got := <-reads:
					t.Fatalf("oversized request reached upstream and read %d bytes", got.bytes)
				default:
				}
				return
			}
			select {
			case got := <-reads:
				if got.bytes > tc.wantBytes {
					t.Fatalf("upstream read %d bytes, limit %d", got.bytes, tc.wantBytes)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("upstream did not receive the request")
			}
		})
	}
}

func TestServerMapsRequestBodyReadOverloadToServiceUnavailable(t *testing.T) {
	cfg := config.Default()
	cfg.Sites[0].Upstreams = nil
	cfg.Sites[0].WAF.Enabled = false
	cfg.Sites[0].WAF.Mode = "off"
	cfg.APISec.Enabled = false
	cfg.Protection.Policy = config.ProtectionPolicyConfig{
		WebAttack:   config.ProtectionLevelOff,
		APISecurity: config.ProtectionLevelOff,
		BotCC:       config.ProtectionLevelOff,
		ThreatIntel: config.ProtectionLevelOff,
	}
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil
	sink := &captureSink{}
	server, err := NewServer(&cfg, engine.NewPipeline(), sink)
	if err != nil {
		t.Fatal(err)
	}

	// Preserve any pre-existing permits, then saturate the bounded preflight
	// pool so this request exercises the server-side overload path without
	// starting a body reader or touching an upstream.
	initial := len(preflightBodySlots)
	for i := 0; i < initial; i++ {
		<-preflightBodySlots
	}
	for i := 0; i < cap(preflightBodySlots); i++ {
		preflightBodySlots <- struct{}{}
	}
	t.Cleanup(func() {
		for i := 0; i < cap(preflightBodySlots); i++ {
			<-preflightBodySlots
		}
		for i := 0; i < initial; i++ {
			preflightBodySlots <- struct{}{}
		}
	})

	req := httptest.NewRequest(http.MethodPost, "http://localhost/upload", strings.NewReader("body"))
	req.ContentLength = -1
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, req)

	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%q, want 503", recorder.Code, recorder.Body.String())
	}
	if len(sink.entries) != 1 {
		t.Fatalf("expected one overload event, got %d: %#v", len(sink.entries), sink.entries)
	}
	entry := sink.entries[0]
	if entry.StatusCode != http.StatusServiceUnavailable || entry.Category != "proxy_error" || entry.Metadata["proxy_error"] != "failed to read request" {
		t.Fatalf("unexpected overload event: %#v", entry)
	}
}

func TestServerReleasesRuntimeLockDuringWebSocket(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "")
		<-r.Context().Done()
	}))
	defer upstream.Close()
	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
	cfg.Sites[0].WAF.WebSocketEnabled = true
	cfg.Sites[0].WAF.Performance.MaxOriginInflight = 1
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil
	server, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	frontend := httptest.NewServer(server.Handler())
	defer frontend.Close()
	wsURL := "ws" + strings.TrimPrefix(frontend.URL, "http") + "/"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, frontend.URL+"/other", nil))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("live WebSocket did not hold an origin slot: status=%d", rec.Code)
	}

	updatesDone := make(chan error, 1)
	go func() {
		if err := server.UpdateProtection(cfg.Protection); err != nil {
			updatesDone <- err
			return
		}
		if err := server.UpdateAPISec(cfg.APISec); err != nil {
			updatesDone <- err
			return
		}
		updatesDone <- server.UpdateBlockPage(cfg.BlockPage)
	}()
	select {
	case err := <-updatesDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("runtime updates blocked by a live WebSocket")
	}
}

func TestServerPassesAndBlocks(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil

	server, err := NewServer(&cfg, engine.NewPipeline(semantic.NewSQLDetector("block"), semantic.NewXSSDetector("block")), noopSink{})
	if err != nil {
		t.Fatal(err)
	}

	passReq := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	passRec := httptest.NewRecorder()
	server.Handler().ServeHTTP(passRec, passReq)
	if passRec.Code != http.StatusOK || strings.TrimSpace(passRec.Body.String()) != "ok" {
		t.Fatalf("expected proxy pass, code=%d body=%q", passRec.Code, passRec.Body.String())
	}

	blockReq := httptest.NewRequest(http.MethodGet, "http://localhost/?id=1%27%20OR%20%271%27%3D%271", nil)
	blockRec := httptest.NewRecorder()
	server.Handler().ServeHTTP(blockRec, blockReq)
	if blockRec.Code != http.StatusForbidden {
		t.Fatalf("expected block, code=%d body=%q", blockRec.Code, blockRec.Body.String())
	}
}

func TestServerBlockPageUsesRequestLanguage(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil

	server, err := NewServer(&cfg, engine.NewPipeline(semantic.NewSQLDetector("block")), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://localhost/?id=1%27%20OR%201=1", nil)
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.1")
	req.Header.Set("Sec-CH-Timezone", "Asia/Shanghai")
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, req)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("expected block, code=%d body=%q", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, want := range []string{"访问已被拦截", "安全策略已执行", "Asia/Shanghai"} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected localized block page to contain %q, body=%s", want, body)
		}
	}
}

func TestServerStreamsLargeCompressibleResponseWhenCaptureLimitExceeded(t *testing.T) {
	body := strings.Repeat("large-response-", 512)
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits++
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(body))
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
	cfg.Sites[0].WAF.Performance.MaxBodyBytes = 256
	cfg.Sites[0].WAF.Response.Enabled = false
	cfg.Edge.Cache.Enabled = false
	cfg.Edge.Compression.Enabled = true
	cfg.Edge.Compression.MinBytes = 1
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil
	cfg.Protection.RateLimit.Enabled = false

	server, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://localhost/large.txt", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, req)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected streaming fallback success, code=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if recorder.Body.String() != body {
		t.Fatalf("expected full untruncated fallback body, got %d bytes", recorder.Body.Len())
	}
	if recorder.Header().Get("Content-Encoding") != "" {
		t.Fatalf("large fallback response should skip in-memory compression, got %q", recorder.Header().Get("Content-Encoding"))
	}
	if upstreamHits != 1 {
		t.Fatalf("expected a single upstream request when capture spills to streaming, got %d upstream hits", upstreamHits)
	}
}

func TestServerHotReloadsEdgeHeaders(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("X-Edge-Policy")))
	}))
	defer upstream.Close()
	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil
	cfg.Edge.Cache.Enabled = false
	cfg.Edge.Headers.Enabled = true
	cfg.Edge.Headers.Rules = []config.HeaderRuleConfig{{ID: "edge", Enabled: true, Operation: "set", Header: "X-Edge-Policy", Value: "before"}}
	server, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	request := func() string {
		req := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, req)
		if recorder.Code != http.StatusOK {
			t.Fatalf("proxy returned %d: %s", recorder.Code, recorder.Body.String())
		}
		return recorder.Body.String()
	}
	if got := request(); got != "before" {
		t.Fatalf("initial Edge policy = %q", got)
	}
	next := cfg.Edge
	next.Headers.Rules = []config.HeaderRuleConfig{{ID: "edge", Enabled: true, Operation: "set", Header: "X-Edge-Policy", Value: "after"}}
	if err := server.UpdateEdge(next); err != nil {
		t.Fatal(err)
	}
	if got := request(); got != "after" {
		t.Fatalf("hot-reloaded Edge policy = %q", got)
	}
}

func TestServerHotReloadsBlockPageTemplate(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil

	server, err := NewServer(&cfg, engine.NewPipeline(semantic.NewSQLDetector("block")), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.UpdateBlockPage(config.BlockPageConfig{
		TemplateID:    "minimal",
		CustomEnabled: true,
		CustomHTML:    `<html><body>custom-block {{.TraceID}} {{.AttackType}}</body></html>`,
	}); err != nil {
		t.Fatalf("update block page: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://localhost/?id=1%27%20OR%201=1", nil)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, req)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("expected block, code=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "custom-block") || !strings.Contains(recorder.Body.String(), "sqli") {
		t.Fatalf("expected hot-reloaded custom block page, body=%q", recorder.Body.String())
	}
}

func TestServerProxyErrorsExposeTraceIDAndWriteEvent(t *testing.T) {
	cfg := config.Default()
	cfg.Sites[0].Upstreams = nil
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil
	cfg.Protection.RateLimit.Enabled = false
	sink := &captureSink{}

	server, err := NewServer(&cfg, engine.NewPipeline(), sink)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/", nil))

	traceID := recorder.Header().Get("X-CheeseWAF-Trace-ID")
	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("expected proxy error, code=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if traceID == "" {
		t.Fatal("expected proxy error trace header")
	}
	if !strings.Contains(recorder.Body.String(), traceID) || !strings.Contains(recorder.Body.String(), "Event / Trace ID") {
		t.Fatalf("expected proxy error body to include event trace id %q, body=%q", traceID, recorder.Body.String())
	}
	if len(sink.entries) != 1 {
		t.Fatalf("expected one proxy error log entry, got %d", len(sink.entries))
	}
	entry := sink.entries[0]
	if entry.ID != traceID || entry.TraceID != traceID || entry.Action != "error" || entry.Category != "proxy_error" {
		t.Fatalf("unexpected proxy error log entry: %#v", entry)
	}
	if entry.Metadata["proxy_error"] != "no upstream" {
		t.Fatalf("missing proxy error metadata: %#v", entry.Metadata)
	}
}

func TestServerUpstreamTransportErrorsExposeTraceIDAndWriteEvent(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	upstreamURL := upstream.URL
	upstream.Close()

	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstreamURL, Weight: 1}}
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil
	cfg.Protection.RateLimit.Enabled = false
	sink := &captureSink{}

	server, err := NewServer(&cfg, engine.NewPipeline(), sink)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/", nil))

	traceID := recorder.Header().Get("X-CheeseWAF-Trace-ID")
	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("expected upstream transport error, code=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if traceID == "" {
		t.Fatal("expected upstream transport error trace header")
	}
	if !strings.Contains(recorder.Body.String(), traceID) || !strings.Contains(recorder.Body.String(), "Event / Trace ID") {
		t.Fatalf("expected upstream transport error body to include event trace id %q, body=%q", traceID, recorder.Body.String())
	}
	if len(sink.entries) != 1 {
		t.Fatalf("expected one upstream transport error log entry, got %d", len(sink.entries))
	}
	entry := sink.entries[0]
	if entry.ID != traceID || entry.TraceID != traceID || entry.Action != "error" || entry.Category != "proxy_error" {
		t.Fatalf("unexpected upstream transport error log entry: %#v", entry)
	}
	if entry.Metadata["proxy_error"] != "upstream proxy error" {
		t.Fatalf("missing upstream proxy error metadata: %#v", entry.Metadata)
	}
	if _, ok := entry.Metadata["proxy_error_detail"].(string); !ok {
		t.Fatalf("missing upstream proxy error detail: %#v", entry.Metadata)
	}
}

func TestServerBlocksSemanticPostBodyPayloads(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "upstream method unsupported", http.StatusNotImplemented)
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil
	cfg.Protection.RateLimit.Enabled = false

	server, err := NewServer(&cfg, engine.NewPipeline(
		semantic.NewAnalyzer("block", 2, "nosqli", "ssti"),
	), &captureSink{})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name        string
		target      string
		contentType string
		body        string
		category    string
	}{
		{
			name:        "nosqli json login bypass",
			target:      "http://localhost/login",
			contentType: "application/json",
			body:        `{"username":{"$ne":null},"password":{"$ne":null}}`,
			category:    "nosqli",
		},
		{
			name:        "ssti form object graph execution",
			target:      "http://localhost/profile",
			contentType: "application/x-www-form-urlencoded",
			body:        `display_name={{config.__class__.__init__.__globals__['os'].popen('id').read()}}`,
			category:    "ssti",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.target, bytes.NewBufferString(tc.body))
			req.Header.Set("Content-Type", tc.contentType)
			recorder := httptest.NewRecorder()

			server.Handler().ServeHTTP(recorder, req)

			if recorder.Code != http.StatusForbidden {
				t.Fatalf("expected WAF block before upstream 501, code=%d body=%q", recorder.Code, recorder.Body.String())
			}
			if !strings.Contains(recorder.Body.String(), tc.category) {
				t.Fatalf("expected block page to mention category %q, body=%q", tc.category, recorder.Body.String())
			}
		})
	}
}

// TestBudgetExhaustedPolicyAppliedEndToEnd drives the real budget-exhaustion
// path (a detector that outlives the detection budget) so the open/observe/closed
// fail-mode is genuinely exercised, not just the decision helper.
//
// This is the guard that catches the original P0 and its level-inversion
// variant: with `high` mapped to `observe` this test fails, because an
// un-analysed request is forwarded instead of challenged.
func TestBudgetExhaustedPolicyAppliedEndToEnd(t *testing.T) {
	for _, level := range []string{config.ProtectionLevelSmart, config.ProtectionLevelHigh, config.ProtectionLevelStrict} {
		t.Run(level, func(t *testing.T) {
			server, sink, cleanup := newPolicyTestServerWithDetectors(t, level, overBudgetDetector{})
			defer cleanup()

			recorder := httptest.NewRecorder()
			server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/?id=1", nil))

			if len(sink.entries) != 1 {
				t.Fatalf("level %s: expected one log entry, got %d", level, len(sink.entries))
			}
			// The budget actually ran out, so the fail-mode policy applied.
			if _, ok := sink.entries[0].Metadata["detection_analysis_incomplete"]; !ok {
				t.Fatalf("level %s: budget exhaustion was not reached, metadata=%v", level, sink.entries[0].Metadata)
			}
			if sink.entries[0].Action != engine.ActionChallenge.String() {
				t.Fatalf("level %s: un-analysed request was %q instead of challenged — WAF failed open",
					level, sink.entries[0].Action)
			}
		})
	}
}

func TestIncompleteInputPolicyAppliedEndToEnd(t *testing.T) {
	for _, level := range []string{config.ProtectionLevelSmart, config.ProtectionLevelHigh, config.ProtectionLevelStrict} {
		t.Run(level, func(t *testing.T) {
			server, sink, cleanup := newPolicyTestServerWithDetectors(t, level, incompleteInputDetector{})
			defer cleanup()

			recorder := httptest.NewRecorder()
			server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/?id=1", nil))

			if recorder.Code != http.StatusForbidden {
				t.Fatalf("level %s: incomplete request should receive the closed-policy challenge, got status=%d body=%q", level, recorder.Code, recorder.Body.String())
			}
			if len(sink.entries) != 1 || sink.entries[0].Action != engine.ActionChallenge.String() || sink.entries[0].Category != "detection_incomplete" {
				t.Fatalf("level %s: unexpected incomplete-input decision: %#v", level, sink.entries)
			}
		})
	}
}

// TestBudgetExhaustedDoesNotFailOpen checks that a detection whose action is
// "challenge" is actually challenged by the server rather than forwarded.
//
// Scope note: this drives a request through the real server, but the stub
// detector returns immediately, so the pipeline never reaches
// finalizeBudgetExhausted. This test therefore covers the action switch (the
// missing "log" branch that caused the original P0), while the budget policy
// itself is covered by TestBudgetExhaustedPolicyAppliedEndToEnd. Keep both:
// mutation testing showed this one alone does NOT catch a `high` → `observe`
// mapping regression.
func TestBudgetExhaustedDoesNotFailOpen(t *testing.T) {
	budget := &engine.DetectionResult{
		Detected:   true,
		DetectorID: "pipeline.budget",
		Category:   "detection_budget",
		Severity:   engine.SeverityMedium,
		Action:     engine.ActionChallenge,
		Confidence: 0.55,
		Message:    "detection budget exhausted",
	}

	for _, level := range []string{config.ProtectionLevelSmart, config.ProtectionLevelHigh, config.ProtectionLevelStrict} {
		t.Run(level, func(t *testing.T) {
			server, sink, cleanup := newPolicyTestServer(t, level, budget)
			defer cleanup()

			recorder := httptest.NewRecorder()
			server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/?id=1", nil))

			if len(sink.entries) != 1 {
				t.Fatalf("level %s: expected exactly one log entry, got %d", level, len(sink.entries))
			}
			// Judge by the recorded action, not by the response body: the
			// challenge page is HTML whose PoW token can contain arbitrary
			// substrings, so string matching on it is unreliable.
			if sink.entries[0].Action != engine.ActionChallenge.String() {
				t.Fatalf("level %s: budget-exhausted request was not challenged (action %q, code %d) — WAF failed open",
					level, sink.entries[0].Action, recorder.Code)
			}
			decision, ok := sink.entries[0].Metadata["waf_policy_decision"].(webAttackPolicyDecision)
			if !ok {
				t.Fatalf("level %s: missing policy decision metadata", level)
			}
			if decision.DetectorCategory != "detection_budget" {
				t.Fatalf("level %s: unexpected detector category %q", level, decision.DetectorCategory)
			}
		})
	}
}

func TestServerWebAttackPolicyLevels(t *testing.T) {
	result := &engine.DetectionResult{
		Detected:   true,
		DetectorID: "test.semantic",
		Category:   "sqli",
		Severity:   engine.SeverityHigh,
		Action:     engine.ActionBlock,
		Message:    "test detection",
		Confidence: 0.88,
		Payload:    "id=1 or 1=1",
	}

	t.Run("smart blocks high confidence high severity", func(t *testing.T) {
		server, sink, cleanup := newPolicyTestServer(t, config.ProtectionLevelSmart, result)
		defer cleanup()

		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/?id=1", nil))
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("expected smart policy block, code=%d", recorder.Code)
		}
		if len(sink.entries) != 1 || sink.entries[0].Action != "block" || sink.entries[0].Category != "sqli" {
			t.Fatalf("unexpected smart policy log entries: %#v", sink.entries)
		}
	})

	t.Run("low records but passes high severity below threshold", func(t *testing.T) {
		server, sink, cleanup := newPolicyTestServer(t, config.ProtectionLevelLow, result)
		defer cleanup()

		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/?id=1", nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("expected low policy pass, code=%d", recorder.Code)
		}
		if strings.TrimSpace(recorder.Body.String()) != "ok" {
			t.Fatalf("expected upstream response, body=%q", recorder.Body.String())
		}
		if len(sink.entries) != 1 {
			t.Fatalf("expected one log entry, got %d", len(sink.entries))
		}
		entry := sink.entries[0]
		if entry.Action != "log" || entry.Category != "sqli" || entry.Severity != "high" || entry.DetectorID != "test.semantic" {
			t.Fatalf("unexpected low policy log entry: %#v", entry)
		}
		decision, ok := entry.Metadata["waf_policy_decision"].(webAttackPolicyDecision)
		if !ok {
			t.Fatalf("missing policy decision metadata: %#v", entry.Metadata)
		}
		if decision.Level != config.ProtectionLevelLow || decision.Action != engine.ActionLog.String() || decision.MinimumSeverity != "critical" {
			t.Fatalf("unexpected policy decision: %#v", decision)
		}
	})

	t.Run("detector log action is not escalated by strict policy", func(t *testing.T) {
		logOnly := *result
		logOnly.Action = engine.ActionLog
		server, sink, cleanup := newPolicyTestServer(t, config.ProtectionLevelStrict, &logOnly)
		defer cleanup()

		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/?id=1", nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("expected strict policy to respect detector log action, code=%d", recorder.Code)
		}
		if len(sink.entries) != 1 || sink.entries[0].Action != "log" {
			t.Fatalf("unexpected strict log-only entries: %#v", sink.entries)
		}
		decision, ok := sink.entries[0].Metadata["waf_policy_decision"].(webAttackPolicyDecision)
		if !ok || decision.Action != engine.ActionLog.String() || decision.Reason != "detector requested log" {
			t.Fatalf("unexpected strict log-only decision: %#v", sink.entries[0].Metadata)
		}
	})

	t.Run("detection budget closed challenge bypasses severity gate", func(t *testing.T) {
		budget := &engine.DetectionResult{
			Detected:   true,
			DetectorID: "pipeline.budget",
			Category:   "detection_budget",
			Severity:   engine.SeverityMedium,
			Action:     engine.ActionChallenge,
			Confidence: 0.55,
			Message:    "detection budget exhausted",
		}
		decision := evaluateWebAttackPolicyWithEvidence(config.ProtectionLevelSmart, budget, nil, config.DefaultParanoiaLevel)
		if decision.Action != engine.ActionChallenge.String() {
			t.Fatalf("budget closed must honor challenge without severity gate, got %#v", decision)
		}
		if decision.Reason == "" || decision.DetectorCategory != "detection_budget" {
			t.Fatalf("unexpected budget decision: %#v", decision)
		}
	})

	t.Run("incomplete input closed challenge bypasses severity gate", func(t *testing.T) {
		incomplete := &engine.DetectionResult{
			Detected:   true,
			DetectorID: "pipeline.incomplete",
			Category:   "detection_incomplete",
			Severity:   engine.SeverityMedium,
			Action:     engine.ActionChallenge,
			Confidence: 0.55,
			Message:    "request analysis incomplete; challenge preferred",
		}
		decision := evaluateWebAttackPolicyWithEvidence(config.ProtectionLevelSmart, incomplete, nil, config.DefaultParanoiaLevel)
		if decision.Action != engine.ActionChallenge.String() {
			t.Fatalf("closed incomplete input must honor challenge without severity gate, got %#v", decision)
		}
		if decision.DetectorCategory != "detection_incomplete" {
			t.Fatalf("unexpected incomplete decision: %#v", decision)
		}
	})

	t.Run("detector challenge action is preserved when threshold matches", func(t *testing.T) {
		challenge := *result
		challenge.Action = engine.ActionChallenge
		challenge.Category = "custom_rule"
		challenge.Confidence = 0.91
		server, sink, cleanup := newPolicyTestServer(t, config.ProtectionLevelSmart, &challenge)
		defer cleanup()

		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/?id=1", nil))
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("expected challenge response, code=%d", recorder.Code)
		}
		if len(sink.entries) != 1 || sink.entries[0].Action != "challenge" || sink.entries[0].Category != "custom_rule" {
			t.Fatalf("unexpected challenge entries: %#v", sink.entries)
		}
		decision, ok := sink.entries[0].Metadata["waf_policy_decision"].(webAttackPolicyDecision)
		if !ok || decision.Action != engine.ActionChallenge.String() {
			t.Fatalf("unexpected challenge decision: %#v", sink.entries[0].Metadata)
		}
	})

	t.Run("custom rule medium severity block action is preserved under smart policy", func(t *testing.T) {
		ruleBlock := *result
		ruleBlock.Action = engine.ActionBlock
		ruleBlock.Category = "custom_rule"
		ruleBlock.Severity = engine.SeverityMedium
		ruleBlock.Confidence = 0.8
		server, sink, cleanup := newPolicyTestServer(t, config.ProtectionLevelSmart, &ruleBlock)
		defer cleanup()

		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/?id=1", nil))
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("expected block response, code=%d", recorder.Code)
		}
		if len(sink.entries) != 1 || sink.entries[0].Action != "block" || sink.entries[0].Category != "custom_rule" {
			t.Fatalf("unexpected block entries: %#v", sink.entries)
		}
		decision, ok := sink.entries[0].Metadata["waf_policy_decision"].(webAttackPolicyDecision)
		if !ok || decision.Action != engine.ActionBlock.String() {
			t.Fatalf("unexpected decision: %#v", sink.entries[0].Metadata)
		}
	})

	t.Run("smart uses aggregate evidence when single result is below direct threshold", func(t *testing.T) {
		sqli := *result
		sqli.DetectorID = "semantic.sqli"
		sqli.Confidence = 0.82
		xss := *result
		xss.DetectorID = "semantic.xss"
		xss.Category = "xss"
		xss.Severity = engine.SeverityMedium
		xss.Confidence = 0.75
		xss.Payload = "<svg onload=alert(1)>"
		server, sink, cleanup := newPolicyTestServerWithDetectors(t, config.ProtectionLevelSmart,
			staticDetector{result: &sqli, priority: 300},
			staticDetector{result: &xss, priority: 310},
		)
		defer cleanup()

		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/?id=1", nil))
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("expected aggregate evidence block, code=%d", recorder.Code)
		}
		if len(sink.entries) != 1 || sink.entries[0].Action != "block" || sink.entries[0].Category != "sqli" {
			t.Fatalf("unexpected aggregate evidence log entry: %#v", sink.entries)
		}
		decision, ok := sink.entries[0].Metadata["waf_policy_decision"].(webAttackPolicyDecision)
		if !ok {
			t.Fatalf("missing aggregate policy decision: %#v", sink.entries[0].Metadata)
		}
		if decision.Reason != "aggregate risk score meets policy threshold" || decision.EvidenceCount != 2 || decision.RiskScore < decision.MinimumRiskScore {
			t.Fatalf("unexpected aggregate policy decision: %#v", decision)
		}
	})

	t.Run("low keeps aggregate evidence as log below conservative threshold", func(t *testing.T) {
		sqli := *result
		sqli.DetectorID = "semantic.sqli"
		sqli.Confidence = 0.82
		xss := *result
		xss.DetectorID = "semantic.xss"
		xss.Category = "xss"
		xss.Severity = engine.SeverityMedium
		xss.Confidence = 0.75
		xss.Payload = "<svg onload=alert(1)>"
		server, sink, cleanup := newPolicyTestServerWithDetectors(t, config.ProtectionLevelLow,
			staticDetector{result: &sqli, priority: 300},
			staticDetector{result: &xss, priority: 310},
		)
		defer cleanup()

		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/?id=1", nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("expected low policy to avoid aggregate block, code=%d", recorder.Code)
		}
		if len(sink.entries) != 1 || sink.entries[0].Action != "log" {
			t.Fatalf("unexpected conservative aggregate entries: %#v", sink.entries)
		}
		decision, ok := sink.entries[0].Metadata["waf_policy_decision"].(webAttackPolicyDecision)
		if !ok {
			t.Fatalf("missing conservative aggregate policy decision: %#v", sink.entries[0].Metadata)
		}
		if decision.Action != engine.ActionLog.String() || decision.RiskScore >= decision.MinimumRiskScore || decision.EvidenceCount != 2 {
			t.Fatalf("unexpected conservative aggregate policy decision: %#v", decision)
		}
	})

	t.Run("aggregate evidence deduplicates analyzer and detector for same payload", func(t *testing.T) {
		analyzer := engine.DetectionResult{
			Detected:   true,
			DetectorID: "semantic.analyzer.sqli",
			Category:   "sqli",
			Severity:   engine.SeverityHigh,
			Action:     engine.ActionBlock,
			Message:    "syntax: boolean predicate; semantics: tautology",
			Confidence: 0.82,
			Payload:    "id=1 or 1=1",
		}
		legacy := analyzer
		legacy.DetectorID = "semantic.sql"
		legacy.Message = "SQL injection pattern matched"
		decision := evaluateWebAttackPolicyWithEvidence(config.ProtectionLevelSmart, &analyzer, []engine.DetectionResult{analyzer, legacy}, config.DefaultParanoiaLevel)
		if decision.EvidenceCount != 1 {
			t.Fatalf("expected duplicate analyzer/legacy evidence to count once, got %#v", decision)
		}
		if decision.Action != engine.ActionLog.String() || decision.RiskScore >= decision.MinimumRiskScore {
			t.Fatalf("duplicate evidence should not inflate smart policy to block, got %#v", decision)
		}
	})
}

func TestWebAttackPolicyThresholdsAreMonotonic(t *testing.T) {
	levels := []struct {
		level     string
		paranoia  int
		severity  engine.Severity
		conf      float64
		riskScore int
	}{
		{level: config.ProtectionLevelLow, paranoia: 1, severity: engine.SeverityCritical, conf: 0.90, riskScore: 90},
		{level: config.ProtectionLevelSmart, paranoia: 2, severity: engine.SeverityHigh, conf: 0.85, riskScore: 73},
		{level: config.ProtectionLevelHigh, paranoia: 3, severity: engine.SeverityMedium, conf: 0.78, riskScore: 48},
		{level: config.ProtectionLevelStrict, paranoia: 4, severity: engine.SeverityLow, conf: 0.65, riskScore: 23},
	}

	var previousSeverity engine.Severity
	var previousConfidence float64
	var previousRiskScore int
	for index, tc := range levels {
		severity, confidence := webAttackThreshold(tc.level)
		riskScore := webAttackRiskThreshold(tc.level)
		paranoia := webAttackParanoiaLevel(tc.level)
		if severity != tc.severity || confidence != tc.conf || riskScore != tc.riskScore || paranoia != tc.paranoia {
			t.Fatalf("unexpected threshold for %s: severity=%s confidence=%.2f risk=%d paranoia=%d", tc.level, severity, confidence, riskScore, paranoia)
		}
		if index > 0 {
			if severity > previousSeverity {
				t.Fatalf("level %s should not require higher severity than previous level", tc.level)
			}
			if confidence > previousConfidence {
				t.Fatalf("level %s should not require higher confidence than previous level", tc.level)
			}
			if riskScore > previousRiskScore {
				t.Fatalf("level %s should not require higher aggregate risk than previous level", tc.level)
			}
		}
		previousSeverity = severity
		previousConfidence = confidence
		previousRiskScore = riskScore
	}
}

func TestServerThreatIntelPolicyLevels(t *testing.T) {
	t.Run("smart challenges high confidence threat intel match", func(t *testing.T) {
		server, sink, cleanup := newThreatIntelTestServer(t, config.ProtectionLevelSmart, []config.ThreatIntelConfig{{
			ID: "feed-1", Value: "203.0.113.10", Severity: "high", Source: "feed-a", Action: "challenge", Confidence: 0.9, Enabled: true,
		}}, nil)
		defer cleanup()

		req := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
		req.Header.Set("X-Real-IP", "203.0.113.10")
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, req)
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("expected threat intel challenge, code=%d", recorder.Code)
		}
		if len(sink.entries) != 1 || sink.entries[0].Action != "challenge" || sink.entries[0].Category != "threat_intel" {
			t.Fatalf("unexpected threat intel challenge log: %#v", sink.entries)
		}
		decision, ok := sink.entries[0].Metadata["threat_intel_decision"].(ip.ThreatDecision)
		if !ok || decision.Action != "challenge" || decision.Score < decision.MinimumScore {
			t.Fatalf("unexpected threat intel decision: %#v", sink.entries[0].Metadata)
		}
	})

	t.Run("low records but passes below threat intel threshold", func(t *testing.T) {
		server, sink, cleanup := newThreatIntelTestServer(t, config.ProtectionLevelLow, []config.ThreatIntelConfig{{
			ID: "feed-1", Value: "203.0.113.10", Severity: "high", Source: "feed-a", Action: "block", Confidence: 0.9, Enabled: true,
		}}, nil)
		defer cleanup()

		req := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
		req.Header.Set("X-Real-IP", "203.0.113.10")
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, req)
		if recorder.Code != http.StatusOK || strings.TrimSpace(recorder.Body.String()) != "ok" {
			t.Fatalf("expected low policy pass, code=%d body=%q", recorder.Code, recorder.Body.String())
		}
		if len(sink.entries) != 1 || sink.entries[0].Action != "log" || sink.entries[0].Category != "threat_intel" {
			t.Fatalf("unexpected low threat intel log: %#v", sink.entries)
		}
	})

	t.Run("whitelist bypasses threat intel match", func(t *testing.T) {
		server, sink, cleanup := newThreatIntelTestServer(t, config.ProtectionLevelSmart, []config.ThreatIntelConfig{{
			ID: "feed-1", Value: "203.0.113.10", Severity: "critical", Source: "feed-a", Action: "block", Confidence: 1, Enabled: true,
		}}, []string{"203.0.113.10"})
		defer cleanup()

		req := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
		req.Header.Set("X-Real-IP", "203.0.113.10")
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, req)
		if recorder.Code != http.StatusOK || strings.TrimSpace(recorder.Body.String()) != "ok" {
			t.Fatalf("expected whitelist pass, code=%d body=%q", recorder.Code, recorder.Body.String())
		}
		if len(sink.entries) != 1 || sink.entries[0].Category == "threat_intel" {
			t.Fatalf("unexpected threat intel log for whitelisted ip: %#v", sink.entries)
		}
	})
}

func TestServerScopedIPAccessRuleBlocksBeforeUpstream(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil
	cfg.Protection.IP.AccessRules = []config.IPAccessRuleConfig{{
		ID:         "block-admin-ip",
		Name:       "Block admin probes",
		Action:     "block",
		Scope:      "path",
		SiteID:     "default",
		PathPrefix: "/admin",
		Entries:    []string{"192.0.2.1"},
		Enabled:    true,
	}}
	cfg.Protection.RateLimit.Enabled = false
	sink := &captureSink{}
	server, err := NewServer(&cfg, engine.NewPipeline(), sink)
	if err != nil {
		t.Fatal(err)
	}

	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/admin", nil))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("expected access rule block, code=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if len(sink.entries) != 1 || sink.entries[0].Category != "ip_access" || sink.entries[0].Action != "block" {
		t.Fatalf("unexpected access rule log: %#v", sink.entries)
	}
}

func TestServerRequiresProviderBindingForProviderClientIPHeader(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	newConfig := func() config.Config {
		cfg := config.Default()
		cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
		cfg.Protection.IP.Whitelist = nil
		cfg.Protection.IP.Blacklist = nil
		cfg.Protection.IP.AccessRules = []config.IPAccessRuleConfig{{
			ID:      "block-spoofed-ip",
			Name:    "Block resolved client",
			Action:  "block",
			Scope:   "global",
			Entries: []string{"203.0.113.10"},
			Enabled: true,
		}}
		cfg.Protection.RateLimit.Enabled = false
		return cfg
	}

	t.Run("generic proxy CIDR cannot supply nginx header", func(t *testing.T) {
		cfg := newConfig()
		cfg.Sites[0].WAF.AccessControl.TrustedCIDRs = []string{"192.0.2.1"}
		server, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()

		req := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
		req.Header.Set("X-Real-IP", "203.0.113.10")
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, req)
		if recorder.Code != http.StatusOK {
			t.Fatalf("generic proxy header spoof should be ignored, code=%d body=%q", recorder.Code, recorder.Body.String())
		}
	})

	t.Run("explicit nginx binding enables nginx header", func(t *testing.T) {
		cfg := newConfig()
		cfg.Sites[0].WAF.AccessControl.TrustedProxyProviders = map[string][]string{
			"nginx": {"192.0.2.1"},
		}
		server, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()

		req := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
		req.Header.Set("X-Real-IP", "203.0.113.10")
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, req)
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("explicit provider header should resolve and hit access rule, code=%d body=%q", recorder.Code, recorder.Body.String())
		}
	})
}

func TestServerNormalizesPathBeforeBotPolicy(t *testing.T) {
	// /api/../admin must not inherit /api/ exemption after path.Clean → /admin.
	server, sink, cleanup := newBotCCTestServer(t, config.ProtectionLevelSmart, func(cfg *config.Config) {
		cfg.Protection.Bot.Enabled = true
		cfg.Protection.Bot.JSChallenge = true
		cfg.Protection.Bot.PathPrefixes = []string{"/"}
		cfg.Protection.Bot.ExemptPathPrefixes = []string{"/api/", "/health"}
		cfg.Protection.RateLimit.Enabled = false
	})
	defer cleanup()

	req := httptest.NewRequest(http.MethodGet, "http://localhost/api/../admin", nil)
	req.Header.Set("User-Agent", "sqlmap")
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, req)
	if recorder.Code == http.StatusOK {
		t.Fatalf("dotdot path under exempt prefix must not pass unchallenged; logs=%#v", sink.entries)
	}
	// Health prefix must not match /healthxyz (segment boundary).
	req = httptest.NewRequest(http.MethodGet, "http://localhost/healthxyz", nil)
	req.Header.Set("User-Agent", "sqlmap")
	recorder = httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, req)
	if recorder.Code == http.StatusOK {
		t.Fatalf("/healthxyz must not be treated as exempt /health; code=%d logs=%#v", recorder.Code, sink.entries)
	}
}

func TestServerRejectsPathWithNUL(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil
	cfg.Protection.RateLimit.Enabled = false
	server, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://localhost/ok", nil)
	req.URL.Path = "/foo\x00bar"
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, req)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for NUL path, code=%d", recorder.Code)
	}
}

func TestServerBotCCPolicyLevels(t *testing.T) {
	t.Run("smart challenges suspicious bot traffic", func(t *testing.T) {
		server, sink, cleanup := newBotCCTestServer(t, config.ProtectionLevelSmart, func(cfg *config.Config) {
			cfg.Protection.Bot.Enabled = true
			cfg.Protection.Bot.JSChallenge = true
			cfg.Protection.RateLimit.Enabled = false
		})
		defer cleanup()

		req := httptest.NewRequest(http.MethodGet, "http://localhost/probe", nil)
		req.Header.Set("User-Agent", "curl/8.0")
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, req)
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("expected smart bot challenge, code=%d", recorder.Code)
		}
		if len(sink.entries) != 1 || sink.entries[0].Action != "challenge" || sink.entries[0].Category != "bot" {
			t.Fatalf("unexpected smart bot log: %#v", sink.entries)
		}
		decision, ok := sink.entries[0].Metadata["bot_cc_policy_decision"].(botCCPolicyDecision)
		if !ok || decision.Action != engine.ActionChallenge.String() {
			t.Fatalf("unexpected bot decision: %#v", sink.entries[0].Metadata)
		}
	})

	t.Run("low records but passes suspicious bot traffic", func(t *testing.T) {
		server, sink, cleanup := newBotCCTestServer(t, config.ProtectionLevelLow, func(cfg *config.Config) {
			cfg.Protection.Bot.Enabled = true
			cfg.Protection.Bot.JSChallenge = true
			cfg.Protection.RateLimit.Enabled = false
		})
		defer cleanup()

		req := httptest.NewRequest(http.MethodGet, "http://localhost/probe", nil)
		req.Header.Set("User-Agent", "curl/8.0")
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, req)
		if recorder.Code != http.StatusOK || strings.TrimSpace(recorder.Body.String()) != "ok" {
			t.Fatalf("expected low bot policy pass, code=%d body=%q", recorder.Code, recorder.Body.String())
		}
		if len(sink.entries) != 1 || sink.entries[0].Action != "log" || sink.entries[0].Category != "bot" {
			t.Fatalf("unexpected low bot log: %#v", sink.entries)
		}
	})

	t.Run("waiting room remains enforced when explicitly enabled", func(t *testing.T) {
		server, sink, cleanup := newBotCCTestServer(t, config.ProtectionLevelLow, func(cfg *config.Config) {
			cfg.Protection.Bot.Enabled = true
			cfg.Protection.Bot.WaitingRoom = true
			cfg.Protection.Bot.JSChallenge = false
			cfg.Protection.Bot.CAPTCHA = false
			cfg.Protection.RateLimit.Enabled = false
		})
		defer cleanup()

		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/probe", nil))
		if recorder.Code != http.StatusTooManyRequests {
			t.Fatalf("expected waiting room response, code=%d", recorder.Code)
		}
		if len(sink.entries) != 1 || sink.entries[0].Action != "challenge" || sink.entries[0].Category != "waiting_room" {
			t.Fatalf("unexpected waiting room log: %#v", sink.entries)
		}
	})

	t.Run("low records but passes rate limit breach", func(t *testing.T) {
		server, sink, cleanup := newBotCCTestServer(t, config.ProtectionLevelLow, func(cfg *config.Config) {
			cfg.Protection.Bot.Enabled = false
			cfg.Protection.RateLimit.Enabled = true
			cfg.Protection.RateLimit.Default = config.RateLimitProfile{Requests: 1, Burst: 1}
		})
		defer cleanup()

		for idx := 0; idx < 3; idx++ {
			recorder := httptest.NewRecorder()
			server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/probe", nil))
			if recorder.Code != http.StatusOK {
				t.Fatalf("expected low rate limit policy pass on request %d, code=%d", idx+1, recorder.Code)
			}
		}
		if len(sink.entries) != 3 || sink.entries[2].Action != "log" || sink.entries[2].Category != "ratelimit" {
			t.Fatalf("unexpected low rate limit logs: %#v", sink.entries)
		}
	})

	t.Run("smart blocks rate limit breach", func(t *testing.T) {
		server, sink, cleanup := newBotCCTestServer(t, config.ProtectionLevelSmart, func(cfg *config.Config) {
			cfg.Protection.Bot.Enabled = false
			cfg.Protection.RateLimit.Enabled = true
			cfg.Protection.RateLimit.Default = config.RateLimitProfile{Requests: 1, Burst: 1}
		})
		defer cleanup()

		for idx := 0; idx < 2; idx++ {
			recorder := httptest.NewRecorder()
			server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/probe", nil))
			if recorder.Code != http.StatusOK {
				t.Fatalf("expected initial rate limit request %d to pass, code=%d", idx+1, recorder.Code)
			}
		}
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/probe", nil))
		if recorder.Code != http.StatusTooManyRequests {
			t.Fatalf("expected smart rate limit block, code=%d", recorder.Code)
		}
		if len(sink.entries) != 3 || sink.entries[2].Action != "block" || sink.entries[2].Category != "ratelimit" {
			t.Fatalf("unexpected smart rate limit logs: %#v", sink.entries)
		}
	})
}

func TestSiteProtectionSwitchesGateGlobalRuntimePolicies(t *testing.T) {
	newServer := func(t *testing.T, mutate func(*config.Config)) (*Server, *captureSink, func()) {
		t.Helper()
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))
		cfg := config.Default()
		cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
		cfg.Protection.IP.Whitelist = nil
		cfg.Protection.IP.Blacklist = nil
		if mutate != nil {
			mutate(&cfg)
		}
		sink := &captureSink{}
		server, err := NewServer(&cfg, engine.NewPipeline(), sink)
		if err != nil {
			upstream.Close()
			t.Fatal(err)
		}
		return server, sink, upstream.Close
	}

	t.Run("bot disabled per site", func(t *testing.T) {
		server, _, cleanup := newServer(t, func(cfg *config.Config) {
			cfg.Protection.Policy.BotCC = config.ProtectionLevelSmart
			cfg.Protection.Bot.Enabled = true
			cfg.Protection.Bot.JSChallenge = true
			disabled := false
			cfg.Sites[0].WAF.BotEnabled = &disabled
		})
		defer cleanup()
		req := httptest.NewRequest(http.MethodGet, "http://localhost/probe", nil)
		req.Header.Set("User-Agent", "curl/8.0")
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, req)
		if recorder.Code != http.StatusOK {
			t.Fatalf("site bot disable was ignored, status=%d", recorder.Code)
		}
	})

	t.Run("rate limit disabled per site", func(t *testing.T) {
		server, _, cleanup := newServer(t, func(cfg *config.Config) {
			cfg.Protection.Policy.BotCC = config.ProtectionLevelStrict
			cfg.Protection.RateLimit.Enabled = true
			cfg.Protection.RateLimit.Default = config.RateLimitProfile{Requests: 1, Burst: 0}
			disabled := false
			cfg.Sites[0].WAF.RateLimitEnabled = &disabled
		})
		defer cleanup()
		for i := 0; i < 3; i++ {
			recorder := httptest.NewRecorder()
			server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/probe", nil))
			if recorder.Code != http.StatusOK {
				t.Fatalf("site rate-limit disable was ignored on request %d, status=%d", i+1, recorder.Code)
			}
		}
	})

	t.Run("acl disabled per site", func(t *testing.T) {
		server, _, cleanup := newServer(t, func(cfg *config.Config) {
			cfg.Protection.Policy.WebAttack = config.ProtectionLevelOff
			cfg.Protection.ACL = config.ACLProtectionConfig{Enabled: true, Rules: []config.ACLRuleConfig{{ID: "deny", PathPrefix: "/", Action: "block", Severity: "high", Enabled: true}}}
			disabled := false
			cfg.Sites[0].WAF.ACLEnabled = &disabled
		})
		defer cleanup()
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/probe", nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("site ACL disable was ignored, status=%d", recorder.Code)
		}
	})

	t.Run("api security disabled per site", func(t *testing.T) {
		server, _, cleanup := newServer(t, func(cfg *config.Config) {
			cfg.APISec.Enabled = true
			cfg.APISec.Validation.Enabled = true
			cfg.APISec.Validation.Schemas = []config.APIEndpointSchemaConfig{{ID: "search", Method: http.MethodGet, PathPattern: "^/api/search$", RequiredParams: []string{"q"}, Enabled: true}}
			cfg.Protection.Policy.APISecurity = config.ProtectionLevelStrict
			disabled := false
			cfg.Sites[0].WAF.APISecurityEnabled = &disabled
		})
		defer cleanup()
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/api/search", nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("site API security disable was ignored, status=%d", recorder.Code)
		}
	})
}

func TestServerAPISecurityPolicyLevels(t *testing.T) {
	t.Run("smart blocks schema validation finding", func(t *testing.T) {
		server, sink, cleanup := newAPISecurityTestServer(t, config.ProtectionLevelSmart, func(cfg *config.Config) {
			cfg.APISec.Validation.Enabled = true
			cfg.APISec.Validation.Schemas = []config.APIEndpointSchemaConfig{{
				ID: "search", Method: http.MethodGet, PathPattern: "^/api/search$", RequiredParams: []string{"q"}, Enabled: true,
			}}
		})
		defer cleanup()

		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/api/search", nil))
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("expected smart API validation block, code=%d", recorder.Code)
		}
		if len(sink.entries) != 1 || sink.entries[0].Action != "block" || sink.entries[0].Category != "apisec" {
			t.Fatalf("unexpected API validation log: %#v", sink.entries)
		}
		decision, ok := sink.entries[0].Metadata["api_security_policy_decision"].(apiSecurityPolicyDecision)
		if !ok || decision.Action != engine.ActionBlock.String() || decision.SchemaID != "search" || decision.Field != "q" {
			t.Fatalf("unexpected API security decision: %#v", sink.entries[0].Metadata)
		}
	})

	t.Run("low records but passes schema validation finding", func(t *testing.T) {
		server, sink, cleanup := newAPISecurityTestServer(t, config.ProtectionLevelLow, func(cfg *config.Config) {
			cfg.APISec.Validation.Enabled = true
			cfg.APISec.Validation.Schemas = []config.APIEndpointSchemaConfig{{
				ID: "search", Method: http.MethodGet, PathPattern: "^/api/search$", RequiredParams: []string{"q"}, Enabled: true,
			}}
		})
		defer cleanup()

		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/api/search", nil))
		if recorder.Code != http.StatusOK || strings.TrimSpace(recorder.Body.String()) != "ok" {
			t.Fatalf("expected low API validation pass, code=%d body=%q", recorder.Code, recorder.Body.String())
		}
		if len(sink.entries) != 1 || sink.entries[0].Action != "log" || sink.entries[0].Category != "apisec" {
			t.Fatalf("unexpected low API validation log: %#v", sink.entries)
		}
	})

	t.Run("smart blocks API endpoint rate limit breach", func(t *testing.T) {
		server, sink, cleanup := newAPISecurityTestServer(t, config.ProtectionLevelSmart, func(cfg *config.Config) {
			cfg.APISec.RateLimits = []config.APIEndpointLimitConfig{{
				ID: "search-rate", Method: http.MethodGet, PathPattern: "^/api/search$", Requests: 1, Window: time.Minute, Enabled: true,
			}}
		})
		defer cleanup()

		for idx := 0; idx < 1; idx++ {
			recorder := httptest.NewRecorder()
			server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/api/search?q=a", nil))
			if recorder.Code != http.StatusOK {
				t.Fatalf("expected first API request to pass, code=%d", recorder.Code)
			}
		}
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/api/search?q=a", nil))
		if recorder.Code != http.StatusTooManyRequests {
			t.Fatalf("expected smart API rate limit block, code=%d", recorder.Code)
		}
		if len(sink.entries) != 2 || sink.entries[1].Action != "block" || sink.entries[1].DetectorID != "apisec.ratelimit" {
			t.Fatalf("unexpected API rate limit logs: %#v", sink.entries)
		}
	})

	t.Run("low records but passes API endpoint rate limit breach", func(t *testing.T) {
		server, sink, cleanup := newAPISecurityTestServer(t, config.ProtectionLevelLow, func(cfg *config.Config) {
			cfg.APISec.RateLimits = []config.APIEndpointLimitConfig{{
				ID: "search-rate", Method: http.MethodGet, PathPattern: "^/api/search$", Requests: 1, Window: time.Minute, Enabled: true,
			}}
		})
		defer cleanup()

		for idx := 0; idx < 2; idx++ {
			recorder := httptest.NewRecorder()
			server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/api/search?q=a", nil))
			if recorder.Code != http.StatusOK {
				t.Fatalf("expected low API rate limit pass on request %d, code=%d", idx+1, recorder.Code)
			}
		}
		if len(sink.entries) != 2 || sink.entries[1].Action != "log" || sink.entries[1].DetectorID != "apisec.ratelimit" {
			t.Fatalf("unexpected low API rate limit logs: %#v", sink.entries)
		}
	})

	t.Run("runtime update refreshes API validation", func(t *testing.T) {
		server, _, cleanup := newAPISecurityTestServer(t, config.ProtectionLevelSmart, func(cfg *config.Config) {
			cfg.APISec.Enabled = false
		})
		defer cleanup()

		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/api/search", nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("expected API security disabled before update, code=%d", recorder.Code)
		}

		err := server.UpdateAPISec(config.APISecConfig{
			Enabled: true,
			Validation: config.APIValidationConfig{
				Enabled: true,
				Schemas: []config.APIEndpointSchemaConfig{{
					ID: "search", Method: http.MethodGet, PathPattern: "^/api/search$", RequiredParams: []string{"q"}, Enabled: true,
				}},
			},
		})
		if err != nil {
			t.Fatalf("update API security: %v", err)
		}

		recorder = httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/api/search", nil))
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("expected API validation block after update, code=%d", recorder.Code)
		}
	})

	t.Run("runtime update rejects invalid API schema without replacing current state", func(t *testing.T) {
		server, _, cleanup := newAPISecurityTestServer(t, config.ProtectionLevelSmart, func(cfg *config.Config) {
			cfg.APISec.Enabled = false
		})
		defer cleanup()

		err := server.UpdateAPISec(config.APISecConfig{
			Enabled: true,
			Validation: config.APIValidationConfig{
				Enabled: true,
				Schemas: []config.APIEndpointSchemaConfig{{
					ID: "bad", Method: http.MethodGet, PathPattern: "(", RequiredParams: []string{"q"}, Enabled: true,
				}},
			},
		})
		if err == nil {
			t.Fatal("expected invalid API schema update to fail")
		}
		if server.config.APISec.Enabled {
			t.Fatalf("expected invalid update to preserve previous API security state: %+v", server.config.APISec)
		}
	})

	t.Run("smart blocks missing API auth token", func(t *testing.T) {
		server, sink, cleanup := newAPISecurityTestServer(t, config.ProtectionLevelSmart, func(cfg *config.Config) {
			cfg.APISec.Auth.Enabled = true
			cfg.APISec.Auth.JWTIssuers = []string{"issuer-a"}
			cfg.APISec.Auth.RequiredScopes = []string{"orders:read"}
			cfg.APISec.Auth.JWTAlgorithms = []string{"HS256"}
			cfg.APISec.Auth.JWTSharedSecret = "proxy-secret"
		})
		defer cleanup()

		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/api/orders", nil))
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("expected missing API auth token block, code=%d", recorder.Code)
		}
		if len(sink.entries) != 1 || sink.entries[0].Action != "block" || sink.entries[0].DetectorID != "apisec.auth.missing" {
			t.Fatalf("unexpected missing auth log: %#v", sink.entries)
		}
	})

	t.Run("low records but passes missing API auth token", func(t *testing.T) {
		server, sink, cleanup := newAPISecurityTestServer(t, config.ProtectionLevelLow, func(cfg *config.Config) {
			cfg.APISec.Auth.Enabled = true
			cfg.APISec.Auth.RequiredScopes = []string{"orders:read"}
			cfg.APISec.Auth.JWTAlgorithms = []string{"HS256"}
			cfg.APISec.Auth.JWTSharedSecret = "proxy-secret"
		})
		defer cleanup()

		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/api/orders", nil))
		if recorder.Code != http.StatusOK || strings.TrimSpace(recorder.Body.String()) != "ok" {
			t.Fatalf("expected low API auth pass, code=%d body=%q", recorder.Code, recorder.Body.String())
		}
		if len(sink.entries) != 1 || sink.entries[0].Action != "log" || sink.entries[0].DetectorID != "apisec.auth.missing" {
			t.Fatalf("unexpected low missing auth log: %#v", sink.entries)
		}
	})

	t.Run("smart passes API auth token with issuer and scope", func(t *testing.T) {
		server, sink, cleanup := newAPISecurityTestServer(t, config.ProtectionLevelSmart, func(cfg *config.Config) {
			cfg.APISec.Auth.Enabled = true
			cfg.APISec.Auth.JWTIssuers = []string{"issuer-a"}
			cfg.APISec.Auth.RequiredScopes = []string{"orders:read"}
			cfg.APISec.Auth.JWTAlgorithms = []string{"HS256"}
			cfg.APISec.Auth.JWTSharedSecret = "proxy-secret"
		})
		defer cleanup()

		req := httptest.NewRequest(http.MethodGet, "http://localhost/api/orders", nil)
		req.Header.Set("Authorization", "Bearer "+testHMACJWT(t, "proxy-secret", map[string]any{"iss": "issuer-a", "scope": []string{"orders:read"}}))
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, req)
		if recorder.Code != http.StatusOK || strings.TrimSpace(recorder.Body.String()) != "ok" {
			t.Fatalf("expected valid API auth pass, code=%d body=%q", recorder.Code, recorder.Body.String())
		}
		if len(sink.entries) != 1 || sink.entries[0].Category == "apisec" {
			t.Fatalf("unexpected API auth finding for valid token: %#v", sink.entries)
		}
	})

	t.Run("smart blocks API auth token with invalid signature", func(t *testing.T) {
		server, sink, cleanup := newAPISecurityTestServer(t, config.ProtectionLevelSmart, func(cfg *config.Config) {
			cfg.APISec.Auth.Enabled = true
			cfg.APISec.Auth.JWTIssuers = []string{"issuer-a"}
			cfg.APISec.Auth.RequiredScopes = []string{"orders:read"}
			cfg.APISec.Auth.JWTAlgorithms = []string{"HS256"}
			cfg.APISec.Auth.JWTSharedSecret = "proxy-secret"
		})
		defer cleanup()

		req := httptest.NewRequest(http.MethodGet, "http://localhost/api/orders", nil)
		req.Header.Set("Authorization", "Bearer "+testHMACJWT(t, "wrong-secret", map[string]any{"iss": "issuer-a", "scope": []string{"orders:read"}}))
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, req)
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("expected invalid API auth signature block, code=%d", recorder.Code)
		}
		if len(sink.entries) != 1 || sink.entries[0].Action != "block" || sink.entries[0].DetectorID != "apisec.auth.signature" {
			t.Fatalf("unexpected invalid signature log: %#v", sink.entries)
		}
	})

	t.Run("smart passes API auth token with valid signature", func(t *testing.T) {
		server, sink, cleanup := newAPISecurityTestServer(t, config.ProtectionLevelSmart, func(cfg *config.Config) {
			cfg.APISec.Auth.Enabled = true
			cfg.APISec.Auth.JWTIssuers = []string{"issuer-a"}
			cfg.APISec.Auth.RequiredScopes = []string{"orders:read"}
			cfg.APISec.Auth.JWTAlgorithms = []string{"HS256"}
			cfg.APISec.Auth.JWTSharedSecret = "proxy-secret"
		})
		defer cleanup()

		req := httptest.NewRequest(http.MethodGet, "http://localhost/api/orders", nil)
		req.Header.Set("Authorization", "Bearer "+testHMACJWT(t, "proxy-secret", map[string]any{"iss": "issuer-a", "scope": []string{"orders:read"}}))
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, req)
		if recorder.Code != http.StatusOK || strings.TrimSpace(recorder.Body.String()) != "ok" {
			t.Fatalf("expected valid signed API auth pass, code=%d body=%q", recorder.Code, recorder.Body.String())
		}
		if len(sink.entries) != 1 || sink.entries[0].Category == "apisec" {
			t.Fatalf("unexpected API auth finding for valid signed token: %#v", sink.entries)
		}
	})

	t.Run("smart blocks API auth token with invalid audience", func(t *testing.T) {
		server, sink, cleanup := newAPISecurityTestServer(t, config.ProtectionLevelSmart, func(cfg *config.Config) {
			cfg.APISec.Auth.Enabled = true
			cfg.APISec.Auth.JWTIssuers = []string{"issuer-a"}
			cfg.APISec.Auth.JWTAudiences = []string{"orders-api"}
			cfg.APISec.Auth.RequiredScopes = []string{"orders:read"}
			cfg.APISec.Auth.JWTAlgorithms = []string{"HS256"}
			cfg.APISec.Auth.JWTSharedSecret = "proxy-secret"
		})
		defer cleanup()

		req := httptest.NewRequest(http.MethodGet, "http://localhost/api/orders", nil)
		req.Header.Set("Authorization", "Bearer "+testHMACJWT(t, "proxy-secret", map[string]any{"iss": "issuer-a", "aud": "other-api", "scope": []string{"orders:read"}}))
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, req)
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("expected invalid API auth audience block, code=%d", recorder.Code)
		}
		if len(sink.entries) != 1 || sink.entries[0].Action != "block" || sink.entries[0].DetectorID != "apisec.auth.audience" {
			t.Fatalf("unexpected invalid audience log: %#v", sink.entries)
		}
	})

	t.Run("smart blocks missing API auth scope", func(t *testing.T) {
		server, sink, cleanup := newAPISecurityTestServer(t, config.ProtectionLevelSmart, func(cfg *config.Config) {
			cfg.APISec.Auth.Enabled = true
			cfg.APISec.Auth.JWTIssuers = []string{"issuer-a"}
			cfg.APISec.Auth.RequiredScopes = []string{"orders:read"}
			cfg.APISec.Auth.JWTAlgorithms = []string{"HS256"}
			cfg.APISec.Auth.JWTSharedSecret = "proxy-secret"
		})
		defer cleanup()

		req := httptest.NewRequest(http.MethodGet, "http://localhost/api/orders", nil)
		req.Header.Set("Authorization", "Bearer "+testHMACJWT(t, "proxy-secret", map[string]any{"iss": "issuer-a", "scope": []string{"orders:write"}}))
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, req)
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("expected missing API auth scope block, code=%d", recorder.Code)
		}
		if len(sink.entries) != 1 || sink.entries[0].Action != "block" || sink.entries[0].DetectorID != "apisec.auth.scope" {
			t.Fatalf("unexpected missing scope log: %#v", sink.entries)
		}
	})

	t.Run("API auth does not apply to ordinary site path", func(t *testing.T) {
		server, sink, cleanup := newAPISecurityTestServer(t, config.ProtectionLevelSmart, func(cfg *config.Config) {
			cfg.APISec.Auth.Enabled = true
			cfg.APISec.Auth.RequiredScopes = []string{"orders:read"}
			cfg.APISec.Auth.JWTAlgorithms = []string{"HS256"}
			cfg.APISec.Auth.JWTSharedSecret = "proxy-secret"
		})
		defer cleanup()

		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/", nil))
		if recorder.Code != http.StatusOK || strings.TrimSpace(recorder.Body.String()) != "ok" {
			t.Fatalf("expected ordinary path to pass API auth check, code=%d body=%q", recorder.Code, recorder.Body.String())
		}
		if len(sink.entries) != 1 || sink.entries[0].Category == "apisec" {
			t.Fatalf("unexpected API auth finding for ordinary path: %#v", sink.entries)
		}
	})
}

type apiSecurityReadTrackingBody struct {
	reader *bytes.Reader
	reads  int
}

func (b *apiSecurityReadTrackingBody) Read(p []byte) (int, error) {
	b.reads++
	return b.reader.Read(p)
}

func (*apiSecurityReadTrackingBody) Close() error { return nil }

func TestServerAPISecurityRejectsUnauthenticatedBodyBeforeRead(t *testing.T) {
	server, _, cleanup := newAPISecurityTestServer(t, config.ProtectionLevelSmart, func(cfg *config.Config) {
		cfg.APISec.Auth.Enabled = true
		cfg.APISec.Auth.JWTAlgorithms = []string{"HS256"}
		cfg.APISec.Auth.JWTSharedSecret = "proxy-secret"
	})
	defer cleanup()

	body := &apiSecurityReadTrackingBody{reader: bytes.NewReader(bytes.Repeat([]byte("x"), (8<<20)+1))}
	req := httptest.NewRequest(http.MethodPost, "http://localhost/api/upload", nil)
	req.Body = body
	// Unknown length forces the body reader path if auth is evaluated too late.
	req.ContentLength = -1
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, req)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("expected unauthenticated request to be rejected before body inspection, code=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if body.reads != 0 {
		t.Fatalf("unauthenticated request body was read %d times before auth rejection", body.reads)
	}
}

func TestServerAPISecurityRateLimitRejectsBodyBeforeRead(t *testing.T) {
	server, _, cleanup := newAPISecurityTestServer(t, config.ProtectionLevelSmart, func(cfg *config.Config) {
		cfg.APISec.RateLimits = []config.APIEndpointLimitConfig{{
			ID: "upload-rate", Method: http.MethodPost, PathPattern: "^/api/upload$", Requests: 1, Window: time.Minute, Enabled: true,
		}}
	})
	defer cleanup()

	first := httptest.NewRecorder()
	server.Handler().ServeHTTP(first, httptest.NewRequest(http.MethodPost, "http://localhost/api/upload", nil))
	if first.Code != http.StatusOK {
		t.Fatalf("initial API request status=%d body=%q", first.Code, first.Body.String())
	}

	body := &apiSecurityReadTrackingBody{reader: bytes.NewReader(bytes.Repeat([]byte("x"), (8<<20)+1))}
	req := httptest.NewRequest(http.MethodPost, "http://localhost/api/upload", nil)
	req.Body = body
	req.ContentLength = -1
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, req)
	if recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("expected rate-limited request to be rejected before body inspection, code=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if body.reads != 0 {
		t.Fatalf("rate-limited request body was read %d times before rejection", body.reads)
	}
}

func TestServerPhase2Protections(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream-Path", r.URL.Path)
		_, _ = w.Write([]byte("password=secret"))
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
	cfg.Sites[0].WAF.Rewrite = []config.RewriteRuleConfig{{ID: "old", Pattern: "^/old/(.*)$", Replacement: "/new/$1", Enabled: true}}
	cfg.Sites[0].WAF.Response.Enabled = true
	cfg.Sites[0].WAF.Response.SensitivePatterns = []string{`password=secret`}
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil
	cfg.Protection.RateLimit.Enabled = false
	cfg.Protection.ACL.Enabled = true
	cfg.Protection.ACL.Rules = []config.ACLRuleConfig{{ID: "debug", Name: "Debug", PathPrefix: "/debug", Action: "block", Enabled: true}}

	server, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
	if err != nil {
		t.Fatal(err)
	}

	aclReq := httptest.NewRequest(http.MethodGet, "http://localhost/debug/vars", nil)
	aclRec := httptest.NewRecorder()
	server.Handler().ServeHTTP(aclRec, aclReq)
	if aclRec.Code != http.StatusForbidden {
		t.Fatalf("expected ACL block, code=%d", aclRec.Code)
	}

	rewriteReq := httptest.NewRequest(http.MethodGet, "http://localhost/old/item", nil)
	rewriteRec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rewriteRec, rewriteReq)
	if rewriteRec.Code != http.StatusForbidden || rewriteRec.Header().Get("X-Upstream-Path") != "" {
		t.Fatalf("sensitive rewritten response was not blocked: status=%d path=%q", rewriteRec.Code, rewriteRec.Header().Get("X-Upstream-Path"))
	}
	if rewriteRec.Header().Get("X-CheeseWAF-Response-Finding") != "" {
		t.Fatal("response finding details must not be exposed as client-controlled headers")
	}
}

// Response inspection used to fail open: a body it could not cover (over the
// size limit here) was delivered with only a log line. The fail mode now decides
// that trade-off per site; the default is observe so existing large/streaming
// responses keep working, and sensitive sites opt into closed.
func TestServerResponseInspectionFailModes(t *testing.T) {
	const body = "harmless response larger than the inspection limit"
	for _, tc := range []struct {
		name       string
		failMode   string
		wantMode   string
		wantStatus int
		wantAction string
	}{
		{name: "default is observe", failMode: "", wantMode: config.ResponseFailModeObserve, wantStatus: http.StatusOK, wantAction: "log"},
		{name: "closed blocks", failMode: config.ResponseFailModeClosed, wantMode: config.ResponseFailModeClosed, wantStatus: http.StatusForbidden, wantAction: "block"},
		{name: "observe logs without blocking", failMode: config.ResponseFailModeObserve, wantMode: config.ResponseFailModeObserve, wantStatus: http.StatusOK, wantAction: "log"},
		{name: "open keeps pass-through", failMode: config.ResponseFailModeOpen, wantMode: config.ResponseFailModeOpen, wantStatus: http.StatusOK, wantAction: "log"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, body)
			}))
			defer upstream.Close()

			cfg := config.Default()
			cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
			cfg.Sites[0].WAF.Mode = "block"
			cfg.Sites[0].WAF.Response.Enabled = true
			cfg.Sites[0].WAF.Response.MaxBodyBytes = 8
			cfg.Sites[0].WAF.Response.SensitivePatterns = []string{"known-secret"}
			cfg.Sites[0].WAF.Response.Inspection.FailMode = tc.failMode
			cfg.Protection.IP.Whitelist = nil
			cfg.Protection.IP.Blacklist = nil
			cfg.Protection.RateLimit.Enabled = false

			sink := &captureSink{}
			server, err := NewServer(&cfg, engine.NewPipeline(), sink)
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()

			recorder := httptest.NewRecorder()
			server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/", nil))
			if recorder.Code != tc.wantStatus {
				t.Fatalf("fail_mode=%q status=%d body=%q", tc.failMode, recorder.Code, recorder.Body.String())
			}
			if tc.wantStatus == http.StatusOK && recorder.Body.String() != body {
				t.Fatalf("fail_mode=%q truncated the response: %q", tc.failMode, recorder.Body.String())
			}
			if tc.wantStatus != http.StatusOK && strings.Contains(recorder.Body.String(), body) {
				t.Fatalf("fail_mode=%q leaked the uninspected upstream body", tc.failMode)
			}
			if len(sink.entries) != 1 {
				t.Fatalf("fail_mode=%q log entries = %+v", tc.failMode, sink.entries)
			}
			entry := sink.entries[0]
			if entry.DetectorID != "response.inspector" || entry.Action != tc.wantAction {
				t.Fatalf("fail_mode=%q log entry = %+v", tc.failMode, entry)
			}
			if got, _ := entry.Metadata["response_fail_mode"].(string); got != tc.wantMode {
				t.Fatalf("fail_mode=%q logged response_fail_mode=%q, want %q", tc.failMode, got, tc.wantMode)
			}
		})
	}
}

func TestServerBlocksTamperedUpstreamResponseInline(t *testing.T) {
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits++
		_, _ = w.Write([]byte("changed"))
	}))
	defer upstream.Close()

	cfg := tamperServerConfig(t, upstream.URL, "/protected", []byte("clean"))
	sink := &captureSink{}
	server, err := NewServer(&cfg, engine.NewPipeline(), sink)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/protected", nil))
	if recorder.Code != http.StatusForbidden || upstreamHits != 1 {
		t.Fatalf("tampered response code=%d upstreamHits=%d body=%q", recorder.Code, upstreamHits, recorder.Body.String())
	}
	if len(sink.entries) != 1 || sink.entries[0].DetectorID != "protection.tamper" || sink.entries[0].Action != "block" {
		t.Fatalf("tamper event was not logged as a block: %+v", sink.entries)
	}
}

func TestServerTamperSnapshotUsesPublicURLAcrossRewrite(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/new/item" {
			t.Errorf("upstream path = %q, want /new/item", r.URL.Path)
		}
		_, _ = w.Write([]byte("changed"))
	}))
	defer upstream.Close()

	cfg := tamperServerConfig(t, upstream.URL, "/old/item", []byte("clean"))
	cfg.Sites[0].WAF.Rewrite = []config.RewriteRuleConfig{{
		ID: "public-to-upstream", Pattern: "^/old/(.*)$", Replacement: "/new/$1", Enabled: true,
	}}
	server, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/old/item", nil))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("rewritten tampered response code=%d body=%q", recorder.Code, recorder.Body.String())
	}
}

func TestServerChecksTamperSnapshotOnCacheHit(t *testing.T) {
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits++
		_, _ = w.Write([]byte("upstream"))
	}))
	defer upstream.Close()

	cfg := tamperServerConfig(t, upstream.URL, "/assets/app.js", []byte("clean"))
	server, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	seedRequest := httptest.NewRequest(http.MethodGet, "http://localhost/assets/app.js", nil)
	server.edgeRuntime.Load().cache.Store(seedRequest, edge.CapturedResponse{
		Status: http.StatusOK, Header: make(http.Header), Body: []byte("changed"),
	})

	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost/assets/app.js", nil))
	if recorder.Code != http.StatusForbidden || upstreamHits != 0 {
		t.Fatalf("cached tamper code=%d upstreamHits=%d body=%q", recorder.Code, upstreamHits, recorder.Body.String())
	}
}

func tamperServerConfig(t *testing.T, upstreamURL, resourceURL string, cleanBody []byte) config.Config {
	t.Helper()
	key := []byte("01234567890123456789012345678901")
	snapshot, err := tamper.Capture(key, resourceURL, cleanBody, time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstreamURL, Weight: 1}}
	cfg.Sites[0].WAF.Response.Enabled = true
	cfg.Sites[0].WAF.Response.MaxBodyBytes = 1 << 20
	cfg.Sites[0].WAF.Response.SensitivePatterns = []string{"DO-NOT-MATCH"}
	cfg.Sites[0].WAF.Response.TamperKey = string(key)
	cfg.Sites[0].WAF.Response.TamperSnapshots = []config.TamperSnapshotConfig{{
		URL: snapshot.URL, MAC: snapshot.MAC, Size: snapshot.Size, CapturedAt: snapshot.CapturedAt,
	}}
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil
	cfg.Protection.RateLimit.Enabled = false
	return cfg
}

type noopSink struct{}

func (noopSink) Write(context.Context, *storage.LogEntry) error { return nil }
func (noopSink) Query(context.Context, storage.LogFilter) ([]storage.LogEntry, int64, error) {
	return nil, 0, nil
}
func (noopSink) Flush(context.Context) error { return nil }
func (noopSink) Close() error                { return nil }

type proxyTestClock struct{ now time.Time }

func (c proxyTestClock) Now() time.Time { return c.now }

func TestServerUsesInjectedClockForLogTimestamp(t *testing.T) {
	cfg := config.Default()
	sink := &captureSink{}
	now := time.Date(2026, time.July, 15, 12, 0, 0, 0, time.UTC)
	server, err := NewServerWithClock(&cfg, engine.NewPipeline(), sink, proxyTestClock{now: now})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	started := time.Now()
	server.writeLog(context.Background(), &engine.RequestContext{
		Request: req, TraceID: "clock-test", SiteID: "default", ClientIP: "203.0.113.10", Metadata: map[string]any{},
	}, "pass", http.StatusOK, started, nil)
	if len(sink.entries) != 1 {
		t.Fatalf("log entries = %d, want 1", len(sink.entries))
	}
	if got := sink.entries[0].Timestamp; !got.Equal(now) {
		t.Fatalf("log timestamp = %v, want %v", got, now)
	}
	if got := sink.entries[0].Latency; got < 0 || got > time.Second {
		t.Fatalf("log latency = %v, want monotonic elapsed time under one second", got)
	}
}

func TestWriteLogSkipsPlainAccessWhenSiteDisabled(t *testing.T) {
	cfg := config.Default()
	if len(cfg.Sites) == 0 {
		t.Fatal("default config needs a site")
	}
	off := false
	cfg.Sites[0].WAF.AccessLogEnabled = &off
	sink := &captureSink{}
	server, err := NewServerWithClock(&cfg, engine.NewPipeline(), sink, proxyTestClock{now: time.Now().UTC()})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://example.test/health", nil)
	started := time.Now()
	ctx := &engine.RequestContext{
		Request: req, TraceID: "access-off", SiteID: cfg.Sites[0].ID, ClientIP: "203.0.113.20", Metadata: map[string]any{},
	}
	server.writeLog(context.Background(), ctx, "pass", http.StatusOK, started, nil)
	if len(sink.entries) != 0 {
		t.Fatalf("expected plain access log dropped, got %d", len(sink.entries))
	}
	// Security blocks still write.
	server.writeLog(context.Background(), ctx, "block", http.StatusForbidden, started, &storage.LogEntry{
		Category: "sqli", Severity: "high", DetectorID: "sql", Message: "blocked",
	})
	if len(sink.entries) != 1 || sink.entries[0].Action != "block" {
		t.Fatalf("expected block log kept, got %+v", sink.entries)
	}
}

func TestSiteAccessLogEnabledDefaultsOnForEmptySiteID(t *testing.T) {
	off := false
	set := &siteRuntimeSet{byID: map[string]*siteRuntime{
		"disabled": {site: config.SiteConfig{ID: "disabled", WAF: config.WAFConfig{AccessLogEnabled: &off}}},
	}}
	server := &Server{}
	server.siteRuntimes.Store(set)
	if !server.siteAccessLogEnabled("") {
		t.Fatal("empty site id must deterministically default access logging on")
	}
}

type captureSink struct {
	entries []*storage.LogEntry
}

func (s *captureSink) Write(_ context.Context, entry *storage.LogEntry) error {
	s.entries = append(s.entries, entry)
	return nil
}

func (s *captureSink) Query(context.Context, storage.LogFilter) ([]storage.LogEntry, int64, error) {
	return nil, 0, nil
}

func (s *captureSink) Flush(context.Context) error { return nil }
func (s *captureSink) Close() error                { return nil }

type staticDetector struct {
	result   *engine.DetectionResult
	priority int
}

type incompleteInputError struct{}

func (incompleteInputError) Error() string            { return "test input coverage incomplete" }
func (incompleteInputError) AnalysisIncomplete() bool { return true }
func (incompleteInputError) IncompleteReason() string { return "test_input_incomplete" }

type incompleteInputDetector struct{}

func (incompleteInputDetector) ID() string    { return "test.incomplete" }
func (incompleteInputDetector) Name() string  { return "Incomplete Input Detector" }
func (incompleteInputDetector) Priority() int { return 290 }
func (incompleteInputDetector) Detect(context.Context, *engine.RequestContext) (*engine.DetectionResult, error) {
	return nil, incompleteInputError{}
}

func (d staticDetector) ID() string   { return "test.semantic" }
func (d staticDetector) Name() string { return "Test Semantic Detector" }
func (d staticDetector) Priority() int {
	if d.priority != 0 {
		return d.priority
	}
	return 1
}
func (d staticDetector) Detect(context.Context, *engine.RequestContext) (*engine.DetectionResult, error) {
	return d.result, nil
}

func newPolicyTestServer(t *testing.T, level string, result *engine.DetectionResult) (*Server, *captureSink, func()) {
	t.Helper()
	return newPolicyTestServerWithDetectors(t, level, staticDetector{result: result})
}

// overBudgetDetector never finishes before the pipeline's detection budget
// elapses, which is the only way to reach finalizeBudgetExhausted — the code
// path that applies the open/observe/closed fail-mode. A stub that simply
// returns a DetectionResult skips it entirely, so tests built on
// staticDetector do not actually exercise the budget policy.
type overBudgetDetector struct{}

func (overBudgetDetector) ID() string   { return "test.over-budget" }
func (overBudgetDetector) Name() string { return "Over-Budget Detector" }
func (overBudgetDetector) Priority() int {
	return 1
}
func (overBudgetDetector) Detect(ctx context.Context, _ *engine.RequestContext) (*engine.DetectionResult, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(2 * time.Second):
		return nil, context.DeadlineExceeded
	}
}

func newPolicyTestServerWithDetectors(t *testing.T, level string, detectors ...engine.Detector) (*Server, *captureSink, func()) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
	cfg.Protection.Policy.WebAttack = level
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil
	cfg.Protection.RateLimit.Enabled = false
	sink := &captureSink{}
	server, err := NewServer(&cfg, engine.NewPipeline(detectors...), sink)
	if err != nil {
		upstream.Close()
		t.Fatal(err)
	}
	return server, sink, upstream.Close
}

func newThreatIntelTestServer(t *testing.T, level string, intel []config.ThreatIntelConfig, whitelist []string) (*Server, *captureSink, func()) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
	cfg.Sites[0].WAF.AccessControl.TrustedProxyProviders = map[string][]string{
		"nginx": {"192.0.2.1"},
	}
	cfg.Protection.Policy.ThreatIntel = level
	cfg.Protection.IP.ThreatIntel = intel
	cfg.Protection.IP.Whitelist = whitelist
	cfg.Protection.IP.Blacklist = nil
	cfg.Protection.RateLimit.Enabled = false
	sink := &captureSink{}
	server, err := NewServer(&cfg, engine.NewPipeline(), sink)
	if err != nil {
		upstream.Close()
		t.Fatal(err)
	}
	return server, sink, upstream.Close
}

func newBotCCTestServer(t *testing.T, level string, configure func(*config.Config)) (*Server, *captureSink, func()) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
	cfg.Protection.Policy.BotCC = level
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil
	if configure != nil {
		configure(&cfg)
	}
	sink := &captureSink{}
	server, err := NewServer(&cfg, engine.NewPipeline(), sink)
	if err != nil {
		upstream.Close()
		t.Fatal(err)
	}
	return server, sink, upstream.Close
}

func newAPISecurityTestServer(t *testing.T, level string, configure func(*config.Config)) (*Server, *captureSink, func()) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
	cfg.Protection.Policy.APISecurity = level
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil
	cfg.Protection.RateLimit.Enabled = false
	cfg.Protection.Bot.Enabled = false
	cfg.APISec.Enabled = true
	cfg.APISec.Validation.Enabled = false
	cfg.APISec.Validation.Schemas = nil
	cfg.APISec.RateLimits = nil
	if configure != nil {
		configure(&cfg)
	}
	sink := &captureSink{}
	server, err := NewServer(&cfg, engine.NewPipeline(), sink)
	if err != nil {
		upstream.Close()
		t.Fatal(err)
	}
	return server, sink, upstream.Close
}

func testJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{"alg": "none", "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload) + "."
}

func testHMACJWT(t *testing.T, secret string, claims map[string]any) string {
	t.Helper()
	if claims == nil {
		claims = map[string]any{}
	}
	if _, ok := claims["exp"]; !ok {
		claims["exp"] = time.Now().Add(time.Hour).Unix()
	}
	header, err := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestBotBehaviorVerifyEndpointBypassesWAFAndUpstream(t *testing.T) {
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { upstreamHits++; w.WriteHeader(http.StatusNoContent) }))
	defer upstream.Close()
	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
	cfg.Protection.Bot.Secret = strings.Repeat("s", 48)
	cfg.Protection.IP.Whitelist, cfg.Protection.IP.Blacklist = nil, nil
	server, err := NewServer(&cfg, engine.NewPipeline(semantic.NewSQLDetector("block")), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		req := httptest.NewRequest(method, "http://localhost"+botBehaviorVerifyPath+"?q=%27%20OR%201%3D1", nil)
		rec := httptest.NewRecorder()
		server.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodPost {
			t.Fatalf("method %s status=%d allow=%q", method, rec.Code, rec.Header().Get("Allow"))
		}
	}
	req := httptest.NewRequest(http.MethodPost, "http://localhost"+botBehaviorVerifyPath, strings.NewReader(`{"token":"unknown"}`))
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown token status=%d body=%q", rec.Code, rec.Body.String())
	}
	if upstreamHits != 0 {
		t.Fatalf("verify endpoint reached upstream %d times", upstreamHits)
	}
}

func TestBotBehaviorVerifyEndpointRejectsBodiesOver64KiB(t *testing.T) {
	cfg := config.Default()
	cfg.Protection.Bot.Secret = strings.Repeat("s", 48)
	cfg.Protection.IP.Whitelist, cfg.Protection.IP.Blacklist = nil, nil
	server, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	for _, chunked := range []bool{false, true} {
		req := httptest.NewRequest(http.MethodPost, "http://localhost"+botBehaviorVerifyPath, strings.NewReader(`{"token":"`+strings.Repeat("x", 64<<10)+`"}`))
		if chunked {
			req.ContentLength = -1
		}
		rec := httptest.NewRecorder()
		server.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("chunked=%v status=%d", chunked, rec.Code)
		}
	}
}

func TestRequestIsHTTPSTrustsForwardedProtoOnlyFromTrustedProxy(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://localhost/", nil)
	req.RemoteAddr = "192.0.2.10:1234"
	req.Header.Set("X-Forwarded-Proto", "https")
	if requestIsHTTPS(req, nil) {
		t.Fatal("untrusted forwarded proto was accepted")
	}
	if !requestIsHTTPS(req, []string{"192.0.2.0/24"}) {
		t.Fatal("trusted forwarded proto was rejected")
	}
	req.Header.Set("X-Forwarded-Proto", "http")
	if requestIsHTTPS(req, []string{"192.0.2.0/24"}) {
		t.Fatal("forwarded http was treated as secure")
	}
}

// newSemanticPolicyServer wires the real semantic analyzer so the action policy
// is exercised end to end: detection (severity/confidence) is produced by the
// analyzer, and only the mapping onto block/challenge/log is configured.
func newSemanticPolicyServer(t *testing.T, configure func(*config.Config)) (*Server, *captureSink) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(upstream.Close)
	cfg := config.Default()
	cfg.Sites[0].Upstreams = []config.UpstreamConfig{{Address: upstream.URL, Weight: 1}}
	cfg.Protection.IP.Whitelist = nil
	cfg.Protection.IP.Blacklist = nil
	cfg.Protection.RateLimit.Enabled = false
	cfg.Protection.Bot.Enabled = false
	cfg.APISec.Enabled = false
	if configure != nil {
		configure(&cfg)
	}
	sink := &captureSink{}
	server, err := NewServer(&cfg, engine.NewPipeline(semantic.NewAnalyzer("block", 3)), sink)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return server, sink
}

func serveSemanticPolicyRequest(t *testing.T, server *Server, target string) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://localhost"+target, nil))
	return recorder
}

func policyDecisionFromSink(t *testing.T, sink *captureSink) (string, webAttackPolicyDecision) {
	t.Helper()
	if len(sink.entries) != 1 {
		t.Fatalf("expected exactly one log entry, got %d: %#v", len(sink.entries), sink.entries)
	}
	decision, ok := sink.entries[0].Metadata["waf_policy_decision"].(webAttackPolicyDecision)
	if !ok {
		t.Fatalf("missing waf policy decision metadata: %#v", sink.entries[0].Metadata)
	}
	return sink.entries[0].Action, decision
}

const (
	// The analyzer scores this at 0.905 (high severity): above the smart base
	// 0.85 but below a 0.97 search-route block threshold.
	unionSelectQuery = "/search?q=This+article+explains+how+to+use+UNION+SELECT+1%2C2%2C3+in+your+database+queries"
	unionSelectAdmin = "/admin?q=This+article+explains+how+to+use+UNION+SELECT+1%2C2%2C3+in+your+database+queries"
	// The analyzer scores this at 0.955: above the smart base and above the
	// search-route block threshold of 0.97? No — below it, so still relaxed.
	tautologyQuery = "/search?q=%27+OR+1%3D1--"
	tautologyAdmin = "/admin?q=%27+OR+1%3D1--"
)

func TestSemanticActionThresholdsRelaxSearchRoute(t *testing.T) {
	server, sink := newSemanticPolicyServer(t, func(cfg *config.Config) {
		cfg.Protection.Policy.WebAttack = config.ProtectionLevelSmart
		cfg.Sites[0].WAF.SemanticPolicy.RouteOverrides = []config.SemanticRouteOverride{{
			Path:      `^/search$`,
			Params:    []string{"q"},
			Block:     0.97,
			Challenge: 0.90,
		}}
	})

	serveSemanticPolicyRequest(t, server, unionSelectQuery)
	action, decision := policyDecisionFromSink(t, sink)
	if action != engine.ActionChallenge.String() {
		t.Fatalf("confidence 0.905 with block=0.97 challenge=0.90 must be challenged, got %q (%s)", action, decision.Reason)
	}
	if decision.RouteOverride != `^/search$` || decision.BlockThreshold != 0.97 || decision.ChallengeThreshold != 0.90 {
		t.Fatalf("decision did not report the resolved search ladder: %#v", decision)
	}
	if decision.ResultConfidence < 0.90 || decision.ResultConfidence >= 0.97 {
		t.Fatalf("test payload confidence moved out of the challenge band: %v", decision.ResultConfidence)
	}
}

func TestSemanticActionThresholdsKeepAdminRouteBlocking(t *testing.T) {
	server, sink := newSemanticPolicyServer(t, func(cfg *config.Config) {
		cfg.Protection.Policy.WebAttack = config.ProtectionLevelSmart
		cfg.Sites[0].WAF.SemanticPolicy.RouteOverrides = []config.SemanticRouteOverride{{
			Path:      `^/search$`,
			Params:    []string{"q"},
			Block:     0.97,
			Challenge: 0.90,
		}}
	})

	recorder := serveSemanticPolicyRequest(t, server, unionSelectAdmin)
	action, decision := policyDecisionFromSink(t, sink)
	if action != engine.ActionBlock.String() || recorder.Code != http.StatusForbidden {
		t.Fatalf("/admin must keep blocking at the 0.85 base: action=%q code=%d (%s)", action, recorder.Code, decision.Reason)
	}
	if decision.RouteOverride != "" || decision.BlockThreshold != 0.85 {
		t.Fatalf("/admin must not inherit the search override: %#v", decision)
	}
}

// The next two tests are the same payload pair on two routes. Detection output
// is identical (the analyzer is untouched); only the route decides the action,
// which is exactly what "route policy, not classifier change" must mean.
func TestSemanticActionThresholdsRouteScopedNotClassifierScoped(t *testing.T) {
	newServer := func() (*Server, *captureSink) {
		return newSemanticPolicyServer(t, func(cfg *config.Config) {
			cfg.Protection.Policy.WebAttack = config.ProtectionLevelSmart
			cfg.Sites[0].WAF.SemanticPolicy.RouteOverrides = []config.SemanticRouteOverride{{
				Path:      `^/search$`,
				Params:    []string{"q"},
				Block:     0.97,
				Challenge: 0.90,
			}}
		})
	}

	searchServer, searchSink := newServer()
	serveSemanticPolicyRequest(t, searchServer, tautologyQuery)
	searchAction, searchDecision := policyDecisionFromSink(t, searchSink)

	adminServer, adminSink := newServer()
	adminRecorder := serveSemanticPolicyRequest(t, adminServer, tautologyAdmin)
	adminAction, adminDecision := policyDecisionFromSink(t, adminSink)

	if searchAction == engine.ActionBlock.String() {
		t.Fatalf("search route must not block the tautology payload: %#v", searchDecision)
	}
	if adminAction != engine.ActionBlock.String() || adminRecorder.Code != http.StatusForbidden {
		t.Fatalf("admin route must block the same payload: action=%q code=%d", adminAction, adminRecorder.Code)
	}
	if searchDecision.ResultConfidence != adminDecision.ResultConfidence || searchDecision.DetectorID != adminDecision.DetectorID {
		t.Fatalf("detection changed between routes: search=%#v admin=%#v", searchDecision, adminDecision)
	}
}

func TestSemanticActionThresholdsDefaultKeepsBlocking(t *testing.T) {
	server, sink := newSemanticPolicyServer(t, func(cfg *config.Config) {
		cfg.Protection.Policy.WebAttack = config.ProtectionLevelSmart
	})

	recorder := serveSemanticPolicyRequest(t, server, tautologyQuery)
	action, decision := policyDecisionFromSink(t, sink)
	if action != engine.ActionBlock.String() || recorder.Code != http.StatusForbidden {
		t.Fatalf("unconfigured site must keep blocking: action=%q code=%d (%s)", action, recorder.Code, decision.Reason)
	}
	if decision.BlockThreshold != 0.85 || decision.RouteOverride != "" || decision.ActionOverride != "" {
		t.Fatalf("unconfigured site must use the web_attack preset unchanged: %#v", decision)
	}
}

func TestSemanticActionThresholdsObserveOverrideOnlyLogs(t *testing.T) {
	server, sink := newSemanticPolicyServer(t, func(cfg *config.Config) {
		cfg.Protection.Policy.WebAttack = config.ProtectionLevelSmart
		cfg.Sites[0].WAF.SemanticPolicy.RouteOverrides = []config.SemanticRouteOverride{{
			Path:   `^/search$`,
			Action: config.SemanticActionObserve,
		}}
	})

	recorder := serveSemanticPolicyRequest(t, server, tautologyQuery)
	action, decision := policyDecisionFromSink(t, sink)
	if action != engine.ActionLog.String() || recorder.Code != http.StatusOK {
		t.Fatalf("observe override must forward the request: action=%q code=%d (%s)", action, recorder.Code, decision.Reason)
	}
	if strings.TrimSpace(recorder.Body.String()) != "ok" {
		t.Fatalf("observe override did not reach the upstream: body=%q", recorder.Body.String())
	}
	if decision.ActionOverride != config.SemanticActionObserve {
		t.Fatalf("decision did not report the observe override: %#v", decision)
	}
}

func TestSemanticActionThresholdsChallengeOverrideForcesChallenge(t *testing.T) {
	server, sink := newSemanticPolicyServer(t, func(cfg *config.Config) {
		cfg.Protection.Policy.WebAttack = config.ProtectionLevelSmart
		cfg.Sites[0].WAF.SemanticPolicy.RouteOverrides = []config.SemanticRouteOverride{{
			Path:   `^/search$`,
			Action: config.SemanticActionChallenge,
		}}
	})

	serveSemanticPolicyRequest(t, server, tautologyQuery)
	action, decision := policyDecisionFromSink(t, sink)
	if action != engine.ActionChallenge.String() {
		t.Fatalf("challenge override must force a challenge: action=%q (%s)", action, decision.Reason)
	}
}

func TestSemanticActionThresholdsParamScope(t *testing.T) {
	// params=[other] must not apply to a hit reported for q, so the base
	// 0.85 threshold still blocks.
	server, sink := newSemanticPolicyServer(t, func(cfg *config.Config) {
		cfg.Protection.Policy.WebAttack = config.ProtectionLevelSmart
		cfg.Sites[0].WAF.SemanticPolicy.RouteOverrides = []config.SemanticRouteOverride{{
			Path:   `^/search$`,
			Params: []string{"other"},
			Block:  0.97,
		}}
	})

	serveSemanticPolicyRequest(t, server, tautologyQuery)
	action, decision := policyDecisionFromSink(t, sink)
	if action != engine.ActionBlock.String() {
		t.Fatalf("param-scoped override leaked to another parameter: action=%q (%s)", action, decision.Reason)
	}
	if decision.RouteOverride != "" {
		t.Fatalf("param-scoped override must not match: %#v", decision)
	}
}

func TestSemanticActionThresholdsWholePathOverrideIgnoresParams(t *testing.T) {
	server, sink := newSemanticPolicyServer(t, func(cfg *config.Config) {
		cfg.Protection.Policy.WebAttack = config.ProtectionLevelSmart
		cfg.Sites[0].WAF.SemanticPolicy.RouteOverrides = []config.SemanticRouteOverride{{
			Path:      `^/search$`,
			Block:     0.97,
			Challenge: 0.90,
		}}
	})

	serveSemanticPolicyRequest(t, server, unionSelectQuery)
	action, decision := policyDecisionFromSink(t, sink)
	if action != engine.ActionChallenge.String() {
		t.Fatalf("path-only override must apply to any parameter: action=%q (%s)", action, decision.Reason)
	}
	if decision.RouteOverride != `^/search$` {
		t.Fatalf("path-only override did not match: %#v", decision)
	}
}

func TestSemanticActionThresholdsSiteWideLadder(t *testing.T) {
	// A site-wide ladder with block above the analyzer's confidence relaxes
	// every route; the aggregate risk escalation must not silently re-block.
	server, sink := newSemanticPolicyServer(t, func(cfg *config.Config) {
		cfg.Protection.Policy.WebAttack = config.ProtectionLevelSmart
		cfg.Sites[0].WAF.SemanticPolicy.ActionThresholds = config.SemanticActionThresholds{
			Block:     0.99,
			Challenge: 0.90,
			Log:       0.65,
		}
	})

	serveSemanticPolicyRequest(t, server, tautologyQuery)
	action, decision := policyDecisionFromSink(t, sink)
	if action != engine.ActionChallenge.String() {
		t.Fatalf("site ladder must map 0.955 to challenge, got %q (%s)", action, decision.Reason)
	}
	if decision.BlockThreshold != 0.99 || decision.ChallengeThreshold != 0.90 || decision.LogThreshold != 0.65 {
		t.Fatalf("decision did not report the site ladder: %#v", decision)
	}
}

func TestResolveWebAttackLadderInheritance(t *testing.T) {
	reqCtx := func(path, param string) *engine.RequestContext {
		req := httptest.NewRequest(http.MethodGet, "http://localhost"+path, nil)
		ctx, err := engine.NewRequestContextDeferredBody(req, "default", nil, 1<<20)
		if err != nil {
			t.Fatalf("request context: %v", err)
		}
		if param != "" {
			ctx.Metadata["review_candidate"] = map[string]any{"name": param}
		}
		return ctx
	}

	t.Run("preset only", func(t *testing.T) {
		ladder := resolveWebAttackLadder(config.ProtectionLevelSmart, config.SemanticPolicyConfig{}, reqCtx("/search", "q"))
		if ladder.Explicit || ladder.Block != 0.85 || ladder.Challenge != 0.85 || ladder.Log != 0 || ladder.Action != "" {
			t.Fatalf("unexpected preset ladder: %+v", ladder)
		}
	})

	t.Run("site ladder then route override", func(t *testing.T) {
		policy := config.SemanticPolicyConfig{
			ActionThresholds: config.SemanticActionThresholds{Block: 0.92, Challenge: 0.85, Log: 0.65},
			RouteOverrides: []config.SemanticRouteOverride{{
				Path: `^/search$`, Params: []string{"q"}, Block: 0.97, Challenge: 0.90,
			}},
		}
		ladder := resolveWebAttackLadder(config.ProtectionLevelSmart, policy, reqCtx("/search", "q"))
		if !ladder.Explicit || ladder.Block != 0.97 || ladder.Challenge != 0.90 || ladder.Log != 0.65 || ladder.RoutePath != `^/search$` {
			t.Fatalf("route override did not refine the site ladder: %+v", ladder)
		}
	})

	t.Run("route override inherits unset rungs", func(t *testing.T) {
		policy := config.SemanticPolicyConfig{
			ActionThresholds: config.SemanticActionThresholds{Log: 0.65},
			RouteOverrides:   []config.SemanticRouteOverride{{Path: `^/search$`, Block: 0.97}},
		}
		ladder := resolveWebAttackLadder(config.ProtectionLevelSmart, policy, reqCtx("/search", "q"))
		if ladder.Block != 0.97 || ladder.Challenge != 0.97 || ladder.Log != 0.65 {
			t.Fatalf("raising block must pull the inherited challenge rung with it: %+v", ladder)
		}
	})

	t.Run("invalid pattern is skipped without panicking", func(t *testing.T) {
		policy := config.SemanticPolicyConfig{
			RouteOverrides: []config.SemanticRouteOverride{{Path: `^/search(`, Block: 0.97}},
		}
		ladder := resolveWebAttackLadder(config.ProtectionLevelSmart, policy, reqCtx("/search", "q"))
		if ladder.RoutePath != "" || ladder.Block != 0.85 {
			t.Fatalf("invalid pattern must not apply: %+v", ladder)
		}
	})

	t.Run("normalized path falls back to the request URL", func(t *testing.T) {
		policy := config.SemanticPolicyConfig{
			RouteOverrides: []config.SemanticRouteOverride{{Path: `^/search$`, Block: 0.97}},
		}
		ctx := reqCtx("/search", "q")
		ctx.NormalizedPath = ""
		ladder := resolveWebAttackLadder(config.ProtectionLevelSmart, policy, ctx)
		if ladder.RoutePath != `^/search$` {
			t.Fatalf("empty NormalizedPath must fall back to Request.URL.Path: %+v", ladder)
		}
	})

	t.Run("nil context uses the preset", func(t *testing.T) {
		policy := config.SemanticPolicyConfig{
			RouteOverrides: []config.SemanticRouteOverride{{Path: `.*`, Block: 0.97}},
		}
		ladder := resolveWebAttackLadder(config.ProtectionLevelSmart, policy, nil)
		if ladder.RoutePath != "" || ladder.Block != 0.85 {
			t.Fatalf("nil context must not match a route override: %+v", ladder)
		}
	})
}

func TestSemanticActionThresholdsOverridePinsActionWithoutLadder(t *testing.T) {
	// A pinned action must not fall through to a block when the ladder would
	// otherwise block: "challenge this route" means no hard block there.
	high := &engine.DetectionResult{
		Detected:   true,
		DetectorID: "test.semantic",
		Category:   "sqli",
		Severity:   engine.SeverityHigh,
		Action:     engine.ActionBlock,
		Confidence: 0.99,
		Message:    "test detection",
	}
	site := config.Default().Sites[0]
	site.WAF.SemanticPolicy.RouteOverrides = []config.SemanticRouteOverride{{
		Path:   `^/search$`,
		Action: config.SemanticActionChallenge,
	}}
	req := httptest.NewRequest(http.MethodGet, "http://localhost/search?q=1", nil)
	ctx, err := engine.NewRequestContextDeferredBody(req, site.ID, nil, 1<<20)
	if err != nil {
		t.Fatal(err)
	}

	decision := evaluateWebAttackPolicyForSite(config.ProtectionLevelSmart, high, nil, site, ctx)
	if decision.Action != engine.ActionChallenge.String() {
		t.Fatalf("challenge override must pin challenge, got %q (%s)", decision.Action, decision.Reason)
	}

	// The preset severity gate still applies: a low-severity hit cannot be
	// promoted into a challenge by the override, and must not become a block.
	low := *high
	low.Severity = engine.SeverityLow
	decision = evaluateWebAttackPolicyForSite(config.ProtectionLevelSmart, &low, nil, site, ctx)
	if decision.Action != engine.ActionLog.String() {
		t.Fatalf("challenge override must not promote a below-minimum severity hit, got %q", decision.Action)
	}

	// Without the override the same hit blocks.
	plain := config.Default().Sites[0]
	decision = evaluateWebAttackPolicyForSite(config.ProtectionLevelSmart, high, nil, plain, ctx)
	if decision.Action != engine.ActionBlock.String() {
		t.Fatalf("unconfigured site must block, got %q", decision.Action)
	}
}

func TestSemanticActionLadderRungs(t *testing.T) {
	site := config.Default().Sites[0]
	site.WAF.SemanticPolicy.ActionThresholds = config.SemanticActionThresholds{Block: 0.92, Challenge: 0.85, Log: 0.65}
	result := func(severity engine.Severity, confidence float64) *engine.DetectionResult {
		return &engine.DetectionResult{
			Detected:   true,
			DetectorID: "test.semantic",
			Category:   "sqli",
			Severity:   severity,
			Action:     engine.ActionBlock,
			Confidence: confidence,
			Message:    "test detection",
		}
	}

	cases := []struct {
		name       string
		level      string
		severity   engine.Severity
		confidence float64
		want       string
	}{
		{"block rung", config.ProtectionLevelSmart, engine.SeverityHigh, 0.93, engine.ActionBlock.String()},
		{"challenge rung", config.ProtectionLevelSmart, engine.SeverityHigh, 0.90, engine.ActionChallenge.String()},
		{"log rung", config.ProtectionLevelSmart, engine.SeverityHigh, 0.70, engine.ActionLog.String()},
		{"below log rung", config.ProtectionLevelSmart, engine.SeverityHigh, 0.50, engine.ActionLog.String()},
		// The ladder raises the bar for blocking: a hit that the 0.85 preset
		// would block is only challenged once block=0.92.
		{"raised block relaxes a preset block", config.ProtectionLevelSmart, engine.SeverityHigh, 0.86, engine.ActionChallenge.String()},
		// Severity still gates the block rung.
		{"severity below preset minimum", config.ProtectionLevelSmart, engine.SeverityLow, 0.99, engine.ActionChallenge.String()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decision := evaluateWebAttackPolicyForSite(tc.level, result(tc.severity, tc.confidence), nil, site, nil)
			if decision.Action != tc.want {
				t.Fatalf("confidence %v severity %s -> %q, want %q (%s)", tc.confidence, tc.severity, decision.Action, tc.want, decision.Reason)
			}
		})
	}

	t.Run("protection off keeps logging", func(t *testing.T) {
		decision := evaluateWebAttackPolicyForSite(config.ProtectionLevelOff, result(engine.SeverityCritical, 0.99), nil, site, nil)
		if decision.Action != engine.ActionLog.String() {
			t.Fatalf("web_attack=off must not act on a hit, got %q", decision.Action)
		}
	})

	t.Run("detector pass is never escalated by the ladder", func(t *testing.T) {
		pass := result(engine.SeverityCritical, 0.99)
		pass.Action = engine.ActionPass
		decision := evaluateWebAttackPolicyForSite(config.ProtectionLevelSmart, pass, nil, site, nil)
		if decision.Action != engine.ActionLog.String() {
			t.Fatalf("detector pass must stay a pass, got %q", decision.Action)
		}
	})
}

func TestSemanticActionThresholdsBlockOnlyOverrideLogs(t *testing.T) {
	// Raising block alone leaves no challenge band (the preset has none), so a
	// hit between the base 0.85 and the 0.97 route block must only be logged.
	server, sink := newSemanticPolicyServer(t, func(cfg *config.Config) {
		cfg.Protection.Policy.WebAttack = config.ProtectionLevelSmart
		cfg.Sites[0].WAF.SemanticPolicy.RouteOverrides = []config.SemanticRouteOverride{{
			Path:  `^/search$`,
			Block: 0.97,
		}}
	})

	recorder := serveSemanticPolicyRequest(t, server, unionSelectQuery)
	action, decision := policyDecisionFromSink(t, sink)
	if action != engine.ActionLog.String() || recorder.Code != http.StatusOK {
		t.Fatalf("block-only override must only log: action=%q code=%d (%s)", action, recorder.Code, decision.Reason)
	}
	if decision.BlockThreshold != 0.97 || decision.ChallengeThreshold != 0.97 || decision.LogThreshold != 0 {
		t.Fatalf("unexpected resolved ladder: %#v", decision)
	}
}

func TestSemanticActionThresholdsLogRungSuppressesAggregateEscalation(t *testing.T) {
	// An explicit log rung is the operator's answer for weak signals: the
	// aggregate risk score must not escalate them back to a block.
	site := config.Default().Sites[0]
	site.WAF.SemanticPolicy.ActionThresholds = config.SemanticActionThresholds{Log: 0.90}
	weak := engine.DetectionResult{
		Detected:   true,
		DetectorID: "semantic.analyzer.sqli",
		Category:   "sqli",
		Severity:   engine.SeverityHigh,
		Action:     engine.ActionBlock,
		Confidence: 0.60,
		Payload:    "id=1 or 1=1",
	}
	other := weak
	other.DetectorID = "semantic.xss"
	other.Category = "xss"
	other.Payload = "<script>alert(1)</script>"
	third := weak
	third.DetectorID = "semantic.lfi"
	third.Category = "lfi"
	third.Payload = "../../etc/passwd"
	results := []engine.DetectionResult{weak, other, third}

	decision := evaluateWebAttackPolicyForSite(config.ProtectionLevelSmart, &weak, results, site, nil)
	if decision.Action != engine.ActionLog.String() {
		t.Fatalf("explicit log rung must keep weak hits in the log, got %q (%s, risk=%d)",
			decision.Action, decision.Reason, decision.RiskScore)
	}

	// The same evidence without a configured ladder still escalates on risk.
	plain := config.Default().Sites[0]
	decision = evaluateWebAttackPolicyForSite(config.ProtectionLevelSmart, &weak, results, plain, nil)
	if decision.Action != engine.ActionBlock.String() {
		t.Fatalf("preset must keep the aggregate escalation, got %q (%s, risk=%d)",
			decision.Action, decision.Reason, decision.RiskScore)
	}
}

// adapterRoutePolicyDetector reports a fixed-confidence hit for /search and
// publishes a review candidate, mirroring what the semantic analyzer does.
type adapterRoutePolicyDetector struct{ confidence float64 }

func (adapterRoutePolicyDetector) ID() string    { return "adapter-route-policy" }
func (adapterRoutePolicyDetector) Name() string  { return "adapter route policy" }
func (adapterRoutePolicyDetector) Priority() int { return 300 }
func (d adapterRoutePolicyDetector) Detect(_ context.Context, request *engine.RequestContext) (*engine.DetectionResult, error) {
	if request == nil || request.Request == nil || request.Request.URL.Path != "/search" {
		return nil, nil
	}
	request.Metadata["review_candidate"] = map[string]any{"name": "q", "category": "sqli", "severity": "high"}
	return &engine.DetectionResult{
		Detected:   true,
		DetectorID: "semantic.analyzer.sqli",
		Category:   "sqli",
		Severity:   engine.SeverityHigh,
		Action:     engine.ActionBlock,
		Confidence: d.confidence,
		Message:    "syntax: UNION SELECT query composition",
		Payload:    "This article explains how to use UNION SELECT 1,2,3",
	}, nil
}

// TestInspectAdapterAppliesRouteOverrides guards the adapter entry point: it
// must resolve the same per-route ladder as the inline proxy, otherwise a
// gateway integration would silently ignore waf.semantic_policy.
func TestInspectAdapterAppliesRouteOverrides(t *testing.T) {
	cfg := config.Default()
	cfg.Sites = []config.SiteConfig{{
		ID:      "site-1",
		Name:    "adapter route policy",
		Domains: []string{"app.example"},
		Enabled: true,
		WAF: config.WAFConfig{
			Enabled:       true,
			Mode:          "block",
			ParanoiaLevel: 3,
			SemanticPolicy: config.SemanticPolicyConfig{
				RouteOverrides: []config.SemanticRouteOverride{{
					Path:      `^/search$`,
					Params:    []string{"q"},
					Block:     0.97,
					Challenge: 0.90,
				}},
			},
		},
	}}
	cfg.Protection.Policy.WebAttack = config.ProtectionLevelSmart
	server, err := NewServer(&cfg, engine.NewPipeline(adapterRoutePolicyDetector{confidence: 0.905}), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()

	request := adapterapi.Request{
		ContractVersion: adapterapi.Version,
		Source:          adapterapi.SourceGeneric,
		Method:          http.MethodGet,
		Scheme:          "https",
		Authority:       "app.example",
		Path:            "/search",
		Query:           "q=UNION+SELECT+1",
		BodyState:       adapterapi.BodyStateAbsent,
		Client:          adapterapi.ClientContext{IP: "203.0.113.10"},
	}
	decision, err := server.InspectAdapter(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Action != adapterapi.ActionChallenge {
		t.Fatalf("adapter ignored the search route override: %+v", decision)
	}

	// The same confidence without the override blocks at the 0.85 base.
	plain := config.Default()
	plain.Sites = cfg.Sites
	plain.Sites[0].WAF.SemanticPolicy.RouteOverrides = nil
	plain.Protection.Policy.WebAttack = config.ProtectionLevelSmart
	plainServer, err := NewServer(&plain, engine.NewPipeline(adapterRoutePolicyDetector{confidence: 0.905}), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = plainServer.Close() }()
	decision, err = plainServer.InspectAdapter(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Action != adapterapi.ActionBlock {
		t.Fatalf("adapter without override must block: %+v", decision)
	}
}

// The console renders waf_policy_decision straight from log metadata JSON, so
// the resolved ladder must survive serialization with stable key names.
func TestSemanticPolicyDecisionMetadataIsJSONVisible(t *testing.T) {
	server, sink := newSemanticPolicyServer(t, func(cfg *config.Config) {
		cfg.Protection.Policy.WebAttack = config.ProtectionLevelSmart
		cfg.Sites[0].WAF.SemanticPolicy.RouteOverrides = []config.SemanticRouteOverride{{
			Path:      `^/search$`,
			Params:    []string{"q"},
			Block:     0.97,
			Challenge: 0.90,
		}}
	})

	serveSemanticPolicyRequest(t, server, unionSelectQuery)
	if len(sink.entries) != 1 {
		t.Fatalf("expected one log entry, got %d", len(sink.entries))
	}
	raw, err := json.Marshal(sink.entries[0].Metadata["waf_policy_decision"])
	if err != nil {
		t.Fatalf("marshal policy decision: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal policy decision: %v", err)
	}
	for key, want := range map[string]any{
		"block_threshold":     0.97,
		"challenge_threshold": 0.90,
		"log_threshold":       float64(0),
		"route_override":      `^/search$`,
		"minimum_confidence":  0.97,
	} {
		got, ok := decoded[key]
		if !ok {
			t.Fatalf("policy decision JSON is missing %q: %s", key, raw)
		}
		if got != want {
			t.Fatalf("policy decision JSON %q = %v, want %v", key, got, want)
		}
	}
	if _, ok := decoded["action_override"]; ok {
		t.Fatalf("unpinned override must omit action_override: %s", raw)
	}
}
