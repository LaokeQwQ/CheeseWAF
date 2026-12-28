package proxy

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
)

func TestReverseProxyCopyBufferPool(t *testing.T) {
	target := &url.URL{Scheme: "http", Host: "origin.example.test"}
	rp := NewReverseProxyForSite(target, time.Second, "192.0.2.1", "", true, "")
	pool := rp.BufferPool
	if pool == nil || NewReverseProxy(target, time.Second).BufferPool != pool ||
		NewReverseProxyForClient(target, time.Second, "192.0.2.2").BufferPool != pool {
		t.Fatal("reverse proxies must share the response copy buffer pool")
	}

	const size = 32 << 10
	first, second := pool.Get(), pool.Get()
	if len(first) != size || len(second) != size || &first[0] == &second[0] {
		t.Fatal("concurrent borrowers need distinct 32 KiB buffers")
	}
	first[0], second[size-1] = 1, 2
	pool.Put(first)
	pool.Put(second)
	pool.Put(nil)
	pool.Put(make([]byte, size+1))
	next := pool.Get()
	if cap(next) != size || !bytes.Equal(next, make([]byte, size)) {
		t.Fatal("copy buffer was not cleared or had the wrong size")
	}
	pool.Put(next)

	for _, body := range [][]byte{bytes.Repeat([]byte("items"), 2*size), []byte("ok")} {
		rp.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				Request: r, StatusCode: http.StatusOK, Header: make(http.Header),
				ContentLength: int64(len(body)), Body: io.NopCloser(bytes.NewReader(body)),
			}, nil
		})
		rec := httptest.NewRecorder()
		rp.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), body) {
			t.Fatalf("response changed during copy: status=%d got=%d bytes want=%d", rec.Code, rec.Body.Len(), len(body))
		}
	}
}

func TestLeastConnTracksAttemptsAcrossSiteReload(t *testing.T) {
	site := config.SiteConfig{
		ID: "reload", LoadBalance: "least_conn",
		Upstreams: []config.UpstreamConfig{{Address: "http://first.test"}, {Address: "http://second.test"}},
	}
	lb := NewLoadBalancer([]config.SiteConfig{site})
	first := &url.URL{Scheme: "http", Host: "first.test"}
	releaseOld := lb.Track(first)
	lb.UpdateSites([]config.SiteConfig{site}, nil)
	if target, err := lb.Next(site, ""); err != nil || target.Host != "second.test" {
		t.Fatalf("reload lost a live attempt: target=%v err=%v", target, err)
	}
	releaseNew := lb.Track(first)
	releaseOld()
	if target, err := lb.Next(site, ""); err != nil || target.Host != "second.test" {
		t.Fatalf("earlier release removed a new attempt: target=%v err=%v", target, err)
	}
	releaseNew()
	if len(lb.inflight) != 0 {
		t.Fatalf("finished attempts retained: %v", lb.inflight)
	}
}

type abortResponseWriter struct {
	http.ResponseWriter
	onWrite func()
}

func (w abortResponseWriter) Write([]byte) (int, error) {
	w.onWrite()
	return 0, io.ErrClosedPipe
}

func TestServerReleasesAbortedAttempt(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Make the edge capture path stream to the caller during ServeHTTP.
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	for _, mode := range []string{"direct", "capture", "websocket"} {
		t.Run(mode, func(t *testing.T) {
			cfg := reviewProxyConfig(upstream.URL)
			cfg.Sites[0].LoadBalance = "least_conn"
			cfg.Sites[0].WAF.Performance.MaxOriginInflight = 1
			cfg.Sites[0].WAF.WebSocketEnabled = true
			cfg.Edge.Cache.Enabled = mode == "capture"
			srv, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			// httputil propagates copy errors as ErrAbortHandler in a live server.
			ctx := context.WithValue(t.Context(), http.ServerContextKey, &http.Server{})
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/assets/file", nil)
			if mode == "websocket" {
				req.Header.Set("Connection", "Upgrade")
				req.Header.Set("Upgrade", "websocket")
				req.Header.Set("Sec-WebSocket-Version", "13")
				req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
			}
			w := abortResponseWriter{httptest.NewRecorder(), func() {
				if srv.originInflight[cfg.Sites[0].ID] != 1 {
					t.Errorf("expected one origin slot during write: %v", srv.originInflight)
				}
				if srv.lb.inflight[upstream.URL] != 1 {
					t.Errorf("expected one active attempt during write: %v", srv.lb.inflight)
				}
				if !srv.runtimeMu.TryLock() {
					t.Error("runtime lock held while forwarding")
				} else {
					srv.runtimeMu.Unlock()
				}
				if mode == "websocket" {
					// The WebSocket fallback copies ordinary responses without httputil.
					panic(http.ErrAbortHandler)
				}
			}}
			func() {
				defer func() {
					if got := recover(); got != http.ErrAbortHandler {
						t.Fatalf("panic = %v, want http.ErrAbortHandler", got)
					}
				}()
				srv.Handler().ServeHTTP(w, req)
			}()
			if len(srv.originInflight) != 0 {
				t.Fatalf("origin slot retained after abort: %v", srv.originInflight)
			}
			if len(srv.lb.inflight) != 0 {
				t.Fatalf("attempt retained after abort: %v", srv.lb.inflight)
			}
		})
	}
}

func TestServerUpdateAPISecIdempotent(t *testing.T) {
	cfg := config.Default()
	srv, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	next := cfg.APISec
	next.Enabled = !next.Enabled
	if err := srv.UpdateAPISec(next); err != nil {
		t.Fatal(err)
	}
	if srv.apiSecEnabled != next.Enabled {
		t.Fatal("changed API settings were not applied")
	}
	auth, limiter, validator := srv.apiAuth, srv.apiLimit, srv.apiSchema
	if err := srv.UpdateAPISec(next); err != nil {
		t.Fatal(err)
	}
	if srv.apiAuth != auth || srv.apiLimit != limiter || srv.apiSchema != validator {
		t.Fatal("identical API settings rebuilt live state")
	}
}

func TestDuplicateSiteIDKeepsPublishedGeneration(t *testing.T) {
	cfg := config.Default()
	pipeline := engine.NewPipeline()
	s, err := NewServer(&cfg, pipeline, noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	before := s.siteRuntimes.Load()
	duplicate := cfg.Sites[0]
	duplicate.Domains = []string{"other.test"}
	for _, enabled := range []bool{true, false} {
		duplicate.Enabled = enabled
		sites := []config.SiteConfig{cfg.Sites[0], duplicate}
		if err := s.UpdateSitesAndPipeline(sites, engine.NewPipeline()); err == nil {
			t.Fatalf("accepted duplicate site ID (enabled=%v)", enabled)
		}
		if s.siteRuntimes.Load() != before || s.currentPipeline() != pipeline {
			t.Fatal("failed update replaced the active generation")
		}
	}
	if _, err := newSiteRuntimeSet([]config.SiteConfig{{}, {}}); err != nil {
		t.Fatalf("empty IDs should keep their previous behavior: %v", err)
	}
}

type webSocketSiteProbe struct {
	staticDetector
	seen chan string
}

func (d webSocketSiteProbe) Detect(ctx context.Context, req *engine.RequestContext) (*engine.DetectionResult, error) {
	d.seen <- req.SiteID
	return d.staticDetector.Detect(ctx, req)
}

func TestWebSocketMessageUsesLatestSiteByHandshakeID(t *testing.T) {
	cfg := config.Default()
	cfg.Protection.Policy.WebAttack = config.ProtectionLevelStrict
	cfg.Sites[0].WAF.Mode = "monitor"
	cfg.Sites[0].WAF.WebSocketEnabled = true
	cfg.Sites[0].WAF.Performance.MaxBodyBytes = 8
	s, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	handshake := cfg.Sites[0]
	parent := &engine.RequestContext{SiteID: handshake.ID, ClientIP: "192.0.2.1"}
	r := httptest.NewRequest(http.MethodGet, "http://localhost/ws", nil)
	seen := make(chan string, 1)
	pipe := engine.NewPipeline(webSocketSiteProbe{staticDetector: staticDetector{result: &engine.DetectionResult{
		Detected: true, Category: "custom_rule", Confidence: 1, Severity: engine.SeverityCritical, Action: engine.ActionBlock, Message: "catalog rule",
	}}, seen: seen})

	// The old domain now belongs to another site. Neither this reassignment
	// nor a new handshake limit should move or resize the existing tunnel.
	other := handshake
	other.ID = "other"
	current := handshake
	current.Domains = []string{"catalog.test"}
	current.WAF.WebSocketEnabled = false
	current.WAF.Performance.MaxBodyBytes = 1
	for _, tc := range []struct {
		mode                     string
		enabled, inspect, reject bool
	}{
		{"block", true, true, true},
		{"monitor", true, true, false},
		{"off", true, false, false},
		{"block", false, false, false},
	} {
		current.WAF.Mode, current.WAF.Enabled = tc.mode, tc.enabled
		if err := s.UpdateSitesAndPipeline([]config.SiteConfig{other, current}, pipe); err != nil {
			t.Fatal(err)
		}
		err := s.inspectWebSocketMessage(r, handshake, parent, true, 1, []byte("tea"))
		if (err != nil) != tc.reject {
			t.Errorf("mode=%s enabled=%v: message error=%v", tc.mode, tc.enabled, err)
		}
		select {
		case id := <-seen:
			if !tc.inspect || id != handshake.ID {
				t.Errorf("unexpected inspection of %q in %+v", id, tc)
			}
		default:
			if tc.inspect {
				t.Errorf("missing inspection in %+v", tc)
			}
		}
	}
	current.Enabled = false
	for _, sites := range [][]config.SiteConfig{{other, current}, {other}} {
		if err := s.UpdateSitesAndPipeline(sites, nil); err != nil {
			t.Fatal(err)
		}
		if err := s.inspectWebSocketMessage(r, handshake, parent, false, 1, []byte("tea")); err == nil {
			t.Fatal("message on disabled or removed site must stop the bridge even without a pipeline")
		}
	}
}

func TestWebSocketMessageDoesNotHoldPublicationLock(t *testing.T) {
	cfg := config.Default()
	s, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	started, release := make(chan struct{}), make(chan struct{})
	s.pipeline = waitingWebSocketPipeline{started: started, release: release}
	req := httptest.NewRequest(http.MethodGet, "http://localhost/ws", nil)
	site := cfg.Sites[0]
	parent := &engine.RequestContext{SiteID: site.ID}
	done := make(chan error, 1)
	go func() { done <- s.inspectWebSocketMessage(req, site, parent, true, 1, []byte("tea")) }()
	select {
	case <-started:
		if s.pipelineMu.TryLock() {
			s.pipelineMu.Unlock()
		} else {
			t.Error("message inspection retained the publication lock")
		}
	case err := <-done:
		t.Fatalf("inspection not started: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRoutingAndCompiledSiteReloadTogether(t *testing.T) {
	cfg := config.Default()
	makeSites := func(id, mode string) []config.SiteConfig {
		main := cfg.Sites[0]
		main.ID = id
		main.Enabled = true
		main.Domains = []string{"catalog.test", "*.catalog.test"}
		main.WAF.Mode = mode
		disabled := main
		disabled.ID = "off"
		disabled.Enabled = false
		disabled.Domains = []string{"paused.test"}
		return []config.SiteConfig{main, disabled}
	}
	generations := [][]config.SiteConfig{makeSites("a", "block"), makeSites("b", "monitor"), makeSites("a", "log")}
	pipelines := map[string]*engine.Pipeline{}
	for _, sites := range generations {
		pipelines[sites[0].WAF.Mode] = engine.NewPipeline()
	}
	cfg.Sites = generations[0]
	s, err := NewServer(&cfg, pipelines["block"], noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if site, _, _ := s.requestSite("paused.test", false); site.ID != "" {
		t.Fatal("disabled domain became routable")
	}
	if site, rt, _ := s.requestSite("paused.test", true); site.ID != "off" || site.Enabled || rt == nil {
		t.Fatal("adapter lost disabled site")
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, host := range []string{"CATALOG.test:443", "shop.catalog.test", "catalog.test"} {
		wg.Go(func() {
			<-start
			for i := range 3000 {
				site, rt, pipe := s.requestSite(host, i%2 == 0)
				if pipe != pipelines[site.WAF.Mode] || site.ID == "" || rt == nil || rt.site.ID != site.ID || rt.site.WAF.Mode != site.WAF.Mode {
					t.Errorf("host and runtime disagree: host=%s site=%s mode=%s", host, site.ID, site.WAF.Mode)
					return
				}
			}
		})
	}
	close(start)
	for i := range 60 {
		next := generations[i%len(generations)]
		if err := s.UpdateSitesAndPipeline(next, pipelines[next[0].WAF.Mode]); err != nil {
			t.Error(err)
			break
		}
		site, rt, pipe := s.requestSite("catalog.test", false)
		if pipe != pipelines[next[0].WAF.Mode] || rt == nil || site.ID != next[0].ID || site.WAF.Mode != next[0].WAF.Mode || rt.site.WAF.Mode != next[0].WAF.Mode {
			t.Errorf("generation %d was not published", i)
			break
		}
	}
	wg.Wait()

	before, rt, pipeline := s.requestSite("catalog.test", false)
	bad := makeSites("invalid", "block")
	bad[0].WAF.Response.MaxBodyBytes = -1
	if s.UpdateSitesAndPipeline(bad, nil) == nil {
		t.Fatal("expected validation error")
	}
	after, nextRT, nextPipeline := s.requestSite("catalog.test", false)
	if before.ID != after.ID || rt != nextRT || pipeline != nextPipeline {
		t.Fatal("failed reload changed the active generation")
	}
	if err := s.UpdateSites(generations[0]); err != nil {
		t.Fatal(err)
	}
	if _, _, got := s.requestSite("catalog.test", false); got != pipeline {
		t.Fatal("sites-only reload replaced pipeline")
	}
	if err := s.UpdateSitesAndPipeline(generations[1], nil); err != nil {
		t.Fatal(err)
	}
	if _, _, got := s.requestSite("catalog.test", false); got != nil {
		t.Fatal("nil pipeline was not cleared")
	}
}
