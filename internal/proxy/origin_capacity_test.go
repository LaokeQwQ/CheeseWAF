package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/edge"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
)

func TestOriginCapacityPerSite(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/hold" {
			close(started)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg := reviewProxyConfig(upstream.URL)
	cfg.Edge.Cache.Enabled = true
	site := cfg.Sites[0]
	site.Domains = []string{"localhost", "alias.test"}
	site.WAF.Mode = "monitor"
	site.WAF.Performance.MaxOriginInflight = 1
	site.WAF.HealthCheck.UnhealthyThreshold = 1
	other := site
	other.ID, other.Domains = "other", []string{"other.test"}
	cfg.Sites = []config.SiteConfig{site, other}
	srv, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	get := func(url string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, url, nil))
		return rec
	}
	const asset = "http://localhost/assets/app.js"
	srv.edgeRuntime.Load().cache.Store(httptest.NewRequest(http.MethodGet, asset, nil), edge.CapturedResponse{
		Status: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}}, Body: []byte("cached"),
	})

	done := make(chan int, 1)
	go func() { done <- get("http://localhost/hold").Code }()
	finish := sync.OnceFunc(func() {
		close(release)
		if code := <-done; code != http.StatusOK {
			t.Errorf("held request returned %d", code)
		}
	})
	defer finish()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("request did not reach origin")
	}

	if rec := get("http://alias.test/fresh"); rec.Code != http.StatusServiceUnavailable ||
		rec.Header().Get("Retry-After") != "1" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("over capacity: status=%d headers=%v", rec.Code, rec.Header())
	}
	if !srv.HealthRegistry().HealthyForSite(site.ID, upstream.URL) {
		t.Fatal("capacity rejection marked origin unhealthy")
	}
	if rec := get(asset); rec.Code != http.StatusOK || rec.Header().Get("X-CheeseWAF-Cache") != "HIT" {
		t.Fatalf("cache hit at capacity: status=%d headers=%v", rec.Code, rec.Header())
	}
	if rec := get("http://localhost" + botBehaviorVerifyPath); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("local response at capacity: status=%d", rec.Code)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected just the held request to reach origin, got %d", hits.Load())
	}
	if rec := get("http://other.test/fresh"); rec.Code != http.StatusOK {
		t.Fatalf("independent site sharing origin: status=%d", rec.Code)
	}

	site.WAF.Enabled, site.WAF.Mode = false, "off"
	if err := srv.UpdateSites([]config.SiteConfig{site}); err != nil {
		t.Fatal(err)
	}
	if rec := get("http://localhost/fresh"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("site reload or WAF off lost a live slot: status=%d", rec.Code)
	}
	finish()
	if rec := get("http://localhost/fresh"); rec.Code != http.StatusOK {
		t.Fatalf("slot not released: status=%d", rec.Code)
	}
	if len(srv.originInflight) != 0 {
		t.Fatalf("retained idle sites: %v", srv.originInflight)
	}
}

func TestOriginCapacityReloadAndLogging(t *testing.T) {
	upstream := httptest.NewServer(http.NotFoundHandler())
	defer upstream.Close()
	cfg := reviewProxyConfig(upstream.URL)
	sink := &captureSink{}
	srv, err := NewServer(&cfg, engine.NewPipeline(), sink)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	site := cfg.Sites[0]
	for range 2 {
		if !srv.tryAcquireOrigin(site.ID, 0) {
			t.Fatal("default should be unlimited")
		}
		defer srv.releaseOrigin(site.ID)
	}

	site.WAF.Performance.MaxOriginInflight = 2
	if err := srv.UpdateSites([]config.SiteConfig{site}); err != nil {
		t.Fatal(err)
	}
	if srv.tryAcquireOrigin(site.ID, 0) {
		t.Fatal("old request snapshot ignored the new limit")
	}
	site.WAF.Performance.MaxOriginInflight = -1
	if err := srv.UpdateSites([]config.SiteConfig{site}); err == nil {
		t.Fatal("invalid limit accepted")
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost/fresh", nil))
	if rec.Code != http.StatusServiceUnavailable || len(sink.entries) != 1 {
		t.Fatalf("prior limit not preserved: status=%d logs=%d", rec.Code, len(sink.entries))
	}
	entry := sink.entries[0]
	if entry.SiteID != site.ID || entry.Category != "origin_capacity" || entry.Action != "error" ||
		entry.StatusCode != rec.Code || entry.DetectorID != "" || entry.Severity != engine.SeverityInfo.String() {
		t.Fatalf("unexpected capacity event: %+v", entry)
	}
}

func TestOriginCapacityFailover(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	unavailable := httptest.NewServer(http.NotFoundHandler())
	unavailable.Close()

	cfg := reviewProxyConfig(unavailable.URL)
	site := &cfg.Sites[0]
	site.LoadBalance = "round_robin"
	site.Upstreams = append(site.Upstreams, config.UpstreamConfig{Address: upstream.URL})
	site.WAF.Performance.MaxOriginInflight = 1
	site.WAF.HealthCheck.UnhealthyThreshold = 1
	srv, err := NewServer(&cfg, engine.NewPipeline(), noopSink{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost/fresh", nil))
	if rec.Code != http.StatusNoContent || srv.HealthRegistry().HealthyForSite(site.ID, unavailable.URL) {
		t.Fatalf("expected a successful retry after the first connection failed, status=%d", rec.Code)
	}
	if len(srv.originInflight) != 0 {
		t.Fatalf("origin slot retained after retry: %v", srv.originInflight)
	}
}
