package bot

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func navigationTestRequest() *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/stories", nil)
	r.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	r.Header.Set("User-Agent", "browser-a")
	return r
}

func TestNavigationPressureDocumentSelection(t *testing.T) {
	for _, tc := range []struct {
		path, header, value string
		want                bool
	}{
		{"/stories", "Sec-Fetch-Dest", "document", true},
		{"/stories/page.HTML", "Sec-Fetch-Mode", "navigate", true},
		{"/about", "Accept", "application/xhtml+xml", true},
		{"/", "Accept", "*/*", false},
		{"/", "Accept", "text/html;q=0.000", false},
		{"/", "Accept", "application/json, text/html;q=0.5", false},
		{"/", "Accept", "text/html, application/problem+json", false},
		{"/", "Accept", "text/html, application/json; q=0", true},
		{"/", "Accept", "text/html; q=0.0, application/xhtml+xml", true},
		{"/", "Accept", "text/html; charset=utf-8; q = 0", false},
		{"/stories", "Sec-Fetch-Dest", "iframe", false},
		{"/stories", "Sec-Fetch-Mode", "cors", false},
		{"/stories", "Sec-Purpose", "prefetch;prerender", false},
		{"/stories", "Purpose", "prefetch", false},
		{"/stories", "Sec-Purpose", "prerender", false},
		{"/stories", "X-Requested-With", "XMLHttpRequest", false},
		{"/stories", "HX-Request", "true", false},
		{"/stories", "Next-Router-Prefetch", "1", false},
		{"/api/list", "Accept", "application/json", false},
		{"/app.js", "", "", false},
		{"/style.css", "", "", false},
		{"/logo.PNG", "", "", false},
		{"/health/ready", "", "", false},
		{"/.well-known/cheesewaf/challenge/v1/verify", "", "", false},
		{"/api/auth/captcha", "", "", false},
	} {
		r := navigationTestRequest()
		if tc.header != "" {
			r.Header.Set(tc.header, tc.value)
		}
		if got := isDocumentNavigation(r, tc.path); got != tc.want {
			t.Errorf("path %s with %s=%q: got %v, want %v", tc.path, tc.header, tc.value, got, tc.want)
		}
	}
	r := navigationTestRequest()
	r.Header.Del("Accept")
	r.Header.Set("Sec-Fetch-Dest", "document")
	if !isDocumentNavigation(r, "/stories") {
		t.Fatal("document navigation without an Accept hint was missed")
	}
	r.Method = http.MethodPost
	if isDocumentNavigation(r, "/stories") {
		t.Fatal("POST submissions are not page views")
	}
}

func TestNavigationPressureIsolationAndDecay(t *testing.T) {
	var p navigationPressure
	r := navigationTestRequest()
	const ip, site = "192.0.2.1", "site-a"
	now := time.Unix(100, 0)
	for i := range 19 {
		p.observe(r, ip, site, "/stories", now.Add(time.Duration(i%2)*time.Second))
	}
	later := now.Add(time.Second)
	for range 8 {
		if p.level(r, ip, site, later) != 0 {
			t.Fatal("read-only risk snapshots must not add page views")
		}
	}
	p.observe(r, ip, site, "/stories", later)
	if p.level(r, ip, site, later) != 1 {
		t.Fatal("expected elevated navigation volume")
	}
	other := navigationTestRequest()
	other.Header.Set("User-Agent", "browser-b")
	if p.level(other, ip, site, later) != 0 || p.level(r, ip, "site-b", later) != 0 || p.level(r, "192.0.2.2", site, later) != 0 {
		t.Fatal("one client must not affect another group")
	}
	if p.level(r, ip, site, now.Add(10*time.Second)) != 0 {
		t.Fatal("oldest bucket should no longer count")
	}
}

func TestNavigationPressureRequiresSustainedDiversity(t *testing.T) {
	var p navigationPressure
	r := navigationTestRequest()
	const ip, site = "192.0.2.1", "site-a"
	now := time.Unix(100, 0)
	for i := range 4 {
		for range 10 {
			p.observe(r, ip, site, "/stories", now.Add(time.Duration(i)*time.Second))
		}
	}
	end := now.Add(3 * time.Second)
	if p.level(r, ip, site, end) != 1 {
		t.Fatal("refreshes must not be treated as many different pages")
	}
	// Test the bitmap threshold directly, independent of the process-random path hash.
	shard, group := p.group(r, ip, site)
	for i := range 4 {
		b := &shard.buckets[i]
		b.groups[b.key(group)] = navigationSample{hits: 10, paths: 7 << (3 * i)}
	}
	if p.level(r, ip, site, end) != 2 {
		t.Fatal("sustained visits across different pages did not register")
	}
	shard.buckets[0].groups[shard.buckets[0].key(group)] = navigationSample{hits: 40, paths: 0xffff}
	if p.level(r, ip, site, now) != 1 {
		t.Fatal("a single busy second is not sustained activity")
	}
	if p.level(r, ip, site, now.Add(10*time.Second)) != 1 {
		t.Fatal("oldest bucket has expired, leaving only three busy seconds")
	}
	if p.level(r, ip, site, now.Add(13*time.Second)) != 0 {
		t.Fatal("expired signal still counted")
	}
}

func TestNavigationPressureBoundedRollover(t *testing.T) {
	var p navigationPressure
	r := navigationTestRequest()
	const ip, site = "192.0.2.1", "site-a"
	now := time.Unix(100, 0)
	shard, group := p.group(r, ip, site)
	b := &shard.buckets[0]
	b.second = now.Unix()
	key := b.key(group)
	b.groups = make(map[uint64]navigationSample)
	for i := range navigationBucketCapacity {
		b.groups[key+uint64(i)+1] = navigationSample{hits: 1}
	}
	p.observe(r, ip, site, "/stories", now)
	if len(b.groups) != navigationBucketCapacity || b.groups[key].hits != 0 {
		t.Fatal("full bucket accepted another group")
	}
	delete(b.groups, key+1)
	p.observe(r, ip, site, "/stories", now)
	p.observe(r, ip, site, "/stories", now)
	if b.groups[key].hits != 2 {
		t.Fatal("existing group must keep counting at capacity")
	}
	p.observe(r, ip, site, "/stories", now.Add(10*time.Second))
	p.observe(r, ip, site, "/stories", now)
	if len(b.groups) != 1 || b.second != 110 || b.key(group) == key || b.groups[b.key(group)].hits != 1 {
		t.Fatal("bucket reuse retained old groups or counted a late event")
	}
}

func TestNavigationPressureConcurrentReads(t *testing.T) {
	var p navigationPressure
	var wg sync.WaitGroup
	r := navigationTestRequest()
	const ip, site = "192.0.2.1", "site-a"
	now := time.Unix(100, 0)
	for range 20 {
		wg.Go(func() {
			p.observe(r, ip, site, "/stories", now)
			p.level(r, ip, site, now)
		})
	}
	wg.Wait()
	if p.level(r, ip, site, now) != 1 {
		t.Fatal("missing concurrent page views")
	}
}
