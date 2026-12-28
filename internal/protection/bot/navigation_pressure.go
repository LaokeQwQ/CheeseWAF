package bot

import (
	"hash/maphash"
	"math/bits"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"
)

const (
	navigationSeconds        = 10
	navigationShardCount     = 32
	navigationBucketCapacity = 128
	navigationElevatedViews  = 20
	navigationHighViews      = 40
)

// A short-lived signal for challenge selection, not an identity or a denial
// decision. No URL, query, IP or user agent is retained. Under load a full
// second drops new groups but still counts those already present.
type navigationPressure struct {
	shards [navigationShardCount]navigationShard
}

type navigationShard struct {
	sync.RWMutex
	buckets [navigationSeconds]navigationBucket
}

type navigationBucket struct {
	second int64
	groups map[uint64]navigationSample
}

type navigationSample struct {
	paths uint64
	hits  uint8
}

var navigationSeed = maphash.MakeSeed()

func (p *navigationPressure) group(r *http.Request, clientIP, site string) (*navigationShard, uint64) {
	key := maphash.Comparable(navigationSeed, [3]string{site, clientIP, r.UserAgent()})
	return &p.shards[key%navigationShardCount], key
}

// The stored identifier changes every second. Older buckets can be read by
// the same visitor during the window, but hold no stable visitor ID.
func (b *navigationBucket) key(group uint64) uint64 {
	return maphash.Comparable(navigationSeed, [2]uint64{group, uint64(b.second)})
}

// Only evaluateForSite records visits. It filters non-document requests
// before consulting the clock, so unrelated traffic does no accounting work.
func (p *navigationPressure) observe(r *http.Request, clientIP, site, requestPath string, now time.Time) {
	if p == nil || r == nil || clientIP == "" || site == "" || requestPath == "" {
		return
	}
	shard, group := p.group(r, clientIP, site)
	second := now.Unix()
	// Different paths can share a bit. Such collisions only lower diversity.
	bit := uint64(1) << (maphash.Comparable(navigationSeed, [2]string{site, requestPath}) % 64)
	shard.Lock()
	defer shard.Unlock()
	bucket := &shard.buckets[(second%navigationSeconds+navigationSeconds)%navigationSeconds]
	switch {
	case bucket.groups == nil:
		bucket.groups = make(map[uint64]navigationSample)
	case second < bucket.second:
		return // delayed requests cannot overwrite a newer slot
	case second > bucket.second:
		clear(bucket.groups)
	}
	bucket.second = second
	key := bucket.key(group)
	sample, exists := bucket.groups[key]
	if !exists && len(bucket.groups) >= navigationBucketCapacity {
		return
	}
	if sample.hits < navigationHighViews {
		sample.hits++
	}
	sample.paths |= bit
	bucket.groups[key] = sample
}

// level is read-only: logging, rendering and verifying may inspect the same
// request. A refresh burst or one busy second is never enough for level 2.
func (p *navigationPressure) level(r *http.Request, clientIP, site string, now time.Time) int {
	if p == nil || r == nil || clientIP == "" || site == "" {
		return 0
	}
	shard, group := p.group(r, clientIP, site)
	second := now.Unix()
	var hits, busy int
	var paths uint64
	shard.RLock()
	defer shard.RUnlock()
	for _, bucket := range shard.buckets {
		if bucket.groups == nil || bucket.second <= second-navigationSeconds || bucket.second > second {
			continue
		}
		sample := bucket.groups[bucket.key(group)]
		hits += int(sample.hits)
		paths |= sample.paths
		if sample.hits >= 4 {
			busy++
		}
	}
	if hits >= navigationHighViews && busy >= 4 && bits.OnesCount64(paths) >= 12 {
		return 2
	}
	if hits >= navigationElevatedViews {
		return 1
	}
	return 0
}

// Count only top-level document loads. Headers provide hints for which
// requests to count; none on their own grants clearance or raises risk.
func isDocumentNavigation(r *http.Request, requestPath string) bool {
	if r == nil || r.Method != http.MethodGet || !strings.HasPrefix(requestPath, "/") {
		return false
	}
	switch strings.ToLower(path.Ext(requestPath)) {
	case "", ".html", ".htm", ".xhtml", ".php", ".jsp", ".asp", ".aspx", ".cgi":
	default:
		return false
	}
	switch requestPath {
	case "/health", "/healthz", "/readyz", "/livez", "/metrics", "/api/auth/captcha", "/api/auth/captcha/verify":
		return false
	}
	if strings.HasPrefix(requestPath, "/health/") || strings.HasPrefix(requestPath, "/.well-known/cheesewaf/") {
		return false
	}
	h := r.Header
	if h.Get("X-Requested-With") != "" || h.Get("HX-Request") != "" || h.Get("Next-Router-Prefetch") != "" {
		return false
	}
	for _, key := range []string{"Sec-Purpose", "Purpose", "X-Moz"} {
		purpose := strings.ToLower(h.Get(key))
		if strings.Contains(purpose, "prefetch") || strings.Contains(purpose, "prerender") {
			return false
		}
	}
	dest, mode := h.Get("Sec-Fetch-Dest"), h.Get("Sec-Fetch-Mode")
	if (dest != "" && dest != "document") || (mode != "" && mode != "navigate") {
		return false
	}
	accept := strings.ToLower(h.Get("Accept"))
	if accept == "" || accept == "*/*" {
		return dest == "document" || mode == "navigate"
	}
	document := false
	for part := range strings.SplitSeq(accept, ",") {
		media, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		media = strings.TrimSpace(media)
		if media != "text/html" && media != "application/xhtml+xml" && media != "application/json" && !strings.HasSuffix(media, "+json") {
			continue
		}
		enabled := true
		for field := range strings.SplitSeq(params, ";") {
			name, value, ok := strings.Cut(field, "=")
			if ok && strings.TrimSpace(name) == "q" && strings.Trim(strings.TrimSpace(value), "0.") == "" {
				enabled = false
				break
			}
		}
		if !enabled {
			continue
		}
		// Prefer under-counting mixed API requests to challenging them.
		// Look at the entire list: Accept ordering alone is not a signal.
		if media == "application/json" || strings.HasSuffix(media, "+json") {
			return false
		}
		document = true
	}
	return document
}
