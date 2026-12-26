package proxy

import (
	"hash/fnv"
	"net"
	"net/url"
	"strings"
	"sync"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
)

type LoadBalancer struct {
	mu       sync.RWMutex
	next     map[string]uint64
	inflight map[string]int
	hosts    siteHostIndex
	health   *HealthRegistry
}

// An index is immutable after publication. Domains on the same site share
// one config copy; the proxy publishes the index with its compiled runtimes.
type siteHostIndex struct {
	enabled, configured map[string]*config.SiteConfig
}

func NewLoadBalancer(sites []config.SiteConfig) *LoadBalancer {
	return newLoadBalancer(newSiteHostIndex(sites))
}

func newLoadBalancer(hosts siteHostIndex) *LoadBalancer {
	return &LoadBalancer{next: map[string]uint64{}, inflight: map[string]int{}, hosts: hosts}
}

func (lb *LoadBalancer) WithHealth(health *HealthRegistry) *LoadBalancer {
	lb.health = health
	return lb
}

func (lb *LoadBalancer) UpdateSites(sites []config.SiteConfig, health *HealthRegistry) {
	if lb == nil {
		return
	}
	lb.updateHosts(newSiteHostIndex(sites), health)
}

func (lb *LoadBalancer) updateHosts(hosts siteHostIndex, health *HealthRegistry) {
	lb.mu.Lock()
	lb.hosts = hosts
	lb.health = health
	lb.next = map[string]uint64{}
	// Attempts outlive configuration reloads. Track removes each upstream's
	// counter when its last attempt finishes, even for a removed upstream.
	lb.mu.Unlock()
}

// SiteForHost returns the enabled site whose Domains contain host (port stripped).
// When no site matches, it returns an empty SiteConfig (ID == "") so callers can
// reject the request instead of falling back to another tenant's site.
func (lb *LoadBalancer) SiteForHost(host string) config.SiteConfig {
	if lb == nil {
		return config.SiteConfig{}
	}
	lb.mu.RLock()
	index := lb.hosts.enabled
	lb.mu.RUnlock()
	return lookupSite(index, normalizeRequestHost(host))
}

// ConfiguredSiteForHost returns a site by domain even when the site is
// disabled. Callers that need enabled routing must use SiteForHost; adapter
// inspection uses this to distinguish "unknown host" from "configured but
// disabled site" and avoid turning a disabled site into a hard block.
func (lb *LoadBalancer) ConfiguredSiteForHost(host string) config.SiteConfig {
	if lb == nil {
		return config.SiteConfig{}
	}
	lb.mu.RLock()
	index := lb.hosts.configured
	lb.mu.RUnlock()
	return lookupSite(index, normalizeRequestHost(host))
}

func normalizeRequestHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		return strings.TrimSpace(parsed)
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		return strings.TrimSpace(host[1 : len(host)-1])
	}
	return strings.TrimSuffix(host, ".")
}

func lookupSite(index map[string]*config.SiteConfig, host string) config.SiteConfig {
	site := index[host]
	if site == nil {
		if dot := strings.IndexByte(host, '.'); dot > 0 {
			site = index["*"+host[dot:]]
		}
	}
	if site == nil {
		return config.SiteConfig{}
	}
	return *site
}

func newSiteHostIndex(sites []config.SiteConfig) siteHostIndex {
	index := make(map[string]*config.SiteConfig, len(sites)*2)
	all := make(map[string]*config.SiteConfig, len(sites)*2)
	for _, site := range sites {
		for _, domain := range site.Domains {
			key := normalizeRequestHost(domain)
			if key == "" {
				continue
			}
			// Prefer an enabled site when both an enabled and disabled entry
			// share a domain; the full index is only used for diagnostics and
			// disabled-site adapter semantics.
			if _, exists := all[key]; !exists || site.Enabled {
				all[key] = &site
			}
			if !site.Enabled {
				continue
			}
			// First enabled site wins for a domain (stable with previous linear scan).
			if _, exists := index[key]; !exists {
				index[key] = &site
			}
		}
	}
	return siteHostIndex{enabled: index, configured: all}
}

func (lb *LoadBalancer) Next(site config.SiteConfig, clientIP string) (*url.URL, error) {
	return lb.nextExcluding(site, clientIP, nil)
}

func (lb *LoadBalancer) nextExcluding(site config.SiteConfig, clientIP string, skip map[string]struct{}) (*url.URL, error) {
	candidates := lb.healthyUpstreams(site)
	if len(skip) > 0 {
		filtered := make([]config.UpstreamConfig, 0, len(candidates))
		for _, candidate := range candidates {
			if _, skipped := skip[upstreamKeyFromAddress(candidate.Address)]; skipped {
				continue
			}
			filtered = append(filtered, candidate)
		}
		candidates = filtered
	}
	if len(candidates) == 0 {
		return nil, ErrNoUpstream
	}
	index := 0
	mode := strings.ToLower(strings.TrimSpace(site.LoadBalance))
	switch mode {
	case "weighted":
		var total uint64
		for _, candidate := range candidates {
			total += normalizedWeight(candidate.Weight)
		}
		if total == 0 {
			return nil, ErrNoUpstream
		}
		lb.mu.Lock()
		cursor := lb.next[site.ID] % total
		lb.next[site.ID] = cursor + 1
		lb.mu.Unlock()
		var cumulative uint64
		for i, candidate := range candidates {
			cumulative += normalizedWeight(candidate.Weight)
			if cursor < cumulative {
				index = i
				break
			}
		}
	case "ip_hash":
		if clientIP != "" {
			index = ipHashIndex(clientIP, candidates)
		} else {
			lb.mu.Lock()
			index = int(lb.next[site.ID] % uint64(len(candidates)))
			lb.next[site.ID] = uint64(index + 1)
			lb.mu.Unlock()
		}
	case "least_conn":
		index = lb.leastConnIndex(candidates)
	default:
		lb.mu.Lock()
		index = int(lb.next[site.ID] % uint64(len(candidates)))
		lb.next[site.ID] = uint64(index + 1)
		lb.mu.Unlock()
	}
	target := candidates[index].Address
	target = normalizeUpstream(target)
	return url.Parse(target)
}

// Track records one in-flight request for least_conn. The returned function
// must be called exactly once when the attempt finishes.
func (lb *LoadBalancer) Track(target *url.URL) func() {
	if lb == nil || target == nil {
		return func() {}
	}
	key := upstreamKeyFromURL(target)
	if key == "" {
		return func() {}
	}
	lb.mu.Lock()
	if lb.inflight == nil {
		lb.inflight = map[string]int{}
	}
	lb.inflight[key]++
	lb.mu.Unlock()
	return func() {
		lb.mu.Lock()
		if n := lb.inflight[key]; n > 1 {
			lb.inflight[key] = n - 1
		} else {
			delete(lb.inflight, key)
		}
		lb.mu.Unlock()
	}
}

func (lb *LoadBalancer) leastConnIndex(candidates []config.UpstreamConfig) int {
	if len(candidates) == 0 {
		return 0
	}
	lb.mu.Lock()
	defer lb.mu.Unlock()
	best := 0
	bestLoad := lb.inflightLocked(candidates[0].Address)
	for i := 1; i < len(candidates); i++ {
		load := lb.inflightLocked(candidates[i].Address)
		if load < bestLoad {
			best = i
			bestLoad = load
		}
	}
	return best
}

func (lb *LoadBalancer) inflightLocked(address string) int {
	if lb.inflight == nil {
		return 0
	}
	return lb.inflight[upstreamKeyFromAddress(address)]
}

func ipHashIndex(clientIP string, candidates []config.UpstreamConfig) int {
	if len(candidates) == 0 {
		return 0
	}
	best := 0
	bestScore := rendezvousScore(clientIP, candidates[0].Address)
	for i := 1; i < len(candidates); i++ {
		score := rendezvousScore(clientIP, candidates[i].Address)
		if score > bestScore {
			best = i
			bestScore = score
		}
	}
	return best
}

func rendezvousScore(clientIP, address string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(clientIP))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(upstreamKeyFromAddress(address)))
	return h.Sum64()
}

// upstreamKeyFromAddress gives configured addresses the same identity used
// for an in-flight target. Query, fragment and userinfo are intentionally not
// part of upstream identity; path and RawPath are. Keep all consumers (health,
// retry and least-conn) on this one canonicalization path.
func upstreamKeyFromAddress(address string) string {
	normalized := normalizeUpstream(address)
	target, err := url.Parse(normalized)
	if err != nil {
		return normalized
	}
	if key := upstreamKeyFromURL(target); key != "" {
		return key
	}
	return normalized
}

func upstreamKeyFromURL(target *url.URL) string {
	if target == nil {
		return ""
	}
	host := strings.TrimSpace(target.Host)
	if host == "" {
		return ""
	}
	// Match normalizeUpstream without re-parsing the URL or retaining
	// userinfo, query or fragment. RawPath preserves escaped separators.
	scheme := strings.ToLower(strings.TrimSpace(target.Scheme))
	switch scheme {
	case "", "ws":
		scheme = "http"
	case "wss":
		scheme = "https"
	}
	key := url.URL{Scheme: scheme, Host: host, Path: target.Path, RawPath: target.RawPath}
	return key.String()
}

func (lb *LoadBalancer) healthyUpstreams(site config.SiteConfig) []config.UpstreamConfig {
	lb.mu.RLock()
	health := lb.health
	lb.mu.RUnlock()
	out := make([]config.UpstreamConfig, 0, len(site.Upstreams))
	for _, upstream := range site.Upstreams {
		if health != nil && !health.HealthyForSite(site.ID, upstream.Address) {
			continue
		}
		out = append(out, upstream)
	}
	if len(out) == 0 && len(site.Upstreams) > 0 {
		out = append(out, site.Upstreams...)
	}
	return out
}

func normalizedWeight(weight int) uint64 {
	if weight <= 0 {
		return 1
	}
	return uint64(weight)
}
