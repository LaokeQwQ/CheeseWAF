// Package edr implements the bounded, metadata-only WAF event correlator used
// by the EDR sidecar. It never reads host processes, files, raw requests, or
// network data.
package edr

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"time"
)

const (
	PluginID      = "edr-waf-correlation"
	PluginVersion = "1.1.0"

	maxTrackedKeys  = 4096
	maxEventsPerKey = 256
	suppressionTTL  = 15 * time.Minute
)

// Event is the reduced metadata projection of cheesewaf/waf-security-event/v1.
// A host must authenticate the source before passing an event to the sidecar.
type Event struct {
	EventID       string    `json:"event_id"`
	EventType     string    `json:"event_type"`
	ObservedAt    time.Time `json:"observed_at"`
	TenantRef     string    `json:"tenant_ref"`
	SiteRef       string    `json:"site_ref"`
	RouteRef      string    `json:"route_ref"`
	SubjectHash   string    `json:"subject_hash"`
	Severity      string    `json:"severity"`
	Count         int       `json:"count"`
	WindowSeconds int       `json:"window_seconds"`
	EvidenceRefs  []string  `json:"evidence_refs"`
	Metadata      struct {
		RuleFamily      string `json:"rule_family"`
		MethodClass     string `json:"method_class"`
		StatusClass     string `json:"status_class"`
		ChallengeResult string `json:"challenge_result"`
		AuthFactor      string `json:"auth_factor"`
	} `json:"metadata"`
}

// Subject identifies the risk subject in a hint draft.
type Subject struct {
	SubjectType string `json:"subject_type"`
	SubjectHash string `json:"subject_hash"`
	SiteRef     string `json:"site_ref,omitempty"`
	RouteRef    string `json:"route_ref,omitempty"`
}

// Risk is the advisory scoring block in a hint draft.
type Risk struct {
	Score               int    `json:"score"`
	Confidence          int    `json:"confidence"`
	Band                string `json:"band"`
	ProposedDisposition string `json:"proposed_disposition"`
}

// Hint is a risk-hint draft without the host integrity envelope. The host
// validates and signs the final risk-hint/v1 object.
type Hint struct {
	APIVersion    string    `json:"api_version"`
	HintID        string    `json:"hint_id"`
	PluginID      string    `json:"plugin_id"`
	PluginVersion string    `json:"plugin_version"`
	Subject       Subject   `json:"subject"`
	Risk          Risk      `json:"risk"`
	PolicyEpoch   uint64    `json:"policy_epoch"`
	ObservedAt    time.Time `json:"observed_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	EvidenceRefs  []string  `json:"evidence_refs"`
}

// Fixed-size digests keep the full per-subject window independent of the
// length or backing storage of externally supplied route and event references.
type digest [16]byte

func shortDigest(value string) digest {
	if value == "" {
		return digest{}
	}
	sum := sha256.Sum256([]byte(value))
	return digest(sum[:16])
}

type eventKind uint8

const (
	unknownEvent eventKind = iota
	request
	wafHit
	injectionHit
	protocolHit
	authFailure
	challengeFailed
	rateLimit
	originError
)

func (e *Event) kind() eventKind {
	switch e.EventType {
	case "waf_rule_hit":
		switch e.Metadata.RuleFamily {
		case "injection":
			return injectionHit
		case "protocol":
			return protocolHit
		default:
			return wafHit
		}
	case "auth_failure":
		return authFailure
	case "challenge_failed":
		return challengeFailed
	case "rate_limit_exceeded":
		return rateLimit
	case "origin_error":
		return originError
	case "request":
		return request // Local route-only observations, not a v1 wire type.
	default:
		return unknownEvent
	}
}

type eventRecord struct {
	at        time.Time
	id, route digest
	kind      eventKind
}

// keyState keeps one bounded event window per subject key. Route fan-out is
// derived from that window (see countWindow) instead of a separate
// route map: an unbounded map keyed by attacker-controlled route_ref let a
// scanner with many distinct paths grow the correlator without limit while
// pruneLocked walked it on every event.
type keyState struct {
	events                  []eventRecord
	next                    int
	epoch                   uint64
	lastArrival, lastHintAt time.Time
}

// Engine is a bounded in-memory correlator. It deliberately has no
// persistence and no external I/O.
type Engine struct {
	mu         sync.Mutex
	states     map[string]*keyState
	oldestSeen time.Time // lower bound on the last event time of every tracked subject
	maxKeys    int
	maxPerKey  int
	now        func() time.Time
}

// NewEngine creates a correlator with bounded state.
func NewEngine() *Engine {
	return &Engine{
		states:    make(map[string]*keyState),
		maxKeys:   maxTrackedKeys,
		maxPerKey: maxEventsPerKey,
		now:       func() time.Time { return time.Now().UTC() },
	}
}

// Observe processes one distinct event, not Count independent observations.
// An aggregate carries no individual timestamps or independent event IDs.
func (e *Engine) Observe(event Event, policyEpoch uint64) []Hint {
	kind := event.kind()
	if e == nil || kind == unknownEvent || !validCorrelationEvent(&event) {
		return nil
	}
	now := event.ObservedAt.UTC()
	if now.IsZero() {
		now = e.now()
	}
	record := eventRecord{at: now, id: shortDigest(event.EventID), route: shortDigest(event.RouteRef), kind: kind}
	key := event.TenantRef + "\x00" + event.SiteRef + "\x00" + event.SubjectHash
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pruneLocked(now)
	state := e.states[key]
	if state == nil {
		if len(e.states) >= e.maxKeys {
			return nil
		}
		state = &keyState{events: make([]eventRecord, 0, 16), epoch: policyEpoch}
		e.states[key] = state
	} else if policyEpoch != state.epoch {
		if policyEpoch < state.epoch {
			return nil
		}
		// Do not carry a prior policy's evidence or suppression into the new one.
		*state = keyState{events: state.events[:0], epoch: policyEpoch}
	}
	for i := range state.events {
		if state.events[i].id == record.id {
			return nil
		}
	}
	// Circular replacement avoids moving the entire window on every hot key.
	if len(state.events) < e.maxPerKey {
		state.events = append(state.events, record)
	} else {
		state.events[state.next] = record
		state.next = (state.next + 1) % e.maxPerKey
	}
	state.lastArrival = now
	if !state.lastHintAt.IsZero() && now.Sub(state.lastHintAt) < suppressionTTL {
		return nil
	}
	hint := e.evaluateLocked(key, state, event, now, policyEpoch)
	if hint == nil {
		return nil
	}
	state.lastHintAt = now
	return []Hint{*hint}
}

func (e *Engine) evaluateLocked(key string, state *keyState, event Event, now time.Time, policyEpoch uint64) *Hint {
	var (
		ruleID      string
		score       int
		confidence  int
		band        string
		disposition string
		window      time.Duration
	)
	counts := countWindow(state.events, now)
	switch {
	case counts.injection && counts.protocol:
		ruleID, score, confidence, band, disposition, window = "multi-family-attack-burst", 80, 72, "high", "review", 5*time.Minute
	case counts.hits >= 3 && counts.challenges >= 2:
		ruleID, score, confidence, band, disposition, window = "exploit-challenge-loop", 85, 78, "high", "contain", 5*time.Minute
	case counts.auth >= 10:
		ruleID, score, confidence, band, disposition, window = "auth-burst", 60, 70, "medium", "review", time.Minute
	case counts.challenges >= 5 && counts.hits >= 1:
		ruleID, score, confidence, band, disposition, window = "challenge-bypass", 75, 65, "high", "review", 5*time.Minute
	case counts.limited && counts.origin:
		ruleID, score, confidence, band, disposition, window = "rate-limit-origin", 50, 55, "medium", "observe", 2*time.Minute
	case counts.fanout:
		ruleID, score, confidence, band, disposition, window = "multi-route-probe", 55, 60, "medium", "review", 5*time.Minute
	default:
		return nil
	}
	evidence := boundedEvidenceRefs(event.EventID, event.EvidenceRefs)
	hintID := stableHintID(key, ruleID, now)
	return &Hint{
		APIVersion:    "cheesewaf/risk-hint/v1",
		HintID:        hintID,
		PluginID:      PluginID,
		PluginVersion: PluginVersion,
		Subject:       Subject{SubjectType: "ip", SubjectHash: event.SubjectHash, SiteRef: event.SiteRef, RouteRef: event.RouteRef},
		Risk:          Risk{Score: score, Confidence: confidence, Band: band, ProposedDisposition: disposition},
		PolicyEpoch:   policyEpoch,
		ObservedAt:    now,
		ExpiresAt:     now.Add(window + 5*time.Minute),
		EvidenceRefs:  evidence,
	}
}

// Refreshing a subject can leave the lower bound stale, which only causes
// an early sweep. A late event must lower it even for an existing subject.
func (e *Engine) pruneLocked(now time.Time) {
	if len(e.states) == 0 || now.Before(e.oldestSeen) {
		e.oldestSeen = now
		return
	}
	cutoff := now.Add(-30 * time.Minute)
	if !e.oldestSeen.Before(cutoff) {
		return
	}
	e.oldestSeen = now
	for key, state := range e.states {
		if len(state.events) == 0 {
			continue
		}
		last := state.lastArrival
		if last.Before(cutoff) {
			delete(e.states, key)
		} else if last.Before(e.oldestSeen) {
			e.oldestSeen = last
		}
	}
}

type windowCounts struct {
	auth, hits, challenges                       int
	injection, protocol, limited, origin, fanout bool
}

// A late event must not count records from its future. All windows include
// both endpoints, even when the circular buffer is not ordered by timestamp.
func countWindow(events []eventRecord, now time.Time) windowCounts {
	var c windowCounts
	// At most 20 distinct routes matter. Digests are already uniformly
	// distributed; keep a fixed local set with linear probing and an empty
	// sentinel. Stop inserting at the threshold, well before the set can fill.
	const routeThreshold = 20
	var seen [32]digest
	routes := 0
	for i := range events {
		event := &events[i]
		age := now.Sub(event.at)
		if age < 0 || age > 5*time.Minute {
			continue
		}
		if !c.fanout && len(events) >= routeThreshold && event.route != (digest{}) {
			slot := int(event.route[0]) % len(seen)
			for seen[slot] != event.route {
				if seen[slot] == (digest{}) {
					seen[slot] = event.route
					routes++
					c.fanout = routes >= routeThreshold
					break
				}
				slot = (slot + 1) % len(seen)
			}
		}
		switch event.kind {
		case wafHit, injectionHit, protocolHit:
			c.hits++
			c.injection = c.injection || event.kind == injectionHit
			c.protocol = c.protocol || event.kind == protocolHit
		case challengeFailed:
			c.challenges++
		case authFailure:
			if age <= time.Minute {
				c.auth++
			}
		case rateLimit:
			c.limited = c.limited || age <= 2*time.Minute
		case originError:
			c.origin = c.origin || age <= 2*time.Minute
		}
	}
	return c
}

func stableHintID(key, rule string, now time.Time) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d", key, rule, now.UnixNano())))
	return "hint-" + hex.EncodeToString(sum[:16])
}

// RuleSummary returns the stable rule IDs in lexical order. It is used by
// tests and the sidecar --describe output.
func RuleSummary() []string {
	rules := []string{"auth-burst", "challenge-bypass", "exploit-challenge-loop", "multi-family-attack-burst", "multi-route-probe", "rate-limit-origin"}
	sort.Strings(rules)
	return rules
}
