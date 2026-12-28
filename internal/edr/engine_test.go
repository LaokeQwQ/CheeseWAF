package edr

import (
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testHash(subject string) string {
	digest := sha256.Sum256([]byte(subject))
	return hex.EncodeToString(digest[:])
}

func testEvent(at time.Time, kind, subject string) Event {
	event := Event{
		EventID:       kind + "-" + subject + "-" + at.Format(time.RFC3339Nano),
		EventType:     kind,
		ObservedAt:    at,
		TenantRef:     "tenant-1",
		SiteRef:       "site-1",
		RouteRef:      "/api/login",
		SubjectHash:   testHash(subject),
		Severity:      "medium",
		Count:         1,
		WindowSeconds: 60,
		EvidenceRefs:  []string{"evidence:" + kind},
	}
	event.Metadata.RuleFamily = "none"
	return event
}

func TestAuthBurstEmitsAndSuppresses(t *testing.T) {
	engine := NewEngine()
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	var hints []Hint
	for i := range 10 {
		hints = append(hints, engine.Observe(testEvent(now.Add(time.Duration(i)*time.Second), "auth_failure", "subject-1"), 7)...)
	}
	if len(hints) != 1 {
		t.Fatalf("hints = %d, want 1", len(hints))
	}
	if hints[0].Risk.Band != "medium" || hints[0].PolicyEpoch != 7 {
		t.Fatalf("hint = %#v", hints[0])
	}
	if got := engine.Observe(testEvent(now.Add(11*time.Second), "auth_failure", "subject-1"), 7); len(got) != 0 {
		t.Fatalf("suppressed hint returned %#v", got)
	}
}

func TestChallengeBypass(t *testing.T) {
	engine := NewEngine()
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	for i := range 5 {
		engine.Observe(testEvent(now.Add(time.Duration(i)*time.Second), "challenge_failed", "subject-2"), 1)
	}
	hints := engine.Observe(testEvent(now.Add(6*time.Second), "waf_rule_hit", "subject-2"), 1)
	if len(hints) != 1 || hints[0].Risk.Band != "high" {
		t.Fatalf("hints = %#v", hints)
	}
}

func TestMultiFamilyAttackBurstEmitsReviewHint(t *testing.T) {
	engine := NewEngine()
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	families := []string{"injection", "protocol"}
	var hints []Hint
	for i, family := range families {
		event := testEvent(now.Add(time.Duration(i)*time.Second), "waf_rule_hit", "subject-cve")
		event.Metadata.RuleFamily = family
		hints = append(hints, engine.Observe(event, 9)...)
	}
	if len(hints) != 1 {
		t.Fatalf("hints = %d, want 1", len(hints))
	}
	if hints[0].Risk.Band != "high" || hints[0].Risk.ProposedDisposition != "review" || hints[0].PolicyEpoch != 9 {
		t.Fatalf("hint = %#v", hints[0])
	}
}

func TestObserveDeduplicatesEventIDsWithinSubjectWindow(t *testing.T) {
	engine := NewEngine()
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	first := testEvent(now, "waf_rule_hit", "subject-dedupe")
	first.Metadata.RuleFamily = "injection"
	if hints := engine.Observe(first, 1); len(hints) != 0 {
		t.Fatalf("first event unexpectedly emitted a hint: %#v", hints)
	}
	duplicate := first
	duplicate.Metadata.RuleFamily = "protocol"
	if hints := engine.Observe(duplicate, 1); len(hints) != 0 {
		t.Fatalf("duplicate event unexpectedly emitted a hint: %#v", hints)
	}
	second := testEvent(now.Add(time.Second), "waf_rule_hit", "subject-dedupe")
	second.Metadata.RuleFamily = "protocol"
	hints := engine.Observe(second, 1)
	if len(hints) != 1 || hints[0].Risk.Band != "high" {
		t.Fatalf("distinct exploit families should trigger a hint; got %#v", hints)
	}
}

func TestObserveRejectsUnboundedOrRawRouteMetadata(t *testing.T) {
	engine := NewEngine()
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	for name, route := range map[string]string{
		"oversized":        strings.Repeat("/x", maxIDBytes),
		"query-bearing":    "/search?q=secret",
		"fragment-bearing": "/search#token",
	} {
		t.Run(name, func(t *testing.T) {
			event := testEvent(now, "waf_rule_hit", "subject-raw-route-"+name)
			event.RouteRef = route
			if hints := engine.Observe(event, 1); len(hints) != 0 {
				t.Fatalf("invalid route metadata generated a hint: %#v", hints)
			}
		})
	}
	if got := len(engine.states); got != 0 {
		t.Fatalf("invalid metadata created %d subject states", got)
	}
}

func TestMultiRouteProbe(t *testing.T) {
	engine := NewEngine()
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	var hints []Hint
	for i := range 20 {
		event := testEvent(now.Add(time.Duration(i)*time.Second), "waf_rule_hit", "subject-3")
		event.RouteRef = "/route-" + string(rune('a'+i))
		hints = append(hints, engine.Observe(event, 1)...)
	}
	if len(hints) != 1 {
		t.Fatalf("hints = %#v", hints)
	}
}

// Finding 6: per-key route bookkeeping has to stay bounded by the same limit as
// the event window. Attacker-controlled route_ref values must not grow state
// without limit, while the fan-out rule keeps working on the bounded window.
func TestRouteBookkeepingStaysBounded(t *testing.T) {
	const sent = 1000
	engine := NewEngine()
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	var hints []Hint
	for i := range sent {
		event := testEvent(now.Add(time.Duration(i)*time.Millisecond), "waf_rule_hit", "subject-many-routes")
		event.RouteRef = "/route-" + strconv.Itoa(i)
		hints = append(hints, engine.Observe(event, 1)...)
	}
	if len(hints) == 0 {
		t.Fatal("route fan-out rule never fired for 1000 distinct routes")
	}
	if hints[0].Risk.Score != 55 || hints[0].Risk.ProposedDisposition != "review" {
		t.Fatalf("first hint risk = %#v, want the multi-route-probe scoring", hints[0].Risk)
	}

	key := "tenant-1\x00site-1\x00" + testHash("subject-many-routes")
	engine.mu.Lock()
	state := engine.states[key]
	tracked := len(engine.states)
	retained := 0
	if state != nil {
		retained = stateEntries(state)
	}
	engine.mu.Unlock()
	if state == nil {
		t.Fatal("subject key was not tracked")
	}
	if tracked != 1 {
		t.Fatalf("tracked keys = %d, want 1", tracked)
	}
	if retained > maxEventsPerKey {
		t.Fatalf("key state retains %d entries after %d distinct routes, cap is %d", retained, sent, maxEventsPerKey)
	}
}

// The 5 minute fan-out window must survive the move to a derived count: routes
// whose events fell out of the window must not keep firing the rule.
func TestMultiRouteProbeIgnoresRoutesOutsideWindow(t *testing.T) {
	engine := NewEngine()
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	for i := range 19 {
		event := testEvent(now.Add(time.Duration(i)*time.Second), "waf_rule_hit", "subject-4")
		event.RouteRef = "/stale-" + strconv.Itoa(i)
		if hints := engine.Observe(event, 1); len(hints) != 0 {
			t.Fatalf("hint before threshold: %#v", hints)
		}
	}
	late := testEvent(now.Add(6*time.Minute), "waf_rule_hit", "subject-4")
	late.RouteRef = "/fresh"
	if hints := engine.Observe(late, 1); len(hints) != 0 {
		t.Fatalf("stale routes still counted after the window: %#v", hints)
	}
}

// stateEntries sums the entries a key state retains across its map and slice
// fields. It reflects over the struct so the measurement works against the
// previous implementation too, where route state lived in a separate map.
func stateEntries(state *keyState) int {
	value := reflect.ValueOf(state).Elem()
	total := 0
	for i := range value.NumField() {
		switch value.Field(i).Kind() {
		case reflect.Map, reflect.Slice:
			total += value.Field(i).Len()
		}
	}
	return total
}

// Compare admission against an eager sweep. A delayed event replaces the
// subject's last arrival time even when it predates an earlier arrival.
func TestObservePruneMatchesFullSweep(t *testing.T) {
	engine := NewEngine()
	engine.maxKeys = 2
	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	last := map[string]time.Time{}
	for step, input := range []struct {
		subject string
		offset  time.Duration
	}{
		{"a", 0},
		{"b", time.Minute},
		{"c", 30 * time.Minute}, // Only strictly older entries expire.
		{"c", 30*time.Minute + time.Nanosecond},
		{"b", 31 * time.Minute}, // Refresh the previous oldest subject.
		{"d", 32 * time.Minute}, // A stale lower bound must not remove b.
		{"b", time.Minute},      // Delayed delivery moves the bound back.
		{"d", 32 * time.Minute},
		{"e", 61 * time.Minute},
		{"f", 63 * time.Minute},
		{"g", 100 * time.Minute},
	} {
		now := base.Add(input.offset)
		event := testEvent(now, "request", input.subject)
		event.EventID += "-step-" + strconv.Itoa(step)
		for key, at := range last {
			if at.Before(now.Add(-30 * time.Minute)) {
				delete(last, key)
			}
		}
		key := event.TenantRef + "\x00" + event.SiteRef + "\x00" + event.SubjectHash
		if _, ok := last[key]; ok || len(last) < engine.maxKeys {
			last[key] = now
		}
		engine.Observe(event, 1)
		if len(engine.states) != len(last) {
			t.Fatalf("step %d: got %d subjects, want %d", step, len(engine.states), len(last))
		}
		for key, at := range last {
			state := engine.states[key]
			if state == nil || len(state.events) == 0 || !state.events[len(state.events)-1].at.Equal(at) {
				t.Fatalf("step %d: expected subject %q last seen at %v", step, key, at)
			}
		}
	}
}

func TestObserveRouteWindowBoundary(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		age  time.Duration
		want int
	}{
		{5 * time.Minute, 1},
		{5*time.Minute + time.Nanosecond, 0},
	} {
		engine := NewEngine()
		sequence := 0
		add := func(at time.Time, route string) int {
			event := testEvent(at, "request", "visitor")
			event.RouteRef = route
			event.EventID += "-route-" + strconv.Itoa(sequence)
			sequence++
			return len(engine.Observe(event, 1))
		}
		for i := range 18 {
			if add(now, "/item/"+strconv.Itoa(i)) != 0 {
				t.Fatal("unexpected hint before threshold")
			}
		}
		if add(now.Add(-tc.age), "/catalog") != 0 || add(now, "") != 0 || add(now, "/item/0") != 0 {
			t.Fatal("fewer than 20 distinct non-empty routes triggered a hint")
		}
		if got := add(now, "/checkout"); got != tc.want {
			t.Fatalf("age %s: got %d hints, want %d", tc.age, got, tc.want)
		}
	}
}

func TestExploitChallengeLoopDistinctObservations(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		age  time.Duration
		want int
	}{
		{"inclusive", 5 * time.Minute, 1},
		{"expired", 5*time.Minute + time.Nanosecond, 0},
		{"future", -time.Second, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := NewEngine()
			first := testEvent(now.Add(-tc.age), "waf_rule_hit", "loop")
			first.Count = 100 // One aggregate is not 100 independent observations.
			e.Observe(first, 1)
			for i, kind := range []string{"challenge_failed", "waf_rule_hit", "challenge_failed"} {
				ev := testEvent(now.Add(time.Duration(i-3)*time.Second), kind, "loop")
				for range 2 {
					if hints := e.Observe(ev, 1); len(hints) > 0 {
						t.Fatalf("early hint: %+v", hints)
					}
				}
			}
			final := testEvent(now, "waf_rule_hit", "loop")
			hints := e.Observe(final, 1)
			if len(hints) != tc.want {
				t.Fatalf("got %d hints; want %d", len(hints), tc.want)
			}
			if len(hints) > 0 {
				h := hints[0]
				if h.Risk != (Risk{Score: 85, Confidence: 78, Band: "high", ProposedDisposition: "contain"}) ||
					h.PluginVersion != "1.1.0" || !h.ExpiresAt.Equal(now.Add(10*time.Minute)) {
					t.Fatalf("hint: %+v", h)
				}
			}
		})
	}
}

func TestAttackBurstIsolation(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		change func(*Event)
	}{
		{"tenant", func(ev *Event) { ev.TenantRef = "tenant-2" }},
		{"site", func(ev *Event) { ev.SiteRef = "site-2" }},
		{"subject", func(ev *Event) { ev.SubjectHash = testHash("other") }},
		{"unrelated", func(ev *Event) { ev.EventType = "auth_failure" }},
		{"other-family", func(ev *Event) { ev.Metadata.RuleFamily = "bot" }},
		{"same-family", func(ev *Event) { ev.Metadata.RuleFamily = "injection" }},
		{"stale", func(ev *Event) { ev.ObservedAt = now.Add(5*time.Minute + time.Nanosecond) }},
		{"out-of-order", func(ev *Event) { ev.ObservedAt = now.Add(-time.Second) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := NewEngine()
			first := testEvent(now, "waf_rule_hit", "visitor")
			first.Metadata.RuleFamily = "injection"
			e.Observe(first, 1)
			second := testEvent(now.Add(time.Second), "waf_rule_hit", "visitor")
			second.Metadata.RuleFamily = "protocol"
			tc.change(&second)
			if hints := e.Observe(second, 1); len(hints) != 0 {
				t.Fatalf("invalid correlation: %+v", hints)
			}
		})
	}
}

func TestPolicyChangeIsolatesEvents(t *testing.T) {
	e := NewEngine()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	add := func(second int, family string, epoch uint64) int {
		event := testEvent(now.Add(time.Duration(second)*time.Second), "waf_rule_hit", "visitor")
		event.Metadata.RuleFamily = family
		return len(e.Observe(event, epoch))
	}
	if add(1, "injection", 7) != 0 || add(2, "protocol", 8) != 0 || add(3, "injection", 7) != 0 ||
		add(4, "injection", 8) != 1 || add(5, "protocol", 9) != 0 || add(6, "injection", 9) != 1 {
		t.Fatal("policy update reused old observations or suppression")
	}
}

func TestRouteFanoutCollisionAndTimeBounds(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	// All route digests start in the same bucket; repeated values and
	// out-of-window values must not inflate the distinct count.
	var records []eventRecord
	for i := range 19 {
		ev := eventRecord{at: now, route: digest{31, byte(i)}}
		records = append(records, ev, ev)
	}
	records = append(records, eventRecord{at: now.Add(time.Nanosecond), route: digest{31, 19}})
	if countWindow(records, now).fanout {
		t.Fatal("future route was counted")
	}
	if !countWindow(records, now.Add(time.Nanosecond)).fanout {
		t.Fatal("distinct colliding routes were lost")
	}
}

func TestWindowWrapDropsOnlyOldestIDs(t *testing.T) {
	e := NewEngine()
	e.maxPerKey = 3
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for i := range 4 {
		ev := testEvent(now.Add(time.Duration(i)*time.Second), "waf_rule_hit", "visitor")
		if i == 0 {
			ev.Metadata.RuleFamily = "injection"
		}
		e.Observe(ev, 1)
	}
	ev := testEvent(now.Add(3*time.Second), "waf_rule_hit", "visitor")
	ev.Metadata.RuleFamily = "injection"
	if len(e.Observe(ev, 1)) != 0 {
		t.Fatal("event ID replay was counted after wrap")
	}
	ev = testEvent(now.Add(4*time.Second), "waf_rule_hit", "visitor")
	ev.Metadata.RuleFamily = "protocol"
	if len(e.Observe(ev, 1)) != 0 {
		t.Fatal("expired or replayed injection was retained")
	}
	ev = testEvent(now.Add(5*time.Second), "waf_rule_hit", "visitor")
	ev.Metadata.RuleFamily = "injection"
	if len(e.Observe(ev, 1)) != 1 {
		t.Fatal("fresh injection missing after wrap")
	}
}
