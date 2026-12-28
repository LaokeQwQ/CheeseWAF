package edr

import (
	"strconv"
	"testing"
	"time"
)

// Keep the same subject active in full windows. Vary the resident subject
// count separately from the number of distinct routes in the active window.
func BenchmarkEDRObserve(b *testing.B) {
	for _, tc := range []struct {
		name     string
		subjects int
		routes   int
	}{
		{"one_subject", 1, 1},
		{"near_route_threshold", 1, 19},
		{"full_subject_table", maxTrackedKeys, 1},
	} {
		b.Run(tc.name, func(b *testing.B) {
			engine := NewEngine()
			event := Event{
				EventID: "request-1", EventType: "waf_rule_hit", ObservedAt: time.Unix(1800000000, 0).UTC(),
				TenantRef: "tenant", SiteRef: "site", RouteRef: "/item/0",
			}
			event.Metadata.RuleFamily = "injection"
			for i := range tc.subjects {
				event.SubjectHash = testHash(strconv.Itoa(i))
				engine.Observe(event, 1)
			}
			routes := make([]string, tc.routes)
			for i := range routes {
				routes[i] = "/item/" + strconv.Itoa(i)
			}
			// Rotate one more ID than fits in the window so every arrival is
			// new and the benchmark does not just time the duplicate fast path.
			ids := make([]string, maxEventsPerKey+1)
			for i := range ids {
				ids[i] = "observation-" + strconv.Itoa(i)
			}
			for i := range maxEventsPerKey {
				event.EventID = ids[i]
				event.RouteRef = routes[i%len(routes)]
				if len(engine.Observe(event, 1)) != 0 {
					b.Fatal("unexpected hint during warmup")
				}
			}
			key := event.TenantRef + "\x00" + event.SiteRef + "\x00" + event.SubjectHash
			if len(engine.states) != tc.subjects || engine.states[key] == nil || len(engine.states[key].events) != maxEventsPerKey {
				b.Fatal("benchmark did not fill the intended event window")
			}
			b.ReportAllocs()
			i := maxEventsPerKey
			for b.Loop() {
				event.EventID = ids[i%len(ids)]
				event.RouteRef = routes[i%len(routes)]
				if len(engine.Observe(event, 1)) != 0 {
					b.Fatal("unexpected hint")
				}
				i++
			}
		})
	}
}
