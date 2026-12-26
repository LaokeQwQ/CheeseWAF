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
				EventID: "request-1", EventType: "request", ObservedAt: time.Unix(1800000000, 0).UTC(),
				TenantRef: "tenant", SiteRef: "site", RouteRef: "/catalog",
			}
			for i := range tc.subjects {
				event.SubjectHash = strconv.Itoa(i)
				engine.Observe(event, 1)
			}
			routes := make([]string, tc.routes)
			for i := range routes {
				routes[i] = "/item/" + strconv.Itoa(i)
			}
			for i := range maxEventsPerKey {
				event.RouteRef = routes[i%len(routes)]
				engine.Observe(event, 1)
			}
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				event.RouteRef = routes[i%len(routes)]
				if len(engine.Observe(event, 1)) != 0 {
					b.Fatal("unexpected hint")
				}
				i++
			}
		})
	}
}
