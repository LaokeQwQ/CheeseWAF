package monitor

import "testing"

func BenchmarkRenderPrometheusLabeledFamilies(b *testing.B) {
	snapshot := Snapshot{
		StatusCodes: map[int]int{200: 324, 204: 12, 404: 3, 503: 1},
		Categories:  map[string]int{"bot": 7, "ratelimit": 4, "custom_rule": 1},
		DiskUsage:   map[string]int64{"data": 2048, "logs": 4096},
	}
	b.ReportAllocs()
	for b.Loop() {
		RenderPrometheus(snapshot)
	}
}
