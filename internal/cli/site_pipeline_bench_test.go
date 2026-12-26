package cli

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine/semantic"
)

// Vary only the number of configured sites. One detector set should run
// per request even when the selected site is last in registration order.
func BenchmarkSitePipeline(b *testing.B) {
	for _, n := range []int{1, 8, 24} {
		cfg := config.Default()
		first := cfg.Sites[0]
		cfg.Sites = make([]config.SiteConfig, n)
		for i := range cfg.Sites {
			s := first
			s.ID = "shop-" + strconv.Itoa(i)
			s.Domains = []string{s.ID + ".test"}
			cfg.Sites[i] = s
		}
		p, err := buildPipeline(&cfg)
		if err != nil {
			b.Fatal(err)
		}
		target := cfg.Sites[n-1]
		b.Run(fmt.Sprintf("sites_%d", n), func(b *testing.B) {
			semantic.ResetProcessCacheForTest()
			before := semantic.ProcessMetrics().Snapshot()
			jobs, _, overloads, _ := engine.SemanticQueueStats()
			ctx := context.Background()
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r := httptest.NewRequest(http.MethodGet, "/catalog?category=tea&page=2", nil)
				r.Host = target.Domains[0]
				req, err := engine.NewRequestContext(r, target.ID)
				if err != nil {
					b.Fatal(err)
				}
				result, err := p.Detect(ctx, req)
				if err != nil || result == nil || result.Detected || req.Metadata["detection_analysis_incomplete"] == true {
					b.Fatalf("unexpected result=%+v err=%v incomplete=%v", result, err, req.Metadata["detection_analysis_incomplete_reason"])
				}
			}
			b.StopTimer()
			after := semantic.ProcessMetrics().Snapshot()
			done, _, rejected, _ := engine.SemanticQueueStats()
			if after.Analyzed-before.Analyzed != uint64(b.N) || after.Passed-before.Passed != uint64(b.N) || rejected != overloads {
				b.Fatalf("analyzed=%d passed=%d rejected=%d, want %d/%d/0", after.Analyzed-before.Analyzed, after.Passed-before.Passed, rejected-overloads, b.N, b.N)
			}
			b.ReportMetric(float64(done-jobs)/float64(b.N), "queued/op")
		})
	}
}
