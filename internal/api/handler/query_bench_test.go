package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

type queryBenchStore struct{ storage.Store }

func (queryBenchStore) ListReviewItems(context.Context, storage.ReviewFilter) ([]storage.ReviewItem, int64, error) {
	return nil, 0, nil
}

// BenchmarkListQueryHandlers includes response encoding but no database or GeoIP lookups.
func BenchmarkListQueryHandlers(b *testing.B) {
	h := &Handler{Sink: &listLogsSink{}, Store: queryBenchStore{}}
	const cursor = "limit=50&after=2026-08-22T08:00:00.000000123Z&after_id=event-1"
	const filters = cursor + "&site_id=site-a&search=trace%3Aneedle&watermark=2026-08-22T08:02:00Z&watermark_id=event-9"
	for _, tc := range []struct {
		name, target string
		handler      http.HandlerFunc
	}{
		{"logs", "/api/logs?" + filters + "&kind=security&ascending=true&tag=blue&tag=green", h.ListLogs},
		{"review", "/api/review?" + filters + "&status=pending", h.ListReviewItems},
		{"map", "/api/attack-map/aggregate?" + cursor, h.AttackMapAggregate},
	} {
		b.Run(tc.name, func(b *testing.B) {
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			b.ReportAllocs()
			for b.Loop() {
				w := httptest.NewRecorder()
				tc.handler(w, req)
				if w.Code != http.StatusOK {
					b.Fatalf("status=%d body=%s", w.Code, w.Body.String())
				}
			}
		})
	}
}
