package log_sink

import (
	"context"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

func benchmarkPopulatedFileSink(b *testing.B, order string) *FileSink {
	b.Helper()
	b.Setenv("CHEESEWAF_FILE_SINK_CACHE_LIMIT", "20000")
	b.Setenv("CHEESEWAF_FILE_SINK_CACHE_BYTES", "67108864")
	sink, err := NewFileSink(filepath.Join(b.TempDir(), "bench.log"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := sink.Close(); err != nil {
			b.Error(err)
		}
	})
	for i := range 20_000 {
		stamp := i
		switch order {
		case "pairs":
			stamp = i ^ 1
		case "ties":
			stamp = i / 5
		}
		entry := storage.LogEntry{ID: strconv.Itoa(i), Timestamp: time.Unix(int64(stamp), 0).UTC(), Action: "pass", SiteID: "shop"}
		if i%4 == 0 {
			entry.Action = "block"
		}
		if err := sink.Write(context.Background(), &entry); err != nil {
			b.Fatal(err)
		}
	}
	if err := sink.Flush(context.Background()); err != nil {
		b.Fatal(err)
	}
	return sink
}

func BenchmarkFileSinkCount(b *testing.B) {
	sink := benchmarkPopulatedFileSink(b, "ordered")
	for _, tc := range []struct {
		name   string
		filter storage.LogFilter
		want   int64
	}{
		{"all", storage.LogFilter{}, 20_000},
		{"action", storage.LogFilter{Action: "block"}, 5_000},
		{"filtered", storage.LogFilter{SiteID: "shop", StartTime: time.Unix(10_000, 0).UTC()}, 10_000},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				n, ok, err := sink.Count(context.Background(), tc.filter)
				if err != nil || !ok || n != tc.want {
					b.Fatalf("count=%d ok=%t err=%v, want %d", n, ok, err, tc.want)
				}
			}
		})
	}
}

func BenchmarkFileSinkQueryPage(b *testing.B) {
	sink := benchmarkPopulatedFileSink(b, "ordered")
	filter := storage.LogFilter{Offset: 50, Limit: 50}
	b.ReportAllocs()
	for b.Loop() {
		page, total, err := sink.Query(context.Background(), filter)
		if err != nil || total != 20_000 || len(page) != 50 || page[0].ID != "19949" {
			b.Fatalf("query total=%d rows=%d err=%v", total, len(page), err)
		}
	}
}

// Multiple request workers do not necessarily complete in timestamp order.
func BenchmarkFileSinkNonMonotonicPage(b *testing.B) {
	for _, tc := range []struct{ order, want string }{
		{"pairs", "19948"}, {"ties", "19949"},
	} {
		b.Run(tc.order, func(b *testing.B) {
			sink := benchmarkPopulatedFileSink(b, tc.order)
			filter := storage.LogFilter{Offset: 50, Limit: 50}
			b.ReportAllocs()
			for b.Loop() {
				page, total, err := sink.Query(context.Background(), filter)
				if err != nil || total != 20_000 || len(page) != 50 || page[0].ID != tc.want {
					b.Fatalf("query total=%d rows=%d err=%v", total, len(page), err)
				}
			}
		})
	}
}
