package log_sink

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

// Fill an active segment and four backups. Measure steady-state writes,
// reporting the subset that synchronously trigger rotation separately.
// One writer avoids attributing queueing delay to the filesystem.
func BenchmarkFileSinkRotation(b *testing.B) {
	const rows = 512
	const backups = 4
	b.Setenv("CHEESEWAF_FILE_SINK_CACHE_LIMIT", "1024")
	entry := storage.LogEntry{ID: "test", SiteID: "catalog", Action: "pass", Timestamp: time.Unix(12, 0).UTC(), StatusCode: 200, Method: "GET", URI: "/items"}
	record, _, err := marshalBoundedLogEntry(entry, 64<<10)
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	sink, err := NewFileSinkWithRotation(filepath.Join(b.TempDir(), "access.log"), int64(rows*(len(record)+1)), backups)
	if err != nil {
		b.Fatal(err)
	}
	defer func() {
		if err := sink.Close(); err != nil {
			b.Error(err)
		}
	}()
	for range (backups + 1) * rows {
		if err := sink.Write(ctx, &entry); err != nil {
			b.Fatal(err)
		}
	}
	var elapsed time.Duration
	rotations := 0
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var start time.Time
		if i%rows == 0 {
			start = time.Now()
		}
		if err := sink.Write(ctx, &entry); err != nil {
			b.Fatal(err)
		}
		if i%rows == 0 {
			elapsed += time.Since(start)
			rotations++
		}
	}
	b.StopTimer()
	n, ok, err := sink.Count(ctx, storage.LogFilter{Action: "pass"})
	if want := int64(rows*backups + 1 + (b.N-1)%rows); !ok || err != nil || n != want {
		b.Fatalf("retained %d, want %d (ok=%v err=%v)", n, want, ok, err)
	}
	b.ReportMetric(float64(elapsed)/float64(rotations)/1e3, "us/rotation-write")
}
