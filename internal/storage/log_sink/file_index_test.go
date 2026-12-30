package log_sink

import (
	"bufio"
	"context"
	"errors"
	"io"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

// Compare both page contents and counts against the disk path. The cache is a
// suffix in write order, which need not be the order of timestamps or IDs.
func checkIndexedLogFilter(t *testing.T, sink *FileSink, filter storage.LogFilter) {
	t.Helper()
	ctx := context.Background()
	got, total, err := sink.Query(ctx, filter)
	if err != nil {
		t.Fatal(err)
	}
	count, ok, err := sink.Count(ctx, filter)
	if err != nil || !ok {
		t.Fatalf("count supported=%t err=%v", ok, err)
	}
	if !sink.indexValid {
		t.Fatal("expected valid index")
	}
	sink.indexValid = false
	want, wantTotal, err := sink.Query(ctx, filter)
	sink.indexValid = true
	if err != nil {
		t.Fatal(err)
	}
	if count != wantTotal || total != wantTotal || !reflect.DeepEqual(got, want) {
		t.Errorf("filter=%+v: page=%v total=%d count=%d; scan page=%v total=%d", filter, got, total, count, want, wantTotal)
	}
}

func TestFileSinkIndexedPagesMatchScan(t *testing.T) {
	base := time.Date(2026, 5, 1, 8, 0, 0, 0, time.UTC)
	at := func(sec int) time.Time { return base.Add(time.Duration(sec) * time.Second) }
	for _, limit := range []string{"0", "3", "4", "20"} {
		t.Run("cache_"+limit, func(t *testing.T) {
			t.Setenv("CHEESEWAF_FILE_SINK_CACHE_LIMIT", limit)
			t.Setenv("CHEESEWAF_FILE_SINK_CACHE_BYTES", "65536")
			sink, err := NewFileSink(filepath.Join(t.TempDir(), "access.log"))
			if err != nil {
				t.Fatal(err)
			}
			defer sink.Close()
			for _, row := range []storage.LogEntry{
				{ID: "a", Timestamp: at(1), Action: "pass"},
				{ID: "z", Timestamp: at(7), Action: "block"},
				{ID: "m", Timestamp: at(4), Action: "pass"},
				{ID: "b", Timestamp: at(4), Action: "block"},
				{ID: "d", Timestamp: at(5), Action: "block", Message: "first"},
				{ID: "c", Timestamp: at(6), Action: "pass"},
				{ID: "d", Timestamp: at(5), Action: "block", Message: "second"},
			} {
				if err := sink.Write(context.Background(), &row); err != nil {
					t.Fatal(err)
				}
			}
			for _, filter := range []storage.LogFilter{
				{Limit: 1, Ascending: true}, {Limit: 1}, {Offset: 1, Limit: 2},
				{Limit: 1, Action: "block"}, {Limit: 1, Offset: 1, Action: "pass", Ascending: true},
				{StartTime: at(4), Limit: 2}, {StartTime: at(5), EndTime: at(7), Ascending: true, Limit: 3},
				{StartTime: at(7), Limit: 1}, {StartTime: at(8), Limit: 2},
				{AfterTime: at(4), AfterID: "b", Ascending: true, Limit: 3},
				{BeforeTime: at(6), BeforeID: "c", Limit: 2, Offset: 1},
				{Action: "block", Ascending: true, Limit: 4}, {Limit: 2, Offset: 12},
				{Kind: "security", Limit: 1}, {Kind: "access", Offset: 1, Limit: 2, Ascending: true},
				{Kind: "security", Offset: 2, Limit: 2}, {Kind: "access", Limit: 4},
				{Kind: "security", Action: "pass"}, {Kind: "access", Action: "block"},
				{Kind: "security", BeforeTime: at(6)}, {Kind: "access", StartTime: at(4)},
				{Kind: "all", Limit: 2}, {Kind: "unknown", Limit: 1},
			} {
				checkIndexedLogFilter(t, sink, filter)
			}

			// Independent of the heap comparator: descending breaks exact
			// ties in write order; ascending reverses that order.
			for _, tc := range []struct {
				ascending bool
				offset    int
				want      []string
			}{
				{false, 1, []string{"c", "d:first", "d:second", "m"}},
				{true, 1, []string{"b", "m", "d:second", "d:first"}},
				{false, 3, []string{"d:second", "m", "b", "a"}},
				{true, 4, []string{"d:first", "c", "z"}},
			} {
				page, total, err := sink.Query(context.Background(), storage.LogFilter{Ascending: tc.ascending, Offset: tc.offset, Limit: 4})
				if err != nil || total != 7 {
					t.Fatalf("query total=%d err=%v", total, err)
				}
				got := make([]string, len(page))
				for i, row := range page {
					got[i] = row.ID
					if row.Message != "" {
						got[i] += ":" + row.Message
					}
				}
				if !reflect.DeepEqual(got, tc.want) {
					t.Errorf("ascending=%t offset=%d: got %v want %v", tc.ascending, tc.offset, got, tc.want)
				}
			}
		})
	}
}

func TestFileSinkIndexedTimeBoundaryAndOrderedPages(t *testing.T) {
	t.Setenv("CHEESEWAF_FILE_SINK_CACHE_LIMIT", "3")
	t.Setenv("CHEESEWAF_FILE_SINK_CACHE_BYTES", "8192")
	sink, err := NewFileSink(filepath.Join(t.TempDir(), "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	base := time.Unix(100, 0).UTC()
	write := func(id string, sec int) {
		t.Helper()
		if err := sink.Write(context.Background(), &storage.LogEntry{ID: id, Timestamp: base.Add(time.Duration(sec) * time.Second)}); err != nil {
			t.Fatal(err)
		}
	}
	write("z", 1)
	write("a", 1)
	write("b", 2)
	checkIndexedLogFilter(t, sink, storage.LogFilter{Offset: 1, Limit: 2})
	write("c", 3) // z is outside the cache but ties a at the inclusive time boundary.
	for _, filter := range []storage.LogFilter{
		{Limit: 1, Ascending: true}, {Offset: 1, Limit: 1}, {Offset: 2, Limit: 1},
		{StartTime: base.Add(time.Second), Limit: 3}, {StartTime: base.Add(2 * time.Second), Limit: 2},
	} {
		checkIndexedLogFilter(t, sink, filter)
	}

	write("d", 4)
	write("e", 5)
	for _, filter := range []storage.LogFilter{
		{Offset: 1, Limit: 2}, {Offset: 1, Limit: 2, Ascending: true}, {Offset: 2, Limit: 2},
	} {
		checkIndexedLogFilter(t, sink, filter)
	}
	snap, err := sink.snapshot(context.Background(), storage.LogFilter{Limit: 2}, 2)
	if err != nil || len(snap.page) != 2 || snap.recent != nil || snap.paths != nil {
		t.Fatalf("ordered page made an unnecessary full snapshot: page=%d rows=%d paths=%d err=%v", len(snap.page), len(snap.recent), len(snap.paths), err)
	}
	for _, filter := range []storage.LogFilter{{}, {Action: "pass"}} {
		snap, err := sink.snapshot(context.Background(), filter, 0)
		if err != nil || !snap.hasTotal || snap.recent != nil || snap.paths != nil {
			t.Fatalf("simple count made an unnecessary full snapshot: rows=%d paths=%d err=%v", len(snap.recent), len(snap.paths), err)
		}
	}
}

func TestFileSinkIndexedBoundaryAfterOversizedRow(t *testing.T) {
	t.Setenv("CHEESEWAF_FILE_SINK_CACHE_LIMIT", "10")
	t.Setenv("CHEESEWAF_FILE_SINK_CACHE_BYTES", "1024")
	path := filepath.Join(t.TempDir(), "access.log")
	sink, err := NewFileSink(path)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	base := time.Unix(100, 0).UTC()
	for _, row := range []storage.LogEntry{
		{ID: "newest", Timestamp: base.Add(time.Minute)},
		{ID: "oversized", Timestamp: base.Add(time.Second), Payload: strings.Repeat("x", 2048)},
		{ID: "recent", Timestamp: base},
	} {
		if err := sink.Write(context.Background(), &row); err != nil {
			t.Fatal(err)
		}
	}
	if sink.recentCount != 1 {
		t.Fatalf("cached %d rows, want 1", sink.recentCount)
	}
	checkIndexedLogFilter(t, sink, storage.LogFilter{Limit: 1})
	checkIndexedLogFilter(t, sink, storage.LogFilter{Kind: "access", Limit: 1})
	checkIndexedLogFilter(t, sink, storage.LogFilter{StartTime: base.Add(time.Minute), Limit: 1})
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewFileSink(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	checkIndexedLogFilter(t, reopened, storage.LogFilter{StartTime: base.Add(time.Second), Limit: 1})
}

func TestFileSinkIndexedEmptyPageSkipsScan(t *testing.T) {
	t.Setenv("CHEESEWAF_FILE_SINK_CACHE_LIMIT", "0")
	sink, err := NewFileSink(filepath.Join(t.TempDir(), "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	ctx := context.Background()
	for _, action := range []string{"pass", "block", "pass"} {
		if err := sink.Write(ctx, &storage.LogEntry{Action: action}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		filter storage.LogFilter
		want   int64
	}{
		{storage.LogFilter{Offset: 3, Limit: 1, Ascending: true}, 3},
		{storage.LogFilter{Action: "block", Offset: 2, Limit: 1}, 1},
		{storage.LogFilter{Action: "missing", Limit: 1}, 0},
		{storage.LogFilter{Action: "missing", Offset: -1, Limit: 1}, 0},
		{storage.LogFilter{Kind: "security", Offset: 1, Limit: 1}, 1},
		{storage.LogFilter{Kind: " ACCESS ", Offset: 2, Limit: 1, Ascending: true}, 2},
	} {
		snap, err := sink.snapshot(ctx, tc.filter, tc.filter.Limit)
		if err != nil || snap.page == nil || snap.paths != nil || snap.recent != nil {
			t.Fatalf("empty page produced a general snapshot: %+v err=%v", snap, err)
		}
		rows, total, err := sink.Query(ctx, tc.filter)
		if err != nil || rows == nil || len(rows) != 0 || total != tc.want {
			t.Fatalf("empty page=%#v total=%d want=%d err=%v", rows, total, tc.want, err)
		}
	}
}

func TestFileSinkCountIndexFallbackAndErrors(t *testing.T) {
	ctx := context.Background()
	sink, err := NewFileSink(filepath.Join(t.TempDir(), "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	if err := sink.Write(ctx, &storage.LogEntry{Action: "block"}); err != nil {
		t.Fatal(err)
	}
	filter := storage.LogFilter{Action: "block"}
	empty := storage.LogFilter{Action: "missing", Offset: 2, Limit: 1}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, ok, err := sink.Count(canceled, filter); ok || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: ok=%t err=%v", ok, err)
	}
	if _, _, err := sink.Query(canceled, empty); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled query: %v", err)
	}
	if err := sink.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	original := sink.writer
	sink.writer = bufio.NewWriter(shortLogWriter{})
	if err := sink.writer.WriteByte('x'); err != nil {
		t.Fatal(err)
	}
	_, ok, err := sink.Count(ctx, filter)
	_, _, queryErr := sink.Query(ctx, empty)
	_, totalsOK, totalsErr := sink.LogTotals(ctx)
	sink.writer = original
	if totalsOK || !errors.Is(totalsErr, io.ErrShortWrite) {
		t.Fatalf("totals flush failure: ok=%t err=%v", totalsOK, totalsErr)
	}
	if !errors.Is(queryErr, io.ErrShortWrite) {
		t.Fatalf("query flush failure: %v", queryErr)
	}
	if ok || !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("flush failure: ok=%t err=%v", ok, err)
	}
	sink.indexValid = false
	sink.actionTotals["block"] = 99
	if got, ok, err := sink.LogTotals(ctx); !ok || err != nil || got != (storage.LogTotals{Requests: 1, Blocked: 1}) {
		t.Fatalf("invalid index totals: got=%+v ok=%t err=%v", got, ok, err)
	}
	if n, ok, err := sink.Count(ctx, filter); !ok || err != nil || n != 1 {
		t.Fatalf("invalid index: n=%d ok=%t err=%v", n, ok, err)
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := sink.Count(ctx, filter); ok || err == nil {
		t.Fatalf("closed: ok=%t err=%v", ok, err)
	}
	if _, _, err := sink.Query(ctx, empty); err == nil {
		t.Fatal("closed query unexpectedly succeeded")
	}
	if _, ok, err := sink.LogTotals(ctx); ok || err == nil {
		t.Fatalf("closed totals: ok=%t err=%v", ok, err)
	}
}

type shortLogWriter struct{}

func (shortLogWriter) Write([]byte) (int, error) { return 0, io.ErrShortWrite }

func TestFileSinkOutOfOrderWindowKeepsTiesAndTotal(t *testing.T) {
	for _, limit := range []string{"200", "24"} {
		t.Run(limit, func(t *testing.T) {
			t.Setenv("CHEESEWAF_FILE_SINK_CACHE_LIMIT", limit)
			t.Setenv("CHEESEWAF_FILE_SINK_CACHE_BYTES", "1048576")
			sink, err := NewFileSink(filepath.Join(t.TempDir(), "events.log"))
			if err != nil {
				t.Fatal(err)
			}
			defer sink.Close()
			for i := range 100 {
				stamp := i / 5
				if i == 88 {
					stamp = 18
				} // tied with the edge of the requested page
				e := storage.LogEntry{ID: strconv.Itoa(i), Action: "pass", Timestamp: time.Unix(int64(stamp), 0).UTC()}
				if err := sink.Write(t.Context(), &e); err != nil {
					t.Fatal(err)
				}
			}
			filter := storage.LogFilter{Offset: 5, Limit: 5}
			snap, err := sink.snapshot(t.Context(), filter, 5)
			if err != nil || len(snap.recent) != 12 || snap.total != 100 || snap.recent[0].ID != "88" {
				t.Fatalf("unfiltered window copied %d rows, total=%d, err=%v", len(snap.recent), snap.total, err)
			}
			checkIndexedLogFilter(t, sink, filter)
			for _, ascending := range []bool{false, true} {
				for offset := range 8 {
					checkIndexedLogFilter(t, sink, storage.LogFilter{Offset: offset, Limit: 8, Ascending: ascending})
				}
			}
		})
	}
}

func TestFileSinkKindIndexPartialCache(t *testing.T) {
	t.Setenv("CHEESEWAF_FILE_SINK_CACHE_LIMIT", "15")
	t.Setenv("CHEESEWAF_FILE_SINK_CACHE_BYTES", "65536")
	sink, err := NewFileSink(filepath.Join(t.TempDir(), "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	// The last four rows alone cannot fill either page. The cache contains
	// enough matching rows, while the retained file exceeds the query window.
	pattern := []storage.LogEntry{
		{Action: " BLOCK "},
		{Action: "pass"},
		{Action: "challenge", Category: "origin_capacity"},
		{Action: "error", Category: "origin_capacity", StatusCode: 503},
		{Action: "proxy_error", StatusCode: 502},
	}
	for i := range 1250 {
		entry := pattern[i%len(pattern)]
		entry.ID = strconv.Itoa(i)
		entry.Timestamp = time.Unix(int64(i), 0).UTC()
		if err := sink.Write(t.Context(), &entry); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ kind, want string }{
		{" SECURITY ", "1242,1240"},
		{"access", "1243,1241"},
	} {
		filter := storage.LogFilter{Kind: tc.kind, Limit: 2, Offset: 2}
		snap, err := sink.snapshot(t.Context(), filter, 0)
		if err != nil || !snap.hasTotal || snap.total != 500 || snap.recent != nil {
			t.Fatalf("kind=%q count snapshot: n=%d indexed=%t rows=%d err=%v", tc.kind, snap.total, snap.hasTotal, len(snap.recent), err)
		}
		items, total, err := sink.Query(t.Context(), filter)
		if err != nil || total != 500 || strings.Join(ids(items), ",") != tc.want || sink.scanStop != nil {
			t.Fatalf("kind=%q page=%v total=%d scanned=%t err=%v", tc.kind, ids(items), total, sink.scanStop != nil, err)
		}
	}

	for _, filter := range []storage.LogFilter{
		{Kind: "security", Action: "challenge"},
		{Kind: "access", Category: "origin_capacity"},
		{Kind: "access", Search: "missing"},
		{Kind: "security", AfterID: "1240"},
		{Kind: "access", SiteID: "shop"},
	} {
		if snap, err := sink.snapshot(t.Context(), filter, 0); err != nil || snap.hasTotal {
			t.Fatalf("filter=%+v used a single-field index or failed: %v", filter, err)
		}
	}
	checkIndexedLogFilter(t, sink, storage.LogFilter{Kind: "security", Limit: 7})
	checkIndexedLogFilter(t, sink, storage.LogFilter{Kind: "access", Offset: 498, Limit: 5})
}
