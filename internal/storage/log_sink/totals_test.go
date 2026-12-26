package log_sink

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

type actionCountSink struct {
	queryOnlySink
	values       map[string]int64
	challengeErr error
}

func (s actionCountSink) Count(_ context.Context, f storage.LogFilter) (int64, bool, error) {
	if f.Action == "challenge" && s.challengeErr != nil {
		return 0, false, s.challengeErr
	}
	n, ok := s.values[f.Action]
	return n, ok, nil
}

func TestMultiSinkLogTotalsFailOverAsOneGroup(t *testing.T) {
	ctx := t.Context()
	file, err := NewFileSink(filepath.Join(t.TempDir(), "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	for _, action := range []string{"pass", "block", "challenge", "challenge"} {
		if err := file.Write(ctx, &storage.LogEntry{Action: action}); err != nil {
			t.Fatal(err)
		}
	}
	// A successful early count must not leak into a different source's group.
	remoteErr := errors.New("unavailable")
	partial := actionCountSink{values: map[string]int64{"": 100, "block": 10}, challengeErr: remoteErr}
	inconsistent := actionCountSink{values: map[string]int64{"": 4, "block": 3, "challenge": 2}}
	remote := actionCountSink{values: map[string]int64{"": 20, "block": 7, "challenge": 9}}
	for _, tc := range []struct {
		sinks []storage.LogSink
		want  storage.LogTotals
	}{
		{[]storage.LogSink{file, partial, inconsistent}, storage.LogTotals{Requests: 4, Blocked: 1, Challenges: 2}},
		{[]storage.LogSink{file, partial, remote}, storage.LogTotals{Requests: 20, Blocked: 7, Challenges: 9}},
	} {
		got, ok, err := storage.ReadLogTotals(ctx, &MultiSink{sinks: tc.sinks})
		if err != nil || !ok || got != tc.want {
			t.Fatalf("got %+v supported=%t err=%v; want %+v", got, ok, err, tc.want)
		}
	}
	// The union of the two sources has every field, but neither is complete.
	onlyChallenge := actionCountSink{values: map[string]int64{"challenge": 3}}
	mixed := &MultiSink{sinks: []storage.LogSink{partial, onlyChallenge}}
	if got, ok, err := storage.ReadLogTotals(ctx, mixed); ok || !errors.Is(err, remoteErr) || got != (storage.LogTotals{}) {
		t.Fatalf("mixed sources returned %+v supported=%t err=%v", got, ok, err)
	}
}

func TestFileSinkLogTotalsConcurrentWrites(t *testing.T) {
	sink, err := NewFileSink(filepath.Join(t.TempDir(), "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	ctx := t.Context()
	const rows = 256
	// An unbuffered acknowledgement allows at most one more write while
	// reading the counters, and prevents either side from finishing first.
	progress := make(chan int64)
	var writeErr error
	go func() {
		defer close(progress)
		for i := range rows {
			action := []string{"block", "challenge"}[i%2]
			if writeErr = sink.Write(ctx, &storage.LogEntry{Action: action}); writeErr != nil {
				return
			}
			progress <- int64(i + 1)
		}
	}()
	for n := range progress {
		got, ok, err := storage.ReadLogTotals(ctx, sink)
		if err != nil || !ok || got.Requests < n || got.Requests > n+1 ||
			got.Blocked != (got.Requests+1)/2 || got.Challenges != got.Requests/2 {
			t.Errorf("not a prefix at write %d: %+v supported=%t err=%v", n, got, ok, err)
		}
	}
	if writeErr != nil {
		t.Fatal(writeErr)
	}
	want := storage.LogTotals{Requests: rows, Blocked: rows / 2, Challenges: rows / 2}
	if got, ok, err := storage.ReadLogTotals(ctx, sink); !ok || err != nil || got != want {
		t.Fatalf("final totals %+v supported=%t err=%v; want %+v", got, ok, err, want)
	}
}

func TestLokiLogTotalsUseOneAtomicQuery(t *testing.T) {
	recorder := newLokiRecorder(func(r lokiRequest) (int, string) {
		if r.path != lokiQueryPath {
			return http.StatusNotFound, ""
		}
		return http.StatusOK, `{"status":"success","data":{"resultType":"vector","result":[` +
			`{"metric":{"cw_totals":"requests"},"value":[1,"7"]},` +
			`{"metric":{"cw_totals":"blocked"},"value":[1,"2"]},` +
			`{"metric":{"cw_totals":"challenges"},"value":[1,"3"]}]}}`
	})
	server := httptest.NewServer(recorder)
	defer server.Close()
	sink := newLokiTestSink(t, server, config.LokiConfig{})
	want := storage.LogTotals{Requests: 7, Blocked: 2, Challenges: 3}
	got, ok, err := storage.ReadLogTotals(t.Context(), sink)
	if err != nil || !ok || got != want {
		t.Fatalf("got %+v supported=%t err=%v; want %+v", got, ok, err, want)
	}
	requests := recorder.snapshot()
	if len(requests) != 1 {
		t.Fatalf("got %d requests; want one atomic instant query", len(requests))
	}
	query := requests[0].query.Get("query")
	if requests[0].query.Get("time") == "" || strings.Count(query, "count_over_time(") != 3 ||
		strings.Count(query, "[86400000ms]") != 3 || strings.Count(query, " or ") != 2 ||
		!strings.Contains(query, `"cw_totals", "blocked"`) || !strings.Contains(query, `"cw_totals", "challenges"`) {
		t.Fatalf("expected one pinned query with all three counters, got %v", requests[0].query)
	}
}
