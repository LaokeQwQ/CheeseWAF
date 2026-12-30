package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/monitor"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

func TestMonitorSnapshotUsesQueryTotalsNotSampleLimit(t *testing.T) {
	sink := &countingLogSink{
		items: []storage.LogEntry{
			{ID: "1", Timestamp: time.Now().UTC(), Action: "pass", StatusCode: http.StatusOK},
			{ID: "2", Timestamp: time.Now().UTC(), Action: "block", Category: "sqli", StatusCode: http.StatusForbidden},
		},
		totals: map[string]int64{
			"":          1500,
			"block":     320,
			"challenge": 42,
		},
	}
	handler := &Handler{
		Config:    &config.Config{},
		Sink:      sink,
		StartedAt: time.Now().Add(-time.Minute),
	}
	snapshot := handler.monitorSnapshot(httptest.NewRequest("GET", "/monitor", nil))

	if snapshot.Requests != 1500 {
		t.Fatalf("expected request total 1500, got %d", snapshot.Requests)
	}
	if snapshot.Blocked != 320 {
		t.Fatalf("expected blocked total 320, got %d", snapshot.Blocked)
	}
	if snapshot.Challenges != 42 {
		t.Fatalf("expected challenge total 42, got %d", snapshot.Challenges)
	}
	if snapshot.StatusCodes[http.StatusOK] != 1 || snapshot.StatusCodes[http.StatusForbidden] != 1 {
		t.Fatalf("expected sampled status counts, got %+v", snapshot.StatusCodes)
	}
	if snapshot.Categories["sqli"] != 1 {
		t.Fatalf("expected sampled category count, got %+v", snapshot.Categories)
	}
}

func TestMetricsUsesExactTotalsAndBoundedSampleDimensions(t *testing.T) {
	sink := &countingLogSink{
		items: []storage.LogEntry{
			{ID: "sample", Timestamp: time.Now().UTC(), Action: "block", Category: "xss", StatusCode: http.StatusForbidden},
			{ID: "probe", Timestamp: time.Now().UTC(), Action: "block", Category: "exposure", StatusCode: http.StatusForbidden},
			{ID: "header", Timestamp: time.Now().UTC(), Action: "block", Category: "protocol_enforcement", StatusCode: http.StatusForbidden},
			{ID: "full", Timestamp: time.Now().UTC(), Action: "error", Category: "origin_capacity", StatusCode: http.StatusServiceUnavailable},
			{ID: "untrusted", Timestamp: time.Now().UTC(), Action: "pass", Category: "tenant-90210", StatusCode: 9001},
		},
		totals: map[string]int64{"": 2501, "block": 1200, "challenge": 801},
	}
	h := &Handler{Config: &config.Config{}, Sink: sink, StartedAt: time.Now().Add(-time.Minute)}
	rec := httptest.NewRecorder()
	h.Metrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		"cheesewaf_requests_total 2501",
		"cheesewaf_blocked_total 1200",
		"cheesewaf_challenges_total 801",
		`cheesewaf_status_total{code="403"} 3`,
		`cheesewaf_attack_category_total{category="exposure"} 1`,
		`cheesewaf_attack_category_total{category="protocol_enforcement"} 1`,
		`cheesewaf_status_total{code="503"} 1`,
		"# TYPE cheesewaf_origin_capacity_rejections_recent gauge\n",
		"\ncheesewaf_origin_capacity_rejections_recent 1\n",
		`cheesewaf_attack_category_total{category="xss"} 1`,
		`cheesewaf_attack_category_total{category="other"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, `cheesewaf_attack_category_total{category="origin_capacity"}`) {
		t.Fatalf("origin capacity rejection counted as an attack:\n%s", body)
	}
	if strings.Contains(body, "tenant-90210") || strings.Contains(body, `code="9001"`) {
		t.Fatalf("metrics exposed an unbounded category or invalid status code:\n%s", body)
	}
	if len(sink.queries) != 1 || sink.queries[0].Limit != 1000 {
		t.Fatalf("metrics must use one bounded sample query, got %+v", sink.queries)
	}
}

type countingLogSink struct {
	items   []storage.LogEntry
	totals  map[string]int64
	queries []storage.LogFilter
}

func (s *countingLogSink) Write(context.Context, *storage.LogEntry) error {
	return nil
}

func (s *countingLogSink) Query(_ context.Context, filter storage.LogFilter) ([]storage.LogEntry, int64, error) {
	s.queries = append(s.queries, filter)
	total, ok := s.totals[filter.Action]
	if !ok {
		total = int64(len(s.items))
	}
	if filter.Action == "" {
		return s.items, total, nil
	}
	filtered := make([]storage.LogEntry, 0, len(s.items))
	for _, item := range s.items {
		if item.Action == filter.Action {
			filtered = append(filtered, item)
		}
	}
	return filtered, total, nil
}

func (s *countingLogSink) Count(_ context.Context, filter storage.LogFilter) (int64, bool, error) {
	if total, ok := s.totals[filter.Action]; ok {
		return total, true, nil
	}
	return 0, true, nil
}

func (s *countingLogSink) Flush(context.Context) error {
	return nil
}

func (s *countingLogSink) Close() error {
	return nil
}

type groupedMonitorSink struct {
	countingLogSink
	group          storage.LogTotals
	supported      bool
	err            error
	groups, counts int
}

func (s *groupedMonitorSink) LogTotals(context.Context) (storage.LogTotals, bool, error) {
	s.groups++
	return s.group, s.supported, s.err
}

func (s *groupedMonitorSink) Count(ctx context.Context, f storage.LogFilter) (int64, bool, error) {
	s.counts++
	return s.countingLogSink.Count(ctx, f)
}

func TestMonitorEndpointsUseOneGroupAndOneSample(t *testing.T) {
	sink := &groupedMonitorSink{
		countingLogSink: countingLogSink{
			items: []storage.LogEntry{
				{Action: "block", StatusCode: 403, Category: "xss"},
				{Action: "error", StatusCode: 503, Category: "origin_capacity"},
			},
			totals: map[string]int64{"": 900, "block": 500, "challenge": 200},
		},
		group: storage.LogTotals{Requests: 2000, Blocked: 400, Challenges: 60}, supported: true,
	}
	h := &Handler{Config: &config.Config{}, Sink: sink, StartedAt: time.Now()}
	summary := httptest.NewRecorder()
	h.MonitorSummary(summary, httptest.NewRequest(http.MethodGet, "/monitor", nil))
	var response struct {
		Data struct {
			Snapshot monitor.Snapshot
			Metrics  map[string]float64
		}
	}
	if err := json.Unmarshal(summary.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	got := response.Data.Snapshot
	if got.Requests != 2000 || got.Blocked != 400 || got.Challenges != 60 || got.StatusCodes[403] != 1 || got.Categories["xss"] != 1 {
		t.Fatalf("summary did not separate totals from sample dimensions: %+v", got)
	}
	if got.OriginCapacityRejectionsRecent == nil || *got.OriginCapacityRejectionsRecent != 1 || got.StatusCodes[503] != 1 || len(got.Categories) != 1 {
		t.Fatalf("unexpected capacity sample: %+v", got)
	}
	rec := httptest.NewRecorder()
	h.Metrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for name, want := range map[string]int{
		"cheesewaf_origin_capacity_rejections_recent": 1,
		"cheesewaf_requests_total":                    2000, "cheesewaf_blocked_total": 400, "cheesewaf_challenges_total": 60,
	} {
		if response.Data.Metrics[name] != float64(want) || !strings.Contains(rec.Body.String(), name+" "+strconv.Itoa(want)+"\n") {
			t.Errorf("expected %s=%d in both summary metrics and scrape", name, want)
		}
	}
	if sink.groups != 2 || sink.counts != 0 || len(sink.queries) != 2 || sink.queries[0].Limit != 1000 || sink.queries[1].Limit != 1000 {
		t.Fatalf("groups=%d legacy=%d queries=%+v", sink.groups, sink.counts, sink.queries)
	}
}

func TestMonitorSnapshotFallsBackToOneCompleteSample(t *testing.T) {
	for _, tc := range []struct {
		name      string
		supported bool
		err       error
	}{
		{"inconsistent", true, nil},
		{"unsupported", false, nil},
		{"read error", false, errors.New("unavailable")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &groupedMonitorSink{
				countingLogSink: countingLogSink{
					items:  []storage.LogEntry{{Action: "block"}, {Action: "pass"}, {Action: "challenge"}},
					totals: map[string]int64{"": 500, "block": 200, "challenge": 90},
				},
				group:     storage.LogTotals{Requests: 2, Blocked: 2, Challenges: 1},
				supported: tc.supported, err: tc.err,
			}
			h := &Handler{Config: &config.Config{}, Sink: sink, StartedAt: time.Now()}
			got := h.monitorSnapshotFromContext(t.Context())
			if got.Requests != 3 || got.Blocked != 1 || got.Challenges != 1 || sink.groups != 1 || sink.counts != 0 || len(sink.queries) != 1 {
				t.Fatalf("mixed counts: %d/%d/%d groups=%d legacy=%d queries=%+v", got.Requests, got.Blocked, got.Challenges, sink.groups, sink.counts, sink.queries)
			}
		})
	}
}
