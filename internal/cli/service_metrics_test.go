package cli

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/monitor"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

type exactMonitorCountSink struct {
	counts  map[string]int64
	queries int
}

func (s *exactMonitorCountSink) Write(context.Context, *storage.LogEntry) error { return nil }
func (s *exactMonitorCountSink) Query(context.Context, storage.LogFilter) ([]storage.LogEntry, int64, error) {
	s.queries++
	return nil, 0, nil
}
func (s *exactMonitorCountSink) Flush(context.Context) error { return nil }
func (s *exactMonitorCountSink) Close() error                { return nil }
func (s *exactMonitorCountSink) Count(_ context.Context, filter storage.LogFilter) (int64, bool, error) {
	key := filter.Action
	return s.counts[key], true, nil
}

func TestExactMonitorLogTotalsUsesUnboundedSinkCounts(t *testing.T) {
	sink := &exactMonitorCountSink{counts: map[string]int64{"": 2501, "block": 1200, "challenge": 801}}
	requests, blocked, challenges, ok := exactMonitorLogTotals(context.Background(), sink)
	if !ok {
		t.Fatal("expected exact counts to be available")
	}
	if requests != 2501 || blocked != 1200 || challenges != 801 {
		t.Fatalf("exact counts = %d/%d/%d, want 2501/1200/801", requests, blocked, challenges)
	}
	if sink.queries != 0 {
		t.Fatalf("exact-count path queried bounded log samples %d time(s)", sink.queries)
	}
}

func TestExactMonitorLogTotalsFallsBackWhenCountUnsupported(t *testing.T) {
	var sink storage.LogSink = &queryOnlyMonitorSink{}
	if _, _, _, ok := exactMonitorLogTotals(context.Background(), sink); ok {
		t.Fatal("unsupported count sink must select bounded query fallback")
	}
}

type queryOnlyMonitorSink struct{}

func (*queryOnlyMonitorSink) Write(context.Context, *storage.LogEntry) error { return nil }
func (*queryOnlyMonitorSink) Query(context.Context, storage.LogFilter) ([]storage.LogEntry, int64, error) {
	return nil, 0, nil
}
func (*queryOnlyMonitorSink) Flush(context.Context) error { return nil }
func (*queryOnlyMonitorSink) Close() error                { return nil }

type scheduledMonitorSink struct {
	queryOnlyMonitorSink
	exact    bool
	queryErr error
	queries  []storage.LogFilter
}

func (s *scheduledMonitorSink) LogTotals(context.Context) (storage.LogTotals, bool, error) {
	return storage.LogTotals{Requests: 2501, Blocked: 1200, Challenges: 801}, s.exact, nil
}

func (s *scheduledMonitorSink) Query(_ context.Context, filter storage.LogFilter) ([]storage.LogEntry, int64, error) {
	s.queries = append(s.queries, filter)
	return []storage.LogEntry{
		{Action: "error", Category: "origin_capacity", StatusCode: 503},
		{Action: "block", Category: "sqli", StatusCode: 403},
	}, 2501, s.queryErr
}

func TestCollectScheduledSnapshotForOriginCapacityAlerts(t *testing.T) {
	const metric = "cheesewaf_origin_capacity_rejections_recent"
	capacity := config.AlertRuleConfig{ID: "capacity", Enabled: true, Metric: metric, Operator: ">", Threshold: 0}
	disabled := capacity
	disabled.Enabled = false
	ordinary := config.AlertRuleConfig{ID: "traffic", Enabled: true, Metric: "cheesewaf_requests_total", Operator: ">", Threshold: 10000}
	for _, tc := range []struct {
		name          string
		exact         bool
		alertsEnabled bool
		rules         []config.AlertRuleConfig
		queryErr      error
		wantQueries   int
		wantGauge     bool
		wantAlert     bool
	}{
		{name: "engine disabled", exact: true, rules: []config.AlertRuleConfig{capacity}},
		{name: "rule disabled", exact: true, alertsEnabled: true, rules: []config.AlertRuleConfig{disabled}},
		{name: "ordinary rule", exact: true, alertsEnabled: true, rules: []config.AlertRuleConfig{ordinary}},
		{name: "exact and sampled", exact: true, alertsEnabled: true, rules: []config.AlertRuleConfig{ordinary, capacity}, wantQueries: 1, wantGauge: true, wantAlert: true},
		{name: "failed sample with partial data", exact: true, alertsEnabled: true, rules: []config.AlertRuleConfig{capacity}, queryErr: errors.New("unavailable"), wantQueries: 1},
		{name: "fallback shares one sample", alertsEnabled: true, rules: []config.AlertRuleConfig{capacity}, wantQueries: 1, wantGauge: true, wantAlert: true},
		{name: "fallback with remote write only", wantQueries: 1, wantGauge: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &scheduledMonitorSink{exact: tc.exact, queryErr: tc.queryErr}
			alerter := monitor.NewAlerter(config.AlertEngineConfig{Enabled: tc.alertsEnabled, Rules: tc.rules})
			got := collectScheduledSnapshot(t.Context(), sink, alerter, time.Now(), 1, nil)
			if len(sink.queries) != tc.wantQueries {
				t.Fatalf("queries = %+v, want %d", sink.queries, tc.wantQueries)
			}
			for _, q := range sink.queries {
				if q.Limit != monitor.LogSampleLimit || q.Kind != "" || q.Action != "" || q.SiteID != "" || q.Category != "" {
					t.Fatalf("expected one bounded all-traffic sample: %+v", q)
				}
			}
			requests, blocked, challenges := 2, 1, 0
			if tc.exact {
				requests, blocked, challenges = 2501, 1200, 801
			}
			if got.Requests != requests || got.Blocked != blocked || got.Challenges != challenges {
				t.Fatalf("unexpected totals: %+v", got)
			}
			if value, ok := monitor.Values(got)[metric]; ok != tc.wantGauge || (ok && value != 1) {
				t.Fatalf("capacity metric = %v, present=%t", value, ok)
			}
			alerts := alerter.Evaluate(got)
			if tc.wantAlert {
				if len(alerts) != 1 || alerts[0].RuleID != "capacity" || alerts[0].Value != 1 {
					t.Fatalf("expected one capacity alert, got %+v", alerts)
				}
			} else if len(alerts) != 0 {
				t.Fatalf("unexpected alerts: %+v", alerts)
			}
		})
	}
}

func TestExactMonitorLogTotalsRejectsInconsistentCounts(t *testing.T) {
	for _, tc := range []struct {
		requests, blocked, challenges int64
		ok                            bool
	}{
		{-1, 0, 0, false}, {2, -1, 1, false}, {2, 1, -1, false}, {2, 2, 1, false},
		{math.MaxInt64, math.MaxInt64, 1, false},
		{math.MaxInt64, math.MaxInt64 - 1, 1, true},
		{0, 0, 0, true},
	} {
		sink := &exactMonitorCountSink{counts: map[string]int64{"": tc.requests, "block": tc.blocked, "challenge": tc.challenges}}
		requests, blocked, challenges, ok := exactMonitorLogTotals(t.Context(), sink)
		if ok != tc.ok || (!ok && (requests != 0 || blocked != 0 || challenges != 0)) ||
			(ok && (requests != tc.requests || blocked != tc.blocked || challenges != tc.challenges)) {
			t.Errorf("input %+v returned %d/%d/%d, ok=%t", tc, requests, blocked, challenges, ok)
		}
	}
}
