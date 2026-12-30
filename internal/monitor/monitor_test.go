package monitor

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine/semantic"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

func TestRenderPrometheusIncludesCoreMetrics(t *testing.T) {
	storage.ResetLogWriteFailuresForTest()
	t.Cleanup(storage.ResetLogWriteFailuresForTest)
	storage.RecordLogWriteFailure()
	snapshot := Collect(time.Now().Add(-time.Minute), 2, []storage.LogEntry{
		{Action: "block", StatusCode: 403, Category: "sqli"},
	}, map[string]int64{"data": 42})
	out := string(RenderPrometheus(snapshot))
	if !strings.Contains(out, "cheesewaf_blocked_total 1") || !strings.Contains(out, `category="sqli"`) {
		t.Fatalf("unexpected prometheus output:\n%s", out)
	}
	if snapshot.ProcessCount <= 0 || !strings.Contains(out, "cheesewaf_process_count") {
		t.Fatalf("expected process count metric, snapshot=%+v output:\n%s", snapshot, out)
	}
	if !strings.Contains(out, "cheesewaf_logs_dropped_total 1") {
		t.Fatalf("expected log failure metric, output:\n%s", out)
	}
}

func TestOriginCapacityGaugeDistinguishesNoSampleFromZero(t *testing.T) {
	const metric = "cheesewaf_origin_capacity_rejections_recent"
	totalsOnly := Collect(time.Now(), 1, nil, nil)
	if _, ok := Values(totalsOnly)[metric]; ok || strings.Contains(string(RenderPrometheus(totalsOnly)), metric) {
		t.Fatal("no sample must not report zero rejections")
	}
	sampled := Collect(time.Now(), 1, []storage.LogEntry{
		{Action: "error", Category: "proxy_error", StatusCode: 503},
		{Action: "block", Category: "origin_capacity", StatusCode: 403},
	}, nil)
	if n, ok := Values(sampled)[metric]; !ok || n != 0 || !strings.Contains(string(RenderPrometheus(sampled)), "\n"+metric+" 0\n") {
		t.Fatalf("expected a zero gauge for a sample without capacity errors: %+v", sampled)
	}
	if bytes.Contains(encodeRemoteWrite(totalsOnly), []byte(metric)) || !bytes.Contains(encodeRemoteWrite(sampled), []byte(metric)) {
		t.Fatal("remote write must omit the absent gauge and include a sampled zero")
	}
	if sampled.Categories["origin_capacity"] != 1 || sampled.Blocked != 1 {
		t.Fatalf("a same-named rule hit must still count: %+v", sampled)
	}
}

func TestRenderPrometheusUsesCounterAndCumulativeHistogramTypes(t *testing.T) {
	got := string(RenderPrometheus(Snapshot{Requests: 2, Blocked: 1}))
	if !strings.Contains(got, "# TYPE cheesewaf_requests_total counter\n") {
		t.Fatalf("requests_total must be a counter:\n%s", got)
	}
	if strings.Contains(got, "# TYPE cheesewaf_requests_total gauge") {
		t.Fatalf("requests_total must not be declared as a gauge:\n%s", got)
	}
	if !strings.Contains(got, "# TYPE cheesewaf_semantic_latency_seconds histogram\n") {
		t.Fatalf("semantic latency must be a histogram:\n%s", got)
	}
	if !strings.Contains(got, `cheesewaf_semantic_latency_seconds_bucket{le="+Inf"} 0`) {
		t.Fatalf("semantic latency must include the +Inf bucket:\n%s", got)
	}
}

func TestAlerterFiresRule(t *testing.T) {
	alerter := NewAlerter(config.AlertEngineConfig{
		Enabled: true,
		Rules: []config.AlertRuleConfig{
			{ID: "blocked", Name: "Blocked", Metric: "cheesewaf_blocked_total", Operator: ">", Threshold: 0, Enabled: true},
		},
	})
	alerts := alerter.Evaluate(Snapshot{Blocked: 1})
	if len(alerts) != 1 || alerts[0].RuleID != "blocked" {
		t.Fatalf("expected blocked alert, got %+v", alerts)
	}
}

func TestAlerterDeduplicatesDuringCooldownAndResetsAfterRecovery(t *testing.T) {
	now := time.Date(2026, 8, 22, 10, 0, 0, 0, time.UTC)
	alerter := NewAlerter(config.AlertEngineConfig{
		Enabled: true,
		Rules: []config.AlertRuleConfig{{
			ID: "cpu", Metric: "cheesewaf_blocked_total", Operator: ">", Threshold: 0,
			Cooldown: 10 * time.Minute, Enabled: true,
		}},
	})
	alerter.now = func() time.Time { return now }
	if got := len(alerter.Evaluate(Snapshot{Blocked: 1})); got != 1 {
		t.Fatalf("first alert count = %d, want 1", got)
	}
	now = now.Add(time.Minute)
	if got := len(alerter.Evaluate(Snapshot{Blocked: 1})); got != 0 {
		t.Fatalf("alert repeated inside cooldown: %d", got)
	}
	now = now.Add(10 * time.Minute)
	if got := len(alerter.Evaluate(Snapshot{Blocked: 1})); got != 1 {
		t.Fatalf("alert did not re-fire after cooldown: %d", got)
	}
	if got := len(alerter.Evaluate(Snapshot{Blocked: 0})); got != 0 {
		t.Fatalf("recovery emitted an alert: %d", got)
	}
	now = now.Add(time.Second)
	if got := len(alerter.Evaluate(Snapshot{Blocked: 1})); got != 1 {
		t.Fatalf("alert did not fire as a new incident after recovery: %d", got)
	}
}

func TestAlerterStateIsSafeForConcurrentEvaluation(t *testing.T) {
	alerter := NewAlerter(config.AlertEngineConfig{
		Enabled: true,
		Rules:   []config.AlertRuleConfig{{ID: "blocked", Metric: "cheesewaf_blocked_total", Operator: ">", Threshold: 0, Enabled: true}},
	})
	alerter.now = func() time.Time { return time.Now().UTC() }
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			for j := 0; j < 100; j++ {
				_ = alerter.Evaluate(Snapshot{Blocked: 1})
			}
			done <- struct{}{}
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
}

func TestRenderPrometheusIncludesIntelMetrics(t *testing.T) {
	out := string(RenderPrometheus(Snapshot{}))
	for _, name := range []string{
		"cheesewaf_intel_imports_total",
		"cheesewaf_intel_feed_items_stored_total",
		"cheesewaf_intel_candidates_reviewed_total",
	} {
		if !strings.Contains(out, name) {
			t.Fatalf("missing %s in metrics output", name)
		}
	}
}

func TestIntelMetricMetadataIsEmittedOnce(t *testing.T) {
	out := string(RenderPrometheus(Snapshot{}))
	for _, name := range []string{"cheesewaf_intel_imports_total", "cheesewaf_intel_candidates_reviewed_total"} {
		if got := strings.Count(out, "# HELP "+name+" "); got != 1 {
			t.Fatalf("%s HELP count=%d, want 1", name, got)
		}
	}
}

func TestIntelValuesPreserveResultLabel(t *testing.T) {
	values := Values(Snapshot{})
	for _, key := range []string{
		"cheesewaf_intel_imports_total:result=ok",
		"cheesewaf_intel_candidates_reviewed_total:result=approved",
	} {
		if _, ok := values[key]; !ok {
			t.Fatalf("missing key %q", key)
		}
	}
}

func TestRenderPrometheusGroupsLabeledMetricFamilies(t *testing.T) {
	metrics := semantic.ProcessMetrics()
	metrics.ResetForTest()
	t.Cleanup(metrics.ResetForTest)
	metrics.RecordAnalysis(time.Millisecond, semantic.OutcomeBlock, "bot")
	metrics.RecordAnalysis(time.Millisecond, semantic.OutcomeBlock, "ratelimit")
	metrics.RecordAnalysis(time.Millisecond, semantic.OutcomeHit, "bot")
	out := string(RenderPrometheus(Snapshot{
		StatusCodes: map[int]int{404: 3, 200: 20},
		Categories:  map[string]int{"ratelimit": 2, "bot": 5},
		DiskUsage:   map[string]int64{"logs": 100, "data": 20},
	}))
	for _, tc := range []struct {
		name, typ, first, second string
	}{
		{"cheesewaf_status_total", "counter", "{code=\"200\"} 20", "{code=\"404\"} 3"},
		{"cheesewaf_attack_category_total", "counter", "{category=\"bot\"} 5", "{category=\"ratelimit\"} 2"},
		{"cheesewaf_disk_usage_bytes", "gauge", "{area=\"data\"} 20", "{area=\"logs\"} 100"},
		{"cheesewaf_semantic_hit_by_category_total", "counter", "{category=\"bot\"} 2", "{category=\"ratelimit\"} 1"},
		{"cheesewaf_semantic_block_by_category_total", "counter", "{category=\"bot\"} 1", "{category=\"ratelimit\"} 1"},
	} {
		for _, kind := range []string{"HELP", "TYPE"} {
			if n := strings.Count(out, "# "+kind+" "+tc.name+" "); n != 1 {
				t.Errorf("%s %s count = %d, want 1", tc.name, kind, n)
			}
		}
		want := "# TYPE " + tc.name + " " + tc.typ + "\n" + tc.name + tc.first + "\n" + tc.name + tc.second + "\n"
		if !strings.Contains(out, want) || strings.Count(out, "\n"+tc.name+"{") != 2 {
			t.Errorf("expected exactly two sorted samples below one header:\n%s", want)
		}
	}
}

func TestSemanticHistogramBoundariesAndExactSum(t *testing.T) {
	metrics := semantic.ProcessMetrics()
	metrics.ResetForTest()
	t.Cleanup(metrics.ResetForTest)
	for _, d := range []time.Duration{0, 50 * time.Microsecond, 200 * time.Microsecond, time.Millisecond, 2*time.Millisecond + time.Nanosecond} {
		metrics.RecordAnalysis(d, semantic.OutcomePass, "")
	}
	output := string(RenderPrometheus(Snapshot{}))
	for _, line := range []string{
		"bucket{le=\"0.00005\"} 2",
		"bucket{le=\"0.0002\"} 3",
		"bucket{le=\"0.001\"} 4",
		"bucket{le=\"+Inf\"} 5",
		"count 5",
		"sum 0.003250001",
	} {
		if !strings.Contains(output, "cheesewaf_semantic_latency_seconds_"+line+"\n") {
			t.Errorf("missing histogram line %s", line)
		}
	}
}
