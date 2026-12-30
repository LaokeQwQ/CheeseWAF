// Package monitor exposes metrics, alerting, and remote write helpers.
package monitor

import (
	"bytes"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine/semantic"
	"github.com/LaokeQwQ/CheeseWAF/internal/intel"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

const (
	// LogSampleLimit bounds the shared recent sample used by scrapes and scheduled collection.
	LogSampleLimit                 = 1000
	originCapacityRejectionsMetric = "cheesewaf_origin_capacity_rejections_recent"
)

type Snapshot struct {
	GeneratedAt   time.Time        `json:"generated_at"`
	UptimeSeconds int64            `json:"uptime_seconds"`
	Goroutines    int              `json:"goroutines"`
	ProcessCount  int              `json:"process_count"`
	MemoryAlloc   uint64           `json:"memory_alloc"`
	Host          HostStats        `json:"host"`
	Sites         int              `json:"sites"`
	Requests      int              `json:"requests"`
	Blocked       int              `json:"blocked"`
	Challenges    int              `json:"challenges"`
	StatusCodes   map[int]int      `json:"status_codes"`
	Categories    map[string]int   `json:"categories"`
	DiskUsage     map[string]int64 `json:"disk_usage"`

	// Absent without a log sample, e.g. when only exact totals were collected.
	OriginCapacityRejectionsRecent *int `json:"origin_capacity_rejections_recent,omitempty"`
}

func Collect(startedAt time.Time, sites int, logs []storage.LogEntry, diskUsage map[string]int64) Snapshot {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	snapshot := Snapshot{
		GeneratedAt:   time.Now().UTC(),
		UptimeSeconds: int64(time.Since(startedAt).Seconds()),
		Goroutines:    runtime.NumGoroutine(),
		ProcessCount:  CollectProcessCount(),
		MemoryAlloc:   mem.Alloc,
		Host:          CollectHostStats(),
		Sites:         sites,
		StatusCodes:   map[int]int{},
		Categories:    map[string]int{},
		DiskUsage:     diskUsage,
	}
	capacityRejections := 0
	for _, entry := range logs {
		snapshot.Requests++
		if entry.Action == "block" {
			snapshot.Blocked++
		}
		if entry.Action == "challenge" {
			snapshot.Challenges++
		}
		if entry.StatusCode != 0 {
			snapshot.StatusCodes[entry.StatusCode]++
		}
		if entry.IsOriginCapacityRejection() {
			capacityRejections++
		} else if entry.Category != "" {
			snapshot.Categories[entry.Category]++
		}
	}
	if len(logs) > 0 {
		snapshot.OriginCapacityRejectionsRecent = &capacityRejections
	}
	return snapshot
}

func RenderPrometheus(snapshot Snapshot) []byte {
	var buf bytes.Buffer
	writeMetric(&buf, "cheesewaf_uptime_seconds", "CheeseWAF process uptime in seconds.", float64(snapshot.UptimeSeconds), nil)
	writeMetric(&buf, "cheesewaf_goroutines", "Current goroutine count.", float64(snapshot.Goroutines), nil)
	writeMetric(&buf, "cheesewaf_process_count", "CheeseWAF service process count.", float64(snapshot.ProcessCount), nil)
	writeMetric(&buf, "cheesewaf_memory_alloc_bytes", "Current allocated heap bytes.", float64(snapshot.MemoryAlloc), nil)
	writeMetric(&buf, "cheesewaf_host_cpu_percent", "Host CPU usage percent.", snapshot.Host.CPUPercent, nil)
	writeMetric(&buf, "cheesewaf_host_memory_percent", "Host memory usage percent.", snapshot.Host.MemoryPercent, nil)
	writeMetric(&buf, "cheesewaf_host_disk_percent", "Host root disk usage percent.", snapshot.Host.DiskPercent, nil)
	writeMetric(&buf, "cheesewaf_sites", "Configured sites.", float64(snapshot.Sites), nil)
	writeMetric(&buf, "cheesewaf_requests_total", "Observed access log events.", float64(snapshot.Requests), nil)
	writeMetric(&buf, "cheesewaf_blocked_total", "Blocked access log events.", float64(snapshot.Blocked), nil)
	writeMetric(&buf, "cheesewaf_challenges_total", "Challenge access log events.", float64(snapshot.Challenges), nil)
	if n := snapshot.OriginCapacityRejectionsRecent; n != nil {
		writeMetric(&buf, originCapacityRejectionsMetric, "Requests rejected at the origin concurrency limit in the recent log sample.", float64(*n), nil)
	}
	// P0-2: without this counter, access-log events that the sink failed to
	// persist disappear silently — the WAF looks healthy while losing data.
	writeMetric(&buf, "cheesewaf_logs_dropped_total", "Access-log events the configured sink could not persist.", float64(storage.ProcessLogWriteFailures()), nil)
	// Detection-budget fail-open counter. Alert on this: a sustained non-zero
	// rate means the WAF is forwarding traffic it never finished analysing.
	writeMetric(&buf, "cheesewaf_waf_budget_exhausted_pass_total", "Requests forwarded upstream after the detection budget ran out (alert when non-zero).", float64(engine.ProcessBudgetExhaustedPass()), nil)
	intelMetrics := intel.ProcessMetrics()
	writeMetric(&buf, "cheesewaf_intel_imports_total", "Advisory URL imports by result.", float64(intelMetrics.ImportsOK), map[string]string{"result": "ok"})
	writeMetricSample(&buf, "cheesewaf_intel_imports_total", float64(intelMetrics.ImportsFailed), map[string]string{"result": "error"})
	writeMetric(&buf, "cheesewaf_intel_feed_items_stored_total", "Normalized intel items stored by the feed scheduler.", float64(intelMetrics.FeedItemsStored), nil)
	writeMetric(&buf, "cheesewaf_intel_candidates_reviewed_total", "Intel candidates reviewed by result.", float64(intelMetrics.CandidatesApproved), map[string]string{"result": "approved"})
	writeMetricSample(&buf, "cheesewaf_intel_candidates_reviewed_total", float64(intelMetrics.CandidatesRejected), map[string]string{"result": "rejected"})
	writeMetricFamily(&buf, "cheesewaf_status_total", "Events by status code.", "code", snapshot.StatusCodes)
	writeMetricFamily(&buf, "cheesewaf_attack_category_total", "Events by WAF category.", "category", snapshot.Categories)
	writeMetricFamily(&buf, "cheesewaf_disk_usage_bytes", "Disk usage by area.", "area", snapshot.DiskUsage)
	// Semantic analyzer process counters (complements per-event detector_id/confidence in logs).
	sem := semantic.ProcessMetrics().Snapshot()
	writeMetric(&buf, "cheesewaf_semantic_analyzed_total", "Semantic analyzer requests analyzed.", float64(sem.Analyzed), nil)
	writeMetric(&buf, "cheesewaf_semantic_passed_total", "Analyzer calls without a returned detection, including skipped and incomplete calls.", float64(sem.Passed), nil)
	writeMetric(&buf, "cheesewaf_semantic_hit_total", "Semantic analyzer detections (any action).", float64(sem.Hit), nil)
	writeMetric(&buf, "cheesewaf_semantic_blocked_total", "Semantic analyzer block-mode detections.", float64(sem.Blocked), nil)
	writeMetric(&buf, "cheesewaf_semantic_budget_exhausted_total", "Detection budget exhausted events.", float64(sem.BudgetExhausted), nil)
	writeMetric(&buf, "cheesewaf_semantic_avg_latency_ns", "Average semantic analyzer latency in nanoseconds.", float64(sem.AvgLatencyNs), nil)
	// Prometheus histograms use cumulative buckets and the reserved `le`
	// label. The semantic counters store exclusive buckets, so accumulate them
	// at exposition time while retaining the original process counters.
	writeMetricType(&buf, "cheesewaf_semantic_latency_seconds", "Semantic analyzer latency.", "histogram")
	latencyBuckets := []struct {
		le    string
		count uint64
	}{
		{le: "0.00005", count: sem.LatencyBuckets["under_50us"]},
		{le: "0.0002", count: sem.LatencyBuckets["under_50us"] + sem.LatencyBuckets["under_200us"]},
		{le: "0.001", count: sem.LatencyBuckets["under_50us"] + sem.LatencyBuckets["under_200us"] + sem.LatencyBuckets["under_1ms"]},
	}
	for _, bucket := range latencyBuckets {
		writeMetricSample(&buf, "cheesewaf_semantic_latency_seconds_bucket", float64(bucket.count), map[string]string{"le": bucket.le})
	}
	latencyCount := uint64(0)
	for _, count := range sem.LatencyBuckets {
		latencyCount += count
	}
	writeMetricSample(&buf, "cheesewaf_semantic_latency_seconds_bucket", float64(latencyCount), map[string]string{"le": "+Inf"})
	writeMetricSample(&buf, "cheesewaf_semantic_latency_seconds_sum", float64(sem.LatencySumNs)/1e9, nil)
	writeMetricSample(&buf, "cheesewaf_semantic_latency_seconds_count", float64(latencyCount), nil)
	writeMetricFamily(&buf, "cheesewaf_semantic_hit_by_category_total", "Semantic hits by category.", "category", sem.HitByCategory)
	writeMetricFamily(&buf, "cheesewaf_semantic_block_by_category_total", "Semantic blocks by category.", "category", sem.BlockByCategory)
	writeMetric(&buf, "cheesewaf_semantic_cache_hits_total", "Semantic candidate cache hits.", float64(sem.CacheHits), nil)
	writeMetric(&buf, "cheesewaf_semantic_cache_misses_total", "Semantic candidate cache misses.", float64(sem.CacheMisses), nil)
	writeMetric(&buf, "cheesewaf_semantic_allowlist_path_skips_total", "Semantic path allowlist skip events.", float64(sem.AllowlistPathSkips), nil)
	writeMetric(&buf, "cheesewaf_semantic_allowlist_param_skips_total", "Semantic param allowlist skip events.", float64(sem.AllowlistParamSkips), nil)
	return buf.Bytes()
}

func Values(snapshot Snapshot) map[string]float64 {
	values := map[string]float64{
		"cheesewaf_uptime_seconds":                  float64(snapshot.UptimeSeconds),
		"cheesewaf_goroutines":                      float64(snapshot.Goroutines),
		"cheesewaf_process_count":                   float64(snapshot.ProcessCount),
		"cheesewaf_memory_alloc_bytes":              float64(snapshot.MemoryAlloc),
		"cheesewaf_host_cpu_percent":                snapshot.Host.CPUPercent,
		"cheesewaf_host_memory_percent":             snapshot.Host.MemoryPercent,
		"cheesewaf_host_disk_percent":               snapshot.Host.DiskPercent,
		"cheesewaf_sites":                           float64(snapshot.Sites),
		"cheesewaf_requests_total":                  float64(snapshot.Requests),
		"cheesewaf_blocked_total":                   float64(snapshot.Blocked),
		"cheesewaf_challenges_total":                float64(snapshot.Challenges),
		"cheesewaf_logs_dropped_total":              float64(storage.ProcessLogWriteFailures()),
		"cheesewaf_waf_budget_exhausted_pass_total": float64(engine.ProcessBudgetExhaustedPass()),
	}
	if n := snapshot.OriginCapacityRejectionsRecent; n != nil {
		values[originCapacityRejectionsMetric] = float64(*n)
	}
	intelMetrics := intel.ProcessMetrics()
	values["cheesewaf_intel_imports_total:result=ok"] = float64(intelMetrics.ImportsOK)
	values["cheesewaf_intel_imports_total:result=error"] = float64(intelMetrics.ImportsFailed)
	values["cheesewaf_intel_feed_items_stored_total"] = float64(intelMetrics.FeedItemsStored)
	values["cheesewaf_intel_candidates_reviewed_total:result=approved"] = float64(intelMetrics.CandidatesApproved)
	values["cheesewaf_intel_candidates_reviewed_total:result=rejected"] = float64(intelMetrics.CandidatesRejected)
	for area, usage := range snapshot.DiskUsage {
		values["cheesewaf_disk_usage_bytes:"+area] = float64(usage)
	}
	return values
}

func writeMetric(buf *bytes.Buffer, name, help string, value float64, labels map[string]string) {
	writeMetricHeader(buf, name, help)
	writeMetricSample(buf, name, value, labels)
}

// HELP and TYPE belong to the family, not each labeled sample.
func writeMetricFamily[K int | string, V int | int64 | uint64](buf *bytes.Buffer, name, help, label string, values map[K]V) {
	if len(values) == 0 {
		return
	}
	writeMetricHeader(buf, name, help)
	for _, key := range sortedKeys(values) {
		writeMetricSample(buf, name, float64(values[key]), map[string]string{label: fmt.Sprint(key)})
	}
}

func writeMetricHeader(buf *bytes.Buffer, name, help string) {
	typ := "gauge"
	if strings.HasSuffix(name, "_total") {
		typ = "counter"
	}
	writeMetricType(buf, name, help, typ)
}

func writeMetricType(buf *bytes.Buffer, name, help, typ string) {
	fmt.Fprintf(buf, "# HELP %s %s\n", name, help)
	fmt.Fprintf(buf, "# TYPE %s %s\n", name, typ)
}

func writeMetricSample(buf *bytes.Buffer, name string, value float64, labels map[string]string) {
	if len(labels) == 0 {
		fmt.Fprintf(buf, "%s %g\n", name, value)
		return
	}
	fmt.Fprintf(buf, "%s{%s} %g\n", name, renderLabels(labels), value)
}

func renderLabels(labels map[string]string) string {
	keys := sortedKeys(labels)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf(`%s="%s"`, key, escapeLabelValue(labels[key])))
	}
	return strings.Join(parts, ",")
}

// escapeLabelValue applies the text exposition format escape rules for label
// values: backslash, double quote, and line feed. A raw line feed would end the
// sample early, so an unescaped value could append samples of its own and make
// the whole scrape unparsable; a trailing backslash would escape the closing
// quote and leave the label unterminated.
func escapeLabelValue(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	value = strings.ReplaceAll(value, "\n", `\n`)
	return value
}

func sortedKeys[K int | string, V any](values map[K]V) []K {
	keys := make([]K, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
