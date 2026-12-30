package handler

import (
	"bytes"
	"context"
	"net/http"
	"path/filepath"
	"strconv"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/apisec"
	"github.com/LaokeQwQ/CheeseWAF/internal/monitor"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

const (
	monitorDiskUsageCacheTTL = 10 * time.Second
	// Prometheus scrapes must remain bounded even when a remote log sink is
	// slow. The snapshot helper still returns the best available data when the
	// deadline expires.
	monitorCollectionTimeout = 2 * time.Second
)

var prometheusMetricCategories = map[string]struct{}{
	"apisec": {}, "bot": {}, "custom_rule": {}, "detection_budget": {},
	"exposure": {}, "ip_access": {}, "lfi": {}, "log4shell": {}, "nosqli": {},
	// Collect already separates capacity errors. Keep same-named rule hits.
	"origin_capacity": {}, "protocol_enforcement": {},
	"proxy_error": {}, "ratelimit": {}, "rce": {}, "request_too_large": {},
	"response": {}, "shellshock": {}, "sqli": {}, "ssrf": {}, "ssti": {},
	"tamper": {}, "threat_intel": {}, "waiting_room": {}, "webshell": {},
	"xss": {}, "xxe": {},
}

type validateRequestPayload struct {
	Method        string            `json:"method"`
	Path          string            `json:"path"`
	Query         string            `json:"query"`
	Headers       map[string]string `json:"headers"`
	ContentLength int64             `json:"content_length"`
}

func (h *Handler) Metrics(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), monitorCollectionTimeout)
	defer cancel()
	snapshot := h.monitorSnapshotFromContext(ctx)
	boundPrometheusDimensions(&snapshot)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write(monitor.RenderPrometheus(snapshot))
}

func boundPrometheusDimensions(snapshot *monitor.Snapshot) {
	if snapshot == nil {
		return
	}
	if snapshot.StatusCodes != nil {
		for code := range snapshot.StatusCodes {
			if code < 100 || code > 599 {
				delete(snapshot.StatusCodes, code)
			}
		}
	}
	if len(snapshot.Categories) == 0 {
		return
	}
	bounded := make(map[string]int, len(prometheusMetricCategories)+1)
	for category, count := range snapshot.Categories {
		if _, known := prometheusMetricCategories[category]; known {
			bounded[category] += count
			continue
		}
		bounded["other"] += count
	}
	snapshot.Categories = bounded
}

func (h *Handler) MonitorSummary(w http.ResponseWriter, r *http.Request) {
	snapshot := h.monitorSnapshot(r)
	alerter := monitor.NewAlerter(h.currentConfig().Monitor.Alerts)
	writeData(w, map[string]any{
		"snapshot": snapshot,
		"metrics":  monitor.Values(snapshot),
		"alerts":   alerter.Evaluate(snapshot),
		"config":   monitorConfigView(h.currentConfig().Monitor),
	})
}

func (h *Handler) APIEndpoints(w http.ResponseWriter, r *http.Request) {
	logs := h.recentLogs(r, 1000)
	writeData(w, map[string]any{
		"endpoints": apisec.Discover(logs, h.currentConfig().APISec.Discovery, h.nowUTC()),
		"config":    apiSecConfigView(h.currentConfig().APISec),
	})
}

func (h *Handler) ValidateAPIRequest(w http.ResponseWriter, r *http.Request) {
	var req validateRequestPayload
	if !decode(w, r, &req) {
		return
	}
	if req.Method == "" {
		req.Method = http.MethodGet
	}
	url := req.Path
	if req.Query != "" {
		url += "?" + req.Query
	}
	sample, err := http.NewRequest(req.Method, url, bytes.NewReader(nil))
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
		return
	}
	sample.ContentLength = req.ContentLength
	for key, value := range req.Headers {
		sample.Header.Set(key, value)
	}
	validator, err := apisec.NewValidator(h.currentConfig().APISec.Validation)
	if err != nil {
		writeError(w, http.StatusBadRequest, "API_SCHEMA_ERROR", err.Error())
		return
	}
	writeData(w, map[string]any{"findings": validator.Validate(sample)})
}

func (h *Handler) monitorSnapshot(r *http.Request) monitor.Snapshot {
	return h.monitorSnapshotFromContext(r.Context())
}

func (h *Handler) monitorSnapshotFromContext(ctx context.Context) monitor.Snapshot {
	// Use the same grouped read as remote write. The single bounded sample
	// supplies status/category dimensions, the capacity gauge and, only on
	// fallback, all three totals.
	totals, supported, err := storage.ReadLogTotals(ctx, h.Sink)
	logs := h.queryLogsFromContext(ctx, storage.LogFilter{Limit: monitor.LogSampleLimit})
	cfg := h.currentConfig()
	snapshot := monitor.Collect(h.StartedAt, len(cfg.Sites), logs, map[string]int64{
		"data": h.cachedDirSize(cfg.Setup.DataDir),
		"logs": h.cachedDirSize(logDir(cfg.Logging.Output.File.Path)),
	})
	if err == nil && supported {
		snapshot.Requests = intFromTotal(totals.Requests)
		snapshot.Blocked = intFromTotal(totals.Blocked)
		snapshot.Challenges = intFromTotal(totals.Challenges)
	}
	return snapshot
}

func (h *Handler) recentLogs(r *http.Request, limit int) []storage.LogEntry {
	return h.queryLogsFromContext(r.Context(), storage.LogFilter{Limit: limit})
}

func (h *Handler) queryLogsFromContext(ctx context.Context, filter storage.LogFilter) []storage.LogEntry {
	if h.Sink == nil {
		return nil
	}
	logs, _, err := h.Sink.Query(ctx, filter)
	if err != nil {
		return nil
	}
	return logs
}

func intFromTotal(total int64) int {
	if total <= 0 {
		return 0
	}
	value, err := strconv.Atoi(strconv.FormatInt(total, 10))
	if err != nil {
		return 1<<(strconv.IntSize-1) - 1
	}
	return value
}

func logDir(path string) string {
	if path == "" {
		return "."
	}
	return filepath.Dir(path)
}

func (h *Handler) cachedDirSize(root string) int64 {
	if root == "" {
		return 0
	}
	if h == nil {
		return dirSize(root)
	}
	for {
		now := time.Now()
		h.diskUsageMu.Lock()
		if h.diskUsageCache == nil {
			h.diskUsageCache = map[string]cachedDirSize{}
		}
		cached, hasCached := h.diskUsageCache[root]
		if hasCached {
			if cached.loading && cached.ready != nil {
				ready := cached.ready
				h.diskUsageMu.Unlock()
				<-ready
				continue
			}
			if now.Before(cached.expiresAt) {
				h.diskUsageMu.Unlock()
				return cached.value
			}
		}
		ready := make(chan struct{})
		h.diskUsageCache[root] = cachedDirSize{value: cached.value, loading: true, ready: ready}
		h.diskUsageMu.Unlock()

		value := dirSize(root)
		h.diskUsageMu.Lock()
		h.diskUsageCache[root] = cachedDirSize{value: value, expiresAt: time.Now().Add(monitorDiskUsageCacheTTL)}
		close(ready)
		h.diskUsageMu.Unlock()
		return value
	}
}
