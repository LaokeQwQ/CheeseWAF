package log_sink

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/netguard"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

type VictoriaLogsSink struct {
	cfg    config.VictoriaLogsConfig
	client *http.Client
	async  *asyncLogWriter
}

func NewVictoriaLogsSink(cfg config.VictoriaLogsConfig, client *http.Client) (*VictoriaLogsSink, error) {
	if cfg.Endpoint == "" {
		return nil, fmt.Errorf("victorialogs endpoint is required")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if client == nil {
		client = guardedLogSinkHTTPClient(cfg.Timeout, "victorialogs endpoint", cfg.AllowPrivateEndpoint)
	}
	sink := &VictoriaLogsSink{cfg: cfg, client: client}
	sink.async = newAsyncLogWriter("victorialogs", sink.writeSync, nil, func() error {
		sink.client.CloseIdleConnections()
		return nil
	}, asyncLogWriterOptions{batchSize: remoteLogBatchSize, writeBatch: sink.writeBatchSync})
	return sink, nil
}

func (s *VictoriaLogsSink) Write(ctx context.Context, entry *storage.LogEntry) error {
	if s.async == nil {
		return s.writeSync(ctx, entry)
	}
	return s.async.Write(ctx, entry)
}

func (s *VictoriaLogsSink) writeSync(ctx context.Context, entry *storage.LogEntry) error {
	return s.writeBatchSync(ctx, []*storage.LogEntry{entry})
}

func (s *VictoriaLogsSink) writeBatchSync(ctx context.Context, entries []*storage.LogEntry) error {
	if len(entries) == 0 {
		return nil
	}
	var body bytes.Buffer
	for _, entry := range entries {
		if entry == nil {
			continue
		}
		row, err := encodeLogEntryForVictoriaLogs(entry)
		if err != nil {
			return err
		}
		data, err := json.Marshal(row)
		if err != nil {
			return err
		}
		body.Write(data)
		body.WriteByte('\n')
	}
	if body.Len() == 0 {
		return nil
	}
	return s.postBatch(ctx, body.Bytes())
}

func (s *VictoriaLogsSink) postBatch(ctx context.Context, data []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.Endpoint, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/stream+json")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer netguard.DrainAndClose(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("victorialogs returned %s", resp.Status)
	}
	return nil
}

func (s *VictoriaLogsSink) Query(ctx context.Context, filter storage.LogFilter) ([]storage.LogEntry, int64, error) {
	query := victoriaLogsQuery(filter)
	countBody, err := s.doQuery(ctx, victoriaLogsFilter(filter)+" | stats count() total", 1, 0, filter)
	if err != nil {
		return nil, 0, err
	}
	total, err := parseCountJSONLine(countBody, "total")
	if err != nil {
		return nil, 0, fmt.Errorf("decode victorialogs count: %w", err)
	}
	limit := normalizedLimit(filter.Limit)
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	itemBody, err := s.doQuery(ctx, query, limit, offset, filter)
	if err != nil {
		return nil, 0, err
	}
	entries, err := decodeLogEntryJSONLines(itemBody, limit)
	if err != nil {
		return nil, 0, fmt.Errorf("decode victorialogs rows: %w", err)
	}
	return entries, total, nil
}

func (s *VictoriaLogsSink) Flush(ctx context.Context) error {
	if s.async == nil {
		return nil
	}
	return s.async.Flush(ctx)
}

func (s *VictoriaLogsSink) Close() error {
	if s.async == nil {
		return nil
	}
	return s.async.Close()
}

func (s *VictoriaLogsSink) AsyncStats() AsyncLogSinkStats {
	if s.async == nil {
		return AsyncLogSinkStats{}
	}
	return s.async.Stats()
}

func (s *VictoriaLogsSink) doQuery(ctx context.Context, query string, limit, offset int, filter storage.LogFilter) (io.ReadCloser, error) {
	endpoint, err := victoriaLogsQueryEndpoint(s.cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	form := url.Values{}
	form.Set("query", query)
	if limit > 0 {
		form.Set("limit", strconv.Itoa(limit))
	}
	if offset > 0 {
		form.Set("offset", strconv.Itoa(offset))
	}
	if !filter.StartTime.IsZero() {
		form.Set("start", filter.StartTime.UTC().Format(time.RFC3339Nano))
	}
	if !filter.EndTime.IsZero() {
		form.Set("end", filter.EndTime.UTC().Format(time.RFC3339Nano))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		defer netguard.DrainAndClose(resp.Body)
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("victorialogs returned %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return resp.Body, nil
}

func victoriaLogsQueryEndpoint(endpoint string) (string, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return "", err
	}
	path := strings.TrimRight(parsed.Path, "/")
	if path == "" || path == "/" || strings.Contains(path, "/insert/") {
		parsed.Path = "/select/logsql/query"
	}
	return parsed.String(), nil
}

func victoriaLogsQuery(filter storage.LogFilter) string {
	query := victoriaLogsFilter(filter) + " | sort by (_time, id)"
	if !filter.Ascending {
		query += " desc"
	}
	return query
}

func victoriaLogsFilter(filter storage.LogFilter) string {
	var parts []string
	add := func(field, value string) {
		if value != "" {
			parts = append(parts, field+":="+victoriaLogsQuote(value))
		}
	}
	add("site_id", filter.SiteID)
	add("client_ip", filter.ClientIP)
	add("category", filter.Category)
	add("action", filter.Action)
	add("trace_id", filter.TraceID)
	add("id", filter.ID)
	for _, tag := range filter.Tags {
		if tag != "" {
			parts = append(parts, "tags:="+victoriaLogsQuote(tag))
		}
	}
	if search := strings.TrimSpace(filter.Search); search != "" {
		pattern := victoriaLogsQuote("(?i)" + regexp.QuoteMeta(search))
		fields := []string{"id", "trace_id", "site_id", "client_ip", "method", "uri", "action", "detector_id", "category", "severity", "_msg", "payload", "user_agent", "country"}
		matches := make([]string, 0, len(fields))
		for _, field := range fields {
			matches = append(matches, field+":~"+pattern)
		}
		parts = append(parts, "("+strings.Join(matches, " OR ")+")")
	}
	const capacityRejection = `(action:="error" AND category:="origin_capacity")`
	switch strings.ToLower(strings.TrimSpace(filter.Kind)) {
	case "security":
		parts = append(parts, `(category:!="" OR detector_id:!="" OR severity:!="" OR action:="block" OR action:="challenge" OR action:="log" OR action:="monitor" OR status_code:="403" OR status_code:="429")`, "NOT "+capacityRejection)
	case "access":
		const ordinaryAccess = `(category:="" AND detector_id:="" AND severity:="" AND (action:="" OR action:="pass" OR action:="cache_hit" OR action:="redirect") AND status_code:!="403" AND status_code:!="429")`
		parts = append(parts, "("+ordinaryAccess+" OR "+capacityRejection+")")
	case "", "all":
	default:
		parts = append(parts, `id:="__no_such_kind__"`)
	}
	addCursor := func(timestamp time.Time, id, op string) {
		if timestamp.IsZero() && id == "" {
			return
		}
		stamp := timestamp.UTC().Format(time.RFC3339Nano)
		if timestamp.IsZero() {
			parts = append(parts, "id:"+op+victoriaLogsQuote(id))
			return
		}
		if id == "" {
			parts = append(parts, "_time:"+op+victoriaLogsQuote(stamp))
			return
		}
		parts = append(parts, "(_time:"+op+victoriaLogsQuote(stamp)+" OR (_time:="+victoriaLogsQuote(stamp)+" AND id:"+op+victoriaLogsQuote(id)+"))")
	}
	if filter.Ascending {
		addCursor(filter.WatermarkTime, filter.WatermarkID, ">")
	} else {
		addCursor(filter.WatermarkTime, filter.WatermarkID, "<")
	}
	addCursor(filter.BeforeTime, filter.BeforeID, "<")
	addCursor(filter.AfterTime, filter.AfterID, ">")
	if len(parts) == 0 {
		return "*"
	}
	return strings.Join(parts, " AND ")
}

func victoriaLogsQuote(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	return `"` + value + `"`
}
