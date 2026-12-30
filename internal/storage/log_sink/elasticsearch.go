package log_sink

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/netguard"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

type ElasticsearchSink struct {
	cfg    config.ElasticsearchConfig
	client *http.Client
	async  *asyncLogWriter
}

func NewElasticsearchSink(cfg config.ElasticsearchConfig, client *http.Client) (*ElasticsearchSink, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if cfg.Endpoint == "" {
		return nil, fmt.Errorf("elasticsearch endpoint is required")
	}
	if cfg.Index == "" {
		cfg.Index = "cheesewaf-logs"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if client == nil {
		client = guardedLogSinkHTTPClient(cfg.Timeout, "elasticsearch endpoint", cfg.AllowPrivateEndpoint)
	}
	sink := &ElasticsearchSink{cfg: cfg, client: client}
	sink.async = newAsyncLogWriter("elasticsearch", sink.writeSync, nil, func() error {
		sink.client.CloseIdleConnections()
		return nil
	}, asyncLogWriterOptions{batchSize: remoteLogBatchSize, writeBatch: sink.writeBatchSync})
	return sink, nil
}

func (s *ElasticsearchSink) Write(ctx context.Context, entry *storage.LogEntry) error {
	if s.async == nil {
		return s.writeSync(ctx, entry)
	}
	return s.async.Write(ctx, entry)
}

func (s *ElasticsearchSink) writeSync(ctx context.Context, entry *storage.LogEntry) error {
	return s.writeBatchSync(ctx, []*storage.LogEntry{entry})
}

func (s *ElasticsearchSink) writeBatchSync(ctx context.Context, entries []*storage.LogEntry) error {
	if len(entries) == 0 {
		return nil
	}
	var body bytes.Buffer
	count := 0
	for _, entry := range entries {
		if entry == nil {
			continue
		}
		id := entry.ID
		if id == "" {
			id = entry.TraceID
		}
		meta := map[string]any{"index": map[string]any{}}
		if id != "" {
			meta = map[string]any{"index": map[string]any{"_id": id}}
		}
		metaJSON, err := json.Marshal(meta)
		if err != nil {
			return err
		}
		doc, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		body.Write(metaJSON)
		body.WriteByte('\n')
		body.Write(doc)
		body.WriteByte('\n')
		count++
	}
	if count == 0 {
		return nil
	}
	endpoint := strings.TrimRight(s.cfg.Endpoint, "/") + "/" + url.PathEscape(s.cfg.Index) + "/_bulk"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body.Bytes()))
	if err != nil {
		return err
	}
	s.applyAuth(req)
	req.Header.Set("Content-Type", "application/x-ndjson")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer netguard.DrainAndClose(resp.Body)
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("elasticsearch returned %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	var result struct {
		Errors bool `json:"errors"`
		Items  []map[string]struct {
			Status int `json:"status"`
			Error  any `json:"error"`
		} `json:"items"`
	}
	if err := decodeBoundedLogQueryJSON(resp.Body, &result); err != nil {
		return fmt.Errorf("decode elasticsearch bulk response: %w", err)
	}
	if result.Errors {
		failed := 0
		for _, item := range result.Items {
			for _, op := range item {
				if op.Status >= 300 || op.Error != nil {
					failed++
				}
			}
		}
		if failed == 0 {
			failed = 1
		}
		return fmt.Errorf("elasticsearch bulk rejected %d item(s)", failed)
	}
	return nil
}

func (s *ElasticsearchSink) Query(ctx context.Context, filter storage.LogFilter) ([]storage.LogEntry, int64, error) {
	limit := normalizedLimit(filter.Limit)
	filter.Limit = limit
	query := elasticsearchQuery(filter)
	data, err := json.Marshal(query)
	if err != nil {
		return nil, 0, err
	}
	endpoint := strings.TrimRight(s.cfg.Endpoint, "/") + "/" + url.PathEscape(s.cfg.Index) + "/_search"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return nil, 0, err
	}
	s.applyAuth(req)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer netguard.DrainAndClose(resp.Body)
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, 0, fmt.Errorf("elasticsearch returned %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	var out struct {
		Hits struct {
			Total any `json:"total"`
			Hits  []struct {
				Source storage.LogEntry `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := decodeBoundedLogQueryJSON(resp.Body, &out); err != nil {
		return nil, 0, err
	}
	if len(out.Hits.Hits) > limit {
		return nil, 0, fmt.Errorf("elasticsearch response exceeds %d rows", limit)
	}
	entries := make([]storage.LogEntry, 0, len(out.Hits.Hits))
	for _, hit := range out.Hits.Hits {
		entries = append(entries, hit.Source)
	}
	return entries, elasticsearchTotal(out.Hits.Total, int64(len(entries))), nil
}

func (s *ElasticsearchSink) Flush(ctx context.Context) error {
	if s.async == nil {
		return nil
	}
	return s.async.Flush(ctx)
}

func (s *ElasticsearchSink) Close() error {
	if s.async == nil {
		return nil
	}
	return s.async.Close()
}

func (s *ElasticsearchSink) AsyncStats() AsyncLogSinkStats {
	if s.async == nil {
		return AsyncLogSinkStats{}
	}
	return s.async.Stats()
}

func (s *ElasticsearchSink) applyAuth(req *http.Request) {
	if s.cfg.APIKey != "" {
		req.Header.Set("Authorization", "ApiKey "+s.cfg.APIKey)
	} else if s.cfg.Username != "" {
		req.SetBasicAuth(s.cfg.Username, s.cfg.Password)
	}
	for key, value := range s.cfg.Headers {
		req.Header.Set(key, value)
	}
}

func elasticsearchQuery(filter storage.LogFilter) map[string]any {
	limit := normalizedLimit(filter.Limit)
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	var filters []map[string]any
	addTerm := func(field, value string) {
		if value != "" {
			filters = append(filters, map[string]any{"term": map[string]any{field: value}})
		}
	}
	addTerm("site_id.keyword", filter.SiteID)
	addTerm("client_ip.keyword", filter.ClientIP)
	addTerm("category.keyword", filter.Category)
	addTerm("action.keyword", filter.Action)
	addTerm("trace_id.keyword", filter.TraceID)
	addTerm("id.keyword", filter.ID)
	for _, tag := range filter.Tags {
		addTerm("tags.keyword", tag)
	}
	if search := strings.TrimSpace(filter.Search); search != "" {
		filters = append(filters, map[string]any{"multi_match": map[string]any{
			"query":   search,
			"type":    "phrase_prefix",
			"lenient": true,
			"fields":  []string{"id", "trace_id", "site_id", "client_ip", "method", "uri", "action", "detector_id", "category", "severity", "message", "payload", "user_agent", "country"},
		}})
	}
	nonEmptyKeyword := func(field string) map[string]any {
		return map[string]any{"wildcard": map[string]any{field: map[string]any{"value": "?*"}}}
	}
	capacityRejection := func() map[string]any {
		return map[string]any{"bool": map[string]any{"filter": []map[string]any{
			{"term": map[string]any{"action.keyword": "error"}},
			{"term": map[string]any{"category.keyword": "origin_capacity"}},
		}}}
	}
	switch strings.ToLower(strings.TrimSpace(filter.Kind)) {
	case "security":
		filters = append(filters, map[string]any{"bool": map[string]any{"should": []map[string]any{
			nonEmptyKeyword("category.keyword"),
			nonEmptyKeyword("detector_id.keyword"),
			nonEmptyKeyword("severity.keyword"),
			{"terms": map[string]any{"action.keyword": []string{"block", "challenge", "log", "monitor"}}},
			{"terms": map[string]any{"status_code": []int{403, 429}}},
		}, "minimum_should_match": 1, "must_not": []map[string]any{capacityRejection()}}})
	case "access":
		ordinaryAccess := map[string]any{"bool": map[string]any{
			"filter": []map[string]any{
				{"terms": map[string]any{"action.keyword": []string{"", "pass", "cache_hit", "redirect"}}},
			},
			"must_not": []map[string]any{
				nonEmptyKeyword("category.keyword"),
				nonEmptyKeyword("detector_id.keyword"),
				nonEmptyKeyword("severity.keyword"),
				{"terms": map[string]any{"status_code": []int{403, 429}}},
			},
		}}
		filters = append(filters, map[string]any{"bool": map[string]any{
			"should":               []map[string]any{ordinaryAccess, capacityRejection()},
			"minimum_should_match": 1,
		}})
	case "", "all":
	default:
		filters = append(filters, map[string]any{"term": map[string]any{"_id": "__no_such_kind__"}})
	}
	if !filter.StartTime.IsZero() || !filter.EndTime.IsZero() {
		bounds := map[string]any{}
		if !filter.StartTime.IsZero() {
			bounds["gte"] = filter.StartTime
		}
		if !filter.EndTime.IsZero() {
			bounds["lte"] = filter.EndTime
		}
		filters = append(filters, map[string]any{"range": map[string]any{"timestamp": bounds}})
	}
	addCursor := func(timestamp time.Time, id, op string) {
		if timestamp.IsZero() && id == "" {
			return
		}
		if timestamp.IsZero() {
			filters = append(filters, map[string]any{"range": map[string]any{"id.keyword": map[string]any{op: id}}})
			return
		}
		if id == "" {
			filters = append(filters, map[string]any{"range": map[string]any{"timestamp": map[string]any{op: timestamp}}})
			return
		}
		filters = append(filters, map[string]any{"bool": map[string]any{"should": []map[string]any{
			{"range": map[string]any{"timestamp": map[string]any{op: timestamp}}},
			{"bool": map[string]any{"must": []map[string]any{
				{"term": map[string]any{"timestamp": timestamp}},
				{"range": map[string]any{"id.keyword": map[string]any{op: id}}},
			}}},
		}, "minimum_should_match": 1}})
	}
	if filter.Ascending {
		addCursor(filter.WatermarkTime, filter.WatermarkID, "gt")
	} else {
		addCursor(filter.WatermarkTime, filter.WatermarkID, "lt")
	}
	addCursor(filter.BeforeTime, filter.BeforeID, "lt")
	addCursor(filter.AfterTime, filter.AfterID, "gt")
	query := map[string]any{"match_all": map[string]any{}}
	if len(filters) > 0 {
		query = map[string]any{"bool": map[string]any{"filter": filters}}
	}
	sortOrder := "desc"
	if filter.Ascending {
		sortOrder = "asc"
	}
	return map[string]any{
		"from":  offset,
		"size":  limit,
		"query": query,
		"sort":  []map[string]any{{"timestamp": map[string]string{"order": sortOrder}}, {"id.keyword": map[string]string{"order": sortOrder}}},
	}
}

func elasticsearchTotal(total any, fallback int64) int64 {
	switch value := total.(type) {
	case float64:
		return int64(value)
	case map[string]any:
		if raw, ok := value["value"].(float64); ok {
			return int64(raw)
		}
	}
	return fallback
}
