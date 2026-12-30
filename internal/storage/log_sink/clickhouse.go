package log_sink

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/netguard"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

type ClickHouseSink struct {
	cfg    config.ClickHouseConfig
	client *http.Client
	async  *asyncLogWriter
}

func NewClickHouseSink(cfg config.ClickHouseConfig, client *http.Client) (*ClickHouseSink, error) {
	if cfg.Endpoint == "" {
		return nil, fmt.Errorf("clickhouse endpoint is required")
	}
	if cfg.Table == "" {
		cfg.Table = "cheesewaf_logs"
	}
	if cfg.Database == "" {
		cfg.Database = "default"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if _, err := quoteClickHouseIdentifierPath(cfg.Table); err != nil {
		return nil, err
	}
	if client == nil {
		client = guardedLogSinkHTTPClient(cfg.Timeout, "clickhouse endpoint", cfg.AllowPrivateEndpoint)
	}
	sink := &ClickHouseSink{cfg: cfg, client: client}
	sink.async = newAsyncLogWriter("clickhouse", sink.writeSync, nil, func() error {
		sink.client.CloseIdleConnections()
		return nil
	}, asyncLogWriterOptions{batchSize: remoteLogBatchSize, writeBatch: sink.writeBatchSync})
	return sink, nil
}

func (s *ClickHouseSink) Write(ctx context.Context, entry *storage.LogEntry) error {
	if s.async == nil {
		return s.writeSync(ctx, entry)
	}
	return s.async.Write(ctx, entry)
}

func (s *ClickHouseSink) writeSync(ctx context.Context, entry *storage.LogEntry) error {
	return s.writeBatchSync(ctx, []*storage.LogEntry{entry})
}

func (s *ClickHouseSink) writeBatchSync(ctx context.Context, entries []*storage.LogEntry) error {
	if len(entries) == 0 {
		return nil
	}
	var body bytes.Buffer
	for _, entry := range entries {
		if entry == nil {
			continue
		}
		data, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		body.Write(data)
		body.WriteByte('\n')
	}
	if body.Len() == 0 {
		return nil
	}
	endpoint, err := url.Parse(s.cfg.Endpoint)
	if err != nil {
		return err
	}
	query := endpoint.Query()
	query.Set("database", s.cfg.Database)
	query.Set("query", fmt.Sprintf("INSERT INTO %s FORMAT JSONEachRow", s.cfg.Table))
	endpoint.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body.Bytes()))
	if err != nil {
		return err
	}
	if s.cfg.Username != "" {
		req.SetBasicAuth(s.cfg.Username, s.cfg.Password)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer netguard.DrainAndClose(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("clickhouse returned %s", resp.Status)
	}
	return nil
}

func (s *ClickHouseSink) Query(ctx context.Context, filter storage.LogFilter) ([]storage.LogEntry, int64, error) {
	table, err := quoteClickHouseIdentifierPath(s.cfg.Table)
	if err != nil {
		return nil, 0, err
	}
	where := clickHouseWhere(filter)
	countBody, err := s.doQuery(ctx, fmt.Sprintf("SELECT count() AS total FROM %s%s FORMAT JSONEachRow", table, where))
	if err != nil {
		return nil, 0, err
	}
	total, err := parseCountJSONLine(countBody, "total")
	if err != nil {
		return nil, 0, fmt.Errorf("decode clickhouse count: %w", err)
	}

	limit := normalizedLimit(filter.Limit)
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	order := "DESC"
	if filter.Ascending {
		order = "ASC"
	}
	orderBy := fmt.Sprintf("timestamp %s, id %s", order, order)
	itemBody, err := s.doQuery(ctx, fmt.Sprintf("SELECT * FROM %s%s ORDER BY %s LIMIT %d OFFSET %d FORMAT JSONEachRow", table, where, orderBy, limit, offset))
	if err != nil {
		return nil, 0, err
	}
	entries, err := decodeLogEntryJSONLines(itemBody, limit)
	if err != nil {
		return nil, 0, fmt.Errorf("decode clickhouse rows: %w", err)
	}
	return entries, total, nil
}

func (s *ClickHouseSink) Flush(ctx context.Context) error {
	if s.async == nil {
		return nil
	}
	return s.async.Flush(ctx)
}

func (s *ClickHouseSink) Close() error {
	if s.async == nil {
		return nil
	}
	return s.async.Close()
}

func (s *ClickHouseSink) AsyncStats() AsyncLogSinkStats {
	if s.async == nil {
		return AsyncLogSinkStats{}
	}
	return s.async.Stats()
}

func (s *ClickHouseSink) doQuery(ctx context.Context, statement string) (io.ReadCloser, error) {
	endpoint, err := url.Parse(s.cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	query := endpoint.Query()
	query.Set("database", s.cfg.Database)
	query.Set("query", statement)
	endpoint.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), nil)
	if err != nil {
		return nil, err
	}
	if s.cfg.Username != "" {
		req.SetBasicAuth(s.cfg.Username, s.cfg.Password)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		defer netguard.DrainAndClose(resp.Body)
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("clickhouse returned %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return resp.Body, nil
}

func clickHouseWhere(filter storage.LogFilter) string {
	var clauses []string
	add := func(field, value string) {
		if value != "" {
			clauses = append(clauses, fmt.Sprintf("%s = %s", field, clickHouseStringLiteral(value)))
		}
	}
	add("site_id", filter.SiteID)
	add("client_ip", filter.ClientIP)
	add("category", filter.Category)
	add("action", filter.Action)
	add("trace_id", filter.TraceID)
	add("id", filter.ID)
	if search := strings.TrimSpace(filter.Search); search != "" {
		needle := clickHouseStringLiteral(search)
		clauses = append(clauses, fmt.Sprintf("positionCaseInsensitive(concat(id, ' ', trace_id, ' ', site_id, ' ', client_ip, ' ', method, ' ', uri, ' ', action, ' ', detector_id, ' ', category, ' ', severity, ' ', message, ' ', payload, ' ', user_agent, ' ', country), %s) > 0", needle))
	}
	const capacityRejection = `(ifNull(action,'') = 'error' AND ifNull(category,'') = 'origin_capacity')`
	switch strings.ToLower(strings.TrimSpace(filter.Kind)) {
	case "security":
		clauses = append(clauses, `(category != '' OR detector_id != '' OR severity != '' OR lower(action) IN ('block','challenge','log','monitor') OR status_code IN (403,429))`, "NOT "+capacityRejection)
	case "access":
		const ordinaryAccess = `(category = '' AND detector_id = '' AND severity = '' AND lower(action) IN ('','pass','cache_hit','redirect') AND status_code NOT IN (403,429))`
		clauses = append(clauses, "("+ordinaryAccess+" OR "+capacityRejection+")")
	case "", "all":
	default:
		clauses = append(clauses, "0")
	}
	if !filter.StartTime.IsZero() {
		clauses = append(clauses, fmt.Sprintf("timestamp >= %s", clickHouseTimeLiteral(filter.StartTime)))
	}
	if !filter.EndTime.IsZero() {
		clauses = append(clauses, fmt.Sprintf("timestamp <= %s", clickHouseTimeLiteral(filter.EndTime)))
	}
	addCursor := func(timestamp time.Time, id, op string) {
		if timestamp.IsZero() && id == "" {
			return
		}
		if timestamp.IsZero() {
			clauses = append(clauses, fmt.Sprintf("id %s %s", op, clickHouseStringLiteral(id)))
			return
		}
		stamp := clickHouseTimeLiteral(timestamp)
		if id == "" {
			clauses = append(clauses, fmt.Sprintf("timestamp %s %s", op, stamp))
			return
		}
		clauses = append(clauses, fmt.Sprintf("(timestamp %s %s OR (timestamp = %s AND id %s %s))", op, stamp, stamp, op, clickHouseStringLiteral(id)))
	}
	if filter.Ascending {
		addCursor(filter.WatermarkTime, filter.WatermarkID, ">")
	} else {
		addCursor(filter.WatermarkTime, filter.WatermarkID, "<")
	}
	addCursor(filter.BeforeTime, filter.BeforeID, "<")
	addCursor(filter.AfterTime, filter.AfterID, ">")
	for _, tag := range filter.Tags {
		if tag != "" {
			clauses = append(clauses, fmt.Sprintf("has(tags, %s)", clickHouseStringLiteral(tag)))
		}
	}
	if len(clauses) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(clauses, " AND ")
}

func clickHouseTimeLiteral(value time.Time) string {
	return fmt.Sprintf("parseDateTime64BestEffort(%s, 9)", clickHouseStringLiteral(value.UTC().Format(time.RFC3339Nano)))
}

func clickHouseStringLiteral(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `'`, `\'`)
	return "'" + value + "'"
}

func quoteClickHouseIdentifierPath(value string) (string, error) {
	if value == "" {
		return "", fmt.Errorf("clickhouse table is required")
	}
	parts := strings.Split(value, ".")
	if len(parts) > 2 {
		return "", fmt.Errorf("clickhouse table supports table or database.table")
	}
	ident := regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	for idx, part := range parts {
		if !ident.MatchString(part) {
			return "", fmt.Errorf("unsafe clickhouse identifier %q", part)
		}
		parts[idx] = "`" + strings.ReplaceAll(part, "`", "``") + "`"
	}
	return strings.Join(parts, "."), nil
}

func parseCountJSONLine(body io.ReadCloser, field string) (int64, error) {
	defer netguard.DrainAndClose(body)
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 64*1024), 4<<20)
	for scanner.Scan() {
		var row map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil {
			return 0, err
		}
		return numericValue(row[field]), nil
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	return 0, nil
}
