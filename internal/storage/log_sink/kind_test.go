package log_sink

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

func TestOriginCapacityLogKindsBeforePaging(t *testing.T) {
	file, err := NewFileSink(filepath.Join(t.TempDir(), "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	entries := []storage.LogEntry{
		{ID: "pass", Action: "pass", StatusCode: 200},
		{ID: "block", Action: "block", Category: "origin_capacity", StatusCode: 403},
		{ID: "challenge", Action: "challenge", Category: "origin_capacity"},
		{ID: "other", Action: "error", Category: "policy"},
		{ID: "busy", Action: "error", Category: "origin_capacity", StatusCode: 503, Severity: "warn"},
	}
	base := time.Now().UTC().Add(-time.Minute)
	var rows [][2]string
	for i := range entries {
		entry := &entries[i]
		entry.Timestamp = base.Add(time.Duration(i) * time.Second)
		if err := file.Write(t.Context(), entry); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, [2]string{strconv.FormatInt(entry.Timestamp.UnixNano(), 10), lokiLine(t, *entry)})
	}
	boundary := entries[2].Timestamp
	body := lokiRangeBody(t, rows)
	server := httptest.NewServer(newLokiRecorder(func(lokiRequest) (int, string) { return http.StatusOK, body }))
	defer server.Close()
	loki := newLokiTestSink(t, server, config.LokiConfig{})
	for _, tc := range []struct {
		filter storage.LogFilter
		want   string
		total  int64
	}{
		{storage.LogFilter{Kind: "security", Limit: 2}, "other,challenge", 3},
		{storage.LogFilter{Kind: "security", Offset: 2, Limit: 2}, "block", 3},
		{storage.LogFilter{Kind: "access"}, "busy,pass", 2},
		{storage.LogFilter{Kind: "access", Category: "origin_capacity"}, "busy", 1},
		// A keyset bound exercises the same decoded-row path on unclassified Loki reads.
		{storage.LogFilter{Kind: "all", Category: "origin_capacity", AfterTime: base.Add(-time.Second)}, "busy,challenge,block", 3},
		{storage.LogFilter{AfterTime: base.Add(-time.Second)}, "busy,other,challenge,block,pass", 5},
		// A time-only cursor excludes the entire boundary timestamp, not just an empty ID.
		{storage.LogFilter{Kind: "access", AfterTime: entries[4].Timestamp}, "", 0},
		{storage.LogFilter{Kind: "security", AfterTime: boundary, Limit: 1}, "other", 1},
		{storage.LogFilter{BeforeTime: boundary}, "block,pass", 2},
		{storage.LogFilter{WatermarkTime: boundary, Ascending: true}, "other,busy", 2},
		{storage.LogFilter{WatermarkTime: boundary}, "block,pass", 2},
		{storage.LogFilter{AfterTime: boundary, AfterID: "a", Ascending: true}, "challenge,other,busy", 3},
	} {
		for _, sink := range []storage.LogSink{file, loki} {
			items, total, err := sink.Query(t.Context(), tc.filter)
			if err != nil || total != tc.total || strings.Join(ids(items), ",") != tc.want {
				t.Errorf("%T filter=%+v: ids=%v total=%d err=%v; want %s total=%d", sink, tc.filter, ids(items), total, err, tc.want, tc.total)
			}
		}
		if n, ok, err := file.Count(t.Context(), tc.filter); err != nil || !ok || n != tc.total {
			t.Errorf("count filter=%+v n=%d supported=%v err=%v; want %d", tc.filter, n, ok, err, tc.total)
		}
	}
	wantTotals := storage.LogTotals{Requests: 5, Blocked: 1, Challenges: 1}
	if totals, ok, err := file.LogTotals(t.Context()); err != nil || !ok || totals != wantTotals {
		t.Errorf("totals=%+v supported=%v err=%v; want %+v", totals, ok, err, wantTotals)
	}
}

// The kind predicates use common SQL. Evaluate them on local rows, including
// another site to catch an ungrouped OR escaping the other query constraints.
func TestOriginCapacitySQLKinds(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const fixture = `WITH events(id,site_id,action,category,detector_id,severity,status_code) AS (VALUES
        ('a','one','error','origin_capacity','','warn',503),
        ('b','one','block','origin_capacity','','',403),
        ('c','one','challenge','origin_capacity','','',200),
        ('d','one','error','policy','','',503),
        ('e','one','pass','','','',200),
        ('f','two','error','origin_capacity','','',503),
        ('g','two','pass','','','',200),
        ('h','one','ERROR','origin_capacity','','',503),
        ('i','one','error','other_capacity','','',503),
        ('j','one',NULL,'origin_capacity','','',503)
    ) SELECT group_concat(id,'') FROM (SELECT id FROM events`
	for kind, want := range map[string]string{"security": "bcdhij", "access": "ae", "all": "abcdehij"} {
		filter := storage.LogFilter{Kind: kind, SiteID: "one"}
		pg, args, err := postgresqlWhere(filter)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			where string
			args  []any
		}{{pg, args}, {clickHouseWhere(filter), nil}} {
			var got string
			if err := db.QueryRowContext(t.Context(), fixture+tc.where+" ORDER BY id)", tc.args...).Scan(&got); err != nil || got != want {
				t.Errorf("kind=%s where=%s ids=%s want=%s err=%v", kind, tc.where, got, want, err)
			}
		}
	}
}

func TestOriginCapacityRemoteLogKinds(t *testing.T) {
	pair := map[string]any{"bool": map[string]any{"filter": []map[string]any{
		{"term": map[string]any{"action.keyword": "error"}},
		{"term": map[string]any{"category.keyword": "origin_capacity"}},
	}}}
	for _, tc := range []struct{ kind, clause, logsql string }{
		{"security", "must_not", ` AND NOT (action:="error" AND category:="origin_capacity")`},
		{"access", "should", ` OR (action:="error" AND category:="origin_capacity"))`},
	} {
		filter := storage.LogFilter{SiteID: "one", Kind: tc.kind}
		if got := victoriaLogsFilter(filter); !strings.HasPrefix(got, `site_id:="one" AND (`) || !strings.HasSuffix(got, tc.logsql) {
			t.Errorf("kind=%s unexpected LogsQL: %s", tc.kind, got)
		}
		query := elasticsearchQuery(filter)["query"].(map[string]any)["bool"].(map[string]any)
		filters := query["filter"].([]map[string]any)
		if len(filters) != 2 {
			t.Fatalf("expected site and kind filters, got: %+v", filters)
		}
		kind := filters[1]["bool"].(map[string]any)
		terms, _ := kind[tc.clause].([]map[string]any)
		if kind["minimum_should_match"] != 1 || len(terms) == 0 || !reflect.DeepEqual(terms[len(terms)-1], pair) {
			t.Errorf("kind=%s expected paired Elasticsearch %s clause: %+v", tc.kind, tc.clause, query)
		}
	}
}
