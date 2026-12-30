package handler

import (
	"encoding/json"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

func TestRecentSecurityEventsExcludesOriginCapacityErrors(t *testing.T) {
	sink := &countingLogSink{items: []storage.LogEntry{
		{ID: "full", Action: "error", Category: "origin_capacity", StatusCode: 503},
		{ID: "rule", Action: "block", Category: "origin_capacity", StatusCode: 403},
	}}
	result, err := (recentSecurityEventsTool{Sink: sink}).Execute(t.Context(), map[string]any{"limit": 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(sink.queries) != 1 || sink.queries[0].Kind != "security" {
		t.Fatalf("expected filtering before the sample limit: %+v", sink.queries)
	}
	var entries []storage.LogEntry
	if err := json.Unmarshal([]byte(result.Output), &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].ID != "rule" {
		t.Fatalf("unexpected recent security events: %s", result.Output)
	}
}
