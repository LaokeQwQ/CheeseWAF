package storage

import "testing"

func TestLogEntryIsOriginCapacityRejection(t *testing.T) {
	for _, tc := range []struct {
		action, category string
		want             bool
	}{
		{"error", "origin_capacity", true},
		{"error", "proxy_error", false},
		{"block", "origin_capacity", false},
		{"challenge", "origin_capacity", false},
		{"", "origin_capacity", false},
		{"error", "", false},
	} {
		entry := LogEntry{Action: tc.action, Category: tc.category, StatusCode: 503}
		if got := entry.IsOriginCapacityRejection(); got != tc.want {
			t.Errorf("action %q category %q: got %t, want %t", tc.action, tc.category, got, tc.want)
		}
	}
}
