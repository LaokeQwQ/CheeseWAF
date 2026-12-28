package realtime

import (
	"context"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

// Exclude backend I/O to measure the publishing wrapper on a server with no open dashboard.
func BenchmarkPublishingLogSinkNoSubscribers(b *testing.B) {
	sink := NewPublishingLogSink(&realtimeSink{}, NewHub())
	entry := &storage.LogEntry{ID: "log-1", Action: "pass", Tags: []string{"api", "public"}, Metadata: map[string]any{"route": "/products", "duration_ms": 42}}
	b.ReportAllocs()
	for b.Loop() {
		if err := sink.Write(context.Background(), entry); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHubBroadcastNoSubscribers(b *testing.B) {
	hub := NewHub()
	msg := &Message{Type: MsgStats, Payload: "stats"}
	b.ReportAllocs()
	for b.Loop() {
		hub.Broadcast(context.Background(), msg)
	}
}
