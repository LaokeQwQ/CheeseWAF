package realtime

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/storage"
)

type realtimeSink struct {
	writeErr error
}

func (s *realtimeSink) Write(context.Context, *storage.LogEntry) error { return s.writeErr }
func (*realtimeSink) Query(context.Context, storage.LogFilter) ([]storage.LogEntry, int64, error) {
	return nil, 0, nil
}
func (*realtimeSink) Flush(context.Context) error { return nil }
func (*realtimeSink) Close() error                { return nil }

type countingRealtimeSink struct {
	realtimeSink
	count int64
}

func (s *countingRealtimeSink) Count(context.Context, storage.LogFilter) (int64, bool, error) {
	return s.count, true, nil
}

func TestPublishingLogSinkPublishesSuccessfulWrites(t *testing.T) {
	hub := newHub(4, time.Second)
	messages := make(chan *Message, 1)
	transport := &testTransport{send: func(_ context.Context, msg *Message) error {
		messages <- msg
		return nil
	}}
	hub.Add(transport)
	t.Cleanup(func() { hub.Remove(transport) })
	sink := NewPublishingLogSink(&realtimeSink{}, hub)
	entry := &storage.LogEntry{ID: "log-1", Action: "block"}
	if err := sink.Write(context.Background(), entry); err != nil {
		t.Fatal(err)
	}
	select {
	case msg := <-messages:
		published, ok := msg.Payload.(*storage.LogEntry)
		if msg.Type != MsgLog || !ok || published.ID != entry.ID || published.Action != entry.Action {
			t.Fatalf("unexpected realtime log message: %+v", msg)
		}
	case <-time.After(time.Second):
		t.Fatal("successful log write was not published")
	}
}

func TestPublishingLogSinkDoesNotPublishFailedWrites(t *testing.T) {
	hub := newHub(4, time.Second)
	messages := make(chan *Message, 1)
	transport := &testTransport{send: func(_ context.Context, msg *Message) error {
		messages <- msg
		return nil
	}}
	hub.Add(transport)
	t.Cleanup(func() { hub.Remove(transport) })
	sink := NewPublishingLogSink(&realtimeSink{writeErr: errors.New("write failed")}, hub)
	if err := sink.Write(context.Background(), &storage.LogEntry{ID: "log-1"}); err == nil {
		t.Fatal("expected sink write failure")
	}
	select {
	case msg := <-messages:
		t.Fatalf("failed log write was published: %+v", msg)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestPublishingLogSinkPreservesCountCapability(t *testing.T) {
	sink := NewPublishingLogSink(&countingRealtimeSink{count: 42}, NewHub())
	counter, ok := sink.(interface {
		Count(context.Context, storage.LogFilter) (int64, bool, error)
	})
	if !ok {
		t.Fatal("publishing sink discarded the underlying Count capability")
	}
	count, supported, err := counter.Count(context.Background(), storage.LogFilter{Action: "block"})
	if err != nil {
		t.Fatalf("count logs: %v", err)
	}
	if !supported || count != 42 {
		t.Fatalf("count = %d, supported = %v; want 42, true", count, supported)
	}
}

type recordingLogSink struct {
	realtimeSink
	last *storage.LogEntry
}

func (s *recordingLogSink) Write(_ context.Context, entry *storage.LogEntry) error {
	s.last = entry
	return nil
}

func TestPublishingLogSinkNoSubscribers(t *testing.T) {
	backend := &recordingLogSink{}
	sink := NewPublishingLogSink(backend, NewHub())
	entry := &storage.LogEntry{ID: "log-1", Tags: []string{"tag"}, Metadata: map[string]any{"path": "/"}}
	allocs := testing.AllocsPerRun(100, func() {
		if err := sink.Write(context.Background(), entry); err != nil {
			t.Fatal(err)
		}
	})
	if backend.last != entry {
		t.Fatal("no subscribers must not suppress the underlying write")
	}
	if allocs != 0 {
		t.Errorf("idle publisher allocated %g times per write; want 0", allocs)
	}
}

func TestPublishingLogSinkSnapshotsSuccessfulWriteAfterCancellation(t *testing.T) {
	hub := NewHub()
	messages := make(chan *Message, 2)
	transport := &testTransport{send: func(_ context.Context, msg *Message) error {
		messages <- msg
		return nil
	}}
	hub.Add(transport)
	t.Cleanup(func() { hub.Remove(transport) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// Ordinary broadcasts honor cancellation. A committed log still gets published.
	hub.Broadcast(ctx, &Message{Type: MsgStats})
	sink := NewPublishingLogSink(&realtimeSink{}, hub)
	entry := &storage.LogEntry{ID: "log-1", Tags: []string{"first"}, Metadata: map[string]any{"path": "/old"}}
	if err := sink.Write(ctx, entry); err != nil {
		t.Fatal(err)
	}
	entry.ID = "log-2"
	entry.Tags[0] = "second"
	entry.Metadata["path"] = "/new"
	select {
	case msg := <-messages:
		got, ok := msg.Payload.(*storage.LogEntry)
		if msg.Type != MsgLog || !ok || got == nil || got.ID != "log-1" || len(got.Tags) != 1 || got.Tags[0] != "first" || got.Metadata["path"] != "/old" {
			t.Fatalf("wanted original log snapshot, got type %q payload %+v", msg.Type, msg.Payload)
		}
	case <-time.After(time.Second):
		t.Fatal("successful write lost after cancellation")
	}
}

type groupedRealtimeSink struct {
	countingRealtimeSink
	totals storage.LogTotals
}

func (s *groupedRealtimeSink) LogTotals(context.Context) (storage.LogTotals, bool, error) {
	return s.totals, true, nil
}

func TestPublishingLogSinkPreservesLogTotals(t *testing.T) {
	backend := &groupedRealtimeSink{totals: storage.LogTotals{Requests: 8, Blocked: 2, Challenges: 3}}
	sink := NewPublishingLogSink(backend, NewHub())
	got, ok, err := storage.ReadLogTotals(t.Context(), sink)
	if err != nil || !ok || got != backend.totals {
		t.Fatalf("grouped totals lost: got %+v supported=%t err=%v", got, ok, err)
	}
	backend.totals.Blocked = 8
	if _, ok, err := storage.ReadLogTotals(t.Context(), sink); ok || err == nil {
		t.Fatalf("inconsistent grouped counts must not fall back to Count: supported=%t err=%v", ok, err)
	}
}
