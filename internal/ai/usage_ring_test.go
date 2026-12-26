package ai

import (
	"testing"
	"time"
)

func TestUsageStoreWrapPreservesEqualTimeOrder(t *testing.T) {
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	for _, size := range []int{1, 3, 257} {
		store := NewUsageStore(UsageStoreOptions{MaxEvents: size, Now: func() time.Time { return now }})
		if got := store.UsageEvents(); got != nil {
			t.Fatalf("empty store returned %v", got)
		}
		count := 3*size + 1
		for i := 1; i <= count; i++ {
			store.Record(UsageEvent{InputTokens: i})
		}
		events := store.UsageEvents()
		if len(events) != size {
			t.Fatalf("capacity %d retained %d records", size, len(events))
		}
		for i, event := range events {
			if want := count - size + 1 + i; event.InputTokens != want {
				t.Fatalf("capacity %d index %d: got %d, want %d", size, i, event.InputTokens, want)
			}
		}
		events[0].InputTokens = -1
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		store.Record(UsageEvent{InputTokens: 9999})
		got, err := store.Snapshot(UsageRange{})
		want := (count - size + 1 + count) * size / 2
		if err != nil || got.CallCount != size || got.InputTokens != want || got.TotalTokens != want {
			t.Fatalf("capacity %d after close: got %+v, err=%v, want %d tokens", size, got, err, want)
		}
	}
}

func TestUsageStoreEvictsByInsertionAndSortsByTime(t *testing.T) {
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	store := NewUsageStore(UsageStoreOptions{MaxEvents: 3, Now: func() time.Time { return now }})
	for i, minutesAgo := range []int{0, 3, 1, 2} {
		store.Record(UsageEvent{At: now.Add(-time.Duration(minutesAgo) * time.Minute), Model: "local", InputTokens: i + 1})
	}
	events := store.UsageEvents()
	if len(events) != 3 || events[0].InputTokens != 2 || events[1].InputTokens != 4 || events[2].InputTokens != 3 {
		t.Fatalf("wrong eviction or time order: %+v", events)
	}
	got, err := store.Snapshot(UsageRange{Start: now.Add(-2 * time.Minute), End: now.Add(-time.Minute)})
	if err != nil || got.CallCount != 2 || got.TotalTokens != 7 || got.ByModel["local"].TotalTokens != 7 {
		t.Fatalf("inclusive range across wrap: %+v, err=%v", got, err)
	}
}
