package ai

import "testing"

func benchmarkFullUsageStore(b *testing.B) (*UsageStore, UsageEvent) {
	const capacity = 10_000
	store := NewUsageStore(UsageStoreOptions{MaxEvents: capacity})
	event := UsageEvent{Provider: "local", Model: "assistant", InputTokens: 100, OutputTokens: 25}
	for range capacity {
		store.Record(event)
	}
	b.ReportAllocs()
	b.ResetTimer()
	return store, event
}

func BenchmarkUsageStoreRecordFullSerial(b *testing.B) {
	store, event := benchmarkFullUsageStore(b)
	for range b.N {
		store.Record(event)
	}
}

func BenchmarkUsageStoreRecordFullParallel(b *testing.B) {
	store, event := benchmarkFullUsageStore(b)
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			store.Record(event)
		}
	})
}
