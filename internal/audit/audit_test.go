package audit

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/pqsign"
)

func testEvent(id string, class EventClass) Event {
	return Event{
		EventID: id, StreamID: "control", TenantID: "tenant-a", Actor: "admin",
		Type: EventTypeConfigChanged, Action: "config.write", Resource: "site:example",
		Outcome: OutcomeSuccess, CorrelationID: "corr-" + id, SessionID: "session-1",
		PolicyEpoch: 7, Class: class, At: time.Unix(1700000000, 0).UTC(),
	}
}

func testCheckpointPrivateKey(seed []byte) *mldsa.PrivateKey {
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		panic(err)
	}
	return key
}

func testSigner() MLDSA65Signer {
	seed := make([]byte, pqsign.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	return MLDSA65Signer{ID: "audit-test-key", PrivateKey: testCheckpointPrivateKey(seed)}
}

func TestMemoryJournalEnforcesAppendOnlyHashChainAndIdempotentReplay(t *testing.T) {
	j := NewMemoryJournalWithDurability(true)
	rt, err := NewRuntime(RuntimeOptions{Journal: j, StreamID: "control", Signer: testSigner(), CheckpointEvery: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	for i := 0; i < 3; i++ {
		if _, err := rt.Append(context.Background(), testEvent(fmt.Sprintf("e-%d", i), EventClassCritical)); err != nil {
			t.Fatal(err)
		}
	}
	if err := rt.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	rows, err := j.Records(context.Background(), "control", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || rows[0].Sequence != 1 || rows[2].Sequence != 3 {
		t.Fatalf("rows=%+v", rows)
	}
	if rows[1].PreviousHash != rows[0].Hash || rows[2].PreviousHash != rows[1].Hash {
		t.Fatal("hash chain is not linked")
	}
	bad := rows[1]
	bad.Event.Action = "config.other"
	bad.Hash = hashRecord(bad)
	if err := j.Append(context.Background(), Commit{Record: bad}); !errors.Is(err, ErrReplayConflict) {
		t.Fatalf("replay conflict=%v", err)
	}
	cp, err := j.Checkpoint(context.Background(), "control", rows[2].Sequence)
	if err != nil || cp == nil {
		t.Fatalf("checkpoint=%+v err=%v", cp, err)
	}
	if err := j.Append(context.Background(), Commit{Record: rows[2], Checkpoint: cp}); err != nil {
		t.Fatalf("same commit should be idempotent: %v", err)
	}
}

func TestCheckpointSignatureVerificationAndCorruptionDetection(t *testing.T) {
	pub, priv, err := pqsign.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer := MLDSA65Signer{ID: "audit-key-1", PrivateKey: priv}
	j := NewMemoryJournalWithDurability(true)
	rt, err := NewRuntime(RuntimeOptions{Journal: j, StreamID: "control", Signer: signer, CheckpointEvery: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if _, err := rt.Append(context.Background(), testEvent("checkpoint", EventClassCritical)); err != nil {
		t.Fatal(err)
	}
	rows, err := j.Records(context.Background(), "control", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatal(rows)
	}
	cp, err := j.Checkpoint(context.Background(), "control", 1)
	if err != nil || cp == nil {
		t.Fatalf("checkpoint=%+v err=%v", cp, err)
	}
	if err := VerifyCheckpoint("control", rows[0], *cp, map[string][]byte{"audit-key-1": pub}); err != nil {
		t.Fatal(err)
	}
	if err := VerifyCheckpoint("control", rows[0], Checkpoint{Sequence: cp.Sequence, Hash: strings.Repeat("a", 64), KeyID: cp.KeyID, Signature: cp.Signature, At: cp.At}, map[string][]byte{"audit-key-1": pub}); !errors.Is(err, ErrCheckpointInvalid) {
		t.Fatalf("tampered checkpoint err=%v", err)
	}
	if err := corruptJournalForTest(j, "control", 0, func(r *Record) { r.Event.Action = "tampered" }); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Records(context.Background(), "control", 0, 10); !errors.Is(err, ErrCorruptChain) {
		t.Fatalf("corruption err=%v", err)
	}
}

func TestRuntimeCriticalSynchronousNormalAsyncAndBoundedQueue(t *testing.T) {
	j := NewMemoryJournalWithDurability(true)
	rt, err := NewRuntime(RuntimeOptions{Journal: j, StreamID: "control", Signer: testSigner(), QueueCapacity: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if _, err := rt.Append(context.Background(), testEvent("critical", EventClassCritical)); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Append(context.Background(), testEvent("normal-1", EventClassNormal)); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Append(context.Background(), testEvent("normal-2", EventClassNormal)); err != nil && !errors.Is(err, ErrQueueFull) {
		t.Fatal(err)
	}
	if err := rt.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	rows, err := j.Records(context.Background(), "control", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) < 2 || rows[0].Event.EventID != "critical" {
		t.Fatalf("rows=%+v", rows)
	}
}

func TestRuntimeRejectsCriticalWithoutDurableChannel(t *testing.T) {
	j := NewMemoryJournal()
	rt, err := NewRuntime(RuntimeOptions{Journal: j, StreamID: "control", Signer: testSigner()})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if _, err := rt.Append(context.Background(), testEvent("must-persist", EventClassCritical)); !errors.Is(err, ErrNoDurableChannel) {
		t.Fatalf("err=%v", err)
	}
}

func TestEncryptedSpoolDoesNotContainPlaintextAndReplayIsIdempotent(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	spool, err := NewMemoryEncryptedSpool(key, true)
	if err != nil {
		t.Fatal(err)
	}
	j := NewMemoryJournalWithDurability(false)
	rt, err := NewRuntime(RuntimeOptions{Journal: j, Spool: spool, StreamID: "control"})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	e := testEvent("spooled", EventClassNormal)
	if _, err := rt.Append(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	if err := rt.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	sealed, err := spool.Entries(context.Background(), "control")
	if err != nil || len(sealed) != 1 {
		t.Fatalf("entries=%d err=%v", len(sealed), err)
	}
	raw, _ := json.Marshal(sealed[0])
	if strings.Contains(string(raw), "config.write") || strings.Contains(string(raw), "example") {
		t.Fatalf("spool leaked event data: %s", raw)
	}
	if err := rt.Replay(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := rt.Replay(context.Background()); err != nil {
		t.Fatal(err)
	}
	rows, err := j.Records(context.Background(), "control", 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	if err := corruptSpoolForTest(spool, 0); err != nil {
		t.Fatal(err)
	}
	if err := rt.Replay(context.Background()); !errors.Is(err, ErrSpoolCorrupt) {
		t.Fatalf("corrupt replay err=%v", err)
	}
}

type ackCountingSpool struct {
	*MemoryEncryptedSpool
	acks int
}

func (s *ackCountingSpool) Ack(ctx context.Context, entry SpoolEntry) error {
	s.acks++
	return s.MemoryEncryptedSpool.Ack(ctx, entry)
}

func TestRuntimeReplayConflictDoesNotAdvanceOrAcknowledgeSpool(t *testing.T) {
	ctx := context.Background()
	journal := NewMemoryJournalWithDurability(true)
	seed, err := NewRuntime(RuntimeOptions{Journal: journal, StreamID: "control", Signer: testSigner()})
	if err != nil {
		t.Fatal(err)
	}
	first, err := seed.Append(ctx, testEvent("conflicting-event", EventClassCritical))
	if err != nil {
		seed.Close()
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}

	key := []byte(strings.Repeat("r", 32))
	memorySpool, err := NewMemoryEncryptedSpool(key, true)
	if err != nil {
		t.Fatal(err)
	}
	spool := &ackCountingSpool{MemoryEncryptedSpool: memorySpool}
	conflictEvent := testEvent("conflicting-event", EventClassNormal)
	conflictEvent.Action = "config.conflict"
	conflict := Record{Sequence: 2, Event: conflictEvent, PreviousHash: first.Hash}
	conflict.Hash = hashRecord(conflict)
	if err := spool.Put(ctx, Commit{Record: conflict}); err != nil {
		t.Fatal(err)
	}

	replay, err := NewRuntime(RuntimeOptions{Journal: journal, Spool: spool, StreamID: "control", Signer: testSigner()})
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Close()
	if err := replay.Replay(ctx); !errors.Is(err, ErrReplayConflict) {
		t.Fatalf("conflicting replay error=%v, want ErrReplayConflict", err)
	}
	if spool.acks != 0 {
		t.Fatalf("conflicting replay acknowledgements=%d, want 0", spool.acks)
	}
	if replay.head.Sequence != first.Sequence || replay.head.Hash != first.Hash {
		t.Fatalf("conflicting replay advanced head: got=%+v want=%+v", replay.head, first)
	}
	if got := replay.events[first.Event.EventID]; got.Hash != first.Hash || got.Event.Action != first.Event.Action {
		t.Fatalf("conflicting replay replaced in-memory event: %+v", got)
	}
	rows, err := journal.Records(ctx, "control", 0, 10)
	if err != nil || len(rows) != 1 || rows[0].Hash != first.Hash {
		t.Fatalf("journal changed after conflict: rows=%+v err=%v", rows, err)
	}
}

func TestRuntimeReplayExactDuplicateMayAcknowledgeDurableSpool(t *testing.T) {
	ctx := context.Background()
	journal := NewMemoryJournalWithDurability(true)
	seed, err := NewRuntime(RuntimeOptions{Journal: journal, StreamID: "control", Signer: testSigner()})
	if err != nil {
		t.Fatal(err)
	}
	record, err := seed.Append(ctx, testEvent("exact-replay", EventClassCritical))
	if err != nil {
		seed.Close()
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}

	memorySpool, err := NewMemoryEncryptedSpool([]byte(strings.Repeat("i", 32)), true)
	if err != nil {
		t.Fatal(err)
	}
	spool := &ackCountingSpool{MemoryEncryptedSpool: memorySpool}
	// Replay must see the same commit the journal stored, checkpoint included.
	journal.mu.Lock()
	stored := cloneCommit(journal.streams["control"].commits[record.Sequence-1])
	journal.mu.Unlock()
	if err := spool.Put(ctx, stored); err != nil {
		t.Fatal(err)
	}
	replay, err := NewRuntime(RuntimeOptions{Journal: journal, Spool: spool, StreamID: "control", Signer: testSigner()})
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Close()
	if err := replay.Replay(ctx); err != nil {
		t.Fatalf("exact duplicate replay failed: %v", err)
	}
	if spool.acks != 1 {
		t.Fatalf("exact duplicate acknowledgements=%d, want 1", spool.acks)
	}
}

func corruptJournalForTest(j *MemoryJournal, stream string, index int, mutate func(*Record)) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	state := j.streams[stream]
	if state == nil || index < 0 || index >= len(state.commits) || mutate == nil {
		return ErrInvalidRecord
	}
	mutate(&state.commits[index].Record)
	return nil
}
func corruptSpoolForTest(s *MemoryEncryptedSpool, index int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if index < 0 || index >= len(s.items) || len(s.items[index].Ciphertext) == 0 {
		return ErrSpoolCorrupt
	}
	s.items[index].Ciphertext[0] ^= 0xff
	return nil
}

func TestConcurrentCriticalAppendsRemainMonotonic(t *testing.T) {
	j := NewMemoryJournalWithDurability(true)
	rt, err := NewRuntime(RuntimeOptions{Journal: j, StreamID: "control", Signer: testSigner()})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	const n = 64
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := rt.Append(context.Background(), testEvent(fmt.Sprintf("concurrent-%d", i), EventClassCritical))
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	rows, err := j.Records(context.Background(), "control", 0, n+1)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != n {
		t.Fatalf("got %d rows", len(rows))
	}
	for i, row := range rows {
		if row.Sequence != uint64(i+1) {
			t.Fatalf("row %d sequence=%d", i, row.Sequence)
		}
	}
}

func TestOutboxMemoryAdaptersAreMetadataOnlyAndIdempotent(t *testing.T) {
	a := NewMemoryOutboxAdapter(OutboxTargetSIEM, true)
	d := Delivery{DeliveryID: "d-1", Target: OutboxTargetSIEM, StreamID: "control", Sequence: 1, EventID: "e-1", RecordHash: strings.Repeat("a", 64)}
	if err := a.Deliver(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	if err := a.Deliver(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	if got := len(a.Deliveries()); got != 1 {
		t.Fatalf("deliveries=%d", got)
	}
	if err := a.Deliver(context.Background(), Delivery{DeliveryID: "d-1", Target: OutboxTargetSIEM, StreamID: "control", Sequence: 1, EventID: "e-1", RecordHash: strings.Repeat("b", 64)}); !errors.Is(err, ErrOutboxConflict) {
		t.Fatalf("conflict=%v", err)
	}
	encoded, _ := json.Marshal(a.Deliveries())
	if strings.Contains(string(encoded), "payload") || strings.Contains(string(encoded), "secret") {
		t.Fatalf("metadata adapter contains forbidden field: %s", encoded)
	}
}

// A runtime whose cached head lags another writer must refresh on
// ErrReplayConflict; otherwise it keeps choosing an occupied sequence.
func TestRuntimeRefreshesHeadAfterReplayConflict(t *testing.T) {
	ctx := context.Background()
	journal := NewMemoryJournalWithDurability(true)
	first, err := NewRuntime(RuntimeOptions{Journal: journal, StreamID: "control", Signer: testSigner()})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if _, err := first.Append(ctx, testEvent("event-1", EventClassNormal)); err != nil {
		t.Fatal(err)
	}
	other, err := NewRuntime(RuntimeOptions{Journal: journal, StreamID: "control", Signer: testSigner()})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.Append(ctx, testEvent("event-2", EventClassCritical)); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Append(ctx, testEvent("event-3", EventClassCritical)); err != nil {
		t.Fatal(err)
	}
	record, err := first.Append(ctx, testEvent("event-4", EventClassCritical))
	if err != nil {
		t.Fatalf("stale runtime append: %v", err)
	}
	if record.Sequence != 4 {
		t.Fatalf("sequence = %d, want 4", record.Sequence)
	}
	rows, err := journal.Records(ctx, "control", 0, 10)
	if err != nil || len(rows) != 4 {
		t.Fatalf("records = %d err=%v", len(rows), err)
	}
}

// The signer value must supply its verifier; otherwise a restarted runtime
// rejects its own signed checkpoints with ErrCheckpointInvalid.
func TestRuntimeWithSignerValueVerifiesCheckpointsAfterRestart(t *testing.T) {
	ctx := context.Background()
	journal := NewMemoryJournalWithDurability(true)
	signer := testSigner()
	first, err := NewRuntime(RuntimeOptions{Journal: journal, StreamID: "control", Signer: signer})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.Append(ctx, testEvent("restart-1", EventClassCritical)); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewRuntime(RuntimeOptions{Journal: journal, StreamID: "control", Signer: signer})
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if _, err := restarted.Append(ctx, testEvent("restart-2", EventClassCritical)); err != nil {
		t.Fatalf("restart append: %v", err)
	}
}

// A shared journal can hold checkpoints from another node's key. Restarting
// with this node's key must accept the foreign checkpoint (its hash is covered
// by Verify) and keep appending.
func TestRuntimeRestoresWithForeignCheckpoints(t *testing.T) {
	ctx := context.Background()
	journal := NewMemoryJournalWithDurability(true)
	signerA := testSigner()
	seedB := make([]byte, pqsign.SeedSize)
	for i := range seedB {
		seedB[i] = byte(i + 101)
	}
	signerB := MLDSA65Signer{ID: "peer-key", PrivateKey: testCheckpointPrivateKey(seedB)}
	nodeA, err := NewRuntime(RuntimeOptions{Journal: journal, StreamID: "control", Signer: signerA})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nodeA.Append(ctx, testEvent("a-1", EventClassCritical)); err != nil {
		t.Fatal(err)
	}
	if err := nodeA.Close(); err != nil {
		t.Fatal(err)
	}
	nodeB, err := NewRuntime(RuntimeOptions{Journal: journal, StreamID: "control", Signer: signerB})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nodeB.Append(ctx, testEvent("b-1", EventClassCritical)); err != nil {
		t.Fatal(err)
	}
	if err := nodeB.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewRuntime(RuntimeOptions{Journal: journal, StreamID: "control", Signer: signerA})
	if err != nil {
		t.Fatalf("restart with a peer checkpoint: %v", err)
	}
	defer restarted.Close()
	if _, err := restarted.Append(ctx, testEvent("a-2", EventClassCritical)); err != nil {
		t.Fatalf("append after peer checkpoint: %v", err)
	}
}

// The in-memory event cache must stay bounded on a long-lived runtime.
func TestRuntimeEventCacheStaysBounded(t *testing.T) {
	ctx := context.Background()
	journal := NewMemoryJournalWithDurability(true)
	rt, err := NewRuntime(RuntimeOptions{Journal: journal, StreamID: "control", Signer: testSigner(), QueueCapacity: 4096})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	for i := 0; i < runtimeEventCache*3; i++ {
		if _, err := rt.Append(ctx, testEvent("cache-"+strconv.Itoa(i), EventClassNormal)); err != nil {
			t.Fatal(err)
		}
		if i%1000 == 999 {
			if err := rt.Flush(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := rt.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	rt.mu.Lock()
	size := len(rt.events)
	rt.mu.Unlock()
	if size > runtimeEventCache*2 {
		t.Fatalf("event cache grew to %d", size)
	}
}

// A successful event whose cached copy was pruned must still be recognized as
// an idempotent retry instead of failing as a sequence conflict.
func TestRuntimeRetriesPrunedEvent(t *testing.T) {
	ctx := context.Background()
	journal := NewMemoryJournalWithDurability(true)
	rt, err := NewRuntime(RuntimeOptions{Journal: journal, StreamID: "control", Signer: testSigner()})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	event := testEvent("pruned", EventClassCritical)
	first, err := rt.Append(ctx, event)
	if err != nil {
		t.Fatal(err)
	}
	rt.mu.Lock()
	delete(rt.events, event.EventID)
	rt.mu.Unlock()
	again, err := rt.Append(ctx, event)
	if err != nil {
		t.Fatalf("retry after prune: %v", err)
	}
	if again.Sequence != first.Sequence || again.Hash != first.Hash {
		t.Fatalf("retry returned %+v, want %+v", again, first)
	}
}

// Historic checkpoints must be verified at startup, not only recent ones.
func TestRuntimeRejectsTamperedHistoricCheckpoint(t *testing.T) {
	ctx := context.Background()
	journal := NewMemoryJournalWithDurability(true)
	rt, err := NewRuntime(RuntimeOptions{Journal: journal, StreamID: "control", Signer: testSigner()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Append(ctx, testEvent("historic", EventClassCritical)); err != nil {
		t.Fatal(err)
	}
	if err := rt.Close(); err != nil {
		t.Fatal(err)
	}
	journal.mu.Lock()
	commit := &journal.streams["control"].commits[0]
	commit.Checkpoint.Signature[0] ^= 0xff
	journal.mu.Unlock()
	if _, err := NewRuntime(RuntimeOptions{Journal: journal, StreamID: "control", Signer: testSigner()}); !errors.Is(err, ErrCheckpointInvalid) {
		t.Fatalf("restart error = %v, want ErrCheckpointInvalid", err)
	}
}
