package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/pqsign"
)

// Build a persisted v1 fixture using the historical wire layout, independently
// of the new checkpoint writer. No legacy signing helper ships in the runtime.
func historicalCommit(t *testing.T, seed []byte, seq uint64, previous string) Commit {
	t.Helper()
	row := Record{Sequence: seq, PreviousHash: previous, Event: testEvent("historical", EventClassCritical)}
	row.Hash = hashRecord(row)
	cp := Checkpoint{StreamID: "control", Sequence: seq, Hash: row.Hash, KeyID: "checkpoint-ed25519", At: row.Event.At}
	wire, err := json.Marshal(struct {
		Domain   string    `json:"domain"`
		Stream   string    `json:"stream_id"`
		Sequence uint64    `json:"sequence"`
		Hash     string    `json:"hash"`
		ID       string    `json:"key_id"`
		At       time.Time `json:"at"`
	}{"cheesewaf.audit.checkpoint.v1", cp.StreamID, seq, cp.Hash, cp.KeyID, cp.At})
	if err != nil {
		t.Fatal(err)
	}
	cp.Signature = ed25519.Sign(ed25519.NewKeyFromSeed(seed), wire)
	return Commit{Record: row, Checkpoint: &cp}
}

func TestCheckpointMigrationVerifiesHistoryAndLocksCutover(t *testing.T) {
	ctx := context.Background()
	seed := bytes.Repeat([]byte{45}, ed25519.SeedSize)
	old := historicalCommit(t, seed, 1, "")
	j := NewMemoryJournalWithDurability(true)
	if err := j.Append(ctx, old); !errors.Is(err, ErrCheckpointInvalid) {
		t.Fatalf("legacy write: %v", err)
	}
	j.streams["control"] = &memoryStream{commits: []Commit{old}}
	signer := testSigner()
	opts := RuntimeOptions{Journal: j, StreamID: "control", Signer: signer, RequireKnownKeys: true}
	if rt, err := NewRuntime(opts); err == nil {
		rt.Close()
		t.Fatal("unsealed history accepted")
	}
	for _, bad := range [][]byte{nil, seed[:31], make([]byte, 32)} {
		if _, err := SealCheckpointHistory(ctx, j, "control", bad, signer); err == nil {
			t.Fatal("accepted wrong legacy key")
		}
	}
	m, err := SealCheckpointHistory(ctx, j, "control", seed, signer)
	if err != nil {
		t.Fatal(err)
	}
	if m.Through != 1 || m.HeadHash != old.Record.Hash {
		t.Fatal("wrong cutover")
	}
	opts.Migration = m
	rt, err := NewRuntime(opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Append(ctx, testEvent("new", EventClassCritical)); err != nil {
		t.Fatal(err)
	}
	if err := rt.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	if err := rt.Close(); err != nil {
		t.Fatal(err)
	}
	cp, err := j.Checkpoint(ctx, "control", 2)
	if err != nil || cp == nil || cp.Algorithm != pqsign.Algorithm || len(cp.Signature) != pqsign.SignatureSize {
		t.Fatalf("new checkpoint: %v", err)
	}
	again, err := NewRuntime(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := again.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := SealCheckpointHistory(ctx, j, "control", seed, signer); err == nil {
		t.Fatal("re-sealed migrated stream")
	}
	m.Seal[0] ^= 1
	if _, err := NewRuntime(opts); !errors.Is(err, ErrCheckpointInvalid) {
		t.Fatalf("bad seal: %v", err)
	}
	m.Seal[0] ^= 1
	old.Checkpoint.Signature[0] ^= 1
	if _, err := NewRuntime(opts); !errors.Is(err, ErrCheckpointInvalid) {
		t.Fatalf("bad old signature: %v", err)
	}
	old.Checkpoint.Signature[0] ^= 1
	j.streams["control"].commits[1] = historicalCommit(t, seed, 2, old.Record.Hash)
	if _, err := NewRuntime(opts); !errors.Is(err, ErrCheckpointInvalid) {
		t.Fatalf("v1 signature after cutover: %v", err)
	}
}
