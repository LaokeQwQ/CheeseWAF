package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/audit"
	"github.com/LaokeQwQ/CheeseWAF/internal/pqsign"
)

// The checkpoint signer must survive restarts and stay private; critical audit
// events cannot be appended without it.
func TestLoadAuditCheckpointSignerPersists(t *testing.T) {
	dir := t.TempDir()
	journal := audit.NewMemoryJournalWithDurability(true)
	first, migration, err := loadAuditCheckpointSigner(context.Background(), dir, journal)
	if migration != nil {
		t.Fatal("fresh journal should not need a migration")
	}
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit", checkpointKeyFile)
	seed, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc checkpointKeyDocument
	if json.Unmarshal(seed, &doc) != nil || len(doc.PKCS8) == 0 || !pqsign.ValidPrivateKey(first.PrivateKey) {
		t.Fatal("missing ML-DSA-65 key")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("seed permissions = %v", info.Mode().Perm())
	}
	second, _, err := loadAuditCheckpointSigner(context.Background(), dir, journal)
	if err != nil {
		t.Fatal(err)
	}
	if !first.PrivateKey.Equal(second.PrivateKey) {
		t.Fatal("reloading generated a different checkpoint key")
	}
}

func TestAuditCheckpointNewKeyIsIndependentAndCreatedOnce(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	root := filepath.Join(dir, "audit")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join(root, previousCheckpointFile)
	old := bytes.Repeat([]byte{83}, 32)
	if err := os.WriteFile(oldPath, old, 0600); err != nil {
		t.Fatal(err)
	}
	journal := audit.NewMemoryJournalWithDurability(true)
	var wg sync.WaitGroup
	results := make(chan []byte, 8)
	for range cap(results) {
		wg.Go(func() {
			signer, _, err := loadAuditCheckpointSigner(ctx, dir, journal)
			if err != nil {
				t.Error(err)
				return
			}
			results <- signer.PrivateKey.Bytes()
		})
	}
	wg.Wait()
	close(results)
	var first []byte
	for seed := range results {
		if bytes.Equal(old, seed) {
			t.Fatal("reused old seed")
		}
		if first == nil {
			first = seed
		} else if !bytes.Equal(first, seed) {
			t.Fatal("competing keys")
		}
	}
	raw, err := os.ReadFile(oldPath)
	if err != nil || !bytes.Equal(raw, old) {
		t.Fatal("previous key was changed")
	}
	if err := os.WriteFile(filepath.Join(root, checkpointKeyFile), old, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadAuditCheckpointSigner(ctx, dir, journal); err == nil {
		t.Fatal("accepted a raw seed as a new key")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(root, checkpointKeyFile), 0644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := loadAuditCheckpointSigner(ctx, dir, journal); err == nil {
			t.Fatal("accepted public key file permissions")
		}
	}
}

// An initialized stream and its private key form one recovery unit. A missing
// file must never allow a new writer to claim the old signing identity.
func TestAuditCheckpointRequiresMatchingFileAfterRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	journal := audit.NewMemoryJournalWithDurability(true)
	start := func(dir string) (*audit.Runtime, error) {
		sk, seal, err := loadAuditCheckpointSigner(ctx, dir, journal)
		if err != nil {
			return nil, err
		}
		return audit.NewRuntime(audit.RuntimeOptions{
			Journal: journal, StreamID: productionAuditStream, Signer: sk, Migration: seal, RequireKnownKeys: true,
		})
	}
	rt, err := start(dir)
	if err != nil {
		t.Fatal(err)
	}
	event := audit.Event{
		EventID: "key-recovery", StreamID: productionAuditStream, TenantID: "tenant-a", Actor: "admin",
		Type: audit.EventTypeConfigChanged, Action: "config.write", Resource: "site:example", Outcome: audit.OutcomeSuccess,
		CorrelationID: "corr-1", SessionID: "session-1", PolicyEpoch: 1, Class: audit.EventClassCritical, At: time.Unix(1700000000, 0).UTC(),
	}
	if _, err := rt.Append(ctx, event); err != nil {
		rt.Close()
		t.Fatal(err)
	}
	if err := rt.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit", checkpointKeyFile)
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(saved)

	missing := t.TempDir()
	if rt, err := start(missing); err == nil {
		rt.Close()
		t.Fatal("replaced lost key for existing history")
	}
	if _, err := os.Stat(filepath.Join(missing, "audit", checkpointKeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected replacement file: %v", err)
	}
	wrong := t.TempDir()
	if _, _, err := loadAuditCheckpointSigner(ctx, wrong, audit.NewMemoryJournalWithDurability(true)); err != nil {
		t.Fatal(err)
	}
	if rt, err := start(wrong); err == nil {
		rt.Close()
		t.Fatal("accepted different key under same ID")
	} else if !errors.Is(err, audit.ErrCheckpointInvalid) {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(missing, "audit", checkpointKeyFile), saved, 0600); err != nil {
		t.Fatal(err)
	}
	restored, err := start(missing)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if err := restored.Verify(ctx); err != nil {
		t.Fatal(err)
	}
}
