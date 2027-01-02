package audit

import (
	"context"
	"crypto/ed25519"
	"encoding/json"

	"github.com/LaokeQwQ/CheeseWAF/internal/pqsign"
)

// The previous production writer used exactly this ID and no algorithm
// field. This profile can only verify a sealed, immutable prefix of a stream.
const legacyCheckpointKeyID = "checkpoint-ed25519"

func legacyCheckpoint(cp Checkpoint) bool {
	return cp.Algorithm == "" && cp.KeyID == legacyCheckpointKeyID && len(cp.Signature) == ed25519.SignatureSize
}

// CheckpointMigration pins the last pre-upgrade record and the public key
// needed to check old signatures. The seal is made with the new signing key.
// Neither the old seed nor permission to sign new v1 entries is retained.
type CheckpointMigration struct {
	StreamID        string `json:"stream_id"`
	Through         uint64 `json:"through"`
	HeadHash        string `json:"head_hash"`
	LegacyPublicKey []byte `json:"legacy_public_key"`
	KeyID           string `json:"key_id"`
	Seal            []byte `json:"seal,omitempty"`
}

func (m *CheckpointMigration) clone() *CheckpointMigration {
	if m == nil {
		return nil
	}
	cp := *m
	cp.LegacyPublicKey = append([]byte(nil), m.LegacyPublicKey...)
	cp.Seal = append([]byte(nil), m.Seal...)
	return &cp
}

func (m CheckpointMigration) message() []byte {
	m.Seal = nil
	b, _ := json.Marshal(m)
	return append([]byte("cheesewaf.audit.migration.v1\n"), b...)
}

// SealCheckpointHistory runs only when provisioning the new production key.
// It refuses a missing legacy key if there are v1 checkpoints, invalid history,
// and a journal already signed by a different ML-DSA key (restore that key).
func SealCheckpointHistory(ctx context.Context, j Journal, stream string, legacySeed []byte, signer MLDSA65Signer) (*CheckpointMigration, error) {
	last, err := j.Last(ctx, stream)
	if err != nil {
		return nil, err
	}
	if err := j.Verify(ctx, stream); err != nil {
		return nil, err
	}
	if last.Sequence == 0 {
		return nil, nil
	}
	m := &CheckpointMigration{StreamID: stream, Through: last.Sequence, HeadHash: last.Hash, KeyID: signer.ID}
	if len(legacySeed) != 0 {
		if len(legacySeed) != ed25519.SeedSize {
			return nil, ErrCheckpointInvalid
		}
		old := ed25519.NewKeyFromSeed(legacySeed)
		m.LegacyPublicKey = old.Public().(ed25519.PublicKey)
		clear(old)
	}
	if err := walkCheckpoints(ctx, j, stream, last.Sequence, m.verifyEntry); err != nil {
		return nil, err
	}
	m.Seal, err = signer.Sign(m.message())
	if err != nil {
		return nil, err
	}
	return m, nil
}

func (m *CheckpointMigration) verifyEntry(entry CheckpointRecord) error {
	row, cp := entry.Record, entry.Checkpoint
	if row.Event.StreamID != m.StreamID || row.Sequence > m.Through || (row.Sequence == m.Through && row.Hash != m.HeadHash) {
		return ErrCheckpointInvalid
	}
	if cp == nil {
		if row.Event.Class == EventClassCritical {
			return ErrCheckpointInvalid
		}
		return nil
	}
	if !legacyCheckpoint(*cp) || checkpointShape(row, *cp) != nil || len(m.LegacyPublicKey) != ed25519.PublicKeySize ||
		!ed25519.Verify(m.LegacyPublicKey, checkpointPayload("cheesewaf.audit.checkpoint.v1", *cp), cp.Signature) {
		return ErrCheckpointInvalid
	}
	return nil
}

func (r *Runtime) verifyCheckpoints(ctx context.Context, target uint64, requireKnown bool) error {
	m := r.migration
	if m != nil && (m.StreamID != r.stream || m.Through == 0 || m.Through > target || !pqsign.Verify(r.verifiers[m.KeyID], m.message(), m.Seal)) {
		return ErrCheckpointInvalid
	}
	return walkCheckpoints(ctx, r.journal, r.stream, target, func(entry CheckpointRecord) error {
		if m != nil && entry.Record.Sequence <= m.Through {
			return m.verifyEntry(entry)
		}
		cp := entry.Checkpoint
		if cp == nil {
			if requireKnown && entry.Record.Event.Class == EventClassCritical {
				return ErrCheckpointInvalid
			}
			return nil
		}
		if !currentCheckpoint(*cp) {
			return ErrCheckpointInvalid
		}
		if _, known := r.verifiers[cp.KeyID]; !known && !requireKnown {
			return nil
		}
		return VerifyCheckpoint(r.stream, entry.Record, *cp, r.verifiers)
	})
}

// Pin a head before walking so concurrent appends cannot keep startup running.
// An empty, truncated or non-contiguous page must not silently skip a check.
func walkCheckpoints(ctx context.Context, j Journal, stream string, target uint64, visit func(CheckpointRecord) error) error {
	reader, paged := j.(CheckpointReader)
	for cursor := uint64(0); cursor < target; {
		var batch []CheckpointRecord
		if paged {
			var err error
			batch, err = reader.CheckpointPage(ctx, stream, cursor, checkpointPageSize)
			if err != nil {
				return err
			}
		} else {
			rows, err := j.Records(ctx, stream, cursor, checkpointPageSize)
			if err != nil {
				return err
			}
			for _, row := range rows {
				if row.Sequence > target {
					break
				}
				cp, err := j.Checkpoint(ctx, stream, row.Sequence)
				if err != nil {
					return err
				}
				batch = append(batch, CheckpointRecord{Record: row, Checkpoint: cp})
			}
		}
		if len(batch) == 0 {
			return ErrCorruptChain
		}
		for _, entry := range batch {
			if cursor == target {
				break
			}
			if entry.Record.Sequence != cursor+1 || entry.Record.Event.StreamID != stream {
				return ErrCorruptChain
			}
			if err := visit(entry); err != nil {
				return err
			}
			cursor = entry.Record.Sequence
		}
	}
	return nil
}
