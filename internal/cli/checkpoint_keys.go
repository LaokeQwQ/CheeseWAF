package cli

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/LaokeQwQ/CheeseWAF/internal/audit"
	"github.com/LaokeQwQ/CheeseWAF/internal/pqsign"
)

const (
	checkpointKeyFile      = "checkpoint-ml-dsa-65.key"
	checkpointKeyID        = "checkpoint-ml-dsa-65"
	previousCheckpointFile = "checkpoint-ed25519.key"
	maxCheckpointFile      = 16 << 10
)

// A single durable file binds the new PKCS#8 key to the signed cutover.
// Raw seeds from another algorithm are never interpreted as a new key.
type checkpointKeyDocument struct {
	PKCS8     []byte                     `json:"pkcs8"`
	Migration *audit.CheckpointMigration `json:"migration,omitempty"`
}

func loadAuditCheckpointSigner(ctx context.Context, dataDir string, journal audit.Journal) (audit.MLDSA65Signer, *audit.CheckpointMigration, error) {
	var zero audit.MLDSA65Signer
	if !filepath.IsAbs(dataDir) || journal == nil {
		return zero, nil, errors.New("audit checkpoint requires an absolute data directory and journal")
	}
	path := filepath.Join(dataDir, "audit")
	if err := os.MkdirAll(path, 0700); err != nil {
		return zero, nil, err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm()&0022 != 0) {
		return zero, nil, errors.New("audit checkpoint directory must be a private directory")
	}
	dir, err := os.OpenRoot(path)
	if err != nil {
		return zero, nil, err
	}
	defer dir.Close()
	raw, err := readCheckpointKey(dir, checkpointKeyFile)
	if errors.Is(err, os.ErrNotExist) {
		if err := provisionCheckpointKey(ctx, dir, journal); err != nil {
			return zero, nil, fmt.Errorf("provision audit checkpoint key: %w", err)
		}
		raw, err = readCheckpointKey(dir, checkpointKeyFile)
	}
	if err != nil {
		return zero, nil, fmt.Errorf("read audit checkpoint key: %w", err)
	}
	defer clear(raw)
	var doc checkpointKeyDocument
	err = decodeStrict(raw, &doc)
	defer clear(doc.PKCS8)
	if err != nil {
		return zero, nil, errors.New("invalid audit checkpoint key document")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(doc.PKCS8)
	sk, ok := parsed.(*mldsa.PrivateKey)
	if err != nil || !ok || !pqsign.ValidPrivateKey(sk) {
		return zero, nil, errors.New("expected an ML-DSA-65 PKCS#8 audit checkpoint key")
	}
	return audit.MLDSA65Signer{ID: checkpointKeyID, PrivateKey: sk}, doc.Migration, nil
}

func readCheckpointKey(dir *os.Root, name string) ([]byte, error) {
	info, err := dir.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxCheckpointFile || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return nil, errors.New("audit checkpoint key must be a private regular file")
	}
	file, err := dir.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("audit checkpoint file changed")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxCheckpointFile+1))
	if err != nil || int64(len(data)) != info.Size() {
		clear(data)
		return nil, errors.New("incomplete audit checkpoint key")
	}
	return data, nil
}

func provisionCheckpointKey(ctx context.Context, dir *os.Root, journal audit.Journal) error {
	old, err := readCheckpointKey(dir, previousCheckpointFile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	defer clear(old)
	if old != nil && len(old) != 32 {
		return errors.New("invalid previous audit checkpoint seed")
	}
	_, sk, err := pqsign.GenerateKey()
	if err != nil {
		return err
	}
	signer := audit.MLDSA65Signer{ID: checkpointKeyID, PrivateKey: sk}
	migration, err := audit.SealCheckpointHistory(ctx, journal, productionAuditStream, old, signer)
	if err != nil {
		return fmt.Errorf("cannot verify existing audit checkpoints; restore the matching key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(sk)
	if err != nil {
		return err
	}
	defer clear(der)
	raw, err := json.Marshal(checkpointKeyDocument{PKCS8: der, Migration: migration})
	if err != nil {
		return err
	}
	defer clear(raw)

	// Link an already-synced inode, never expose a partial key or overwrite
	// another first start. The caller always reads the winning file.
	temp := ".checkpoint-" + rand.Text()
	f, err := dir.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer dir.Remove(temp)
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = dir.Link(temp, checkpointKeyFile); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if runtime.GOOS != "windows" {
		d, err := dir.Open(".")
		if err != nil {
			return err
		}
		defer d.Close()
		return d.Sync()
	}
	return nil
}
