package crp

import (
	"errors"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/pqsign"
)

func TestSignatureTimestampIsAuthenticatedAndFutureTimestampsRejected(t *testing.T) {
	m, private, now := signatureFixture(t)
	root := officialRoot(private)
	store, err := NewTrustStore([]TrustRoot{root})
	if err != nil {
		t.Fatal(err)
	}
	sigs := []Signature{
		signFor(t, m, private[0], "official-a", now),
		signFor(t, m, private[1], "official-b", now),
	}
	if _, err := store.VerifyManifest(m, sigs, VerificationOptions{Now: now}); err != nil {
		t.Fatalf("valid signatures rejected: %v", err)
	}
	sigs[0].SignedAt = now.Add(24 * time.Hour)
	if _, err := store.VerifyManifest(m, sigs, VerificationOptions{Now: now}); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered timestamp accepted: %v", err)
	}
	future := []Signature{
		signFor(t, m, private[0], "official-a", now.Add(time.Minute)),
		signFor(t, m, private[1], "official-b", now.Add(time.Minute)),
	}
	if _, err := store.VerifyManifest(m, future, VerificationOptions{Now: now}); !errors.Is(err, ErrSignature) {
		t.Fatalf("future signatures accepted: %v", err)
	}
}

func TestTrustRootRejectsWeakEnterprisePolicyAndDuplicatePublicKeys(t *testing.T) {
	_, private, _ := signatureFixture(t)
	weak := TrustRoot{
		ID: "enterprise-weak", Class: SignerEnterprise, NamespacePrefixes: []string{"enterprise/acme/"},
		Keys: []TrustKey{
			{ID: "a", Algorithm: pqsign.Algorithm, PublicKey: private[0].PublicKey().Bytes()},
			{ID: "b", Algorithm: pqsign.Algorithm, PublicKey: private[1].PublicKey().Bytes()},
			{ID: "c", Algorithm: pqsign.Algorithm, PublicKey: private[2].PublicKey().Bytes()},
		},
		Policy: SignaturePolicy{Threshold: 1, Total: 1}, HighRiskPolicy: SignaturePolicy{Threshold: 1, Total: 1},
	}
	if _, err := NewTrustStore([]TrustRoot{weak}); !errors.Is(err, ErrTrustRoot) {
		t.Fatalf("weak enterprise policy accepted: %v", err)
	}
	duplicate := weak
	duplicate.Policy, duplicate.HighRiskPolicy = SignaturePolicy{}, SignaturePolicy{}
	duplicate.Keys[1].PublicKey = duplicate.Keys[0].PublicKey
	if _, err := NewTrustStore([]TrustRoot{duplicate}); !errors.Is(err, ErrTrustRoot) {
		t.Fatalf("duplicate public key accepted: %v", err)
	}
}

func TestTrustRootRejectsKeyLifetimeBeyondClassMaximum(t *testing.T) {
	_, private, _ := signatureFixture(t)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	root := TrustRoot{
		ID: "community-root", Class: SignerCommunity, NamespacePrefixes: []string{"community/alice/"},
		Keys: []TrustKey{{ID: "alice", Algorithm: pqsign.Algorithm, PublicKey: private[0].PublicKey().Bytes(), NotBefore: start, NotAfter: start.Add(2 * 365 * 24 * time.Hour)}},
	}
	if _, err := NewTrustStore([]TrustRoot{root}); !errors.Is(err, ErrTrustRoot) {
		t.Fatalf("overlong key lifetime accepted: %v", err)
	}
}

func TestTrustRootRejectsClassNamespaceMismatch(t *testing.T) {
	_, private, _ := signatureFixture(t)
	cases := []TrustRoot{
		{ID: "official-enterprise", Class: SignerOfficial, NamespacePrefixes: []string{"enterprise/acme/"}, Keys: []TrustKey{{ID: "k", Algorithm: pqsign.Algorithm, PublicKey: private[0].PublicKey().Bytes()}}},
		{ID: "enterprise-official", Class: SignerEnterprise, NamespacePrefixes: []string{"official/plugin"}, Keys: []TrustKey{{ID: "k", Algorithm: pqsign.Algorithm, PublicKey: private[0].PublicKey().Bytes()}}},
		{ID: "community-enterprise", Class: SignerCommunity, NamespacePrefixes: []string{"enterprise/acme/"}, Keys: []TrustKey{{ID: "k", Algorithm: pqsign.Algorithm, PublicKey: private[0].PublicKey().Bytes()}}},
	}
	for _, root := range cases {
		if _, err := NewTrustStore([]TrustRoot{root}); !errors.Is(err, ErrTrustRoot) {
			t.Errorf("namespace/class mismatch accepted for %s: %v", root.ID, err)
		}
	}
}

func TestTrustStoreCopiesKeyMaterial(t *testing.T) {
	_, private, _ := signatureFixture(t)
	public := private[0].PublicKey().Bytes()
	root := TrustRoot{ID: "community-root", Class: SignerCommunity, NamespacePrefixes: []string{"community/alice/"}, Keys: []TrustKey{{ID: "alice", Algorithm: pqsign.Algorithm, PublicKey: public}}}
	store, err := NewTrustStore([]TrustRoot{root})
	if err != nil {
		t.Fatal(err)
	}
	want := root.Keys[0].PublicKey[0]
	root.Keys[0].PublicKey[0] ^= 0xff
	got, _ := store.Root("community-root")
	got.Keys[0].PublicKey[0] ^= 0xff
	again, _ := store.Root("community-root")
	if again.Keys[0].PublicKey[0] != want {
		t.Fatal("trust store key material was mutable through input or getter")
	}
}

func TestRevokeDoesNotMutatePreviousSnapshot(t *testing.T) {
	m, private, now := signatureFixture(t)
	m.Namespace, m.SourceRoot = "community/alice/rate-limit", "community-root"
	store, err := NewTrustStore([]TrustRoot{{ID: "community-root", Class: SignerCommunity, NamespacePrefixes: []string{"community/alice/"}, Keys: []TrustKey{{ID: "alice", Algorithm: pqsign.Algorithm, PublicKey: private[0].PublicKey().Bytes()}}}})
	if err != nil {
		t.Fatal(err)
	}
	sig := signFor(t, m, private[0], "alice", now)
	revoked, err := store.Revoke("community-root", "alice", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.VerifyManifest(m, []Signature{sig}, VerificationOptions{Now: now, AllowConfirmation: true}); err != nil {
		t.Fatalf("previous snapshot changed after revoke: %v", err)
	}
	if _, err := revoked.VerifyManifest(m, []Signature{sig}, VerificationOptions{Now: now, AllowConfirmation: true}); !errors.Is(err, ErrRevokedSigner) {
		t.Fatalf("revoked snapshot error=%v, want ErrRevokedSigner", err)
	}
}

func TestCRPRequiresOnlyMLDSA65KeysAndSignatures(t *testing.T) {
	m, keys, at := signatureFixture(t)
	root := officialRoot(keys[:3])
	for _, algorithm := range []string{"", "ed25519", "ml-dsa-44", "ML-DSA-65"} {
		bad := officialRoot(keys[:3])
		bad.Keys[0].Algorithm = algorithm
		if _, err := NewTrustStore([]TrustRoot{bad}); !errors.Is(err, ErrTrustRoot) {
			t.Fatalf("accepted algorithm %q: %v", algorithm, err)
		}
	}
	bad := officialRoot(keys[:3])
	bad.Keys[0].PublicKey = make([]byte, 32)
	if _, err := NewTrustStore([]TrustRoot{bad}); !errors.Is(err, ErrTrustRoot) {
		t.Fatal("accepted a legacy public key")
	}
	store, err := NewTrustStore([]TrustRoot{root})
	if err != nil {
		t.Fatal(err)
	}
	signatures := []Signature{signFor(t, m, keys[0], "official-a", at), signFor(t, m, keys[1], "official-b", at)}
	if signatures[0].Algorithm != "ml-dsa-65" || len(signatures[0].Value) != 4412 {
		t.Fatal("unexpected wire profile")
	}
	for _, algo := range []string{"", "ed25519", "ml-dsa-44", "ml-dsa-87"} {
		entry := signatures[0]
		entry.Algorithm = algo
		report, err := store.VerifyManifest(m, append(signatures, entry), VerificationOptions{Now: at})
		if !errors.Is(err, ErrSignature) || report.Status == VerificationTrusted {
			t.Fatalf("accepted mixed algorithm %q", algo)
		}
	}
	for name, extra := range map[string]Signature{
		"duplicate": signatures[0],
		"unknown":   signFor(t, m, keys[3], "unknown", at),
		"invalid":   signFor(t, m, keys[1], "official-c", at),
	} {
		report, err := store.VerifyManifest(m, append(signatures, extra), VerificationOptions{Now: at})
		if err == nil || report.Status != VerificationRejected {
			t.Fatalf("accepted %s signer after quorum", name)
		}
	}
	for _, value := range []string{signatures[0].Value[:88], signatures[0].Value + "\n", signatures[1].Value} {
		changed := append([]Signature(nil), signatures...)
		changed[0].Value = value
		if _, err := store.VerifyManifest(m, changed, VerificationOptions{Now: at}); !errors.Is(err, ErrSignature) {
			t.Fatalf("bad signature: %v", err)
		}
	}
}
