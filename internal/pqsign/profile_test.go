package pqsign

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestMLDSA65Profile(t *testing.T) {
	pk, sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("cheesewaf-test-v1\nmessage")
	sig, err := Sign(sk, msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(pk) != 1952 || len(sig) != 3309 || !Verify(pk, msg, sig) {
		t.Fatal("invalid ML-DSA-65 round trip")
	}
	other, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if Verify(other, msg, sig) || Verify(pk, []byte("other"), sig) || Verify(pk, msg, sig[1:]) || Verify(pk[:32], msg, sig) {
		t.Fatal("accepted incorrect key, message or signature")
	}
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA87()} {
		wrong, err := mldsa.GenerateKey(params)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Sign(wrong, msg); err == nil || ValidPublicKey(wrong.PublicKey().Bytes()) {
			t.Fatal("accepted", params)
		}
	}
	for _, key := range []*mldsa.PrivateKey{nil, {}} {
		if _, err := Sign(key, msg); err == nil {
			t.Fatal("accepted uninitialized key")
		}
	}
	for _, tc := range []struct {
		raw    []byte
		decode func(string) ([]byte, error)
	}{{pk, DecodePublicKey}, {sig, DecodeSignature}} {
		valid := base64.StdEncoding.EncodeToString(tc.raw)
		if got, err := tc.decode(valid); err != nil || !bytes.Equal(got, tc.raw) {
			t.Fatal("round trip", err)
		}
		for _, value := range []string{"", valid[1:], valid + "\n", "\r" + valid[1:], valid + "AAAA", strings.Repeat("A", 1<<20)} {
			if _, err := tc.decode(value); err == nil {
				t.Fatal("accepted malformed base64")
			}
		}
	}
	// A public key has one padding character and two unused bits.
	if _, err := DecodePublicKey(strings.Repeat("A", 2602) + "B="); err == nil {
		t.Fatal("accepted noncanonical public key")
	}
}

func TestRegistrationRequiresBase64String(t *testing.T) {
	pub, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(PublicKey(pub))
	if err != nil {
		t.Fatal(err)
	}
	var decoded PublicKey
	if err := json.Unmarshal(encoded, &decoded); err != nil || !bytes.Equal(pub, decoded) {
		t.Fatal("public key wire round trip", err)
	}
	for _, bad := range []string{"null", "[]", "[1,2,3]", `"\n"`, strings.Replace(string(encoded), "=", `\n=`, 1)} {
		if err := json.Unmarshal([]byte(bad), &decoded); err == nil {
			t.Fatal("malformed public key accepted")
		}
	}
}
