// Package pqsign is the single signature profile for new CheeseWAF messages.
// Callers supply the domain-separated message. Use pure ML-DSA-65 (FIPS 204),
// an empty context, and the standard library's randomized signing mode.
package pqsign

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
)

const (
	Algorithm     = "ml-dsa-65"
	PublicKeySize = mldsa.MLDSA65PublicKeySize
	SignatureSize = mldsa.MLDSA65SignatureSize
	SeedSize      = mldsa.PrivateKeySize
)

// GenerateKey returns a raw public key for registration and an independent
// private key. A seed must never be repurposed across algorithms or roles.
func GenerateKey() ([]byte, *mldsa.PrivateKey, error) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	return sk.PublicKey().Bytes(), sk, nil
}

func ValidPrivateKey(key *mldsa.PrivateKey) bool {
	// Parameters requires an initialized key.
	return key != nil && !key.Equal(&mldsa.PrivateKey{}) && key.PublicKey().Parameters() == mldsa.MLDSA65()
}

func ValidPublicKey(raw []byte) bool {
	_, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
	return err == nil
}

func Sign(key *mldsa.PrivateKey, message []byte) ([]byte, error) {
	if !ValidPrivateKey(key) {
		return nil, errors.New("ML-DSA-65 private key required")
	}
	return key.Sign(nil, message, nil)
}

func Verify(publicKey, message, signature []byte) bool {
	if len(signature) != SignatureSize {
		return false
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), publicKey)
	return err == nil && mldsa.Verify(pk, message, signature, nil) == nil
}

func DecodePublicKey(value string) ([]byte, error) {
	raw, err := decode(value, PublicKeySize)
	if err != nil || !ValidPublicKey(raw) {
		return nil, errors.New("invalid ML-DSA-65 public key")
	}
	return raw, nil
}

func DecodeSignature(value string) ([]byte, error) {
	return decode(value, SignatureSize)
}

// Check the exact wire length before allocating. Strict rejects non-zero
// padding bits, but ignores CR/LF, so also require the exact decoded size.
func decode(value string, size int) ([]byte, error) {
	enc := base64.StdEncoding.Strict()
	if len(value) == enc.EncodedLen(size) {
		if raw, err := enc.DecodeString(value); err == nil && len(raw) == size {
			return raw, nil
		}
	}
	return nil, errors.New("invalid ML-DSA-65 base64 encoding")
}

// PublicKey is a JSON string containing the canonical standard-base64 key.
// Unlike encoding/json's []byte decoder it does not accept arrays or newlines.
type PublicKey []byte

func (key *PublicKey) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	raw, err := DecodePublicKey(value)
	if err != nil {
		return err
	}
	*key = raw
	return nil
}
