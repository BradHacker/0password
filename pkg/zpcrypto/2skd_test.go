package zpcrypto

import (
	"bytes"
	"crypto/rand"
	"testing"
)

// helper to make deterministic secret key for reproducible test vector
func fixedSecretKey() *SecretKey {
	sk := &SecretKey{}
	sk.Version = LatestSecretKeyVersion
	copy(sk.AccountID[:], []byte("ABCDEF"))
	copy(sk.Secret[:], []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZA")) // 27, truncate to 26
	return sk
}

func randomSalt16() Salt {
	var s Salt
	rand.Read(s[:])
	return s
}

func TestTwoSDKDeriveAUKBasic(t *testing.T) {
	secret := fixedSecretKey()
	salt := Salt{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	rounds := 1000
	auk1, err := TwoSDKDeriveAUK("User@example.com", "  passWORD  ", salt, secret, rounds)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	// Same inputs produce same result (id fixed to AccountUnlockKeyID)
	auk2, err := TwoSDKDeriveAUK("user@example.com", "passWORD", salt, secret, rounds)
	if err != nil {
		t.Fatalf("derive2: %v", err)
	}
	if !bytes.Equal(auk1.Data, auk2.Data) {
		t.Fatalf("AUK mismatch for equivalent normalized inputs")
	}
	if auk1.ID != AccountUnlockKeyID {
		t.Fatalf("unexpected AUK id")
	}
	if auk1.Alg != AlgAES256 {
		t.Fatalf("unexpected alg %v", auk1.Alg)
	}
	if len(auk1.Data) != 32 {
		t.Fatalf("expected 32 byte key")
	}
}

func TestTwoSDKDeriveAUKDifferentEmailChangesKey(t *testing.T) {
	secret := fixedSecretKey()
	salt := randomSalt16()
	rounds := 500
	auk1, _ := TwoSDKDeriveAUK("a@example.com", "pw", salt, secret, rounds)
	auk2, _ := TwoSDKDeriveAUK("b@example.com", "pw", salt, secret, rounds)
	if bytes.Equal(auk1.Data, auk2.Data) {
		t.Fatalf("expected different AUK for different emails")
	}
}

func TestTwoSDKDeriveAUKDifferentPasswordChangesKey(t *testing.T) {
	secret := fixedSecretKey()
	salt := randomSalt16()
	rounds := 500
	auk1, _ := TwoSDKDeriveAUK("user@example.com", "pw1", salt, secret, rounds)
	auk2, _ := TwoSDKDeriveAUK("user@example.com", "pw2", salt, secret, rounds)
	if bytes.Equal(auk1.Data, auk2.Data) {
		t.Fatalf("expected different AUK for different passwords")
	}
}

func TestTwoSDKDeriveAUKRoundsValidation(t *testing.T) {
	secret := fixedSecretKey()
	salt := randomSalt16()
	if _, err := TwoSDKDeriveAUK("user@example.com", "pw", salt, secret, 0); err == nil {
		t.Fatalf("expected error for rounds=0")
	}
	if _, err := TwoSDKDeriveAUK("user@example.com", "pw", salt, secret, -5); err == nil {
		t.Fatalf("expected error for negative rounds")
	}
}
