package zpcrypto

import (
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
)

// helper to make a Salt with random bytes
func randomSalt() Salt {
	var s Salt
	rand.Read(s[:])
	return s
}

func TestNewKeySetSuccess(t *testing.T) {
	// Create a valid AUK key (AES256) with the special ID
	auk, err := NewAES256Key()
	if err != nil {
		t.Fatalf("auk gen: %v", err)
	}
	auk.ID = AccountUnlockKeyID
	salt := randomSalt()
	ks, err := NewKeySet(auk, salt)
	if err != nil {
		t.Fatalf("NewKeySet failed: %v", err)
	}
	if ks.ID == "" {
		t.Fatalf("expected keyset id")
	}
	// Check master key metadata
	if ks.EncSymKey == nil {
		t.Fatalf("missing EncSymKey")
	}
	if v, ok := ks.EncSymKey.GetMeta("salt"); !ok {
		t.Fatalf("missing salt meta")
	} else {
		// Salt stored directly; ensure length 16 if slice/array
		switch vv := v.(type) {
		case []byte:
			if len(vv) != 16 {
				t.Fatalf("salt len !=16: %d", len(vv))
			}
		}
	}
	if v, ok := ks.EncSymKey.GetMeta("rounds"); !ok {
		t.Fatalf("missing rounds meta")
	} else {
		var r int
		switch vv := v.(type) {
		case float64:
			r = int(vv)
		case int:
			r = vv
		case int64:
			r = int(vv)
		default:
			t.Fatalf("unexpected type for rounds: %T", v)
		}
		if r != PBKDF2Rounds {
			t.Fatalf("rounds mismatch: got %d want %d", r, PBKDF2Rounds)
		}
	}
	// Ensure private keys are wrapped
	if !ks.EncPriKey.IsWrapped() {
		t.Fatalf("expected wrapped private encryption key")
	}
	if !ks.EncSignKey.IsWrapped() {
		t.Fatalf("expected wrapped private signing key")
	}
	// Public keys should not be wrapped
	if ks.PubKey.IsWrapped() {
		t.Fatalf("pub encryption key should not be wrapped")
	}
	if ks.PubSignKey.IsWrapped() {
		t.Fatalf("pub signing key should not be wrapped")
	}
}

func TestNewKeySetInvalidAUKID(t *testing.T) {
	auk, _ := NewAES256Key() // random ID != AccountUnlockKeyID
	salt := randomSalt()
	if _, err := NewKeySet(auk, salt); err == nil {
		t.Fatalf("expected error for invalid AUK ID")
	}
}

func TestNewKeySetInvalidAUKAlg(t *testing.T) {
	auk, _ := NewHMACKey()      // wrong algorithm
	auk.ID = AccountUnlockKeyID // correct ID but wrong algorithm
	salt := randomSalt()
	if _, err := NewKeySet(auk, salt); err == nil {
		t.Fatalf("expected error for invalid AUK algorithm")
	}
}

// TestKeySetSerializationRoundTrip ensures KeySet can be marshaled/unmarshaled and preserves wrapping state.
func TestKeySetSerializationRoundTrip(t *testing.T) {
	auk, _ := NewAES256Key()
	auk.ID = AccountUnlockKeyID
	ks, err := NewKeySet(auk, randomSalt())
	if err != nil {
		t.Fatalf("NewKeySet: %v", err)
	}
	b, err := json.Marshal(ks)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var parsed KeySet
	if err := json.Unmarshal(b, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !parsed.EncPriKey.IsWrapped() || !parsed.EncSignKey.IsWrapped() {
		t.Fatalf("expected wrapped priv keys after roundtrip")
	}
	if parsed.PubKey.IsWrapped() || parsed.PubSignKey.IsWrapped() {
		t.Fatalf("public keys should not be wrapped after roundtrip")
	}
	// Compare master key metadata
	wantRounds, _ := ks.EncSymKey.GetMeta("rounds")
	gotRounds, _ := parsed.EncSymKey.GetMeta("rounds")
	toInt := func(v interface{}) int {
		switch vv := v.(type) {
		case int:
			return vv
		case int64:
			return int(vv)
		case float64:
			return int(vv)
		default:
			return -1
		}
	}
	if toInt(wantRounds) != toInt(gotRounds) {
		t.Fatalf("rounds meta mismatch: %v vs %v", wantRounds, gotRounds)
	}
}

// TestUnwrapFlow verifies we can unwrap the master key then the private keys with correct key hierarchy.
func TestUnwrapFlow(t *testing.T) {
	auk, _ := NewAES256Key()
	auk.ID = AccountUnlockKeyID
	ks, err := NewKeySet(auk, randomSalt())
	if err != nil {
		t.Fatalf("NewKeySet: %v", err)
	}
	// 1. Unwrap master key with AUK
	if err := UnwrapKey(auk, ks.EncSymKey); err != nil {
		t.Fatalf("unwrap master: %v", err)
	}
	if ks.EncSymKey.IsWrapped() {
		t.Fatalf("master key still wrapped")
	}
	// 2. Unwrap private encryption key with master key
	if err := UnwrapKey(ks.EncSymKey, ks.EncPriKey); err != nil {
		t.Fatalf("unwrap priv enc: %v", err)
	}
	if ks.EncPriKey.IsWrapped() {
		t.Fatalf("private enc key still wrapped")
	}
	// 3. Unwrap signing key
	if err := UnwrapKey(ks.EncSymKey, ks.EncSignKey); err != nil {
		t.Fatalf("unwrap priv sign: %v", err)
	}
	if ks.EncSignKey.IsWrapped() {
		t.Fatalf("private sign key still wrapped")
	}
	// 4. Attempt unwrap again should error
	if err := UnwrapKey(ks.EncSymKey, ks.EncPriKey); err == nil {
		t.Fatalf("expected error unwrapping already unwrapped key")
	}
}

// TestUnwrapWithWrongKey ensures using the wrong key fails.
func TestUnwrapWithWrongKey(t *testing.T) {
	auk, _ := NewAES256Key()
	auk.ID = AccountUnlockKeyID
	ks, _ := NewKeySet(auk, randomSalt())
	wrong, _ := NewAES256Key() // wrong wrapper
	if err := UnwrapKey(wrong, ks.EncSymKey); err == nil {
		t.Fatalf("expected failure unwrapping with wrong AUK")
	}
}

// Corrupt the base64 "data" field of the wrapped master key and expect unmarshal failure.
func TestKeySetCorruptDataBase64(t *testing.T) {
	auk, _ := NewAES256Key()
	auk.ID = AccountUnlockKeyID
	ks, _ := NewKeySet(auk, randomSalt())
	b, err := json.Marshal(ks)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)
	anchor := "\"enc_sym_key\":{"
	idx := strings.Index(s, anchor)
	if idx < 0 {
		t.Fatalf("did not find enc_sym_key anchor")
	}
	// Work inside substring beginning at enc_sym_key
	sub := s[idx:]
	dataTag := "\"data\":\""
	dIdx := strings.Index(sub, dataTag)
	if dIdx < 0 {
		t.Fatalf("did not find data tag in enc_sym_key")
	}
	start := idx + dIdx + len(dataTag)
	end := strings.Index(s[start:], "\"")
	if end < 0 {
		t.Fatalf("could not locate end quote for data value")
	}
	endPos := start + end
	corrupted := s[:start] + "!!!" + s[endPos:]
	var out KeySet
	if err := json.Unmarshal([]byte(corrupted), &out); err == nil {
		t.Fatalf("expected unmarshal error for corrupted base64 data")
	}
}

// Corrupt the base64 nonce of the wrapped master key and expect unmarshal failure.
func TestKeySetCorruptNonceBase64(t *testing.T) {
	auk, _ := NewAES256Key()
	auk.ID = AccountUnlockKeyID
	ks, _ := NewKeySet(auk, randomSalt())
	b, err := json.Marshal(ks)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)
	anchor := "\"enc_sym_key\":{"
	idx := strings.Index(s, anchor)
	if idx < 0 {
		t.Fatalf("did not find enc_sym_key anchor")
	}
	// Find nonce after enc_sym_key anchor
	sub := s[idx:]
	nonceTag := "\"nonce\":\""
	nIdx := strings.Index(sub, nonceTag)
	if nIdx < 0 {
		t.Skip("no nonce present (unexpected); skipping")
	}
	start := idx + nIdx + len(nonceTag)
	end := strings.Index(s[start:], "\"")
	if end < 0 {
		t.Fatalf("could not locate end quote for nonce value")
	}
	endPos := start + end
	corrupted := s[:start] + "!!" + s[endPos:] // invalid base64
	var out KeySet
	if err := json.Unmarshal([]byte(corrupted), &out); err == nil {
		t.Fatalf("expected unmarshal error for corrupted nonce base64")
	}
}

// Corrupt the UUID of the master key and expect unmarshal failure (invalid UUID format).
func TestKeySetCorruptUUID(t *testing.T) {
	auk, _ := NewAES256Key()
	auk.ID = AccountUnlockKeyID
	ks, _ := NewKeySet(auk, randomSalt())
	b, err := json.Marshal(ks)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)
	// Replace the first occurrence of the master key id field only.
	// Pattern: "enc_sym_key":{"id":"<uuid>"
	anchor := "\"enc_sym_key\":{\"id\":\""
	idx := strings.Index(s, anchor)
	if idx < 0 {
		t.Fatalf("did not find enc_sym_key id anchor")
	}
	start := idx + len(anchor)
	end := strings.Index(s[start:], "\"")
	if end < 0 {
		t.Fatalf("could not find end of uuid value")
	}
	endPos := start + end
	corrupted := s[:start] + "not-a-uuid" + s[endPos:]
	var out KeySet
	if err := json.Unmarshal([]byte(corrupted), &out); err == nil {
		t.Fatalf("expected unmarshal error for corrupted uuid")
	}
}
