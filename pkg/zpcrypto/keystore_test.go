package zpcrypto

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestAESWrapUnwrap(t *testing.T) {
	kek, err := NewAES256Key()
	if err != nil {
		t.Fatalf("kek: %v", err)
	}
	dataKey, err := NewAES256Key()
	if err != nil {
		t.Fatalf("data key: %v", err)
	}
	if err := WrapKey(kek, dataKey); err != nil {
		t.Fatalf("wrap: %v", err)
	}
	if !dataKey.IsWrapped() {
		t.Fatal("expected wrapped")
	}
	// JSON round trip
	b, err := json.Marshal(dataKey)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var parsed Key
	if err := json.Unmarshal(b, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if err := UnwrapKey(kek, &parsed); err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	if parsed.IsWrapped() {
		t.Fatal("still wrapped")
	}
}

func TestAESEncryptDecrypt(t *testing.T) {
	k, err := NewAES256Key()
	if err != nil {
		t.Fatalf("new key: %v", err)
	}
	msg, err := k.EncryptData([]byte("hello world"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	pt, err := k.DecryptData(msg)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if string(pt) != "hello world" {
		t.Fatalf("bad plaintext: %s", pt)
	}
}

func TestWrapAlreadyWrapped(t *testing.T) {
	kek, _ := NewAES256Key()
	dk, _ := NewAES256Key()
	if err := WrapKey(kek, dk); err != nil {
		t.Fatalf("first wrap failed: %v", err)
	}
	if err := WrapKey(kek, dk); !errors.Is(err, ErrAlreadyWrapped) {
		t.Fatalf("expected ErrAlreadyWrapped, got %v", err)
	}
}

func TestUnwrapNotWrapped(t *testing.T) {
	kek, _ := NewAES256Key()
	dk, _ := NewAES256Key()
	if err := UnwrapKey(kek, dk); !errors.Is(err, ErrNotWrapped) {
		t.Fatalf("expected ErrNotWrapped, got %v", err)
	}
}

func TestWrapUnsupportedWrapper(t *testing.T) {
	hmacKey, _ := NewHMACKey()
	dk, _ := NewAES256Key()
	if err := WrapKey(hmacKey, dk); !errors.Is(err, ErrUnsupportedAlg) {
		t.Fatalf("expected ErrUnsupportedAlg, got %v", err)
	}
}

func TestWrapWithECDSAUnsupported(t *testing.T) {
	ecdsaPriv, _, err := NewECDSAKey()
	if err != nil {
		t.Fatalf("ecdsa: %v", err)
	}
	dk, _ := NewAES256Key()
	if err := WrapKey(ecdsaPriv, dk); !errors.Is(err, ErrUnsupportedAlg) {
		t.Fatalf("expected ErrUnsupportedAlg, got %v", err)
	}
}

func TestRSAPublicWrapPrivateUnwrap(t *testing.T) {
	priv, pub, err := NewRSAKey(2048)
	if err != nil {
		t.Fatalf("rsa gen: %v", err)
	}
	dk, _ := NewAES256Key()
	if err := WrapKey(pub, dk); err != nil {
		t.Fatalf("wrap: %v", err)
	}
	if !dk.IsWrapped() {
		t.Fatalf("expected wrapped")
	}
	if err := UnwrapKey(priv, dk); err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	if dk.IsWrapped() {
		t.Fatalf("still wrapped")
	}
}

func TestRSAWrapUsingPrivateKeyPath(t *testing.T) {
	priv, _, err := NewRSAKey(2048)
	if err != nil {
		t.Fatalf("rsa gen: %v", err)
	}
	dk, _ := NewAES256Key()
	// WrapKey should derive public from private automatically
	if err := WrapKey(priv, dk); err != nil {
		t.Fatalf("wrap via priv: %v", err)
	}
}

func TestDecryptTamperedCiphertext(t *testing.T) {
	k, _ := NewAES256Key()
	msg, _ := k.EncryptData([]byte("secret"))
	msg.Ct[0] ^= 0xFF // tamper
	if _, err := k.DecryptData(msg); err == nil {
		t.Fatalf("expected auth failure on tamper")
	}
}

func TestDecryptWrongKeyType(t *testing.T) {
	hmacKey, _ := NewHMACKey()
	msg := &CipherMessage{Alg: AlgAES256}
	if _, err := hmacKey.DecryptData(msg); !errors.Is(err, ErrUnsupportedAlg) {
		t.Fatalf("expected ErrUnsupportedAlg, got %v", err)
	}
}

func TestSignVerifyECDSA(t *testing.T) {
	priv, pub, err := NewECDSAKey()
	if err != nil {
		t.Fatalf("ecdsa gen: %v", err)
	}
	digest := sha256.Sum256([]byte("data"))
	sig, err := priv.SignECDSA(digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	ok, err := pub.VerifyECDSA(digest[:], sig)
	if err != nil || !ok {
		t.Fatalf("verify failed: ok=%v err=%v", ok, err)
	}
	// Modify digest -> should fail
	d2 := sha256.Sum256([]byte("data2"))
	ok, _ = pub.VerifyECDSA(d2[:], sig)
	if ok {
		t.Fatalf("expected verify to fail on modified digest")
	}
}

func TestHMACUsage(t *testing.T) {
	h, _ := NewHMACKey()
	mac, err := h.HMACSHA256([]byte("abc"))
	if err != nil {
		t.Fatalf("hmac: %v", err)
	}
	if len(mac) != 32 {
		t.Fatalf("unexpected mac length: %d", len(mac))
	}
	// Calling HMAC on non-HMAC key should fail
	aesKey, _ := NewAES256Key()
	if _, err := aesKey.HMACSHA256([]byte("abc")); !errors.Is(err, ErrWrongKeyType) {
		t.Fatalf("expected ErrWrongKeyType, got %v", err)
	}
}

func TestInvalidAESWrapperLength(t *testing.T) {
	// Manually craft a bad AES wrapper (24 bytes)
	bad := &Key{ID: uuid.New(), Alg: AlgAES256, Data: make([]byte, 24)}
	rand.Read(bad.Data)
	dk, _ := NewAES256Key()
	if err := WrapKey(bad, dk); err == nil {
		t.Fatalf("expected error on invalid length")
	}
}

func TestJSONRoundTripWrappedKeyIntegrity(t *testing.T) {
	kek, _ := NewAES256Key()
	dk, _ := NewAES256Key()
	if err := WrapKey(kek, dk); err != nil {
		t.Fatalf("wrap: %v", err)
	}
	origCt := append([]byte{}, dk.Data...)
	b, _ := json.Marshal(dk)
	var parsed Key
	if err := json.Unmarshal(b, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !parsed.IsWrapped() {
		t.Fatalf("expected wrapped after unmarshal")
	}
	if string(origCt) != string(parsed.Data) {
		t.Fatalf("ciphertext changed across marshal")
	}
}

func TestMetadataRoundTrip(t *testing.T) {
	k, _ := NewAES256Key()
	k.SetMeta("salt", "abc123").SetMeta("rounds", 65000).SetMeta("flag", true)
	b, err := json.Marshal(k)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var parsed Key
	if err := json.Unmarshal(b, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if v, ok := parsed.GetMeta("salt"); !ok || v.(string) != "abc123" {
		t.Fatalf("bad salt meta: %v %v", v, ok)
	}
	if v, ok := parsed.GetMeta("rounds"); !ok || int(v.(float64)) != 65000 {
		t.Fatalf("bad rounds meta: %v %v", v, ok)
	}
	if v, ok := parsed.GetMeta("flag"); !ok || v.(bool) != true {
		t.Fatalf("bad flag meta: %v %v", v, ok)
	}
	// deletion
	parsed.DeleteMeta("flag")
	if _, ok := parsed.GetMeta("flag"); ok {
		t.Fatalf("expected flag removed")
	}
}
