package zpcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"github.com/google/uuid"
)

var (
	AccountUnlockKeyID = uuid.MustParse("00000000-0000-0000-0000-000000000001") // Special key ID for AUK (Account Unlock Key)
)

// KeyAlgorithm enumerates stored key types.
type KeyAlgorithm string

const (
	AlgAES256      KeyAlgorithm = "AES256"
	AlgRSA         KeyAlgorithm = "RSA"
	AlgECDSA_P256  KeyAlgorithm = "ECDSA_P256"
	AlgHMAC_SHA256 KeyAlgorithm = "HMAC_SHA256"
)

// KeyUse optional usage hint.
type KeyUse string

var (
	KeyUseEncryption   KeyUse = "enc"
	KeyUseDecryption   KeyUse = "dec"
	KeyUseSignature    KeyUse = "sig"
	KeyUseVerification KeyUse = "sig"
	KeyUseMAC          KeyUse = "mac"
)

// WrapAlgorithm indicates how a key (or data key) was wrapped.
type WrapAlgorithm string

const (
	WrapAlgAES256GCM      WrapAlgorithm = "AES256GCM"
	WrapAlgRSAOAEP_SHA256 WrapAlgorithm = "RSA_OAEP_SHA256"
)

// WrappedMeta describes encryption of Key.Data.
type WrappedMeta struct {
	Algorithm WrapAlgorithm `json:"alg"`
	By        uuid.UUID     `json:"by"`              // UUID of wrapping key
	Nonce     []byte        `json:"nonce,omitempty"` // AES-GCM only
}

// Key represents any cryptographic key (plaintext or wrapped). Data is raw key material
// (DER for structured asymmetric keys). When Wrapped != nil, Data holds ciphertext.
type Key struct {
	ID   uuid.UUID    `json:"id"`
	Alg  KeyAlgorithm `json:"alg"`
	Use  []KeyUse     `json:"use,omitempty"`
	Data []byte       `json:"data"`
	Wrap *WrappedMeta `json:"wrapped,omitempty"`
	// Meta holds arbitrary user-defined metadata (e.g., 2SKD rounds, salt, migration info).
	// This is an open extension area; keys should avoid colliding with reserved top-level
	// field names: id, alg, use, data, wrapped, meta.
	Meta map[string]interface{} `json:"meta,omitempty"`
}

// NewAES256Key creates a random 256-bit AES key.
func NewAES256Key() (*Key, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	id := uuid.New()
	return &Key{ID: id, Alg: AlgAES256, Use: []KeyUse{KeyUseDecryption, KeyUseEncryption}, Data: raw}, nil
}

// NewHMACKey creates a random 256-bit HMAC-SHA256 key.
func NewHMACKey() (*Key, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	id := uuid.New()
	return &Key{ID: id, Alg: AlgHMAC_SHA256, Use: []KeyUse{KeyUseMAC}, Data: raw}, nil
}

// NewRSAKey creates an RSA private key of the provided size (e.g. 2048 or 3072).
func NewRSAKey(bits int) (*Key, *Key, error) {
	pk, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, nil, err
	}
	err = pk.Validate()
	if err != nil {
		return nil, nil, err
	}
	derPriv := x509.MarshalPKCS1PrivateKey(pk)
	derPub := x509.MarshalPKCS1PublicKey(&pk.PublicKey)
	idPriv := uuid.New()
	idPub := uuid.New()
	priv := &Key{ID: idPriv, Alg: AlgRSA, Use: []KeyUse{KeyUseDecryption}, Data: derPriv}
	pub := &Key{ID: idPub, Alg: AlgRSA, Use: []KeyUse{KeyUseEncryption}, Data: derPub}
	return priv, pub, nil
}

// NewECDSAKey creates a P-256 ECDSA private/public key pair.
func NewECDSAKey() (*Key, *Key, error) {
	sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	derPriv, err := x509.MarshalECPrivateKey(sk)
	if err != nil {
		return nil, nil, err
	}
	pk, err := sk.PublicKey.ECDH()
	if err != nil {
		return nil, nil, err
	}
	pubBytes := pk.Bytes()
	idPriv := uuid.New()
	idPub := uuid.New()
	priv := &Key{ID: idPriv, Alg: AlgECDSA_P256, Use: []KeyUse{KeyUseSignature}, Data: derPriv}
	pub := &Key{ID: idPub, Alg: AlgECDSA_P256, Use: []KeyUse{KeyUseVerification}, Data: pubBytes}
	return priv, pub, nil
}

// IsWrapped returns true if key material is encrypted.
func (k *Key) IsWrapped() bool { return k.Wrap != nil }

// HasKeyUse returns true if the key has the specified usage.
func (k *Key) HasKeyUse(target KeyUse) bool {
	if k.Use == nil {
		return false
	}
	for _, use := range k.Use {
		if use == target {
			return true
		}
	}
	return false
}

// Zero clears sensitive data from memory.
func (k *Key) Zero() {
	if k == nil {
		return
	}
	// No need to zero if already encrypted
	if k.Wrap != nil {
		return
	}
	zeroBytes(k.Data)
}

var (
	ErrInvalidWrap    = errors.New("invalid wrapping configuration")
	ErrUnsupportedAlg = errors.New("unsupported algorithm")
	ErrWrongKeyType   = errors.New("wrong key type for operation")
	ErrAlreadyWrapped = errors.New("key already wrapped")
	ErrNotWrapped     = errors.New("key not wrapped")
)

const (
	// Standard nonce size used when random nonce GCM mode is used (see SealWithRandomNonce in crypto/internal/fips140/aes/gcm/gcm_nonces.go)
	aesNonceSize = 12
)

// wrapWithAESGCM encrypts target key using an AES-256 key (wrapper).
func wrapWithAESGCM(wrapper, target *Key) error {
	if wrapper.Alg != AlgAES256 {
		return ErrWrongKeyType
	}
	if len(wrapper.Data) != 32 {
		return fmt.Errorf("invalid AES-256 key length")
	}
	block, err := aes.NewCipher(wrapper.Data)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return err
	}
	ct := gcm.Seal(nil, nil, target.Data, nil)
	// NewGCMWithRandomNonce generates a new nonce for each encryption and appends it to the ciphertext.
	data := ct[aesNonceSize:]
	nonce := ct[:aesNonceSize]
	target.Data = data
	target.Wrap = &WrappedMeta{Algorithm: WrapAlgAES256GCM, By: wrapper.ID, Nonce: nonce}
	return nil
}

// unwrapWithAESGCM decrypts a wrapped key.
func unwrapWithAESGCM(wrapper, target *Key) error {
	if target.Wrap == nil || target.Wrap.Algorithm != WrapAlgAES256GCM {
		return ErrInvalidWrap
	}
	block, err := aes.NewCipher(wrapper.Data)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return err
	}
	// Prep the combined ciphertext (IV/nonce + raw_ciphertext + auth_tag)
	ct := append(target.Wrap.Nonce, target.Data...)
	pt, err := gcm.Open(nil, nil, ct, nil)
	if err != nil {
		return err
	}
	target.Data = pt
	target.Wrap = nil
	return nil
}

// parseRSAPublic parses an RSA public key from a Key.
func parseRSAPublic(key *Key) (*rsa.PublicKey, error) {
	if key.Alg != AlgRSA {
		return nil, ErrWrongKeyType
	}
	pk, err := x509.ParsePKCS1PublicKey(key.Data)
	if err != nil {
		return nil, err
	}
	return pk, nil
}

// parseRSAPrivate parses an RSA private key from a Key.
func parseRSAPrivate(key *Key) (*rsa.PrivateKey, error) {
	if key.Alg != AlgRSA {
		return nil, ErrWrongKeyType
	}
	pk, err := x509.ParsePKCS1PrivateKey(key.Data)
	if err != nil {
		return nil, err
	}
	return pk, nil
}

// wrapWithRSA encrypts target key using RSA-OAEP SHA-256 public key (wrapper must be RSA public key representation).
func wrapWithRSA(pub *Key, target *Key) error {
	pk, err := parseRSAPublic(pub)
	if err != nil {
		return err
	}
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pk, target.Data, nil)
	if err != nil {
		return err
	}
	target.Data = ct
	target.Wrap = &WrappedMeta{Algorithm: WrapAlgRSAOAEP_SHA256, By: pub.ID}
	return nil
}

// unwrapWithRSA decrypts target key using RSA-OAEP SHA-256 private key.
func unwrapWithRSA(priv *Key, target *Key) error {
	if target.Wrap == nil || target.Wrap.Algorithm != WrapAlgRSAOAEP_SHA256 {
		return ErrInvalidWrap
	}
	sk, err := parseRSAPrivate(priv)
	if err != nil {
		return err
	}
	pt, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, sk, target.Data, nil)
	if err != nil {
		return err
	}
	target.Data = pt
	target.Wrap = nil
	return nil
}

// WrapKey encrypts (wraps) the target key's material with wrapper key.
func WrapKey(wrapper, target *Key) error {
	if target.IsWrapped() {
		return ErrAlreadyWrapped
	}
	switch wrapper.Alg {
	case AlgAES256:
		return wrapWithAESGCM(wrapper, target)
	case AlgRSA:
		// treat wrapper as PUBLIC (if private, its public part also works)
		// Attempt to parse as public first. If fails, try private then derive public.
		if _, err := x509.ParsePKCS1PublicKey(wrapper.Data); err == nil {
			return wrapWithRSA(wrapper, target)
		}
		if sk, err := x509.ParsePKCS1PrivateKey(wrapper.Data); err == nil {
			pubKeyDER := x509.MarshalPKCS1PublicKey(&sk.PublicKey)
			temp := *wrapper
			temp.Data = pubKeyDER
			return wrapWithRSA(&temp, target)
		}
		return ErrWrongKeyType
	default:
		return ErrUnsupportedAlg
	}
}

// UnwrapKey decrypts target using wrapper key.
func UnwrapKey(wrapper, target *Key) error {
	if !target.IsWrapped() {
		return ErrNotWrapped
	}
	switch target.Wrap.Algorithm {
	case WrapAlgAES256GCM:
		return unwrapWithAESGCM(wrapper, target)
	case WrapAlgRSAOAEP_SHA256:
		return unwrapWithRSA(wrapper, target)
	default:
		return ErrUnsupportedAlg
	}
}

// CipherMessage holds encrypted data.
// For RSA hybrid encryption we would additionally need to carry the wrapped ephemeral key.
// (Simplified here: only direct AES encryption supported.)
// Extend with fields: EphemeralWrap *Key  (wrapped AES key) etc. if needed.

type CipherMessage struct {
	Alg   KeyAlgorithm `json:"alg"`
	Nonce []byte       `json:"nonce,omitempty"`
	Ct    []byte       `json:"ct"`
}

// EncryptData encrypts plaintext with this key. Supported: AES256 only (direct).
func (k *Key) EncryptData(plaintext []byte) (*CipherMessage, error) {
	if k.Use != nil && !k.HasKeyUse(KeyUseEncryption) {
		return nil, ErrWrongKeyType
	}
	switch k.Alg {
	case AlgAES256:
		if len(k.Data) != 32 {
			return nil, fmt.Errorf("invalid AES-256 key length")
		}
		block, err := aes.NewCipher(k.Data)
		if err != nil {
			return nil, err
		}
		gcm, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return nil, err
		}
		ct := gcm.Seal(nil, nil, plaintext, nil)
		// NewGCMWithRandomNonce generates a new nonce for each encryption and appends it to the ciphertext.
		data := ct[aesNonceSize:]
		nonce := ct[:aesNonceSize]
		return &CipherMessage{Alg: AlgAES256, Nonce: nonce, Ct: data}, nil
	case AlgRSA:
		pk, err := parseRSAPublic(k)
		if err != nil {
			return nil, err
		}
		ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pk, plaintext, nil)
		if err != nil {
			return nil, err
		}
		return &CipherMessage{Alg: AlgRSA, Ct: ct}, nil
	default:
		return nil, ErrUnsupportedAlg
	}
}

// DecryptData decrypts a previously encrypted CipherMessage (AES only in simplified form).
func (k *Key) DecryptData(msg *CipherMessage) ([]byte, error) {
	if k.Use != nil && !k.HasKeyUse(KeyUseDecryption) {
		return nil, ErrWrongKeyType
	}
	switch k.Alg {
	case AlgAES256:
		if msg.Alg != AlgAES256 {
			return nil, ErrWrongKeyType
		}
		block, err := aes.NewCipher(k.Data)
		if err != nil {
			return nil, err
		}
		gcm, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return nil, err
		}
		// Prep the combined ciphertext (IV/nonce + raw_ciphertext + auth_tag)
		ct := append(msg.Nonce, msg.Ct...)
		pt, err := gcm.Open(nil, nil, ct, nil)
		if err != nil {
			return nil, err
		}
		return pt, nil
	case AlgRSA:
		if msg.Alg != AlgRSA {
			return nil, ErrWrongKeyType
		}
		pk, err := parseRSAPrivate(k)
		if err != nil {
			return nil, err
		}
		pt, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, pk, msg.Ct, nil)
		if err != nil {
			return nil, err
		}
		return pt, nil
	default:
		return nil, ErrUnsupportedAlg
	}
}

// JSON helpers with base64 for byte slices (so that Data/Nonce/Ct appear as base64 strings).
type keyJSON struct {
	ID   uuid.UUID    `json:"id"`
	Alg  KeyAlgorithm `json:"alg"`
	Use  []KeyUse     `json:"use,omitempty"`
	Data []byte       `json:"data"`
	Wrap *struct {
		Algorithm WrapAlgorithm `json:"alg"`
		By        uuid.UUID     `json:"by"`
		Nonce     string        `json:"nonce,omitempty"`
	} `json:"wrapped,omitempty"`
	Meta map[string]interface{} `json:"meta,omitempty"`
}

type cipherMessageJSON struct {
	Alg   KeyAlgorithm `json:"alg"`
	Nonce string       `json:"nonce,omitempty"`
	Ct    string       `json:"ct"`
}

func (k Key) MarshalJSON() ([]byte, error) {
	out := keyJSON{ID: k.ID, Alg: k.Alg, Use: k.Use, Data: k.Data, Meta: k.Meta}
	if k.Wrap != nil {
		out.Wrap = &struct {
			Algorithm WrapAlgorithm `json:"alg"`
			By        uuid.UUID     `json:"by"`
			Nonce     string        `json:"nonce,omitempty"`
		}{Algorithm: k.Wrap.Algorithm, By: k.Wrap.By}
		if len(k.Wrap.Nonce) > 0 {
			out.Wrap.Nonce = base64.StdEncoding.EncodeToString(k.Wrap.Nonce)
		}
	}
	return json.Marshal(out)
}

func (k *Key) UnmarshalJSON(data []byte) error {
	var tmp keyJSON
	if err := json.Unmarshal(data, &tmp); err != nil {
		return err
	}
	k.ID = tmp.ID
	k.Alg = tmp.Alg
	k.Use = tmp.Use
	k.Data = tmp.Data
	k.Wrap = nil
	if len(tmp.Meta) > 0 {
		k.Meta = tmp.Meta
	} else {
		k.Meta = nil
	}
	if tmp.Wrap != nil {
		wm := &WrappedMeta{Algorithm: tmp.Wrap.Algorithm, By: tmp.Wrap.By}
		if tmp.Wrap.Nonce != "" {
			n, err := base64.StdEncoding.DecodeString(tmp.Wrap.Nonce)
			if err != nil {
				return err
			}
			wm.Nonce = n
		}
		k.Wrap = wm
	}
	return nil
}

func (m CipherMessage) MarshalJSON() ([]byte, error) {
	out := cipherMessageJSON{Alg: m.Alg, Ct: base64.StdEncoding.EncodeToString(m.Ct)}
	if len(m.Nonce) > 0 {
		out.Nonce = base64.StdEncoding.EncodeToString(m.Nonce)
	}
	return json.Marshal(out)
}

func (m *CipherMessage) UnmarshalJSON(data []byte) error {
	var tmp cipherMessageJSON
	if err := json.Unmarshal(data, &tmp); err != nil {
		return err
	}
	ct, err := base64.StdEncoding.DecodeString(tmp.Ct)
	if err != nil {
		return err
	}
	m.Alg = tmp.Alg
	m.Ct = ct
	if tmp.Nonce != "" {
		n, err := base64.StdEncoding.DecodeString(tmp.Nonce)
		if err != nil {
			return err
		}
		m.Nonce = n
	}
	return nil
}

// SignECDSA signs a digest (SHA-256 hash) with an ECDSA private key stored in k.
func (k *Key) SignECDSA(digest []byte) ([]byte, error) {
	if k.Alg != AlgECDSA_P256 {
		return nil, ErrWrongKeyType
	}
	// Try parse private first
	if sk, err := x509.ParseECPrivateKey(k.Data); err == nil {
		r, s, err := ecdsa.Sign(rand.Reader, sk, digest)
		if err != nil {
			return nil, err
		}
		return asn1.Marshal(struct{ R, S *big.Int }{r, s})
	}
	return nil, ErrWrongKeyType
}

// VerifyECDSA verifies a signature (ASN.1 DER) over digest with the public key.
func (k *Key) VerifyECDSA(digest, sig []byte) (bool, error) {
	if k.Alg != AlgECDSA_P256 {
		return false, ErrWrongKeyType
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), k.Data)
	if x == nil {
		return false, errors.New("invalid public key")
	}
	var parsed struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(sig, &parsed); err != nil {
		return false, err
	}
	ok := ecdsa.Verify(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, digest, parsed.R, parsed.S)
	return ok, nil
}

// HMACSHA256 computes HMAC with stored key.
func (k *Key) HMACSHA256(data []byte) ([]byte, error) {
	if k.Alg != AlgHMAC_SHA256 {
		return nil, ErrWrongKeyType
	}
	h := hmac.New(sha256.New, k.Data)
	h.Write(data)
	return h.Sum(nil), nil
}

// SetMeta sets a metadata key to a value (initializing map if necessary). Returns the key for chaining.
func (k *Key) SetMeta(key string, value interface{}) *Key {
	if k.Meta == nil {
		k.Meta = make(map[string]interface{})
	}
	k.Meta[key] = value
	return k
}

// GetMeta retrieves a metadata value and a bool indicating presence.
func (k *Key) GetMeta(key string) (interface{}, bool) {
	if k.Meta == nil {
		return nil, false
	}
	v, ok := k.Meta[key]
	return v, ok
}

// DeleteMeta removes a metadata key if present.
func (k *Key) DeleteMeta(key string) {
	if k.Meta == nil {
		return
	}
	delete(k.Meta, key)
	if len(k.Meta) == 0 {
		k.Meta = nil
	}
}
