package zpcrypto

import (
	"errors"
	"fmt"

	"github.com/google/uuid"
)

var (
	RSABits      = 2048
	PBKDF2Rounds = 650000
)

var (
	ErrInvalidAUK = errors.New("invalid account unlock key")
)

type KeySet struct {
	// Unique identifier for the key set
	ID string `json:"id"`
	// Master Key encrypted with AUK
	EncSymKey *Key `json:"enc_sym_key"`
	// Public Encryption Key
	PubKey *Key `json:"pub_key"`
	// Private Encryption Key encrypted with Master Key
	EncPriKey *Key `json:"enc_pri_key"`
	// Public Signing Key
	PubSignKey *Key `json:"pub_sign_key,omitempty"`
	// Private Signing Key encrypted with Master Key
	EncSignKey *Key `json:"enc_sign_key,omitempty"`
}

func (ks *KeySet) DecryptSymKey(auk *Key) (*Key, error) {
	if auk.ID != AccountUnlockKeyID {
		return nil, fmt.Errorf("%w: incorrect key ID", ErrInvalidAUK)
	}
	if auk.Alg != AlgAES256 {
		return nil, fmt.Errorf("%w: incorrect algorithm", ErrInvalidAUK)
	}

	// Unwrap the master key using the AUK
	mk := *ks.EncSymKey
	err := UnwrapKey(auk, &mk)
	if err != nil {
		return nil, fmt.Errorf("failed to unwrap master key: %w", err)
	}

	return &mk, nil
}

func (ks *KeySet) DecryptPriKey(auk *Key) (*Key, error) {
	if auk.ID != AccountUnlockKeyID {
		return nil, fmt.Errorf("%w: incorrect key ID", ErrInvalidAUK)
	}
	if auk.Alg != AlgAES256 {
		return nil, fmt.Errorf("%w: incorrect algorithm", ErrInvalidAUK)
	}

	// Unwrap the master key using the AUK
	mk, err := ks.DecryptSymKey(auk)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt master key: %w", err)
	}

	// Unwrap the private encryption key using the master key
	privEncKey := *ks.EncPriKey
	err = UnwrapKey(mk, &privEncKey)
	if err != nil {
		return nil, fmt.Errorf("failed to unwrap private encryption key: %w", err)
	}

	return &privEncKey, nil
}

func NewKeySet(auk *Key, salt Salt) (*KeySet, error) {
	if auk.ID != AccountUnlockKeyID {
		return nil, fmt.Errorf("%w: incorrect key ID", ErrInvalidAUK)
	}
	if auk.Alg != AlgAES256 {
		return nil, fmt.Errorf("%w: incorrect algorithm", ErrInvalidAUK)
	}

	// Generate master key
	mk, err := NewAES256Key()
	if err != nil {
		return nil, fmt.Errorf("failed to generate master key: %w", err)
	}
	// Add salt and rounds to master key metadata
	mk.SetMeta("salt", salt).SetMeta("rounds", PBKDF2Rounds)
	// Generate public/private encryption key pair
	privEncKey, pubEncKey, err := NewRSAKey(RSABits)
	if err != nil {
		return nil, fmt.Errorf("failed to generate encryption key pair: %w", err)
	}
	// Generate public/private signing key pair
	pubSignKey, privSignKey, err := NewECDSAKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate signing key pair: %w", err)
	}
	// Wrap the private encryption key with the master key
	err = WrapKey(mk, privEncKey)
	if err != nil {
		return nil, fmt.Errorf("failed to wrap private encryption key: %w", err)
	}
	// Wrap the private signing key with the master key
	err = WrapKey(mk, privSignKey)
	if err != nil {
		return nil, fmt.Errorf("failed to wrap private signing key: %w", err)
	}
	// Wrap the master key with the AUK
	err = WrapKey(auk, mk)
	if err != nil {
		return nil, fmt.Errorf("failed to wrap master key: %w", err)
	}

	return &KeySet{
		ID:         uuid.New().String(),
		EncSymKey:  mk,
		PubKey:     pubEncKey,
		EncPriKey:  privEncKey,
		PubSignKey: pubSignKey,
		EncSignKey: privSignKey,
	}, nil
}
