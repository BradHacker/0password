package zpcrypto

import (
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/sha256"
	"fmt"
	"strings"

	"golang.org/x/text/unicode/norm"
)

var (
	hash         = sha256.New
	aukAlgorithm = "PBES2g-HS256"
)

// Derives the Account Unlock Key (AUK) using the 2SKD algorithm
func TwoSDKDeriveAUK(email, password string, salt Salt, secret *SecretKey, rounds int) (*Key, error) {
	if rounds <= 0 {
		return nil, fmt.Errorf("rounds must be > 0")
	}

	lowerEmail := strings.ToLower(email)

	// Password Preprocessing (8.2.2)
	strippedPass := strings.TrimSpace(password)
	normalizedPass := norm.NFKD.Bytes([]byte(strippedPass))

	// Preparing the Salt (8.2.3)
	emailSaltedSalt, err := hkdf.Extract(hash, salt[:], []byte(lowerEmail))
	if err != nil {
		return nil, fmt.Errorf("failed to extract email salt: %w", err)
	}
	expandedSalt, err := hkdf.Expand(hash, emailSaltedSalt, aukAlgorithm, 32)
	if err != nil {
		return nil, fmt.Errorf("failed to expand email salt with HKDF: %w", err)
	}

	// Slow Hashing (8.2.4)
	pKey, err := pbkdf2.Key(hash, string(normalizedPass), expandedSalt, rounds, 32)
	if err != nil {
		return nil, fmt.Errorf("failed to generate key with PBKDF2: %w", err)
	}

	// Combining with the Secret Key (8.2.5)
	acctSaltedSecret, err := hkdf.Extract(hash, secret.Secret[:], secret.AccountID[:])
	if err != nil {
		return nil, fmt.Errorf("failed to extract secret salt with HKDF: %w", err)
	}
	sKey, err := hkdf.Expand(hash, acctSaltedSecret, string(secret.Version[:]), 32)
	if err != nil {
		return nil, fmt.Errorf("failed to expand secret salt with HKDF: %w", err)
	}

	auk := &Key{ID: AccountUnlockKeyID, Alg: AlgAES256, Use: []KeyUse{KeyUseEncryption, KeyUseDecryption}, Data: make([]byte, 32)}
	for i := range auk.Data {
		auk.Data[i] = pKey[i] ^ sKey[i]
	}

	return auk, nil
}
