package zpcrypto

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
)

type VaultType string

const (
	VaultTypePrivate VaultType = "P"
)

type Vault struct {
	ID          uuid.UUID      `json:"id"`
	Type        VaultType      `json:"type"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	EncVaultKey *Key           `json:"enc_vault_key"`
	EncAttrs    *CipherMessage `json:"enc_attrs"`
}

type VaultAttrs struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Type        VaultType `json:"type"`
}

var (
	ErrNoVaultAttributes = errors.New("no vault attributes found")
)

func (v *Vault) Attrs(key *Key) (*VaultAttrs, error) {
	if v.EncAttrs == nil {
		return nil, ErrNoVaultAttributes
	}
	if key == nil {
		return nil, errors.New("no key provided")
	}
	decrypted, err := key.DecryptData(v.EncAttrs)
	if err != nil {
		return nil, err
	}
	var attrs VaultAttrs
	if err := json.Unmarshal(decrypted, &attrs); err != nil {
		return nil, err
	}
	return &attrs, nil
}

func (v *Vault) SetAttrs(attrs *VaultAttrs, key *Key) error {
	if attrs == nil {
		return ErrNoVaultAttributes
	}
	if key == nil {
		return errors.New("no key provided")
	}
	data, err := json.Marshal(attrs)
	if err != nil {
		return err
	}
	cipherMsg, err := key.EncryptData(data)
	if err != nil {
		return err
	}
	v.EncAttrs = cipherMsg
	return nil
}

func (v *Vault) DecryptVaultKey(pk *Key) (*Key, error) {
	if v.EncVaultKey == nil {
		return nil, errors.New("no encrypted vault key found")
	}
	if pk == nil {
		return nil, errors.New("no key provided")
	}
	decryptedKey := *v.EncVaultKey
	err := UnwrapKey(pk, &decryptedKey)
	if err != nil {
		return nil, err
	}
	return &decryptedKey, nil
}
