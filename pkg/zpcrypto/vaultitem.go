package zpcrypto

import (
	"encoding/json"

	"github.com/BradHacker/0password/pkg/ptr"
	"github.com/google/uuid"
)

type VaultItemOverview struct {
	ID      uuid.UUID `json:"id"`
	VaultID uuid.UUID `json:"vault_id"`
	Title   string    `json:"title"`
	URLs    []string  `json:"urls"`
	Tags    []string  `json:"tags"`
}

func (v *VaultItemOverview) Encrypt(key *Key) (*CipherMessage, error) {
	return encrypt(key, v)
}

func (v *VaultItemOverview) Decrypt(msg *CipherMessage, key *Key) error {
	return decrypt(msg, key, v)
}

type VaultItemDetails struct {
	ID       uuid.UUID                 `json:"id"`
	VaultID  uuid.UUID                 `json:"vault_id"`
	Fields   []VaultItemDetailsField   `json:"fields"`
	Sections []VaultItemDetailsSection `json:"sections"`
	Notes    string                    `json:"notes"`
}

type VaultItemFieldType string

const (
	VaultItemFieldText             VaultItemFieldType = "text"
	VaultItemFieldURL              VaultItemFieldType = "url"
	VaultItemFieldEmail            VaultItemFieldType = "email"
	VaultItemFieldAddress          VaultItemFieldType = "address"
	VaultItemFieldDate             VaultItemFieldType = "date"
	VaultItemFieldOTP              VaultItemFieldType = "one-time password"
	VaultItemFieldPassword         VaultItemFieldType = "password"
	VaultItemFieldPhone            VaultItemFieldType = "phone"
	VaultItemFieldSecurityQuestion VaultItemFieldType = "security question"
)

type VaultItemFieldDesignation string

var (
	VaultItemFieldDesignationUsername = ptr.To(VaultItemFieldDesignation("username"))
	VaultItemFieldDesignationPassword = ptr.To(VaultItemFieldDesignation("password"))
)

type VaultItemDetailsField struct {
	ID          uuid.UUID                  `json:"id"`
	Name        string                     `json:"name"`
	Value       string                     `json:"value"`
	Type        VaultItemFieldType         `json:"type"`
	Designation *VaultItemFieldDesignation `json:"designation,omitempty"`
}

type VaultItemDetailsSection struct {
	ID     uuid.UUID               `json:"id"`
	Name   string                  `json:"name"`
	Fields []VaultItemDetailsField `json:"fields"`
}

func (v *VaultItemDetails) Encrypt(key *Key) (*CipherMessage, error) {
	return encrypt(key, v)
}

func (v *VaultItemDetails) Decrypt(msg *CipherMessage, key *Key) error {
	return decrypt(msg, key, v)
}

func encrypt(key *Key, value any) (*CipherMessage, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return key.EncryptData(data)
}

func decrypt(msg *CipherMessage, key *Key, v any) error {
	decrypted, err := key.DecryptData(msg)
	if err != nil {
		return err
	}
	return json.Unmarshal(decrypted, v)
}
