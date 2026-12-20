package gormstore

import (
	"database/sql/driver"
	"encoding/json"
	"errors"

	"github.com/mrmhthegreat/allauth-go/core"
)

// Map is a JSON-backed map column (works on SQLite/Postgres/MySQL text
// columns).
type Map map[string]string

// Value implements driver.Valuer.
func (m Map) Value() (driver.Value, error) {
	if m == nil {
		return "{}", nil
	}
	b, err := json.Marshal(m)
	return string(b), err
}

// Scan implements sql.Scanner.
func (m *Map) Scan(v any) error {
	switch data := v.(type) {
	case []byte:
		return m.unmarshal(string(data))
	case string:
		return m.unmarshal(data)
	case nil:
		*m = Map{}
		return nil
	}
	return errors.New("gormstore: unsupported map scan type")
}

func (m *Map) unmarshal(s string) error {
	if s == "" {
		*m = Map{}
		return nil
	}
	out := map[string]string{}
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		// tolerate legacy free-form JSON (extra_data)
		var any_ map[string]any
		if err2 := json.Unmarshal([]byte(s), &any_); err2 != nil {
			return err
		}
		for k, v := range any_ {
			if str, ok := v.(string); ok {
				out[k] = str
			} else {
				b, _ := json.Marshal(v)
				out[k] = string(b)
			}
		}
	}
	*m = out
	return nil
}

// ExtraMap is a JSON-backed map[string]any for social extra data.
type ExtraMap map[string]any

// Value implements driver.Valuer.
func (m ExtraMap) Value() (driver.Value, error) {
	if m == nil {
		return "{}", nil
	}
	b, err := json.Marshal(m)
	return string(b), err
}

// Scan implements sql.Scanner.
func (m *ExtraMap) Scan(v any) error {
	switch data := v.(type) {
	case []byte:
		return json.Unmarshal(data, m)
	case string:
		return json.Unmarshal([]byte(data), m)
	}
	return errors.New("gormstore: unsupported extra map scan type")
}

func emailOut(row EmailAddress) *core.EmailAddress {
	return &core.EmailAddress{
		ID: row.ID, UserID: row.UserID, Email: row.Email,
		Verified: row.Verified, Primary: row.Primary,
		CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt,
	}
}

func passkeyOut(row Passkey) *core.Passkey {
	return &core.Passkey{
		ID: row.ID, UserID: row.UserID, CredentialID: row.CredentialID,
		PublicKey: row.PublicKey, AttestationType: row.AttestationType,
		Transport: row.Transport, AAGUID: row.AAGUID,
		SignCount: row.SignCount, CloneWarning: row.CloneWarning,
		BackupEligible: row.BackupEligible, BackupState: row.BackupState,
		Name: row.Name, CreatedAt: row.CreatedAt, LastUsedAt: row.LastUsedAt,
	}
}
