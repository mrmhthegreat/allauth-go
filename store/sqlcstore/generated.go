// Code in this file mirrors what `sqlc generate` emits for
// queries.sql (SQLite engine). It is committed so that applications
// can build without the sqlc toolchain. Regenerate with:
//
//	sqlc generate -f sqlc.yaml
//
// after editing schema.sql or queries.sql.

package sqlcstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// DBTX is the database/sql interface sqlc programs against; *sql.DB and
// *sql.Tx both satisfy it.
type DBTX interface {
	ExecContext(context.Context, string, ...interface{}) (sql.Result, error)
	QueryContext(context.Context, string, ...interface{}) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...interface{}) *sql.Row
}

func New(db DBTX) *Queries {
	return &Queries{db: db}
}

// Queries carries the connection for all generated methods.
type Queries struct {
	db DBTX
}

// User row.
type User struct {
	ID        string
	Username  string
	Password  string
	IsAdmin   bool
	LastLogin sql.NullTime
	CreatedAt time.Time
	UpdatedAt time.Time
}

// EmailAddress row.
type EmailAddress struct {
	ID        string
	UserID    string
	Email     string
	Verified  bool
	Primary   bool
	CreatedAt time.Time
	UpdatedAt time.Time
}

// SocialAccount row.
type SocialAccount struct {
	ID        string
	UserID    string
	Provider  string
	UID       string
	ExtraData string
	CreatedAt time.Time
}

// Token row.
type Token struct {
	Key       string
	UserID    string
	Kind      string
	Email     string
	ExpiresAt time.Time
	UsedAt    sql.NullTime
	CreatedAt time.Time
}

// Session row.
type Session struct {
	ID             string
	UserID         string
	ImpersonatorID string
	Agent          string
	IP             string
	Data           string
	ExpiresAt      time.Time
	LastSeenAt     time.Time
	CreatedAt      time.Time
}

// Totp row.
type Totp struct {
	UserID    string
	Secret    string
	Confirmed bool
	CreatedAt time.Time
}

// RecoveryCode row.
type RecoveryCode struct {
	ID        string
	UserID    string
	CodeHash  string
	UsedAt    sql.NullTime
	CreatedAt time.Time
}

// Passkey row.
type Passkey struct {
	ID              string
	UserID          string
	CredentialID    string
	PublicKey       []byte
	AttestationType string
	Transport       string
	Aaguid          string
	SignCount       int64
	CloneWarning    bool
	Name            string
	CreatedAt       time.Time
	LastUsedAt      sql.NullTime
	BackupEligible  bool
	BackupState     bool
}

const createUser = `-- name: CreateUser :exec
INSERT INTO users (id, username, password, is_admin, last_login, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
`

func (q *Queries) CreateUser(ctx context.Context, arg User) error {
	_, err := q.db.ExecContext(ctx, createUser,
		arg.ID, arg.Username, arg.Password, arg.IsAdmin, arg.LastLogin, arg.CreatedAt, arg.UpdatedAt)
	return err
}

const getUser = `-- name: GetUser :one
SELECT id, username, password, is_admin, last_login, created_at, updated_at FROM users WHERE id = ?
`

func (q *Queries) GetUser(ctx context.Context, id string) (User, error) {
	row := q.db.QueryRowContext(ctx, getUser, id)
	var i User
	err := row.Scan(&i.ID, &i.Username, &i.Password, &i.IsAdmin, &i.LastLogin, &i.CreatedAt, &i.UpdatedAt)
	return i, err
}

const getUserByUsername = `-- name: GetUserByUsername :one
SELECT id, username, password, is_admin, last_login, created_at, updated_at FROM users WHERE username = ?
`

func (q *Queries) GetUserByUsername(ctx context.Context, username string) (User, error) {
	row := q.db.QueryRowContext(ctx, getUserByUsername, username)
	var i User
	err := row.Scan(&i.ID, &i.Username, &i.Password, &i.IsAdmin, &i.LastLogin, &i.CreatedAt, &i.UpdatedAt)
	return i, err
}

const updateUser = `-- name: UpdateUser :exec
UPDATE users SET username = ?, password = ?, is_admin = ?, last_login = ?, updated_at = ? WHERE id = ?
`

func (q *Queries) UpdateUser(ctx context.Context, arg User) error {
	_, err := q.db.ExecContext(ctx, updateUser,
		arg.Username, arg.Password, arg.IsAdmin, arg.LastLogin, arg.UpdatedAt, arg.ID)
	return err
}

const deleteUser = `-- name: DeleteUser :exec
DELETE FROM users WHERE id = ?
`

func (q *Queries) DeleteUser(ctx context.Context, id string) error {
	_, err := q.db.ExecContext(ctx, deleteUser, id)
	return err
}

const createEmail = `-- name: CreateEmail :exec
INSERT INTO email_addresses (id, user_id, email, verified, "primary", created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
`

func (q *Queries) CreateEmail(ctx context.Context, arg EmailAddress) error {
	_, err := q.db.ExecContext(ctx, createEmail,
		arg.ID, arg.UserID, arg.Email, arg.Verified, arg.Primary, arg.CreatedAt, arg.UpdatedAt)
	return err
}

const getEmail = `-- name: GetEmail :one
SELECT id, user_id, email, verified, "primary", created_at, updated_at FROM email_addresses WHERE user_id = ? AND email = ?
`

func (q *Queries) GetEmail(ctx context.Context, userID, email string) (EmailAddress, error) {
	row := q.db.QueryRowContext(ctx, getEmail, userID, email)
	var i EmailAddress
	err := row.Scan(&i.ID, &i.UserID, &i.Email, &i.Verified, &i.Primary, &i.CreatedAt, &i.UpdatedAt)
	return i, err
}

const getEmailByID = `-- name: GetEmailByID :one
SELECT id, user_id, email, verified, "primary", created_at, updated_at FROM email_addresses WHERE id = ?
`

func (q *Queries) GetEmailByID(ctx context.Context, id string) (EmailAddress, error) {
	row := q.db.QueryRowContext(ctx, getEmailByID, id)
	var i EmailAddress
	err := row.Scan(&i.ID, &i.UserID, &i.Email, &i.Verified, &i.Primary, &i.CreatedAt, &i.UpdatedAt)
	return i, err
}

const findEmail = `-- name: FindEmail :one
SELECT id, user_id, email, verified, "primary", created_at, updated_at FROM email_addresses WHERE email = ?
`

func (q *Queries) FindEmail(ctx context.Context, email string) (EmailAddress, error) {
	row := q.db.QueryRowContext(ctx, findEmail, email)
	var i EmailAddress
	err := row.Scan(&i.ID, &i.UserID, &i.Email, &i.Verified, &i.Primary, &i.CreatedAt, &i.UpdatedAt)
	return i, err
}

const getEmailsForUser = `-- name: GetEmailsForUser :many
SELECT id, user_id, email, verified, "primary", created_at, updated_at FROM email_addresses WHERE user_id = ? ORDER BY "primary" DESC
`

func (q *Queries) GetEmailsForUser(ctx context.Context, userID string) ([]EmailAddress, error) {
	rows, err := q.db.QueryContext(ctx, getEmailsForUser, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []EmailAddress
	for rows.Next() {
		var i EmailAddress
		if err := rows.Scan(&i.ID, &i.UserID, &i.Email, &i.Verified, &i.Primary, &i.CreatedAt, &i.UpdatedAt); err != nil {
			return nil, err
		}
		items = append(items, i)
	}
	return items, rows.Err()
}

const updateEmail = `-- name: UpdateEmail :exec
UPDATE email_addresses SET verified = ?, "primary" = ?, updated_at = ? WHERE id = ?
`

func (q *Queries) UpdateEmail(ctx context.Context, arg EmailAddress) error {
	_, err := q.db.ExecContext(ctx, updateEmail, arg.Verified, arg.Primary, arg.UpdatedAt, arg.ID)
	return err
}

const deleteEmail = `-- name: DeleteEmail :exec
DELETE FROM email_addresses WHERE id = ?
`

func (q *Queries) DeleteEmail(ctx context.Context, id string) error {
	_, err := q.db.ExecContext(ctx, deleteEmail, id)
	return err
}

const getSocialAccount = `-- name: GetSocialAccount :one
SELECT id, user_id, provider, uid, extra_data, created_at FROM social_accounts WHERE provider = ? AND uid = ?
`

func (q *Queries) GetSocialAccount(ctx context.Context, provider, uid string) (SocialAccount, error) {
	row := q.db.QueryRowContext(ctx, getSocialAccount, provider, uid)
	var i SocialAccount
	err := row.Scan(&i.ID, &i.UserID, &i.Provider, &i.UID, &i.ExtraData, &i.CreatedAt)
	return i, err
}

const getSocialAccountsForUser = `-- name: GetSocialAccountsForUser :many
SELECT id, user_id, provider, uid, extra_data, created_at FROM social_accounts WHERE user_id = ?
`

func (q *Queries) GetSocialAccountsForUser(ctx context.Context, userID string) ([]SocialAccount, error) {
	rows, err := q.db.QueryContext(ctx, getSocialAccountsForUser, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []SocialAccount
	for rows.Next() {
		var i SocialAccount
		if err := rows.Scan(&i.ID, &i.UserID, &i.Provider, &i.UID, &i.ExtraData, &i.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, i)
	}
	return items, rows.Err()
}

const createSocialAccount = `-- name: CreateSocialAccount :exec
INSERT INTO social_accounts (id, user_id, provider, uid, extra_data, created_at)
VALUES (?, ?, ?, ?, ?, ?)
`

func (q *Queries) CreateSocialAccount(ctx context.Context, arg SocialAccount) error {
	_, err := q.db.ExecContext(ctx, createSocialAccount,
		arg.ID, arg.UserID, arg.Provider, arg.UID, arg.ExtraData, arg.CreatedAt)
	return err
}

const updateSocialAccount = `-- name: UpdateSocialAccount :exec
UPDATE social_accounts SET extra_data = ? WHERE id = ?
`

func (q *Queries) UpdateSocialAccount(ctx context.Context, extraData, id string) error {
	_, err := q.db.ExecContext(ctx, updateSocialAccount, extraData, id)
	return err
}

const deleteSocialAccount = `-- name: DeleteSocialAccount :exec
DELETE FROM social_accounts WHERE id = ?
`

func (q *Queries) DeleteSocialAccount(ctx context.Context, id string) error {
	_, err := q.db.ExecContext(ctx, deleteSocialAccount, id)
	return err
}

const createToken = `-- name: CreateToken :exec
INSERT INTO tokens (key, user_id, kind, email, expires_at, used_at, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
`

func (q *Queries) CreateToken(ctx context.Context, arg Token) error {
	_, err := q.db.ExecContext(ctx, createToken,
		arg.Key, arg.UserID, arg.Kind, arg.Email, arg.ExpiresAt, arg.UsedAt, arg.CreatedAt)
	return err
}

const getToken = `-- name: GetToken :one
SELECT key, user_id, kind, email, expires_at, used_at, created_at FROM tokens WHERE key = ?
`

func (q *Queries) GetToken(ctx context.Context, key string) (Token, error) {
	row := q.db.QueryRowContext(ctx, getToken, key)
	var i Token
	err := row.Scan(&i.Key, &i.UserID, &i.Kind, &i.Email, &i.ExpiresAt, &i.UsedAt, &i.CreatedAt)
	return i, err
}

const deleteToken = `-- name: DeleteToken :exec
DELETE FROM tokens WHERE key = ?
`

func (q *Queries) DeleteToken(ctx context.Context, key string) error {
	_, err := q.db.ExecContext(ctx, deleteToken, key)
	return err
}

const deleteTokensForUser = `-- name: DeleteTokensForUser :exec
DELETE FROM tokens WHERE user_id = ? AND ? = ''
`

func (q *Queries) DeleteTokensForUser(ctx context.Context, userID, kind string) error {
	_, err := q.db.ExecContext(ctx, deleteTokensForUser, userID, kind)
	return err
}

const deleteTokensForUserKind = `-- name: DeleteTokensForUserKind :exec
DELETE FROM tokens WHERE user_id = ? AND kind = ?
`

func (q *Queries) DeleteTokensForUserKind(ctx context.Context, userID, kind string) error {
	_, err := q.db.ExecContext(ctx, deleteTokensForUserKind, userID, kind)
	return err
}

const createSession = `-- name: CreateSession :exec
INSERT INTO sessions (id, user_id, impersonator_id, agent, ip, data, expires_at, last_seen_at, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
`

func (q *Queries) CreateSession(ctx context.Context, arg Session) error {
	_, err := q.db.ExecContext(ctx, createSession,
		arg.ID, arg.UserID, arg.ImpersonatorID, arg.Agent, arg.IP, arg.Data,
		arg.ExpiresAt, arg.LastSeenAt, arg.CreatedAt)
	return err
}

const getSession = `-- name: GetSession :one
SELECT id, user_id, impersonator_id, agent, ip, data, expires_at, last_seen_at, created_at FROM sessions WHERE id = ?
`

func (q *Queries) GetSession(ctx context.Context, id string) (Session, error) {
	row := q.db.QueryRowContext(ctx, getSession, id)
	var i Session
	err := row.Scan(&i.ID, &i.UserID, &i.ImpersonatorID, &i.Agent, &i.IP, &i.Data,
		&i.ExpiresAt, &i.LastSeenAt, &i.CreatedAt)
	return i, err
}

const updateSession = `-- name: UpdateSession :exec
UPDATE sessions SET user_id = ?, impersonator_id = ?, data = ?, expires_at = ?, last_seen_at = ? WHERE id = ?
`

func (q *Queries) UpdateSession(ctx context.Context, arg Session) error {
	_, err := q.db.ExecContext(ctx, updateSession,
		arg.UserID, arg.ImpersonatorID, arg.Data, arg.ExpiresAt, arg.LastSeenAt, arg.ID)
	return err
}

const deleteSession = `-- name: DeleteSession :exec
DELETE FROM sessions WHERE id = ?
`

func (q *Queries) DeleteSession(ctx context.Context, id string) error {
	_, err := q.db.ExecContext(ctx, deleteSession, id)
	return err
}

const getSessionsForUser = `-- name: GetSessionsForUser :many
SELECT id, user_id, impersonator_id, agent, ip, data, expires_at, last_seen_at, created_at FROM sessions WHERE user_id = ? ORDER BY created_at DESC
`

func (q *Queries) GetSessionsForUser(ctx context.Context, userID string) ([]Session, error) {
	rows, err := q.db.QueryContext(ctx, getSessionsForUser, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []Session
	for rows.Next() {
		var i Session
		if err := rows.Scan(&i.ID, &i.UserID, &i.ImpersonatorID, &i.Agent, &i.IP, &i.Data,
			&i.ExpiresAt, &i.LastSeenAt, &i.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, i)
	}
	return items, rows.Err()
}

const deleteSessionsForUser = `-- name: DeleteSessionsForUser :exec
DELETE FROM sessions WHERE user_id = ?
`

func (q *Queries) DeleteSessionsForUser(ctx context.Context, userID string) error {
	_, err := q.db.ExecContext(ctx, deleteSessionsForUser, userID)
	return err
}

const upsertTOTP = `-- name: UpsertTOTP :exec
INSERT INTO totps (user_id, secret, confirmed, created_at) VALUES (?, ?, ?, ?)
ON CONFLICT(user_id) DO UPDATE SET secret = excluded.secret, confirmed = excluded.confirmed
`

func (q *Queries) UpsertTOTP(ctx context.Context, arg Totp) error {
	_, err := q.db.ExecContext(ctx, upsertTOTP, arg.UserID, arg.Secret, arg.Confirmed, arg.CreatedAt)
	return err
}

const getTOTP = `-- name: GetTOTP :one
SELECT user_id, secret, confirmed, created_at FROM totps WHERE user_id = ?
`

func (q *Queries) GetTOTP(ctx context.Context, userID string) (Totp, error) {
	row := q.db.QueryRowContext(ctx, getTOTP, userID)
	var i Totp
	err := row.Scan(&i.UserID, &i.Secret, &i.Confirmed, &i.CreatedAt)
	return i, err
}

const deleteTOTP = `-- name: DeleteTOTP :exec
DELETE FROM totps WHERE user_id = ?
`

func (q *Queries) DeleteTOTP(ctx context.Context, userID string) error {
	_, err := q.db.ExecContext(ctx, deleteTOTP, userID)
	return err
}

const createRecoveryCodes = `-- name: CreateRecoveryCodes :exec
INSERT INTO recovery_codes (id, user_id, code_hash, used_at, created_at)
VALUES (?, ?, ?, ?, ?)
`

func (q *Queries) CreateRecoveryCodes(ctx context.Context, arg RecoveryCode) error {
	_, err := q.db.ExecContext(ctx, createRecoveryCodes,
		arg.ID, arg.UserID, arg.CodeHash, arg.UsedAt, arg.CreatedAt)
	return err
}

const getRecoveryCodes = `-- name: GetRecoveryCodes :many
SELECT id, user_id, code_hash, used_at, created_at FROM recovery_codes WHERE user_id = ?
`

func (q *Queries) GetRecoveryCodes(ctx context.Context, userID string) ([]RecoveryCode, error) {
	rows, err := q.db.QueryContext(ctx, getRecoveryCodes, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []RecoveryCode
	for rows.Next() {
		var i RecoveryCode
		if err := rows.Scan(&i.ID, &i.UserID, &i.CodeHash, &i.UsedAt, &i.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, i)
	}
	return items, rows.Err()
}

const markRecoveryCodeUsed = `-- name: MarkRecoveryCodeUsed :execrows
UPDATE recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL
`

func (q *Queries) MarkRecoveryCodeUsed(ctx context.Context, usedAt time.Time, id string) (int64, error) {
	result, err := q.db.ExecContext(ctx, markRecoveryCodeUsed, usedAt, id)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

const deleteRecoveryCodes = `-- name: DeleteRecoveryCodes :exec
DELETE FROM recovery_codes WHERE user_id = ?
`

func (q *Queries) DeleteRecoveryCodes(ctx context.Context, userID string) error {
	_, err := q.db.ExecContext(ctx, deleteRecoveryCodes, userID)
	return err
}

const createPasskey = `-- name: CreatePasskey :exec
INSERT INTO passkeys (id, user_id, credential_id, public_key, attestation_type, transport, aaguid, sign_count, clone_warning, name, created_at, last_used_at, backup_eligible, backup_state)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`

func (q *Queries) CreatePasskey(ctx context.Context, arg Passkey) error {
	_, err := q.db.ExecContext(ctx, createPasskey,
		arg.ID, arg.UserID, arg.CredentialID, arg.PublicKey, arg.AttestationType,
		arg.Transport, arg.Aaguid, arg.SignCount, arg.CloneWarning, arg.Name,
		arg.CreatedAt, arg.LastUsedAt, arg.BackupEligible, arg.BackupState)
	return err
}

const getPasskeysForUser = `-- name: GetPasskeysForUser :many
SELECT id, user_id, credential_id, public_key, attestation_type, transport, aaguid, sign_count, clone_warning, name, created_at, last_used_at, backup_eligible, backup_state FROM passkeys WHERE user_id = ?
`

func (q *Queries) GetPasskeysForUser(ctx context.Context, userID string) ([]Passkey, error) {
	rows, err := q.db.QueryContext(ctx, getPasskeysForUser, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []Passkey
	for rows.Next() {
		var i Passkey
		if err := rows.Scan(&i.ID, &i.UserID, &i.CredentialID, &i.PublicKey,
			&i.AttestationType, &i.Transport, &i.Aaguid, &i.SignCount,
			&i.CloneWarning, &i.Name, &i.CreatedAt, &i.LastUsedAt,
			&i.BackupEligible, &i.BackupState); err != nil {
			return nil, err
		}
		items = append(items, i)
	}
	return items, rows.Err()
}

const getPasskey = `-- name: GetPasskey :one
SELECT id, user_id, credential_id, public_key, attestation_type, transport, aaguid, sign_count, clone_warning, name, created_at, last_used_at, backup_eligible, backup_state FROM passkeys WHERE credential_id = ?
`

func (q *Queries) GetPasskey(ctx context.Context, credentialID string) (Passkey, error) {
	row := q.db.QueryRowContext(ctx, getPasskey, credentialID)
	var i Passkey
	err := row.Scan(&i.ID, &i.UserID, &i.CredentialID, &i.PublicKey,
		&i.AttestationType, &i.Transport, &i.Aaguid, &i.SignCount,
		&i.CloneWarning, &i.Name, &i.CreatedAt, &i.LastUsedAt,
		&i.BackupEligible, &i.BackupState)
	return i, err
}

const updatePasskey = `-- name: UpdatePasskey :exec
UPDATE passkeys SET sign_count = ?, clone_warning = ?, last_used_at = ?, backup_state = ? WHERE id = ?
`

func (q *Queries) UpdatePasskey(ctx context.Context, arg Passkey) error {
	_, err := q.db.ExecContext(ctx, updatePasskey, arg.SignCount, arg.CloneWarning, arg.LastUsedAt, arg.BackupState, arg.ID)
	return err
}

const deletePasskey = `-- name: DeletePasskey :exec
DELETE FROM passkeys WHERE id = ?
`

func (q *Queries) DeletePasskey(ctx context.Context, id string) error {
	_, err := q.db.ExecContext(ctx, deletePasskey, id)
	return err
}

// marshalData encodes session data as JSON.
func marshalData(m map[string]string) string {
	if m == nil {
		return "{}"
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// unmarshalData decodes session JSON, tolerating empty values.
func unmarshalData(s string) map[string]string {
	out := map[string]string{}
	if s == "" {
		return out
	}
	_ = json.Unmarshal([]byte(s), &out)
	return out
}

// unmarshalExtra decodes social extra data (free-form JSON).
func unmarshalExtra(s string) map[string]any {
	out := map[string]any{}
	if s == "" {
		return out
	}
	_ = json.Unmarshal([]byte(s), &out)
	return out
}

// marshalExtra encodes social extra data.
func marshalExtra(m map[string]any) string {
	if m == nil {
		return "{}"
	}
	b, _ := json.Marshal(m)
	return string(b)
}
