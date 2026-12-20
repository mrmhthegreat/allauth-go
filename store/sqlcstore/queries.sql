-- allauth-go sqlc queries (SQLite dialect).
-- This file drives `sqlc generate` (see sqlc.yaml); the committed
-- generated.go mirrors its output so users do not need the sqlc
-- binary to build.

-- name: CreateUser :exec
INSERT INTO users (id, username, password, is_admin, last_login, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: GetUser :one
SELECT * FROM users WHERE id = ?;

-- name: GetUserByUsername :one
SELECT * FROM users WHERE username = ?;

-- name: UpdateUser :exec
UPDATE users SET username = ?, password = ?, is_admin = ?, last_login = ?, updated_at = ? WHERE id = ?;

-- name: DeleteUser :exec
DELETE FROM users WHERE id = ?;

-- name: CreateEmail :exec
INSERT INTO email_addresses (id, user_id, email, verified, "primary", created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: GetEmail :one
SELECT * FROM email_addresses WHERE user_id = ? AND email = ?;

-- name: GetEmailByID :one
SELECT * FROM email_addresses WHERE id = ?;

-- name: FindEmail :one
SELECT * FROM email_addresses WHERE email = ?;

-- name: GetEmailsForUser :many
SELECT * FROM email_addresses WHERE user_id = ? ORDER BY "primary" DESC;

-- name: UpdateEmail :exec
UPDATE email_addresses SET verified = ?, "primary" = ?, updated_at = ? WHERE id = ?;

-- name: DeleteEmail :exec
DELETE FROM email_addresses WHERE id = ?;

-- name: GetSocialAccount :one
SELECT * FROM social_accounts WHERE provider = ? AND uid = ?;

-- name: GetSocialAccountsForUser :many
SELECT * FROM social_accounts WHERE user_id = ?;

-- name: CreateSocialAccount :exec
INSERT INTO social_accounts (id, user_id, provider, uid, extra_data, created_at)
VALUES (?, ?, ?, ?, ?, ?);

-- name: UpdateSocialAccount :exec
UPDATE social_accounts SET extra_data = ? WHERE id = ?;

-- name: DeleteSocialAccount :exec
DELETE FROM social_accounts WHERE id = ?;

-- name: CreateToken :exec
INSERT INTO tokens (key, user_id, kind, email, expires_at, used_at, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: GetToken :one
SELECT * FROM tokens WHERE key = ?;

-- name: DeleteToken :exec
DELETE FROM tokens WHERE key = ?;

-- name: DeleteTokensForUser :exec
DELETE FROM tokens WHERE user_id = ? AND ? = '';

-- name: DeleteTokensForUserKind :exec
DELETE FROM tokens WHERE user_id = ? AND kind = ?;

-- name: CreateSession :exec
INSERT INTO sessions (id, user_id, impersonator_id, agent, ip, data, expires_at, last_seen_at, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetSession :one
SELECT * FROM sessions WHERE id = ?;

-- name: UpdateSession :exec
UPDATE sessions SET user_id = ?, impersonator_id = ?, data = ?, expires_at = ?, last_seen_at = ? WHERE id = ?;

-- name: DeleteSession :exec
DELETE FROM sessions WHERE id = ?;

-- name: GetSessionsForUser :many
SELECT * FROM sessions WHERE user_id = ? ORDER BY created_at DESC;

-- name: DeleteSessionsForUser :exec
DELETE FROM sessions WHERE user_id = ?;

-- name: UpsertTOTP :exec
INSERT INTO totps (user_id, secret, confirmed, created_at) VALUES (?, ?, ?, ?)
ON CONFLICT(user_id) DO UPDATE SET secret = excluded.secret, confirmed = excluded.confirmed;

-- name: GetTOTP :one
SELECT * FROM totps WHERE user_id = ?;

-- name: DeleteTOTP :exec
DELETE FROM totps WHERE user_id = ?;

-- name: CreateRecoveryCodes :exec
INSERT INTO recovery_codes (id, user_id, code_hash, used_at, created_at)
VALUES (?, ?, ?, ?, ?);

-- name: GetRecoveryCodes :many
SELECT * FROM recovery_codes WHERE user_id = ?;

-- name: MarkRecoveryCodeUsed :execrows
UPDATE recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL;

-- name: DeleteRecoveryCodes :exec
DELETE FROM recovery_codes WHERE user_id = ?;

-- name: CreatePasskey :exec
INSERT INTO passkeys (id, user_id, credential_id, public_key, attestation_type, transport, aaguid, sign_count, clone_warning, name, created_at, last_used_at, backup_eligible, backup_state)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetPasskeysForUser :many
SELECT * FROM passkeys WHERE user_id = ?;

-- name: GetPasskey :one
SELECT * FROM passkeys WHERE credential_id = ?;

-- name: UpdatePasskey :exec
UPDATE passkeys SET sign_count = ?, clone_warning = ?, last_used_at = ?, backup_state = ? WHERE id = ?;

-- name: DeletePasskey :exec
DELETE FROM passkeys WHERE id = ?;
