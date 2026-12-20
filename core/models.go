package core

import "time"

// User is the framework-agnostic user model. All storage backends map
// their rows onto this struct.
type User struct {
	ID        string     `json:"id"`
	Username  string     `json:"username"`
	Password  string     `json:"-"` // Argon2id PHC string; empty for social-only accounts
	IsAdmin   bool       `json:"is_admin"`
	LastLogin *time.Time `json:"last_login,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// EmailAddress is one verified/unverified email belonging to a user.
// Allauth supports multiple addresses per user with a single primary.
type EmailAddress struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	Email     string    `json:"email"` // normalized (lower case)
	Verified  bool      `json:"verified"`
	Primary   bool      `json:"primary"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// SocialAccount links a third-party identity (provider + provider-uid)
// to a local user.
type SocialAccount struct {
	ID        string         `json:"id"`
	UserID    string         `json:"user_id"`
	Provider  string         `json:"provider"`
	UID       string         `json:"uid"`
	ExtraData map[string]any `json:"extra_data,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
}

// SocialLink is a login button target for the auth templates.
type SocialLink struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	URL   string `json:"url"`
}

// Token kinds.
const (
	TokenConfirmEmail    = "confirm_email"
	TokenResetPassword   = "reset_password"
	TokenChangeEmail     = "change_email"
	TokenLoginPasskey    = "login_passkey" // reserved for headless passkey flow
	TokenPasskeyRegister = "passkey_reg"
)

// Token is a one-time key used by email verification, password reset,
// passkey ceremonies and API flows. Keys are stored hashed.
type Token struct {
	Key       string     `json:"-"` // SHA-256 hex digest
	UserID    string     `json:"user_id"`
	Kind      string     `json:"kind"`
	Email     string     `json:"email,omitempty"`
	ExpiresAt time.Time  `json:"expires_at"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// Session is a server-side session. The session ID (cookie value) is a
// 256-bit random value; Data holds flash messages, CSRF token and
// in-progress flow state (pending MFA, social state, passkey challenges).
type Session struct {
	ID             string            `json:"id"`
	UserID         string            `json:"user_id,omitempty"`
	ImpersonatorID string            `json:"impersonator_id,omitempty"`
	Agent          string            `json:"agent,omitempty"`
	IP             string            `json:"ip,omitempty"`
	Data           map[string]string `json:"data,omitempty"`
	ExpiresAt      time.Time         `json:"expires_at"`
	LastSeenAt     time.Time         `json:"last_seen_at"`
	CreatedAt      time.Time         `json:"created_at"`
}

// Well-known session data keys.
const (
	SessCSRF          = "_csrf"
	SessFlashSuccess  = "flash_success"
	SessFlashError    = "flash_error"
	SessMFAPending    = "mfa_pending_user" // user id pending second factor
	SessSocialState   = "social_state"
	SessSocialConnect = "social_connect"
	SessNext          = "login_next" // where to go once a multi-step login completes
	SessWebAuthnReg   = "webauthn_reg"
	SessWebAuthnLogin = "webauthn_login"
)

// Get returns a data value for the session.
func (s *Session) Get(key string) string {
	if s.Data == nil {
		return ""
	}
	return s.Data[key]
}

// Set writes a data value.
func (s *Session) Set(key, value string) {
	if s.Data == nil {
		s.Data = map[string]string{}
	}
	s.Data[key] = value
}

// Unset removes a data value.
func (s *Session) Unset(key string) {
	delete(s.Data, key)
}

// TOTP is a time-based one-time password enrollment. Unconfirmed
// enrollments exist between setup and first verified code.
type TOTP struct {
	UserID    string    `json:"user_id"`
	Secret    string    `json:"-"` // base32, no padding
	Confirmed bool      `json:"confirmed"`
	CreatedAt time.Time `json:"created_at"`
}

// RecoveryCode is a single-use fallback code for MFA login.
type RecoveryCode struct {
	ID        string     `json:"id"`
	UserID    string     `json:"user_id"`
	CodeHash  string     `json:"-"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// Passkey is a stored WebAuthn credential.
type Passkey struct {
	ID              string     `json:"id"`
	UserID          string     `json:"user_id"`
	CredentialID    string     `json:"credential_id"` // base64
	PublicKey       []byte     `json:"-"`
	AttestationType string     `json:"attestation_type"`
	Transport       string     `json:"transport,omitempty"`
	AAGUID          string     `json:"aaguid"`
	SignCount       uint32     `json:"sign_count"`
	CloneWarning    bool       `json:"clone_warning"`
	BackupEligible  bool       `json:"backup_eligible"` // synced passkey (iCloud, Google...); fixed at registration
	BackupState     bool       `json:"backup_state"`
	Name            string     `json:"name"`
	CreatedAt       time.Time  `json:"created_at"`
	LastUsedAt      *time.Time `json:"last_used_at,omitempty"`
}
