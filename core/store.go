package core

import (
	"context"
	"time"
)

// UserStore persists users. Usernames are stored normalized; email
// lookups go through EmailStore.
type UserStore interface {
	CreateUser(ctx context.Context, u *User) error
	GetUser(ctx context.Context, id string) (*User, error)
	GetUserByUsername(ctx context.Context, username string) (*User, error)
	UpdateUser(ctx context.Context, u *User) error
	DeleteUser(ctx context.Context, id string) error
}

// EmailStore persists email addresses.
type EmailStore interface {
	CreateEmail(ctx context.Context, e *EmailAddress) error
	GetEmail(ctx context.Context, userID, email string) (*EmailAddress, error)
	GetEmailByID(ctx context.Context, id string) (*EmailAddress, error)
	// FindEmail looks up an address across all users (login, social match).
	FindEmail(ctx context.Context, email string) (*EmailAddress, error)
	GetEmailsForUser(ctx context.Context, userID string) ([]EmailAddress, error)
	UpdateEmail(ctx context.Context, e *EmailAddress) error
	DeleteEmail(ctx context.Context, id string) error
}

// SocialStore persists linked social accounts.
type SocialStore interface {
	GetSocialAccount(ctx context.Context, provider, uid string) (*SocialAccount, error)
	GetSocialAccountsForUser(ctx context.Context, userID string) ([]SocialAccount, error)
	CreateSocialAccount(ctx context.Context, a *SocialAccount) error
	UpdateSocialAccount(ctx context.Context, a *SocialAccount) error
	DeleteSocialAccount(ctx context.Context, id string) error
}

// TokenStore persists hashed one-time tokens.
type TokenStore interface {
	CreateToken(ctx context.Context, t *Token) error
	GetToken(ctx context.Context, keyHash string) (*Token, error)
	DeleteToken(ctx context.Context, keyHash string) error
	DeleteTokensForUser(ctx context.Context, userID, kind string) error
}

// SessionStore persists server-side sessions.
type SessionStore interface {
	CreateSession(ctx context.Context, s *Session) error
	GetSession(ctx context.Context, id string) (*Session, error)
	UpdateSession(ctx context.Context, s *Session) error
	DeleteSession(ctx context.Context, id string) error
	GetSessionsForUser(ctx context.Context, userID string) ([]Session, error)
	DeleteSessionsForUser(ctx context.Context, userID string) error
}

// MFAStore persists second-factor material.
type MFAStore interface {
	UpsertTOTP(ctx context.Context, t *TOTP) error
	GetTOTP(ctx context.Context, userID string) (*TOTP, error)
	DeleteTOTP(ctx context.Context, userID string) error

	CreateRecoveryCodes(ctx context.Context, userID string, hashes []string) error
	GetRecoveryCodes(ctx context.Context, userID string) ([]RecoveryCode, error)
	MarkRecoveryCodeUsed(ctx context.Context, id string, at time.Time) error
	DeleteRecoveryCodes(ctx context.Context, userID string) error

	CreatePasskey(ctx context.Context, p *Passkey) error
	GetPasskeysForUser(ctx context.Context, userID string) ([]Passkey, error)
	GetPasskey(ctx context.Context, credentialID string) (*Passkey, error)
	UpdatePasskey(ctx context.Context, p *Passkey) error
	DeletePasskey(ctx context.Context, id string) error
}

// Storer is the full storage contract. A backend may embed
// UnimplementedStorer and override only what it supports; enabled
// features are checked against the store's capabilities.
type Storer interface {
	UserStore
	EmailStore
	SocialStore
	TokenStore
	SessionStore
	MFAStore
}

// UnimplementedStorer panics with a clear message for every method. Embed
// it in custom stores to satisfy the interface while implementing only
// the parts you need.
type UnimplementedStorer struct{}

func (UnimplementedStorer) CreateUser(context.Context, *User) error { return errUnsupported() }
func (UnimplementedStorer) GetUser(context.Context, string) (*User, error) {
	return nil, errUnsupported()
}
func (UnimplementedStorer) GetUserByUsername(context.Context, string) (*User, error) {
	return nil, errUnsupported()
}
func (UnimplementedStorer) UpdateUser(context.Context, *User) error  { return errUnsupported() }
func (UnimplementedStorer) DeleteUser(context.Context, string) error { return errUnsupported() }

func (UnimplementedStorer) CreateEmail(context.Context, *EmailAddress) error { return errUnsupported() }
func (UnimplementedStorer) GetEmail(context.Context, string, string) (*EmailAddress, error) {
	return nil, errUnsupported()
}
func (UnimplementedStorer) GetEmailByID(context.Context, string) (*EmailAddress, error) {
	return nil, errUnsupported()
}
func (UnimplementedStorer) FindEmail(context.Context, string) (*EmailAddress, error) {
	return nil, errUnsupported()
}
func (UnimplementedStorer) GetEmailsForUser(context.Context, string) ([]EmailAddress, error) {
	return nil, errUnsupported()
}
func (UnimplementedStorer) UpdateEmail(context.Context, *EmailAddress) error { return errUnsupported() }
func (UnimplementedStorer) DeleteEmail(context.Context, string) error        { return errUnsupported() }

func (UnimplementedStorer) GetSocialAccount(context.Context, string, string) (*SocialAccount, error) {
	return nil, errUnsupported()
}
func (UnimplementedStorer) GetSocialAccountsForUser(context.Context, string) ([]SocialAccount, error) {
	return nil, errUnsupported()
}
func (UnimplementedStorer) CreateSocialAccount(context.Context, *SocialAccount) error {
	return errUnsupported()
}
func (UnimplementedStorer) UpdateSocialAccount(context.Context, *SocialAccount) error {
	return errUnsupported()
}
func (UnimplementedStorer) DeleteSocialAccount(context.Context, string) error {
	return errUnsupported()
}

func (UnimplementedStorer) CreateToken(context.Context, *Token) error { return errUnsupported() }
func (UnimplementedStorer) GetToken(context.Context, string) (*Token, error) {
	return nil, errUnsupported()
}
func (UnimplementedStorer) DeleteToken(context.Context, string) error { return errUnsupported() }
func (UnimplementedStorer) DeleteTokensForUser(context.Context, string, string) error {
	return errUnsupported()
}

func (UnimplementedStorer) CreateSession(context.Context, *Session) error { return errUnsupported() }
func (UnimplementedStorer) GetSession(context.Context, string) (*Session, error) {
	return nil, errUnsupported()
}
func (UnimplementedStorer) UpdateSession(context.Context, *Session) error { return errUnsupported() }
func (UnimplementedStorer) DeleteSession(context.Context, string) error   { return errUnsupported() }
func (UnimplementedStorer) GetSessionsForUser(context.Context, string) ([]Session, error) {
	return nil, errUnsupported()
}
func (UnimplementedStorer) DeleteSessionsForUser(context.Context, string) error {
	return errUnsupported()
}

func (UnimplementedStorer) UpsertTOTP(context.Context, *TOTP) error { return errUnsupported() }
func (UnimplementedStorer) GetTOTP(context.Context, string) (*TOTP, error) {
	return nil, errUnsupported()
}
func (UnimplementedStorer) DeleteTOTP(context.Context, string) error { return errUnsupported() }
func (UnimplementedStorer) CreateRecoveryCodes(context.Context, string, []string) error {
	return errUnsupported()
}
func (UnimplementedStorer) GetRecoveryCodes(context.Context, string) ([]RecoveryCode, error) {
	return nil, errUnsupported()
}
func (UnimplementedStorer) MarkRecoveryCodeUsed(context.Context, string, time.Time) error {
	return errUnsupported()
}
func (UnimplementedStorer) DeleteRecoveryCodes(context.Context, string) error {
	return errUnsupported()
}
func (UnimplementedStorer) CreatePasskey(context.Context, *Passkey) error { return errUnsupported() }
func (UnimplementedStorer) GetPasskeysForUser(context.Context, string) ([]Passkey, error) {
	return nil, errUnsupported()
}
func (UnimplementedStorer) GetPasskey(context.Context, string) (*Passkey, error) {
	return nil, errUnsupported()
}
func (UnimplementedStorer) UpdatePasskey(context.Context, *Passkey) error { return errUnsupported() }
func (UnimplementedStorer) DeletePasskey(context.Context, string) error   { return errUnsupported() }

func errUnsupported() error {
	return WithStatus(501, errNotImplemented{})
}

type errNotImplemented struct{}

func (errNotImplemented) Error() string {
	return "storage backend does not implement this feature"
}
