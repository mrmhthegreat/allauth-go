package core

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Service is embedded by the account/social/mfa services; it carries the
// shared dependencies and small helpers used by every module.
type Service struct {
	Store     Storer
	Opts      *Options
	Templates *TemplateRenderer
	Responder *Responder
	Sessions  *SessionManager
}

// RouteDef is a route contributed by a module. Path is relative (e.g.
// "/login", "/social/login/{provider}"); the root package mounts each
// route under the HTML prefix and (where applicable) the API prefix
// with the right mode wrapper.
type RouteDef struct {
	Method string
	Path   string
	// JSON marks whether the route makes sense headless. Pages that are
	// pure HTML (e.g. the login form) only respond meaningfully via the
	// POST; their GET registers only in HTML mode.
	JSON    bool
	Handler func(w http.ResponseWriter, r *http.Request)
}

// PrimaryEmail returns the user's primary email address row.
func (s *Service) PrimaryEmail(ctx context.Context, userID string) (*EmailAddress, error) {
	emails, err := s.Store.GetEmailsForUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	for i := range emails {
		if emails[i].Primary {
			return &emails[i], nil
		}
	}
	return nil, ErrNoPrimaryEmail
}

// EmailVerified reports whether the given normalized address exists and
// is verified for the user.
func (s *Service) EmailVerified(ctx context.Context, userID, email string) bool {
	e, err := s.Store.GetEmail(ctx, userID, email)
	if err != nil {
		return false
	}
	return e.Verified
}

// SendEmail mails a rendered message.
func (s *Service) SendEmail(to, subject, body string, data map[string]any) {
	_ = s.Opts.Mailer.Send(MailMessage{To: to, Subject: subject, Body: body, Data: data})
}

// IssueToken creates and stores a one-time token of the given kind.
func (s *Service) IssueToken(ctx context.Context, userID, kind, email string, ttl time.Duration) (string, error) {
	key := GenerateToken(32)
	now := time.Now()
	t := &Token{
		Key:       HashToken(key),
		UserID:    userID,
		Kind:      kind,
		Email:     NormalizeEmail(email),
		ExpiresAt: now.Add(ttl),
		CreatedAt: now,
	}
	if err := s.Store.CreateToken(ctx, t); err != nil {
		return "", err
	}
	return key, nil
}

// ConsumeToken looks up, validates and deletes a one-time token.
// Expired tokens are removed and reported as not found.
func (s *Service) ConsumeToken(ctx context.Context, key, kind string) (*Token, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, ErrTokenNotFound
	}
	t, err := s.Store.GetToken(ctx, HashToken(key))
	if err != nil {
		return nil, ErrTokenNotFound
	}
	if t.UsedAt != nil || time.Now().After(t.ExpiresAt) {
		_ = s.Store.DeleteToken(ctx, t.Key)
		return nil, ErrTokenExpired
	}
	if kind != "" && t.Kind != kind {
		return nil, ErrTokenNotFound
	}
	_ = s.Store.DeleteToken(ctx, t.Key)
	now := time.Now()
	t.UsedAt = &now
	return t, nil
}

// CreateUser is the shared signup core: it validates, hashes the
// password, creates the user + primary email and returns the user.
func (s *Service) CreateUser(ctx context.Context, username, email, password string) (*User, error) {
	email = NormalizeEmail(email)
	username = NormalizeUsername(username)
	val := &ValidationError{}
	if email == "" || !validEmail(email) {
		val.Add("email", "required", "Enter a valid email address.")
	}
	if username == "" {
		val.Add("username", "required", "Username is required.")
	} else if len(username) < s.Opts.UsernameMinLength {
		val.Add("username", "min_length",
			fmt.Sprintf("Username must be at least %d characters.", s.Opts.UsernameMinLength))
	}
	if password != "" {
		if len(password) < s.Opts.PasswordMinLength {
			val.Add("password", "min_length",
				fmt.Sprintf("Password must be at least %d characters.", s.Opts.PasswordMinLength))
		}
	}
	if len(val.Errors) > 0 {
		return nil, val
	}
	if _, err := s.Store.FindEmail(ctx, email); err == nil {
		return nil, NewValidation("email", "unique", "This email address is already in use.")
	}
	if _, err := s.Store.GetUserByUsername(ctx, username); err == nil {
		return nil, NewValidation("username", "unique", "This username is already taken.")
	}
	var hash string
	if password != "" {
		var err error
		if hash, err = HashPassword(password); err != nil {
			return nil, err
		}
	}
	now := time.Now()
	u := &User{
		ID:        GenerateToken(16),
		Username:  username,
		Password:  hash,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.Store.CreateUser(ctx, u); err != nil {
		return nil, err
	}
	verified := s.Opts.EmailVerification == VerificationNone
	ea := &EmailAddress{
		ID:        GenerateToken(16),
		UserID:    u.ID,
		Email:     email,
		Verified:  verified,
		Primary:   true,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.Store.CreateEmail(ctx, ea); err != nil {
		return nil, err
	}
	return u, nil
}

// validEmail is a pragmatic RFC-ish check.
func validEmail(s string) bool {
	at := strings.IndexByte(s, '@')
	if at <= 0 || at == len(s)-1 {
		return false
	}
	domain := s[at+1:]
	dot := strings.LastIndexByte(domain, '.')
	if dot <= 0 || dot == len(domain)-1 {
		return false
	}
	return !strings.ContainsAny(s, " \t\r\n")
}

// MFAState summarizes the second-factor situation of a user; used by
// the login gate and the user payload.
func (s *Service) MFAState(ctx context.Context, userID string) (totpEnabled bool, passkeyCount int, err error) {
	_, terr := s.Store.GetTOTP(ctx, userID)
	if terr == nil {
		totpEnabled = true
	}
	pks, perr := s.Store.GetPasskeysForUser(ctx, userID)
	if perr == nil {
		passkeyCount = len(pks)
	}
	return totpEnabled, passkeyCount, nil
}
