package core

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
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

// LoginResult tells the caller of a completed login where to go next.
type LoginResult struct {
	Redirect string
	// MFASetup is set when ForceMFA still requires an enrollment.
	MFASetup bool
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

// SendEmail mails a rendered message. Failures are logged rather than
// returned: reporting them would reveal which addresses have an account.
func (s *Service) SendEmail(to, subject, body string, data map[string]any) {
	if err := s.Opts.Mailer.Send(MailMessage{To: to, Subject: subject, Body: body, Data: data}); err != nil {
		log.Printf("allauth: sending %q failed: %v", subject, err)
	}
}

// EmailLink builds a one-time link: custom (your own frontend page) when
// set, else the built-in route.
func (s *Service) EmailLink(custom, path, token string) string {
	link := custom
	if link == "" {
		link = s.Opts.BaseURL + s.Opts.LinkPrefix() + path
	}
	sep := "?"
	if strings.Contains(link, "?") {
		sep = "&"
	}
	return link + sep + "token=" + url.QueryEscape(token)
}

// SendVerificationEmail issues a confirm-email token and mails it.
func (s *Service) SendVerificationEmail(ctx context.Context, userID, email string) {
	key, err := s.IssueToken(ctx, userID, TokenConfirmEmail, email, 3*24*time.Hour)
	if err != nil {
		log.Printf("allauth: issuing a verification token failed: %v", err)
		return
	}
	link := s.EmailLink(s.Opts.EmailConfirmURL, "/confirm-email", key)
	s.SendEmail(email, "["+s.Opts.SiteName+"] Please confirm your email address",
		"Hello,\n\nPlease confirm your email address by opening the link below within 3 days:\n\n"+link+
			"\n\nIf you did not sign up, you can safely ignore this email.\n",
		map[string]any{"link": link, "email": email})
}

// NeedsVerification reports whether mandatory verification still blocks
// the user from signing in. Accounts without any address (some social
// providers share none) are not blocked.
func (s *Service) NeedsVerification(ctx context.Context, userID string) (email string, blocked bool) {
	if s.Opts.EmailVerification != VerificationMandatory {
		return "", false
	}
	pe, err := s.PrimaryEmail(ctx, userID)
	if errors.Is(err, ErrNoPrimaryEmail) {
		return "", false
	}
	if err != nil {
		return "", true
	}
	return pe.Email, !pe.Verified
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
	if !ValidEmail(email) {
		val.Add("email", "required", "Enter a valid email address.")
	}
	if username == "" {
		val.Add("username", "required", "Username is required.")
	} else if utf8.RuneCountInString(username) < s.Opts.UsernameMinLength {
		val.Add("username", "min_length",
			fmt.Sprintf("Username must be at least %d characters.", s.Opts.UsernameMinLength))
	} else if username != CleanUsername(username) {
		val.Add("username", "invalid",
			"Usernames may contain letters, digits, '.', '_' and '-', up to 150 characters.")
	}
	if password != "" {
		if fe := s.CheckPassword("password", password); fe != nil {
			val.Errors = append(val.Errors, *fe)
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
		if errors.Is(err, ErrDuplicateUsername) { // lost a race
			return nil, NewValidation("username", "unique", "This username is already taken.")
		}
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
		_ = s.Store.DeleteUser(ctx, u.ID) // do not leave the username taken
		if errors.Is(err, ErrDuplicateEmail) {
			return nil, NewValidation("email", "unique", "This email address is already in use.")
		}
		return nil, err
	}
	return u, nil
}

// CheckPassword validates a new password; it returns nil when acceptable.
func (s *Service) CheckPassword(field, password string) *FieldError {
	if utf8.RuneCountInString(password) < s.Opts.PasswordMinLength {
		return &FieldError{Field: field, Code: "min_length",
			Message: fmt.Sprintf("Password must be at least %d characters.", s.Opts.PasswordMinLength)}
	}
	return nil
}

// ValidEmail is a pragmatic check for a bare, normal-looking address.
func ValidEmail(s string) bool {
	if len(s) > 320 {
		return false
	}
	addr, err := mail.ParseAddress(s)
	if err != nil || addr.Address != s {
		return false
	}
	domain := s[strings.LastIndexByte(s, '@')+1:]
	dot := strings.LastIndexByte(domain, '.')
	return dot > 0 && dot < len(domain)-1
}

// CleanUsername normalizes a name and drops characters that are not
// allowed in usernames. '@' is excluded so that a username can never look
// like somebody's email address.
func CleanUsername(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsMark(r) || unicode.IsDigit(r) || strings.ContainsRune("._-", r) {
			return r
		}
		return -1
	}, NormalizeUsername(name))
	if rs := []rune(name); len(rs) > 150 {
		name = string(rs[:150])
	}
	return name
}

// SecondFactors lists the factors a login of this user must satisfy one
// of: "totp" and/or "passkey". Unfinished TOTP enrollments and factors
// whose module is disabled do not count.
func (s *Service) SecondFactors(ctx context.Context, userID string) ([]string, error) {
	methods := []string{}
	if s.Opts.MFA.Enabled {
		t, err := s.Store.GetTOTP(ctx, userID)
		if err != nil && !errors.Is(err, ErrTOTPNotFound) {
			return nil, err // fail closed
		}
		if err == nil && t.Confirmed {
			methods = append(methods, "totp")
		}
	}
	if s.Opts.Passkey.Enabled {
		pks, err := s.Store.GetPasskeysForUser(ctx, userID)
		if err != nil {
			return nil, err
		}
		if len(pks) > 0 {
			methods = append(methods, "passkey")
		}
	}
	return methods, nil
}

// UserPayload builds the public JSON view of a user.
func (s *Service) UserPayload(ctx context.Context, u *User) *UserPayload {
	if u == nil {
		return nil
	}
	emails, _ := s.Store.GetEmailsForUser(ctx, u.ID)
	socials, _ := s.Store.GetSocialAccountsForUser(ctx, u.ID)
	totp, pks, _ := s.MFAState(ctx, u.ID)
	return BuildUserPayload(u, emails, socials, totp, pks)
}

// MFAState summarizes a user's enrolled factors for the user payload. The
// login gate uses SecondFactors.
func (s *Service) MFAState(ctx context.Context, userID string) (totpEnabled bool, passkeyCount int, err error) {
	t, terr := s.Store.GetTOTP(ctx, userID)
	if terr == nil && t.Confirmed {
		totpEnabled = true
	}
	pks, perr := s.Store.GetPasskeysForUser(ctx, userID)
	if perr == nil {
		passkeyCount = len(pks)
	}
	return totpEnabled, passkeyCount, nil
}
