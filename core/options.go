package core

import (
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// EmailVerificationMode controls the signup / login behavior.
const (
	// VerificationMandatory: users must click the confirmation link
	// before they can log in (django-allauth "mandatory").
	VerificationMandatory = "mandatory"
	// VerificationOptional: users can log in immediately; the email is
	// verified whenever they click the link ("optional").
	VerificationOptional = "optional"
	// VerificationNone: addresses are marked verified on signup ("none").
	VerificationNone = "none"
)

// AuthenticationMethod selects the login identifier.
const (
	AuthMethodEmail           = "email"             // log in with email
	AuthMethodUsername        = "username"          // log in with username
	AuthMethodEmailOrUsername = "email_or_username" // either
)

// Options is the shared configuration consumed by all modules. The root
// package re-exports it as allauth.Config.
type Options struct {
	SiteName string `json:"site_name"`
	// BaseURL is the absolute origin of the deployment, e.g.
	// "https://example.com". Used to build social redirect URIs and links
	// in emails.
	BaseURL string `json:"base_url"`

	// HTMLPrefix mounts the browser (form/redirect) routes; default
	// "/accounts". Set to "" to disable browser routes.
	HTMLPrefix string `json:"html_prefix"`
	// APIPrefix mounts the headless JSON routes; default "/api/auth".
	// Set to "" to disable the JSON API.
	APIPrefix string `json:"api_prefix"`

	// EmailVerification is one of mandatory | optional | none.
	EmailVerification string `json:"email_verification"`
	// AuthMethod is one of email | username | email_or_username.
	AuthMethod string `json:"auth_method"`

	SignupEnabled     bool `json:"signup_enabled"`
	UsernameMinLength int  `json:"username_min_length"`
	PasswordMinLength int  `json:"password_min_length"`
	// AllowSocialAccountUnlinking permits disconnecting providers.
	AllowSocialAccountUnlinking bool `json:"allow_social_account_unlinking"`
	// AllowImpersonation enables the admin impersonation endpoints.
	AllowImpersonation bool `json:"allow_impersonation"`

	// Redirect destinations (paths) used in HTML mode.
	LoginRedirectURL  string `json:"login_redirect_url"`
	LogoutRedirectURL string `json:"logout_redirect_url"`
	SignupRedirectURL string `json:"signup_redirect_url"`

	// EmailConfirmURL and PasswordResetURL replace the links in outgoing
	// email with pages of your own frontend, e.g.
	// "https://app.example/reset". The one-time token is appended as the
	// "token" query parameter. Headless deployments need PasswordResetURL.
	EmailConfirmURL  string `json:"email_confirm_url"`
	PasswordResetURL string `json:"password_reset_url"`

	// SessionLifetime is how long sessions last; default 14 days.
	SessionLifetime time.Duration `json:"session_lifetime"`
	// SessionCookie name; default "allauth_session".
	SessionCookie string `json:"session_cookie"`
	// CookieSecure forces Secure cookies; default true.
	CookieSecure bool
	// CookieDomain optionally scopes the session cookie.
	CookieDomain string

	// RateLimitWindow and RateLimitMax control the in-memory login /
	// email-throttling limiter.
	RateLimitWindow time.Duration `json:"rate_limit_window"`
	RateLimitMax    int           `json:"rate_limit_max"`

	// Templates optionally overrides the embedded HTML template set.
	// Provide an fs.FS whose root contains the .gohtml files.
	Templates fs.FS

	// TrustProxyHeaders takes the client IP from the last entry of
	// X-Forwarded-For, the one your own reverse proxy appended. Leave it
	// off when the app is reachable directly: clients can forge the header.
	TrustProxyHeaders bool `json:"trust_proxy_headers"`

	// MFA configuration.
	MFA MFAOptions `json:"mfa"`
	// Passkey configuration (WebAuthn).
	Passkey PasskeyOptions `json:"passkey"`

	// Mailer sends transactional email. Defaults to a no-op log mailer.
	Mailer Mailer
	// RateLimiter throttles login and email endpoints. Defaults to an
	// in-memory window limiter.
	RateLimiter RateLimiter
}

// MFAOptions configures the second-factor modules.
type MFAOptions struct {
	// Enabled exposes TOTP + recovery code endpoints.
	Enabled bool `json:"enabled"`
	// ForceMFA sends users without a second factor to the TOTP setup page
	// after signup and login. JSON responses carry "mfa_setup_required".
	// It does not block your own routes; check there if you need that.
	ForceMFA bool `json:"force_mfa"`
}

// PasskeyOptions configures the WebAuthn relying party.
type PasskeyOptions struct {
	Enabled bool `json:"enabled"`
	// RPID is the WebAuthn Relying Party ID, e.g. "example.com"
	// (effectively the site domain without scheme/port).
	RPID string `json:"rpid"`
	// RPOrigins lists allowed origins, e.g. "https://example.com".
	RPOrigins []string `json:"rp_origins"`
	// RPName is a human-friendly relying-party name.
	RPName string `json:"rp_name"`
}

// Deps bundles the runtime dependencies shared by all modules.
type Deps struct {
	Store     Storer
	Opts      *Options
	Templates *TemplateRenderer
}

// DefaultOptions returns Options populated with allauth-like defaults.
func DefaultOptions() Options {
	return Options{
		SiteName:                    "allauth-go",
		HTMLPrefix:                  "/accounts",
		APIPrefix:                   "/api/auth",
		EmailVerification:           VerificationOptional,
		AuthMethod:                  AuthMethodEmail,
		SignupEnabled:               true,
		UsernameMinLength:           3,
		PasswordMinLength:           8,
		AllowSocialAccountUnlinking: true,
		LoginRedirectURL:            "/",
		LogoutRedirectURL:           "/",
		SignupRedirectURL:           "/",
		SessionLifetime:             14 * 24 * time.Hour,
		SessionCookie:               "allauth_session",
		CookieSecure:                true,
		RateLimitWindow:             5 * time.Minute,
		RateLimitMax:                10,
	}
}

// Normalize applies defaults and repairs invalid combinations.
// New calls it; users building modules directly must call it themselves.
func (o *Options) Normalize() {
	d := DefaultOptions()
	if o.SiteName == "" {
		o.SiteName = d.SiteName
	}
	if o.HTMLPrefix == "" && o.APIPrefix == "" {
		o.HTMLPrefix = d.HTMLPrefix
		o.APIPrefix = d.APIPrefix
	}
	if o.EmailVerification == "" {
		o.EmailVerification = d.EmailVerification
	}
	if o.AuthMethod == "" {
		o.AuthMethod = d.AuthMethod
	}
	if o.UsernameMinLength <= 0 {
		o.UsernameMinLength = d.UsernameMinLength
	}
	if o.PasswordMinLength <= 0 {
		o.PasswordMinLength = d.PasswordMinLength
	}
	if o.LoginRedirectURL == "" {
		o.LoginRedirectURL = d.LoginRedirectURL
	}
	if o.LogoutRedirectURL == "" {
		o.LogoutRedirectURL = d.LogoutRedirectURL
	}
	if o.SignupRedirectURL == "" {
		o.SignupRedirectURL = d.SignupRedirectURL
	}
	if o.SessionLifetime <= 0 {
		o.SessionLifetime = d.SessionLifetime
	}
	if o.SessionCookie == "" {
		o.SessionCookie = d.SessionCookie
	}
	if o.RateLimitWindow <= 0 {
		o.RateLimitWindow = d.RateLimitWindow
	}
	if o.RateLimitMax <= 0 {
		o.RateLimitMax = d.RateLimitMax
	}
	if o.Mailer == nil {
		o.Mailer = NewLogMailer()
	}
	if o.RateLimiter == nil {
		o.RateLimiter = NewMemoryRateLimiter(o.RateLimitWindow, o.RateLimitMax)
	}
	o.BaseURL = strings.TrimRight(o.BaseURL, "/")
	o.HTMLPrefix = cleanPrefix(o.HTMLPrefix)
	o.APIPrefix = cleanPrefix(o.APIPrefix)
	if o.Passkey.RPID == "" && o.BaseURL != "" {
		o.Passkey.RPID = hostOf(o.BaseURL)
	}
	if len(o.Passkey.RPOrigins) == 0 && o.BaseURL != "" {
		o.Passkey.RPOrigins = []string{originOf(o.BaseURL)}
	}
	if o.Passkey.RPName == "" {
		o.Passkey.RPName = o.SiteName
	}
}

// Validate reports configuration mistakes that would otherwise weaken or
// break authentication silently. allauth.New calls it after Normalize.
func (o *Options) Validate() error {
	switch o.EmailVerification {
	case VerificationMandatory, VerificationOptional, VerificationNone:
	default:
		return fmt.Errorf("allauth: unknown EmailVerification %q", o.EmailVerification)
	}
	switch o.AuthMethod {
	case AuthMethodEmail, AuthMethodUsername, AuthMethodEmailOrUsername:
	default:
		return fmt.Errorf("allauth: unknown AuthMethod %q", o.AuthMethod)
	}
	if o.HTMLPrefix == o.APIPrefix {
		return fmt.Errorf("allauth: HTMLPrefix and APIPrefix must differ (both %q)", o.HTMLPrefix)
	}
	if o.BaseURL != "" {
		u, err := url.Parse(o.BaseURL)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("allauth: BaseURL %q must be an absolute http(s) URL", o.BaseURL)
		}
	}
	if o.Passkey.Enabled && o.Passkey.RPID == "" {
		return fmt.Errorf("allauth: passkeys need BaseURL or Passkey.RPID")
	}
	return nil
}

// LinkPrefix is the mount used for absolute links (emails, provider
// callbacks): the browser routes when enabled, else the JSON routes.
func (o *Options) LinkPrefix() string {
	if o.HTMLPrefix != "" {
		return o.HTMLPrefix
	}
	return o.APIPrefix
}

func cleanPrefix(p string) string {
	p = strings.Trim(p, "/")
	if p == "" {
		return ""
	}
	return "/" + p
}

func originOf(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return baseURL
	}
	return u.Scheme + "://" + u.Host
}

// DefaultConfig returns Options with allauth-like defaults, a log mailer
// and an in-memory rate limiter.
func DefaultConfig() Options {
	o := DefaultOptions()
	return o
}

func hostOf(baseURL string) string {
	s := baseURL
	for _, p := range []string{"https://", "http://"} {
		if len(s) > len(p) && s[:len(p)] == p {
			s = s[len(p):]
			break
		}
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '/' || s[i] == ':' {
			return s[:i]
		}
	}
	return s
}

// ClientIP returns the client IP for rate limiting and session records,
// without the port. With trustProxy it uses the last X-Forwarded-For
// entry: that is the one appended by the nearest proxy, while everything
// before it is supplied by the client.
func ClientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if vals := r.Header.Values("X-Forwarded-For"); len(vals) > 0 {
			parts := strings.Split(vals[len(vals)-1], ",")
			if ip := strings.TrimSpace(parts[len(parts)-1]); ip != "" {
				return ip
			}
		}
	}
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}
