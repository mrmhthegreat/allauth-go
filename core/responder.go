package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Responder renders responses in the mount's mode: HTML pages with
// redirects for browser routes, JSON envelopes for headless routes.
type Responder struct {
	Opts      *Options
	Templates *TemplateRenderer
}

// NewResponder builds the responder.
func NewResponder(o *Options, t *TemplateRenderer) *Responder {
	return &Responder{Opts: o, Templates: t}
}

// Form unifies input handling: JSON bodies ({"key": "value"}) and HTML
// form bodies both populate the same map. Numbers arrive as strings.
type Form struct {
	values map[string]string
}

// MaxBodyBytes caps request bodies; auth payloads are tiny.
const MaxBodyBytes = 1 << 20

// ParseForm decodes the request body into a Form. Browser routes accept
// forms and JSON; JSON routes accept application/json only, because form
// posts can be sent cross-origin without a CORS preflight.
// Form values from the query string are ignored except for lookups by
// handlers that pass them explicitly.
func ParseForm(r *http.Request) (*Form, error) {
	f := &Form{values: map[string]string{}}
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "application/json") {
		body := map[string]any{}
		dec := json.NewDecoder(r.Body)
		if err := dec.Decode(&body); err != nil {
			if errors.Is(err, io.EOF) { // empty body is fine
				return f, nil
			}
			return nil, ErrInvalidBody
		}
		for k, v := range body {
			switch tv := v.(type) {
			case string:
				f.values[k] = tv
			case nil:
				f.values[k] = ""
			default:
				b, _ := json.Marshal(tv)
				f.values[k] = string(b)
			}
		}
		return f, nil
	}
	if ModeOf(r) == ModeJSON {
		if r.ContentLength != 0 {
			return nil, ErrUnsupportedMedia
		}
		return f, nil
	}
	if err := r.ParseForm(); err != nil {
		return nil, ErrInvalidBody
	}
	for k := range r.PostForm {
		f.values[k] = r.PostForm.Get(k)
	}
	return f, nil
}

// String returns a value.
func (f *Form) String(key string) string { return strings.TrimSpace(f.values[key]) }

// Secret returns a value untouched; use it for passwords, where leading
// and trailing spaces are significant.
func (f *Form) Secret(key string) string { return f.values[key] }

// Has reports whether a key was submitted.
func (f *Form) Has(key string) bool { _, ok := f.values[key]; return ok }

// Value returns the raw map (useful for protocol payloads such as
// WebAuthn responses that carry structured JSON).
func (f *Form) Raw() map[string]string { return f.values }

// Page renders a template in HTML mode; in JSON mode it responds with
// the page payload so headless clients can build their own UI.
func (res *Responder) Page(w http.ResponseWriter, r *http.Request, templateName string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	if ModeOf(r) == ModeJSON {
		payload := map[string]any{"status": "ok"}
		for k, v := range data {
			payload[k] = v
		}
		res.json(w, http.StatusOK, payload)
		return
	}
	res.pageWithStatus(w, r, http.StatusOK, templateName, data)
}

// Data carries mode-specific values into Page's JSON payload only.
func (res *Responder) PageData(w http.ResponseWriter, r *http.Request, templateName string, data, jsonData map[string]any) {
	if ModeOf(r) == ModeJSON {
		payload := map[string]any{"status": "ok"}
		for k, v := range jsonData {
			payload[k] = v
		}
		res.json(w, http.StatusOK, payload)
		return
	}
	res.Page(w, r, templateName, data)
}

// OK reports a completed action. HTML mode redirects (with an optional
// flash); JSON mode returns {"status":"ok", ...data}.
func (res *Responder) OK(w http.ResponseWriter, r *http.Request, redirectPath string, flash string, data map[string]any) {
	if ModeOf(r) == ModeJSON {
		payload := map[string]any{"status": "ok"}
		for k, v := range data {
			payload[k] = v
		}
		res.json(w, http.StatusOK, payload)
		return
	}
	s := SessionFromRequest(r)
	if flash != "" {
		s.Set(SessFlashSuccess, flash)
	}
	http.Redirect(w, r, res.redirectTarget(r, redirectPath), http.StatusSeeOther)
}

// Next reports the next step of a flow that is not finished yet, e.g. the
// second-factor prompt. Unlike OK it ignores the "next" parameter.
func (res *Responder) Next(w http.ResponseWriter, r *http.Request, step, flash string, data map[string]any) {
	if ModeOf(r) == ModeJSON {
		res.OK(w, r, step, flash, data)
		return
	}
	if flash != "" {
		SessionFromRequest(r).Set(SessFlashSuccess, flash)
	}
	http.Redirect(w, r, step, http.StatusSeeOther)
}

// Created reports a newly created resource (201 in JSON mode).
func (res *Responder) Created(w http.ResponseWriter, r *http.Request, redirectPath, flash string, data map[string]any) {
	if ModeOf(r) == ModeJSON {
		payload := map[string]any{"status": "ok"}
		for k, v := range data {
			payload[k] = v
		}
		res.json(w, http.StatusCreated, payload)
		return
	}
	res.OK(w, r, redirectPath, flash, data)
}

// Error renders an error appropriately: JSON envelope with field
// errors, or flash + redirect back (form redisplay) / error page.
func (res *Responder) Error(w http.ResponseWriter, r *http.Request, err error) {
	status := StatusOf(err)
	var fields []FieldError
	var ve *ValidationError
	switch {
	case asValidation(err, &ve):
		fields = ve.Errors
	default:
		fields = []FieldError{{Code: errCode(err), Message: publicMessage(err)}}
	}
	if ModeOf(r) == ModeJSON {
		res.json(w, status, map[string]any{
			"status": "error",
			"errors": fields,
		})
		return
	}
	s := SessionFromRequest(r)
	msg := fields[0].Message
	if len(fields) > 1 {
		msg += fmt.Sprintf(" (%d more errors)", len(fields)-1)
	}
	// Signed-out visitors go to the login page and come back afterwards.
	if errors.Is(err, ErrNotAuthenticated) {
		s.Set(SessFlashError, msg)
		target := res.Opts.HTMLPrefix + "/login"
		if r.Method == http.MethodGet {
			target += "?next=" + url.QueryEscape(r.URL.RequestURI())
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	// Failed form posts flash and return to the form they came from. Only
	// same-host referers qualify, and never for GET: that could loop.
	if back := formReferer(r); status < 500 && r.Method != http.MethodGet && back != "" {
		s.Set(SessFlashError, msg)
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	res.pageWithStatus(w, r, status, TplError, map[string]any{"message": msg})
}

// formReferer returns the path of a same-host Referer, or "".
func formReferer(r *http.Request) string {
	u, err := url.Parse(r.Referer())
	if err != nil || u.Host == "" || u.Host != r.Host || !SafeRedirect(u.RequestURI()) {
		return ""
	}
	return u.RequestURI()
}

// pageWithStatus renders a page into a buffer first so the response can
// carry an explicit HTTP status code.
func (res *Responder) pageWithStatus(w http.ResponseWriter, r *http.Request, status int, templateName string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	res.prepareHTML(r, data)
	var buf bytes.Buffer
	if err := res.Templates.Render(&buf, templateName, data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin") // reset links carry a token
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// UserPayload is the JSON shape of a user in API responses.
type UserPayload struct {
	ID             string   `json:"id"`
	Username       string   `json:"username"`
	Email          string   `json:"email"`
	Emails         []Email  `json:"emails,omitempty"`
	HasPassword    bool     `json:"has_usable_password"`
	IsAdmin        bool     `json:"is_admin"`
	TOTPEnabled    bool     `json:"totp_enabled"`
	PasskeyCount   int      `json:"passkey_count"`
	SocialAccounts []Social `json:"social_accounts,omitempty"`
}

// Email is the JSON form of EmailAddress.
type Email struct {
	Email    string `json:"email"`
	Verified bool   `json:"verified"`
	Primary  bool   `json:"primary"`
}

// Social is the JSON form of SocialAccount.
type Social struct {
	Provider string `json:"provider"`
	UID      string `json:"uid"`
}

// BuildUserPayload assembles the public JSON view of a user.
func BuildUserPayload(u *User, emails []EmailAddress, socials []SocialAccount, totp bool, passkeys int) *UserPayload {
	p := &UserPayload{
		ID:           u.ID,
		Username:     u.Username,
		HasPassword:  HasPassword(u.Password),
		IsAdmin:      u.IsAdmin,
		TOTPEnabled:  totp,
		PasskeyCount: passkeys,
	}
	for i := range emails {
		p.Emails = append(p.Emails, Email{Email: emails[i].Email, Verified: emails[i].Verified, Primary: emails[i].Primary})
		if emails[i].Primary {
			p.Email = emails[i].Email
		}
	}
	for i := range socials {
		p.SocialAccounts = append(p.SocialAccounts, Social{Provider: socials[i].Provider, UID: socials[i].UID})
	}
	return p
}

// prepareHTML injects shared template variables: site name, CSRF token
// and flash messages (and clears the flashes).
func (res *Responder) prepareHTML(r *http.Request, data map[string]any) {
	s := SessionFromRequest(r)
	data["site_name"] = res.Opts.SiteName
	data["csrf_token"] = CSRFToken(s)
	if m := s.Get(SessFlashSuccess); m != "" {
		data["flash_success"] = m
		s.Unset(SessFlashSuccess)
	}
	if m := s.Get(SessFlashError); m != "" {
		data["flash_error"] = m
		s.Unset(SessFlashError)
	}
	if _, ok := data["title"]; !ok {
		data["title"] = res.Opts.SiteName
	}
}

// redirectTarget honors a same-site "next" parameter, else the given
// fallback.
func (res *Responder) redirectTarget(r *http.Request, fallback string) string {
	if next := NextParam(r); next != "" {
		return next
	}
	return fallback
}

// NextParam returns the request's "next" parameter (query string or form
// body) when it is a safe same-site path, else "".
func NextParam(r *http.Request) string {
	next := r.URL.Query().Get("next")
	if next == "" {
		next = r.PostForm.Get("next")
	}
	if !SafeRedirect(next) {
		return ""
	}
	return next
}

// SafeRedirect reports whether target is a path on this site. Browsers
// treat a backslash like a slash and drop tabs and newlines, so "/\evil.com"
// and "/\t/evil.com" are as dangerous as "//evil.com".
func SafeRedirect(target string) bool {
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") {
		return false
	}
	for _, c := range target {
		if c == '\\' || c < 0x20 || c == 0x7f {
			return false
		}
	}
	u, err := url.Parse(target)
	return err == nil && !u.IsAbs() && u.Host == ""
}

func (res *Responder) json(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

func asValidation(err error, target **ValidationError) bool {
	return errors.As(err, target)
}

// publicErrors maps sentinel errors to the code and message shown to
// clients. Anything else is reported generically to avoid leaking internals.
var publicErrors = []struct {
	err           error
	code, message string
}{
	{ErrInvalidCredentials, "invalid_credentials", "The email/username or password is incorrect."},
	{ErrRateLimited, "rate_limited", "Too many attempts. Please try again later."},
	{ErrTokenNotFound, "token_not_found", "This link is no longer valid."},
	{ErrTokenExpired, "token_expired", "This link has expired."},
	{ErrNotAuthenticated, "not_authenticated", "You need to sign in to continue."},
	{ErrCSRF, "csrf_failed", "Your session expired. Please try again."},
	{ErrForbidden, "forbidden", "You are not allowed to do that."},
	{ErrInvalidBody, "invalid_body", "The request body could not be read."},
	{ErrUnsupportedMedia, "unsupported_media_type", "Send the request body as application/json."},
	{ErrDisabled, "disabled", "This feature is not enabled."},
	{ErrInvalidState, "invalid_state", "The sign-in attempt expired. Please start again."},
	{ErrSocialExists, "social_exists", "This account is already connected to a user."},
	{ErrDuplicateEmail, "duplicate_email", "This email address is already in use."},
	{ErrDuplicateUsername, "duplicate_username", "This username is already taken."},
	{ErrUserNotFound, "not_found", "User not found."},
	{ErrEmailNotFound, "not_found", "Email address not found."},
	{ErrSocialNotFound, "not_found", "Provider not found."},
	{ErrTOTPNotFound, "not_found", "Two-factor authentication is not set up."},
	{ErrPasskeyNotFound, "not_found", "Passkey not found."},
}

func errCode(err error) string {
	for _, p := range publicErrors {
		if errors.Is(err, p.err) {
			return p.code
		}
	}
	return "error"
}

// Is reports whether any error in err's chain matches target. It is a
// friendly alias for errors.Is.
func Is(err, target error) bool { return errors.Is(err, target) }

func publicMessage(err error) string {
	for _, p := range publicErrors {
		if errors.Is(err, p.err) {
			return p.message
		}
	}
	return "Something went wrong."
}

// Flash sets a success flash for the next render.
func (res *Responder) Flash(r *http.Request, msg string) {
	SessionFromRequest(r).Set(SessFlashSuccess, msg)
}

// FlashError sets an error flash for the next render.
func (res *Responder) FlashError(r *http.Request, msg string) {
	SessionFromRequest(r).Set(SessFlashError, msg)
}

// SafeHTML converts trusted strings for templates.
func (res *Responder) SafeHTML(s string) template.HTML { return template.HTML(s) }
