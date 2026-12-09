package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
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

// ParseForm decodes the request body into a Form regardless of mode.
// Form values from the query string are ignored except for lookups by
// handlers that pass them explicitly.
func ParseForm(r *http.Request) (*Form, error) {
	f := &Form{values: map[string]string{}}
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "application/json") {
		body := map[string]any{}
		dec := json.NewDecoder(r.Body)
		if err := dec.Decode(&body); err != nil {
			// empty body is fine
			return f, nil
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
	if err := r.ParseForm(); err != nil {
		return nil, WithStatus(400, fmt.Errorf("invalid form body"))
	}
	for k := range r.PostForm {
		f.values[k] = r.PostForm.Get(k)
	}
	return f, nil
}

// String returns a value.
func (f *Form) String(key string) string { return strings.TrimSpace(f.values[key]) }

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
	res.prepareHTML(r, data)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := res.Templates.Render(w, templateName, data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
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
	target := res.redirectTarget(r, redirectPath)
	http.Redirect(w, r, target, http.StatusSeeOther)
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
	// Field errors flash and return to the referring form.
	if status < 500 && r.Referer() != "" {
		s.Set(SessFlashError, msg)
		http.Redirect(w, r, r.Referer(), http.StatusSeeOther)
		return
	}
	s.Set(SessFlashError, msg)
	res.pageWithStatus(w, r, status, TplError, map[string]any{"message": msg})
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
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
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
	next := r.URL.Query().Get("next")
	if next == "" {
		next = r.PostForm.Get("next")
	}
	if next != "" && safeRedirect(next) {
		return next
	}
	return fallback
}

func safeRedirect(target string) bool {
	u, err := url.Parse(target)
	if err != nil || u.IsAbs() || u.Host != "" {
		return false
	}
	return strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "//")
}

func (res *Responder) json(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

func asValidation(err error, target **ValidationError) bool {
	return errors.As(err, target)
}

func errCode(err error) string {
	switch {
	case errors.Is(err, ErrInvalidCredentials):
		return "invalid_credentials"
	case errors.Is(err, ErrRateLimited):
		return "rate_limited"
	case errors.Is(err, ErrTokenNotFound):
		return "token_not_found"
	case errors.Is(err, ErrTokenExpired):
		return "token_expired"
	case errors.Is(err, ErrNotAuthenticated):
		return "not_authenticated"
	case errors.Is(err, ErrCSRF):
		return "csrf_failed"
	}
	return "error"
}

// Is reports whether any error in err's chain matches target. It is a
// friendly alias for errors.Is.
func Is(err, target error) bool { return errors.Is(err, target) }

func publicMessage(err error) string {
	switch {
	case errors.Is(err, ErrInvalidCredentials):
		return "The email/username or password is incorrect."
	case errors.Is(err, ErrRateLimited):
		return "Too many attempts. Please try again later."
	case errors.Is(err, ErrTokenNotFound):
		return "This link is no longer valid."
	case errors.Is(err, ErrTokenExpired):
		return "This link has expired."
	case errors.Is(err, ErrNotAuthenticated):
		return "You need to sign in to continue."
	case errors.Is(err, ErrCSRF):
		return "Your session expired. Please try again."
	}
	var ve *ValidationError
	if errors.As(err, &ve) {
		return "Validation failed."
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
