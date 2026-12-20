package account

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/mrmhthegreat/allauth-go/core"
)

// LoginPage renders the sign-in form.
func (s *Service) LoginPage(w http.ResponseWriter, r *http.Request) {
	label := map[string]string{
		core.AuthMethodEmail:           "Email",
		core.AuthMethodUsername:        "Username",
		core.AuthMethodEmailOrUsername: "Email or username",
	}[s.Opts.AuthMethod]
	s.Responder.Page(w, r, core.TplLogin, map[string]any{
		"login_label":      label,
		"title":            "Sign in",
		"action":           withNext(r, s.path("/login")),
		"signup_url":       withNext(r, s.path("/signup")),
		"signup_enabled":   s.Opts.SignupEnabled,
		"reset_url":        s.path("/password/reset"),
		"social_providers": s.socialProviders(r),
		"passkey_enabled":  s.Opts.Passkey.Enabled,
		"passkey_url":      s.path("/mfa/passkeys/login"),
	})
}

// LoginSubmit authenticates with password (+MFA gate).
func (s *Service) LoginSubmit(w http.ResponseWriter, r *http.Request) {
	if err := core.CSRFVerify(r); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	form, err := core.ParseForm(r)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	login := form.String("login")
	password := form.Secret("password")
	if login == "" || password == "" {
		ve := &core.ValidationError{}
		if login == "" {
			ve.Add("login", "required", "Enter your email or username.")
		}
		if password == "" {
			ve.Add("password", "required", "Enter your password.")
		}
		s.Responder.Error(w, r, ve)
		return
	}
	rlKey := "login:" + s.clientKey(r) + ":" + strings.ToLower(login)
	if err := s.Opts.RateLimiter.Allow(rlKey); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	u, err := s.resolveUser(r, login)
	if err != nil || !core.HasPassword(u.Password) {
		core.FakeVerifyPassword(password)
		s.Responder.Error(w, r, core.ErrInvalidCredentials)
		return
	}
	if !core.VerifyPassword(u.Password, password) {
		s.Responder.Error(w, r, core.ErrInvalidCredentials)
		return
	}
	s.Opts.RateLimiter.Reset(rlKey)
	rememberNext(r)
	s.Login(w, r, u.ID)
}

// resolveUser finds the user by the configured identifier method.
func (s *Service) resolveUser(r *http.Request, login string) (*core.User, error) {
	ctx := r.Context()
	login = strings.ToLower(strings.TrimSpace(login))
	switch s.Opts.AuthMethod {
	case core.AuthMethodEmail:
		if e, err := s.Store.FindEmail(ctx, core.NormalizeEmail(login)); err == nil {
			return s.Store.GetUser(ctx, e.UserID)
		}
	case core.AuthMethodUsername:
		return s.Store.GetUserByUsername(ctx, core.NormalizeUsername(login))
	default: // email or username
		if e, err := s.Store.FindEmail(ctx, core.NormalizeEmail(login)); err == nil {
			return s.Store.GetUser(ctx, e.UserID)
		}
		return s.Store.GetUserByUsername(ctx, core.NormalizeUsername(login))
	}
	return nil, core.ErrUserNotFound
}

// Logout terminates the session.
func (s *Service) Logout(w http.ResponseWriter, r *http.Request) {
	if err := core.CSRFVerify(r); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	sess := core.SessionFromRequest(r)
	if _, err := s.Sessions.Logout(w, r, sess); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	s.Responder.OK(w, r, s.Opts.LogoutRedirectURL, "You have been signed out.", nil)
}

// currentUser resolves the session user (nil-safe).
func (s *Service) currentUser(r *http.Request) *core.User {
	sess := core.SessionFromRequest(r)
	if sess.UserID == "" {
		return nil
	}
	if u := core.UserFromRequest(r); u != nil {
		return u
	}
	u, err := s.Store.GetUser(r.Context(), sess.UserID)
	if err != nil {
		return nil
	}
	return u
}

// CurrentUser answers the headless "who am I" endpoint. Anonymous
// callers receive {"status":"ok","user":null} in JSON mode. In HTML mode
// it is the account overview page, which requires a login.
func (s *Service) CurrentUser(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	if u == nil {
		if core.ModeOf(r) == core.ModeJSON {
			s.Responder.OK(w, r, "", "", map[string]any{"user": nil})
			return
		}
		s.Responder.Error(w, r, core.WithStatus(401, core.ErrNotAuthenticated))
		return
	}
	payload := s.userPayload(r, u)
	s.Responder.PageData(w, r, core.TplAccount, map[string]any{
		"title":           "Your account",
		"user":            payload,
		"has_password":    payload.HasPassword,
		"emails_url":      s.path("/emails"),
		"password_url":    s.path("/password/change"),
		"sessions_url":    s.path("/sessions"),
		"social_url":      s.path("/social/connections"),
		"totp_url":        s.path("/mfa/totp/setup"),
		"passkeys_url":    s.path("/mfa/passkeys"),
		"delete_url":      s.path("/delete"),
		"logout_url":      s.path("/logout"),
		"mfa_enabled":     s.Opts.MFA.Enabled,
		"passkey_enabled": s.Opts.Passkey.Enabled,
		"social_enabled":  len(s.SocialLinks) > 0,
	}, map[string]any{"user": payload})
}

// userPayload builds the JSON user view.
func (s *Service) userPayload(r *http.Request, u *core.User) *core.UserPayload {
	return s.UserPayload(r.Context(), u)
}

// socialProviders returns login links for registered providers.
func (s *Service) socialProviders(r *http.Request) []core.SocialLink {
	links := make([]core.SocialLink, len(s.SocialLinks))
	for i, l := range s.SocialLinks {
		l.URL = withNext(r, l.URL)
		links[i] = l
	}
	return links
}

// withNext forwards the page's "next" parameter to a link or form action.
func withNext(r *http.Request, target string) string {
	if next := core.NextParam(r); next != "" {
		return target + "?next=" + url.QueryEscape(next)
	}
	return target
}

// path builds an HTML-prefixed URL.
func (s *Service) path(p string) string {
	if s.Opts.HTMLPrefix == "" {
		return p
	}
	return s.Opts.HTMLPrefix + p
}
