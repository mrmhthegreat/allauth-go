package account

import (
	"net/http"
	"strings"

	"github.com/allauth-go/allauth-go/core"
)

// LoginPage renders the sign-in form.
func (s *Service) LoginPage(w http.ResponseWriter, r *http.Request) {
	s.Responder.Page(w, r, core.TplLogin, map[string]any{
		"title":            "Sign in",
		"action":           s.path("/login"),
		"signup_url":       s.path("/signup"),
		"reset_url":        s.path("/password/reset"),
		"social_providers": s.socialProviders(),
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
	password := form.String("password")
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
	rlKey := "login:" + clientKey(r) + ":" + strings.ToLower(login)
	if err := s.Opts.RateLimiter.Allow(rlKey); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	u, err := s.resolveUser(r, login)
	if err != nil {
		s.Responder.Error(w, r, core.ErrInvalidCredentials)
		return
	}
	if !core.VerifyPassword(u.Password, password) {
		s.Responder.Error(w, r, core.ErrInvalidCredentials)
		return
	}
	if s.Opts.EmailVerification == core.VerificationMandatory {
		if !s.EmailVerified(r.Context(), u.ID, core.NormalizeEmail(form.String("email"))) {
			// Login identifier may be the username; check the primary.
			pe, err := s.PrimaryEmail(r.Context(), u.ID)
			if err != nil || !pe.Verified {
				s.Responder.Error(w, r, core.WithStatus(400,
					core.NewValidation("email", "unverified",
						"Your email address is not confirmed yet.")))
				return
			}
		}
	}
	totp, pks, _ := s.MFAState(r.Context(), u.ID)
	if totp || pks > 0 {
		sess := core.SessionFromRequest(r)
		sess.Set(core.SessMFAPending, u.ID)
		methods := []string{}
		if totp {
			methods = append(methods, "totp")
		}
		if pks > 0 {
			methods = append(methods, "passkey")
		}
		s.Responder.OK(w, r, s.path("/mfa/authenticate"), "", map[string]any{
			"mfa_required": true, "methods": methods,
		})
		return
	}
	s.completePasswordLogin(w, r, u)
}

func (s *Service) completePasswordLogin(w http.ResponseWriter, r *http.Request, u *core.User) {
	sess := core.SessionFromRequest(r)
	if _, err := s.FinishLogin(w, r, sess, u.ID); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	s.Responder.OK(w, r, s.redirectWithNext(r, s.Opts.LoginRedirectURL), "", map[string]any{
		"user": s.userPayload(r, u),
	})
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
// callers receive {"status":"ok","user":null} in JSON mode and a 401
// error page in HTML mode.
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
	s.Responder.OK(w, r, "", "", map[string]any{"user": s.userPayload(r, u)})
}

// userPayload builds the JSON user view.
func (s *Service) userPayload(r *http.Request, u *core.User) *core.UserPayload {
	if u == nil {
		return nil
	}
	emails, _ := s.Store.GetEmailsForUser(r.Context(), u.ID)
	socials, _ := s.Store.GetSocialAccountsForUser(r.Context(), u.ID)
	totp, pks, _ := s.MFAState(r.Context(), u.ID)
	return core.BuildUserPayload(u, emails, socials, totp, pks)
}

// socialProviders returns login links for registered providers.
func (s *Service) socialProviders() []core.SocialLink {
	if len(s.SocialLinks) == 0 {
		return nil
	}
	return s.SocialLinks
}

// path builds an HTML-prefixed URL.
func (s *Service) path(p string) string {
	if s.Opts.HTMLPrefix == "" {
		return p
	}
	return s.Opts.HTMLPrefix + p
}

func (s *Service) redirectWithNext(r *http.Request, fallback string) string {
	if n := r.URL.Query().Get("next"); n != "" && strings.HasPrefix(n, "/") && !strings.HasPrefix(n, "//") {
		return n
	}
	if _ = r.ParseForm(); r.PostForm.Get("next") != "" {
		n := r.PostForm.Get("next")
		if strings.HasPrefix(n, "/") && !strings.HasPrefix(n, "//") {
			return n
		}
	}
	return fallback
}
