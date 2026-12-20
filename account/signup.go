package account

import (
	"net/http"
	"time"

	"github.com/mrmhthegreat/allauth-go/core"
)

// SignupPage renders the registration form.
func (s *Service) SignupPage(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.SignupEnabled {
		s.Responder.Error(w, r, core.WithStatus(403, core.NewValidation("", "signup_disabled", "Sign-up is disabled.")))
		return
	}
	if u := s.currentUser(r); u != nil {
		s.Responder.OK(w, r, s.Opts.LoginRedirectURL, "", nil)
		return
	}
	s.Responder.Page(w, r, core.TplSignup, map[string]any{
		"title":            "Sign up",
		"action":           withNext(r, s.path("/signup")),
		"login_url":        withNext(r, s.path("/login")),
		"social_providers": s.socialProviders(r),
	})
}

// SignupSubmit processes registration.
func (s *Service) SignupSubmit(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.SignupEnabled {
		s.Responder.Error(w, r, core.WithStatus(403, core.NewValidation("", "signup_disabled", "Sign-up is disabled.")))
		return
	}
	if err := core.CSRFVerify(r); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	form, err := core.ParseForm(r)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	username := form.String("username")
	email := core.NormalizeEmail(form.String("email"))
	password := form.Secret("password")

	if err := s.Opts.RateLimiter.Allow("signup:" + s.clientKey(r) + ":" + email); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	if password == "" { // CreateUser allows this for social accounts only
		s.Responder.Error(w, r, core.NewValidation("password", "required", "Choose a password."))
		return
	}
	u, err := s.CreateUser(r.Context(), username, email, password)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}

	if s.Opts.EmailVerification != core.VerificationNone {
		s.SendVerificationEmail(r.Context(), u.ID, email)
	}
	if s.Opts.EmailVerification == core.VerificationMandatory {
		s.Responder.Created(w, r, s.path("/login"), "Please confirm your email address to sign in.", map[string]any{
			"user": nil, "verification_required": true,
		})
		return
	}
	res, err := s.FinishLogin(w, r, core.SessionFromRequest(r), u.ID)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	if core.ModeOf(r) == core.ModeJSON {
		s.Responder.Created(w, r, "", "", s.loginPayload(r, u.ID, res))
		return
	}
	if res.MFASetup {
		s.Responder.Next(w, r, res.Redirect, "Welcome! Please set up two-factor authentication.", nil)
		return
	}
	s.Responder.OK(w, r, s.Opts.SignupRedirectURL, "Welcome!", nil)
}

// ConfirmEmail confirms via a token: GET renders the confirm page /
// JSON result. Token comes from ?token= or form body.
func (s *Service) ConfirmEmail(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	key := r.Form.Get("token")
	if key == "" {
		key = r.URL.Query().Get("token")
	}
	t, err := s.ConsumeToken(r.Context(), key, core.TokenConfirmEmail)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	e, err := s.Store.GetEmail(r.Context(), t.UserID, t.Email)
	if err != nil {
		s.Responder.Error(w, r, core.WithStatus(404, core.ErrEmailNotFound))
		return
	}
	e.Verified = true
	e.UpdatedAt = time.Now()
	if err := s.Store.UpdateEmail(r.Context(), e); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	// If the user had no primary email (e.g. added address then removed
	// primary), promote the first verified one.
	if _, err := s.PrimaryEmail(r.Context(), t.UserID); err != nil {
		emails, _ := s.Store.GetEmailsForUser(r.Context(), t.UserID)
		for i := range emails {
			if emails[i].Verified {
				emails[i].Primary = true
				_ = s.Store.UpdateEmail(r.Context(), &emails[i])
				break
			}
		}
	}
	if u := s.currentUser(r); u != nil && u.ID == t.UserID {
		s.Responder.OK(w, r, s.Opts.LoginRedirectURL, "Your email address has been confirmed.", map[string]any{"user": s.userPayload(r, u)})
		return
	}
	s.Responder.OK(w, r, s.path("/login"), "Your email address has been confirmed. You can now sign in.", nil)
}

// ResendVerification re-sends the confirmation email for the (possibly
// unauthenticated) address.
func (s *Service) ResendVerification(w http.ResponseWriter, r *http.Request) {
	if err := core.CSRFVerify(r); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	form, err := core.ParseForm(r)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	email := core.NormalizeEmail(form.String("email"))
	if email == "" {
		if u := s.currentUser(r); u != nil {
			if pe, err := s.PrimaryEmail(r.Context(), u.ID); err == nil {
				email = pe.Email
			}
		}
	}
	if email == "" {
		s.Responder.Error(w, r, core.NewValidation("email", "required", "Enter your email address."))
		return
	}
	if err := s.Opts.RateLimiter.Allow("verify:" + s.clientKey(r) + ":" + email); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	if e, err := s.Store.FindEmail(r.Context(), email); err == nil {
		if !e.Verified {
			s.SendVerificationEmail(r.Context(), e.UserID, e.Email)
		}
	}
	// Never reveal whether the address exists.
	s.Responder.OK(w, r, s.path("/login"), "If the address needs confirming, an email has been sent.", nil)
}
