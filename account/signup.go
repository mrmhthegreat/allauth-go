package account

import (
	"fmt"
	"net/http"
	"time"

	"github.com/allauth-go/allauth-go/core"
)

// SignupPage renders the registration form.
func (s *Service) SignupPage(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.SignupEnabled {
		s.Responder.Error(w, r, core.WithStatus(403, fmt.Errorf("sign-up is disabled")))
		return
	}
	if u := s.currentUser(r); u != nil {
		s.Responder.OK(w, r, s.Opts.LoginRedirectURL, "", nil)
		return
	}
	s.Responder.Page(w, r, core.TplSignup, map[string]any{
		"title":     "Sign up",
		"action":    s.path("/signup"),
		"login_url": s.path("/login"),
	})
}

// SignupSubmit processes registration.
func (s *Service) SignupSubmit(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.SignupEnabled {
		s.Responder.Error(w, r, core.WithStatus(403, fmt.Errorf("sign-up is disabled")))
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
	password := form.String("password")

	u, err := s.CreateUser(r.Context(), username, email, password)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}

	var loginHappened bool
	switch s.Opts.EmailVerification {
	case core.VerificationNone:
		loginHappened = true
	case core.VerificationOptional:
		s.sendVerificationEmail(r, u.ID, email)
		loginHappened = true
	default: // mandatory
		s.sendVerificationEmail(r, u.ID, email)
	}

	if loginHappened {
		sess := core.SessionFromRequest(r)
		if _, err := s.FinishLogin(w, r, sess, u.ID); err != nil {
			s.Responder.Error(w, r, err)
			return
		}
	}
	if s.Opts.MFA.ForceMFA && s.Opts.MFA.Enabled {
		s.Responder.OK(w, r, s.path("/mfa/totp/setup"), "Welcome! Please configure two-factor authentication.", map[string]any{
			"user": s.userPayload(r, u), "mfa_required": !loginHappened,
		})
		return
	}
	if loginHappened {
		s.Responder.Created(w, r, s.redirectWithNext(r, s.Opts.SignupRedirectURL), "Welcome!", map[string]any{
			"user": s.userPayload(r, u),
		})
		return
	}
	s.Responder.Created(w, r, s.path("/login"), "Please confirm your email address to sign in.", map[string]any{
		"user": nil, "verification_required": true,
	})
}

// sendVerificationEmail issues a confirm-email token and mails it.
func (s *Service) sendVerificationEmail(r *http.Request, userID, email string) {
	key, err := s.IssueToken(r.Context(), userID, core.TokenConfirmEmail, email, 3*24*time.Hour)
	if err != nil {
		return
	}
	link := s.Opts.BaseURL + s.path("/confirm-email") + "?token=" + key
	subject := "[" + s.Opts.SiteName + "] Please confirm your email address"
	body := "Hello,\n\nPlease confirm your email address by opening the link below within 3 days:\n\n" + link +
		"\n\nIf you did not sign up, you can safely ignore this email.\n"
	s.SendEmail(email, subject, body, map[string]any{"link": link, "email": email})
}

// ConfirmEmailGET confirms via a token: GET renders the confirm page /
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
		s.Responder.OK(w, r, s.redirectWithNext(r, s.Opts.LoginRedirectURL), "Your email address has been confirmed.", map[string]any{"user": s.userPayload(r, u)})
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
	if err := s.Opts.RateLimiter.Allow("verify:" + clientKey(r) + ":" + email); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	if e, err := s.Store.FindEmail(r.Context(), email); err == nil {
		if !e.Verified {
			s.sendVerificationEmail(r, e.UserID, e.Email)
		}
	}
	// Never reveal whether the address exists.
	s.Responder.OK(w, r, s.path("/login"), "If the address needs confirming, an email has been sent.", nil)
}
