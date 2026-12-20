package account

import (
	"net/http"
	"time"

	"github.com/mrmhthegreat/allauth-go/core"
)

// ResetRequestPage renders the forgot-password form.
func (s *Service) ResetRequestPage(w http.ResponseWriter, r *http.Request) {
	s.Responder.Page(w, r, core.TplResetRequest, map[string]any{
		"title":     "Reset password",
		"action":    s.path("/password/reset"),
		"login_url": s.path("/login"),
	})
}

// ResetRequestSubmit always answers OK (no account enumeration) but
// only mails users that exist.
func (s *Service) ResetRequestSubmit(w http.ResponseWriter, r *http.Request) {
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
	if !core.ValidEmail(email) {
		s.Responder.Error(w, r, core.NewValidation("email", "required", "Enter a valid email address."))
		return
	}
	if err := s.Opts.RateLimiter.Allow("reset:" + s.clientKey(r) + ":" + email); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	if e, err := s.Store.FindEmail(r.Context(), email); err == nil {
		if u, err := s.Store.GetUser(r.Context(), e.UserID); err == nil {
			key, err := s.IssueToken(r.Context(), u.ID, core.TokenResetPassword, email, time.Hour)
			if err == nil {
				link := s.EmailLink(s.Opts.PasswordResetURL, "/password/reset/confirm", key)
				subject := "[" + s.Opts.SiteName + "] Reset your password"
				body := "Hello,\n\nOpen the link below to choose a new password. The link is valid for one hour:\n\n" + link +
					"\n\nIf you did not request a reset, ignore this email.\n"
				s.SendEmail(email, subject, body, map[string]any{"link": link, "email": email})
			}
		}
	}
	s.Responder.OK(w, r, s.path("/login"), "If the address exists, a reset link has been sent.", nil)
}

// ResetConfirmPage shows the new-password form (token from query).
func (s *Service) ResetConfirmPage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if token == "" {
		s.Responder.Error(w, r, core.ErrTokenNotFound)
		return
	}
	if _, err := s.peekToken(r, token); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	s.Responder.Page(w, r, core.TplResetConfirm, map[string]any{
		"title":  "Choose a new password",
		"action": s.path("/password/reset/confirm"),
		"token":  token,
	})
}

func (s *Service) peekToken(r *http.Request, key string) (*core.Token, error) {
	t, err := s.Store.GetToken(r.Context(), core.HashToken(key))
	if err != nil {
		return nil, core.ErrTokenNotFound
	}
	if t.Kind != core.TokenResetPassword {
		return nil, core.ErrTokenNotFound
	}
	if t.UsedAt != nil || time.Now().After(t.ExpiresAt) {
		return nil, core.ErrTokenExpired
	}
	return t, nil
}

// ResetConfirmSubmit sets the new password and terminates all sessions.
func (s *Service) ResetConfirmSubmit(w http.ResponseWriter, r *http.Request) {
	if err := core.CSRFVerify(r); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	form, err := core.ParseForm(r)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	token := form.String("token")
	if token == "" {
		token = r.URL.Query().Get("token")
	}
	newPassword := form.Secret("new_password")
	if newPassword == "" {
		newPassword = form.Secret("password")
	}
	if fe := s.CheckPassword("new_password", newPassword); fe != nil {
		s.Responder.Error(w, r, fe)
		return
	}
	t, err := s.ConsumeToken(r.Context(), token, core.TokenResetPassword)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	u, err := s.Store.GetUser(r.Context(), t.UserID)
	if err != nil {
		s.Responder.Error(w, r, core.ErrTokenNotFound)
		return
	}
	hash, err := core.HashPassword(newPassword)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	u.Password = hash
	u.UpdatedAt = time.Now()
	if err := s.Store.UpdateUser(r.Context(), u); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	// The link proves ownership of the address it was sent to.
	if e, err := s.Store.GetEmail(r.Context(), u.ID, t.Email); err == nil && !e.Verified {
		e.Verified = true
		e.UpdatedAt = time.Now()
		_ = s.Store.UpdateEmail(r.Context(), e)
	}
	// Kill every session and any other outstanding reset link.
	_ = s.Store.DeleteTokensForUser(r.Context(), u.ID, core.TokenResetPassword)
	_ = s.Store.DeleteSessionsForUser(r.Context(), u.ID)
	if sess := core.SessionFromRequest(r); sess.UserID == u.ID {
		if _, err := s.Sessions.Logout(w, r, sess); err != nil {
			s.Responder.Error(w, r, err)
			return
		}
	}
	s.Responder.OK(w, r, s.path("/login"), "Your password has been reset. Please sign in.", nil)
}

// ChangePasswordPage renders the change form, or the set form for
// accounts that have no password yet.
func (s *Service) ChangePasswordPage(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	if u == nil {
		s.Responder.Error(w, r, core.ErrNotAuthenticated)
		return
	}
	title, action := "Change password", s.path("/password/change")
	if !core.HasPassword(u.Password) {
		title, action = "Set a password", s.path("/password/set")
	}
	s.Responder.Page(w, r, core.TplChangePassword, map[string]any{
		"title": title, "action": action, "has_password": core.HasPassword(u.Password),
	})
}

// ChangePassword requires the current password.
func (s *Service) ChangePassword(w http.ResponseWriter, r *http.Request) {
	if err := core.CSRFVerify(r); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	u := s.currentUser(r)
	if u == nil {
		s.Responder.Error(w, r, core.WithStatus(401, core.ErrNotAuthenticated))
		return
	}
	form, err := core.ParseForm(r)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	current := form.Secret("current_password")
	newPassword := form.Secret("new_password")
	if err := s.Opts.RateLimiter.Allow("password:" + u.ID); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	if !core.VerifyPassword(u.Password, current) {
		s.Responder.Error(w, r, core.NewValidation("current_password", "invalid", "Your current password is incorrect."))
		return
	}
	if fe := s.CheckPassword("new_password", newPassword); fe != nil {
		s.Responder.Error(w, r, fe)
		return
	}
	hash, err := core.HashPassword(newPassword)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	u.Password = hash
	u.UpdatedAt = time.Now()
	if err := s.Store.UpdateUser(r.Context(), u); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	// Whoever else knew the old password is signed out.
	s.Opts.RateLimiter.Reset("password:" + u.ID)
	_ = s.Store.DeleteTokensForUser(r.Context(), u.ID, core.TokenResetPassword)
	s.revokeOtherSessions(r, u.ID)
	s.Responder.OK(w, r, s.Opts.LoginRedirectURL, "Password changed.", map[string]any{"user": s.userPayload(r, u)})
}

// SetPassword is ChangePassword without the current password — for
// social-only accounts.
func (s *Service) SetPassword(w http.ResponseWriter, r *http.Request) {
	if err := core.CSRFVerify(r); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	u := s.currentUser(r)
	if u == nil {
		s.Responder.Error(w, r, core.WithStatus(401, core.ErrNotAuthenticated))
		return
	}
	if core.HasPassword(u.Password) {
		s.Responder.Error(w, r, core.WithStatus(400,
			core.NewValidation("password", "already_set", "This account already has a password.")))
		return
	}
	form, err := core.ParseForm(r)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	newPassword := form.Secret("new_password")
	if fe := s.CheckPassword("new_password", newPassword); fe != nil {
		s.Responder.Error(w, r, fe)
		return
	}
	hash, err := core.HashPassword(newPassword)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	u.Password = hash
	u.UpdatedAt = time.Now()
	if err := s.Store.UpdateUser(r.Context(), u); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	s.Responder.OK(w, r, s.Opts.LoginRedirectURL, "Password set.", map[string]any{"user": s.userPayload(r, u)})
}
