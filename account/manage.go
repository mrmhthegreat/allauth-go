package account

import (
	"fmt"
	"net/http"
	"time"

	"github.com/mrmhthegreat/allauth-go/core"
)

// EmailsPage lists the user's addresses.
func (s *Service) EmailsPage(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	if u == nil {
		s.Responder.Error(w, r, core.WithStatus(401, core.ErrNotAuthenticated))
		return
	}
	if core.ModeOf(r) == core.ModeJSON {
		emails, _ := s.Store.GetEmailsForUser(r.Context(), u.ID)
		s.Responder.OK(w, r, "", "", map[string]any{"emails": emails})
		return
	}
	emails, _ := s.Store.GetEmailsForUser(r.Context(), u.ID)
	s.Responder.Page(w, r, core.TplEmails, map[string]any{
		"title":            "Email addresses",
		"emails":           emails,
		"add_url":          s.path("/emails/add"),
		"remove_url":       s.path("/emails/remove"),
		"make_primary_url": s.path("/emails/primary"),
	})
}

// AddEmail registers a new (unverified) address and mails it.
func (s *Service) AddEmail(w http.ResponseWriter, r *http.Request) {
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
	email := core.NormalizeEmail(form.String("email"))
	if !core.ValidEmail(email) {
		s.Responder.Error(w, r, core.NewValidation("email", "required", "Enter a valid email address."))
		return
	}
	if err := s.Opts.RateLimiter.Allow("addemail:" + s.clientKey(r) + ":" + email); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	if existing, err := s.Store.FindEmail(r.Context(), email); err == nil {
		if existing.UserID == u.ID {
			s.Responder.Error(w, r, core.NewValidation("email", "unique", "This address is already on your account."))
		} else {
			s.Responder.Error(w, r, core.NewValidation("email", "unique", "This email address is already in use."))
		}
		return
	}
	now := time.Now()
	ea := &core.EmailAddress{
		ID:        core.GenerateToken(16),
		UserID:    u.ID,
		Email:     email,
		Verified:  false,
		Primary:   false,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.Store.CreateEmail(r.Context(), ea); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	s.SendVerificationEmail(r.Context(), u.ID, email)
	s.Responder.OK(w, r, s.path("/emails"), "Verification email sent to "+email+".", nil)
}

// SetPrimaryEmail promotes an existing verified address.
func (s *Service) SetPrimaryEmail(w http.ResponseWriter, r *http.Request) {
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
	email := core.NormalizeEmail(form.String("email"))
	e, err := s.Store.GetEmail(r.Context(), u.ID, email)
	if err != nil {
		s.Responder.Error(w, r, core.WithStatus(404, core.ErrEmailNotFound))
		return
	}
	if !e.Verified {
		s.Responder.Error(w, r, core.NewValidation("email", "unverified",
			"This address must be confirmed before it can become primary."))
		return
	}
	emails, _ := s.Store.GetEmailsForUser(r.Context(), u.ID)
	for i := range emails {
		if emails[i].Primary && emails[i].ID != e.ID {
			emails[i].Primary = false
			emails[i].UpdatedAt = time.Now()
			_ = s.Store.UpdateEmail(r.Context(), &emails[i])
		}
	}
	e.Primary = true
	e.UpdatedAt = time.Now()
	if err := s.Store.UpdateEmail(r.Context(), e); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	s.Responder.OK(w, r, s.path("/emails"), "Primary email updated.", map[string]any{"user": s.userPayload(r, u)})
}

// RemoveEmail deletes a non-primary address.
func (s *Service) RemoveEmail(w http.ResponseWriter, r *http.Request) {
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
	email := core.NormalizeEmail(form.String("email"))
	e, err := s.Store.GetEmail(r.Context(), u.ID, email)
	if err != nil {
		s.Responder.Error(w, r, core.WithStatus(404, core.ErrEmailNotFound))
		return
	}
	if e.Primary {
		s.Responder.Error(w, r, core.NewValidation("email", "primary",
			"The primary email address cannot be removed."))
		return
	}
	if err := s.Store.DeleteEmail(r.Context(), e.ID); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	s.Responder.OK(w, r, s.path("/emails"), "Email address removed.", map[string]any{"user": s.userPayload(r, u)})
}

// SessionView is the public form of a session. The real session ID is the
// cookie value, so it is never exposed; ID is a derived, stable handle.
type SessionView struct {
	ID         string    `json:"id"`
	Current    bool      `json:"current"`
	Agent      string    `json:"agent"`
	IP         string    `json:"ip"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// SessionsPage lists the active sessions.
func (s *Service) SessionsPage(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	if u == nil {
		s.Responder.Error(w, r, core.WithStatus(401, core.ErrNotAuthenticated))
		return
	}
	rows, err := s.Store.GetSessionsForUser(r.Context(), u.ID)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	current := core.SessionFromRequest(r).ID
	sessions := []SessionView{}
	for _, row := range rows {
		if row.ExpiresAt.Before(time.Now()) {
			continue
		}
		sessions = append(sessions, SessionView{
			ID: core.HashToken(row.ID)[:16], Current: row.ID == current,
			Agent: row.Agent, IP: row.IP, CreatedAt: row.CreatedAt,
			LastSeenAt: row.LastSeenAt, ExpiresAt: row.ExpiresAt,
		})
	}
	if core.ModeOf(r) == core.ModeJSON {
		s.Responder.OK(w, r, "", "", map[string]any{"sessions": sessions})
		return
	}
	s.Responder.Page(w, r, core.TplSessions, map[string]any{
		"title":             "Active sessions",
		"sessions":          sessions,
		"logout_others_url": s.path("/sessions/others"),
	})
}

// LogoutOtherSessions revokes every session except the current one.
func (s *Service) LogoutOtherSessions(w http.ResponseWriter, r *http.Request) {
	if err := core.CSRFVerify(r); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	u := s.currentUser(r)
	if u == nil {
		s.Responder.Error(w, r, core.WithStatus(401, core.ErrNotAuthenticated))
		return
	}
	others := s.revokeOtherSessions(r, u.ID)
	s.Responder.OK(w, r, s.path("/sessions"),
		fmt.Sprintf("Signed out %d other session(s).", others),
		map[string]any{"signed_out": others})
}

// DeleteAccount removes the user and every related row. Requires the
// password when the account has one.
func (s *Service) DeleteAccount(w http.ResponseWriter, r *http.Request) {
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
	if core.HasPassword(u.Password) {
		if err := s.Opts.RateLimiter.Allow("password:" + u.ID); err != nil {
			s.Responder.Error(w, r, err)
			return
		}
		if !core.VerifyPassword(u.Password, form.Secret("password")) {
			s.Responder.Error(w, r, core.NewValidation("password", "invalid", "Your password is incorrect."))
			return
		}
	}
	// Purge related data first.
	_ = s.Store.DeleteSessionsForUser(r.Context(), u.ID)
	_ = s.Store.DeleteTokensForUser(r.Context(), u.ID, "")
	_ = s.Store.DeleteRecoveryCodes(r.Context(), u.ID)
	_ = s.Store.DeleteTOTP(r.Context(), u.ID)
	if pks, err := s.Store.GetPasskeysForUser(r.Context(), u.ID); err == nil {
		for _, p := range pks {
			_ = s.Store.DeletePasskey(r.Context(), p.ID)
		}
	}
	if socials, err := s.Store.GetSocialAccountsForUser(r.Context(), u.ID); err == nil {
		for _, a := range socials {
			_ = s.Store.DeleteSocialAccount(r.Context(), a.ID)
		}
	}
	if emails, err := s.Store.GetEmailsForUser(r.Context(), u.ID); err == nil {
		for _, e := range emails {
			_ = s.Store.DeleteEmail(r.Context(), e.ID)
		}
	}
	if err := s.Store.DeleteUser(r.Context(), u.ID); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	s.Sessions.Destroy(w, r, core.SessionFromRequest(r))
	s.Responder.OK(w, r, s.Opts.LogoutRedirectURL, "Your account has been deleted.", nil)
}

// ImpersonateStart lets an admin become another user for support.
func (s *Service) ImpersonateStart(w http.ResponseWriter, r *http.Request) {
	if err := core.CSRFVerify(r); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	admin := s.currentUser(r)
	if admin == nil {
		s.Responder.Error(w, r, core.WithStatus(401, core.ErrNotAuthenticated))
		return
	}
	if !admin.IsAdmin {
		s.Responder.Error(w, r, core.WithStatus(403, core.ErrForbidden))
		return
	}
	form, err := core.ParseForm(r)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	if core.SessionFromRequest(r).ImpersonatorID != "" {
		s.Responder.Error(w, r, core.NewValidation("", "already_impersonating",
			"Stop the current impersonation first."))
		return
	}
	targetID := form.String("user_id")
	target, err := s.Store.GetUser(r.Context(), targetID)
	if err != nil {
		s.Responder.Error(w, r, core.WithStatus(404, core.ErrUserNotFound))
		return
	}
	sess := core.SessionFromRequest(r)
	sess.ImpersonatorID = admin.ID
	sess.UserID = target.ID
	if _, err := s.Sessions.Rotate(w, r, sess); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	s.Responder.OK(w, r, s.Opts.LoginRedirectURL,
		"You are now impersonating "+target.Username+".",
		map[string]any{"user": s.userPayload(r, target)})
}

// ImpersonateStop restores the admin session.
func (s *Service) ImpersonateStop(w http.ResponseWriter, r *http.Request) {
	if err := core.CSRFVerify(r); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	sess := core.SessionFromRequest(r)
	if sess.ImpersonatorID == "" {
		s.Responder.Error(w, r, core.WithStatus(400,
			core.NewValidation("", "not_impersonating", "You are not impersonating anyone.")))
		return
	}
	admin, err := s.Store.GetUser(r.Context(), sess.ImpersonatorID)
	if err != nil {
		s.Responder.Error(w, r, core.WithStatus(404, core.ErrUserNotFound))
		return
	}
	sess.UserID = admin.ID
	sess.ImpersonatorID = ""
	if _, err := s.Sessions.Rotate(w, r, sess); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	s.Responder.OK(w, r, s.Opts.LoginRedirectURL,
		"No longer impersonating. Signed back in as "+admin.Username+".",
		map[string]any{"user": s.userPayload(r, admin)})
}
