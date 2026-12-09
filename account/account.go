// Package account implements local-account authentication flows:
// signup, login/logout, email verification, password management, email
// address management, session management, account deletion and admin
// impersonation — mirroring django-allauth's "account" app.
package account

import (
	"net/http"
	"time"

	"github.com/allauth-go/allauth-go/core"
)

// Service carries the account module.
type Service struct {
	core.Service
	Sessions *core.SessionManager
	// SocialLinks populates the social login buttons on the auth pages.
	// The root package fills it from the social module's registry.
	SocialLinks []core.SocialLink
}

// New builds the account service.
func New(d core.Deps, sessions *core.SessionManager) *Service {
	return &Service{
		Service: core.Service{Store: d.Store, Opts: d.Opts, Templates: d.Templates,
			Responder: core.NewResponder(d.Opts, d.Templates)},
		Sessions: sessions,
	}
}

// Routes returns every route this module serves. Paths are relative and
// mounted under the HTML prefix and (where JSON:true) the API prefix.
func (s *Service) Routes() []core.RouteDef {
	r := []core.RouteDef{
		{Method: "GET", Path: "/login", JSON: false, Handler: s.LoginPage},
		{Method: "POST", Path: "/login", JSON: true, Handler: s.LoginSubmit},
		{Method: "GET", Path: "/signup", JSON: false, Handler: s.SignupPage},
		{Method: "POST", Path: "/signup", JSON: true, Handler: s.SignupSubmit},
		{Method: "POST", Path: "/logout", JSON: true, Handler: s.Logout},
		{Method: "GET", Path: "/confirm-email", JSON: true, Handler: s.ConfirmEmail},
		{Method: "POST", Path: "/confirm-email/resend", JSON: true, Handler: s.ResendVerification},
		{Method: "GET", Path: "/password/reset", JSON: false, Handler: s.ResetRequestPage},
		{Method: "POST", Path: "/password/reset", JSON: true, Handler: s.ResetRequestSubmit},
		{Method: "GET", Path: "/password/reset/confirm", JSON: true, Handler: s.ResetConfirmPage},
		{Method: "POST", Path: "/password/reset/confirm", JSON: true, Handler: s.ResetConfirmSubmit},
		{Method: "POST", Path: "/password/change", JSON: true, Handler: s.ChangePassword},
		{Method: "POST", Path: "/password/set", JSON: true, Handler: s.SetPassword},
		{Method: "GET", Path: "/emails", JSON: true, Handler: s.EmailsPage},
		{Method: "POST", Path: "/emails/add", JSON: true, Handler: s.AddEmail},
		{Method: "POST", Path: "/emails/primary", JSON: true, Handler: s.SetPrimaryEmail},
		{Method: "POST", Path: "/emails/remove", JSON: true, Handler: s.RemoveEmail},
		{Method: "GET", Path: "/sessions", JSON: true, Handler: s.SessionsPage},
		{Method: "POST", Path: "/sessions/others", JSON: true, Handler: s.LogoutOtherSessions},
		{Method: "POST", Path: "/delete", JSON: true, Handler: s.DeleteAccount},
		{Method: "GET", Path: "/user", JSON: true, Handler: s.CurrentUser},
	}
	if s.Opts.AllowImpersonation {
		r = append(r,
			core.RouteDef{Method: "POST", Path: "/impersonate/start", JSON: true, Handler: s.ImpersonateStart},
			core.RouteDef{Method: "POST", Path: "/impersonate/stop", JSON: true, Handler: s.ImpersonateStop},
		)
	}
	return r
}

// FinishLogin promotes a (possibly anonymous) session to an
// authenticated one: session rotation, LastLogin update and rate-limit
// reset. It is handed to the social and mfa modules via the root
// package so those modules never import account.
func (s *Service) FinishLogin(w http.ResponseWriter, r *http.Request, sess *core.Session, userID string) (*core.Session, error) {
	ns, err := s.Sessions.Login(w, r, sess, userID)
	if err != nil {
		return nil, err
	}
	if u, err := s.Store.GetUser(r.Context(), userID); err == nil {
		now := time.Now()
		u.LastLogin = &now
		_ = s.Store.UpdateUser(r.Context(), u)
	}
	s.Opts.RateLimiter.Reset("login:" + clientKey(r) + ":" + userID)
	return ns, nil
}

func clientKey(r *http.Request) string {
	return core.ClientIP(r, true)
}
