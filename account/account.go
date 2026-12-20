// Package account implements local-account authentication flows:
// signup, login/logout, email verification, password management, email
// address management, session management, account deletion and admin
// impersonation — mirroring django-allauth's "account" app.
package account

import (
	"net/http"
	"time"

	"github.com/mrmhthegreat/allauth-go/core"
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
		{Method: "GET", Path: "/password/change", JSON: false, Handler: s.ChangePasswordPage},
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

// Login signs a user in whose first factor (password, social provider)
// has been verified, and writes the response. Every such path must come
// through here: it enforces email verification and the second factor.
func (s *Service) Login(w http.ResponseWriter, r *http.Request, userID string) {
	ctx := r.Context()
	if email, blocked := s.NeedsVerification(ctx, userID); blocked {
		// The owner just proved who they are; help them with a new link.
		if email != "" && s.Opts.RateLimiter.Allow("verify:"+s.clientKey(r)+":"+email) == nil {
			s.SendVerificationEmail(ctx, userID, email)
		}
		s.Responder.Error(w, r, core.NewValidation("email", "unverified",
			"Your email address is not confirmed yet. We have sent you a new link."))
		return
	}
	methods, err := s.SecondFactors(ctx, userID)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	sess := core.SessionFromRequest(r)
	if len(methods) > 0 {
		sess.Set(core.SessMFAPending, userID)
		s.Responder.Next(w, r, s.path("/mfa/authenticate"), "", map[string]any{
			"mfa_required": true, "methods": methods,
		})
		return
	}
	res, err := s.FinishLogin(w, r, sess, userID)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	s.Responder.Next(w, r, res.Redirect, "", s.loginPayload(r, userID, res))
}

func (s *Service) loginPayload(r *http.Request, userID string, res core.LoginResult) map[string]any {
	u, _ := s.Store.GetUser(r.Context(), userID)
	payload := map[string]any{"user": s.UserPayload(r.Context(), u)}
	if res.MFASetup {
		payload["mfa_setup_required"] = true
	}
	return payload
}

// FinishLogin promotes a (possibly anonymous) session to an
// authenticated one, once all factors are verified: session rotation,
// LastLogin update and the choice of the next page. It is handed to the
// mfa module via the root package so that mfa never imports account.
func (s *Service) FinishLogin(w http.ResponseWriter, r *http.Request, sess *core.Session, userID string) (core.LoginResult, error) {
	res := core.LoginResult{Redirect: s.Opts.LoginRedirectURL}
	if next := sess.Get(core.SessNext); core.SafeRedirect(next) {
		res.Redirect = next
	} else if next := core.NextParam(r); next != "" {
		res.Redirect = next
	}
	if s.Opts.MFA.Enabled && s.Opts.MFA.ForceMFA {
		methods, err := s.SecondFactors(r.Context(), userID)
		if err != nil {
			return res, err
		}
		if len(methods) == 0 {
			res.MFASetup = true
			res.Redirect = s.path("/mfa/totp/setup")
		}
	}
	if _, err := s.Sessions.Login(w, r, sess, userID); err != nil {
		return res, err
	}
	if u, err := s.Store.GetUser(r.Context(), userID); err == nil {
		now := time.Now()
		u.LastLogin = &now
		_ = s.Store.UpdateUser(r.Context(), u)
	}
	return res, nil
}

// rememberNext stores where to go after a login that takes several
// requests (second factor, social provider).
func rememberNext(r *http.Request) {
	sess := core.SessionFromRequest(r)
	if next := core.NextParam(r); next != "" {
		sess.Set(core.SessNext, next)
	} else {
		sess.Unset(core.SessNext)
	}
}

func (s *Service) clientKey(r *http.Request) string {
	return core.ClientIP(r, s.Opts.TrustProxyHeaders)
}

// revokeOtherSessions signs the user out everywhere but here.
func (s *Service) revokeOtherSessions(r *http.Request, userID string) int {
	current := core.SessionFromRequest(r).ID
	sessions, _ := s.Store.GetSessionsForUser(r.Context(), userID)
	n := 0
	for i := range sessions {
		if sessions[i].ID != current && s.Store.DeleteSession(r.Context(), sessions[i].ID) == nil {
			n++
		}
	}
	return n
}
