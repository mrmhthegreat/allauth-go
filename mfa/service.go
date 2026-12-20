package mfa

import (
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/mrmhthegreat/allauth-go/core"
)

// Service carries the mfa module.
type Service struct {
	core.Service
	// CompleteLogin signs the user in once the factor is verified. Wired to
	// account.Service.FinishLogin by the root package.
	CompleteLogin func(w http.ResponseWriter, r *http.Request, sess *core.Session, userID string) (core.LoginResult, error)
}

// New builds the mfa service.
func New(d core.Deps) *Service {
	return &Service{
		Service: core.Service{Store: d.Store, Opts: d.Opts, Templates: d.Templates,
			Responder: core.NewResponder(d.Opts, d.Templates)},
	}
}

// Routes returns the module's routes.
func (s *Service) Routes() []core.RouteDef {
	return []core.RouteDef{
		{Method: "GET", Path: "/mfa/authenticate", JSON: true, Handler: s.AuthenticatePage},
		{Method: "POST", Path: "/mfa/authenticate", JSON: true, Handler: s.Authenticate},
		{Method: "GET", Path: "/mfa/totp/setup", JSON: true, Handler: s.TOTPSetupPage},
		{Method: "POST", Path: "/mfa/totp/activate", JSON: true, Handler: s.TOTPActivate},
		{Method: "POST", Path: "/mfa/totp/disable", JSON: true, Handler: s.TOTPDisable},
		{Method: "POST", Path: "/mfa/recovery/regenerate", JSON: true, Handler: s.RecoveryRegenerate},
		{Method: "GET", Path: "/mfa/passkeys", JSON: true, Handler: s.PasskeysPage},
		{Method: "POST", Path: "/mfa/passkeys/register/begin", JSON: true, Handler: s.PasskeyRegisterBegin},
		{Method: "POST", Path: "/mfa/passkeys/register/finish", JSON: true, Handler: s.PasskeyRegisterFinish},
		{Method: "POST", Path: "/mfa/passkeys/login/begin", JSON: true, Handler: s.PasskeyLoginBegin},
		{Method: "POST", Path: "/mfa/passkeys/login/finish", JSON: true, Handler: s.PasskeyLoginFinish},
		{Method: "POST", Path: "/mfa/passkeys/delete", JSON: true, Handler: s.PasskeyDelete},
	}
}

// AuthenticatePage renders the second-factor prompt of the pending
// login.
func (s *Service) AuthenticatePage(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.MFA.Enabled && !s.Opts.Passkey.Enabled {
		s.Responder.Error(w, r, core.ErrDisabled)
		return
	}
	sess := core.SessionFromRequest(r)
	uid := sess.Get(core.SessMFAPending)
	if uid == "" {
		s.Responder.Error(w, r, core.WithStatus(400,
			core.NewValidation("", "no_pending_login", "No login in progress.")))
		return
	}
	methods, err := s.SecondFactors(r.Context(), uid)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	s.Responder.PageData(w, r, core.TplMFAAuth,
		map[string]any{
			"title":       "Two-factor authentication",
			"action":      s.Opts.HTMLPrefix + "/mfa/authenticate",
			"totp":        slices.Contains(methods, "totp"),
			"passkey":     slices.Contains(methods, "passkey"),
			"passkey_url": s.Opts.HTMLPrefix + "/mfa/passkeys/login",
		},
		map[string]any{"methods": methods},
	)
}

// Authenticate verifies a TOTP or recovery code and completes the login.
func (s *Service) Authenticate(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.MFA.Enabled {
		s.Responder.Error(w, r, core.ErrDisabled)
		return
	}
	if err := core.CSRFVerify(r); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	sess := core.SessionFromRequest(r)
	uid := sess.Get(core.SessMFAPending)
	if uid == "" {
		s.Responder.Error(w, r, core.WithStatus(400,
			core.NewValidation("", "no_pending_login", "No login in progress.")))
		return
	}
	form, err := core.ParseForm(r)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	code := form.String("code")
	if code == "" {
		s.Responder.Error(w, r, core.NewValidation("code", "required", "Enter your code."))
		return
	}
	// Keyed by user only: whoever gets here knows the password, and must not
	// get fresh guesses by switching IP addresses.
	if err := s.Opts.RateLimiter.Allow("mfa:" + uid); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	ok := false // recovery codes require a confirmed TOTP too
	if t, err := s.Store.GetTOTP(r.Context(), uid); err == nil && t.Confirmed {
		ok = Verify(t.Secret, code) || s.useRecoveryCode(r, uid, code)
	}
	if !ok {
		s.Responder.Error(w, r, core.NewValidation("code", "invalid", "That code is not valid."))
		return
	}
	s.Opts.RateLimiter.Reset("mfa:" + uid)
	res, err := s.completeLogin(w, r, sess, uid)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	u, err := s.Store.GetUser(r.Context(), uid)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	s.Responder.Next(w, r, res.Redirect, "", map[string]any{"user": s.UserPayload(r.Context(), u)})
}

func (s *Service) completeLogin(w http.ResponseWriter, r *http.Request, sess *core.Session, userID string) (core.LoginResult, error) {
	if s.CompleteLogin == nil {
		return core.LoginResult{}, errors.New("mfa: CompleteLogin is not wired")
	}
	return s.CompleteLogin(w, r, sess, userID)
}

// useRecoveryCode burns a single-use fallback code.
func (s *Service) useRecoveryCode(r *http.Request, uid, code string) bool {
	codes, err := s.Store.GetRecoveryCodes(r.Context(), uid)
	if err != nil {
		return false
	}
	hash := core.HashRecoveryCode(code)
	for i := range codes {
		if codes[i].CodeHash == hash && codes[i].UsedAt == nil {
			now := time.Now()
			// Stores fail this when a concurrent request was faster.
			return s.Store.MarkRecoveryCodeUsed(r.Context(), codes[i].ID, now) == nil
		}
	}
	return false
}

// TOTPSetupPage issues a secret and renders the enrollment screen.
func (s *Service) TOTPSetupPage(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.MFA.Enabled {
		s.Responder.Error(w, r, core.ErrDisabled)
		return
	}
	u := core.UserFromRequest(r)
	if u == nil {
		s.Responder.Error(w, r, core.WithStatus(401, core.ErrNotAuthenticated))
		return
	}
	t, err := s.Store.GetTOTP(r.Context(), u.ID)
	switch {
	case err == nil && t.Confirmed && core.ModeOf(r) == core.ModeHTML:
		s.Responder.Page(w, r, core.TplTOTPManage, map[string]any{
			"title":          "Two-factor authentication",
			"disable_url":    s.Opts.HTMLPrefix + "/mfa/totp/disable",
			"regenerate_url": s.Opts.HTMLPrefix + "/mfa/recovery/regenerate",
			"account_url":    s.Opts.HTMLPrefix + "/user",
		})
		return
	case err == nil && t.Confirmed:
		s.Responder.Error(w, r, core.WithStatus(400,
			core.NewValidation("", "already_enabled", "Two-factor authentication is already enabled.")))
		return
	case errors.Is(err, core.ErrTOTPNotFound):
		t = &core.TOTP{UserID: u.ID, Secret: GenerateSecret(), CreatedAt: time.Now()}
		if err := s.Store.UpsertTOTP(r.Context(), t); err != nil {
			s.Responder.Error(w, r, err)
			return
		}
	case err != nil:
		s.Responder.Error(w, r, err)
		return
	}
	// An unfinished enrollment keeps its secret: reloading the page or a
	// mistyped code must not invalidate what the user already scanned.
	secret := t.Secret
	email := u.Username
	if e, err := s.PrimaryEmail(r.Context(), u.ID); err == nil {
		email = e.Email
	}
	s.Responder.PageData(w, r, core.TplTOTPSetup,
		map[string]any{
			"title":       "Set up two-factor authentication",
			"action":      s.Opts.HTMLPrefix + "/mfa/totp/activate",
			"secret":      secret,
			"otpauth_url": OTPAuthURL(s.Opts.SiteName, email, secret),
		},
		map[string]any{"secret": secret, "otpauth_url": OTPAuthURL(s.Opts.SiteName, email, secret)},
	)
}

// TOTPActivate confirms the enrollment and issues recovery codes.
func (s *Service) TOTPActivate(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.MFA.Enabled {
		s.Responder.Error(w, r, core.ErrDisabled)
		return
	}
	if err := core.CSRFVerify(r); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	u := core.UserFromRequest(r)
	if u == nil {
		s.Responder.Error(w, r, core.WithStatus(401, core.ErrNotAuthenticated))
		return
	}
	form, err := core.ParseForm(r)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	t, err := s.Store.GetTOTP(r.Context(), u.ID)
	if err != nil {
		s.Responder.Error(w, r, core.WithStatus(404, core.ErrTOTPNotFound))
		return
	}
	if t.Confirmed {
		s.Responder.Error(w, r, core.WithStatus(400,
			core.NewValidation("", "already_enabled", "Already enabled.")))
		return
	}
	if err := s.Opts.RateLimiter.Allow("mfa:" + u.ID); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	if !Verify(t.Secret, form.String("code")) {
		s.Responder.Error(w, r, core.NewValidation("code", "invalid", "That code is not valid."))
		return
	}
	t.Confirmed = true
	if err := s.Store.UpsertTOTP(r.Context(), t); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	s.Opts.RateLimiter.Reset("mfa:" + u.ID)
	s.issueRecoveryCodes(w, r, u.ID, "Two-factor authentication is on")
}

// TOTPDisable removes the TOTP enrollment and recovery codes after
// verifying a current code.
func (s *Service) TOTPDisable(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.MFA.Enabled {
		s.Responder.Error(w, r, core.ErrDisabled)
		return
	}
	if err := core.CSRFVerify(r); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	u := core.UserFromRequest(r)
	if u == nil {
		s.Responder.Error(w, r, core.WithStatus(401, core.ErrNotAuthenticated))
		return
	}
	form, err := core.ParseForm(r)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	t, err := s.Store.GetTOTP(r.Context(), u.ID)
	if err != nil {
		s.Responder.Error(w, r, core.WithStatus(404, core.ErrTOTPNotFound))
		return
	}
	if err := s.Opts.RateLimiter.Allow("mfa:" + u.ID); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	if !Verify(t.Secret, form.String("code")) {
		s.Responder.Error(w, r, core.NewValidation("code", "invalid", "That code is not valid."))
		return
	}
	s.Opts.RateLimiter.Reset("mfa:" + u.ID)
	if err := s.Store.DeleteTOTP(r.Context(), u.ID); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	_ = s.Store.DeleteRecoveryCodes(r.Context(), u.ID)
	s.Responder.OK(w, r, s.Opts.LoginRedirectURL, "Two-factor authentication disabled.", nil)
}

// RecoveryRegenerate replaces all fallback codes.
func (s *Service) RecoveryRegenerate(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.MFA.Enabled {
		s.Responder.Error(w, r, core.ErrDisabled)
		return
	}
	if err := core.CSRFVerify(r); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	u := core.UserFromRequest(r)
	if u == nil {
		s.Responder.Error(w, r, core.WithStatus(401, core.ErrNotAuthenticated))
		return
	}
	if t, err := s.Store.GetTOTP(r.Context(), u.ID); err != nil || !t.Confirmed {
		s.Responder.Error(w, r, core.WithStatus(400,
			core.NewValidation("", "totp_required", "Enable two-factor authentication first.")))
		return
	}
	s.issueRecoveryCodes(w, r, u.ID, "New recovery codes")
}

// issueRecoveryCodes replaces the user's codes and shows them, once.
func (s *Service) issueRecoveryCodes(w http.ResponseWriter, r *http.Request, userID, title string) {
	codes := make([]string, 10)
	hashes := make([]string, len(codes))
	for i := range codes {
		codes[i] = core.GenerateRecoveryCode()
		hashes[i] = core.HashRecoveryCode(codes[i])
	}
	err := s.Store.DeleteRecoveryCodes(r.Context(), userID)
	if err == nil {
		err = s.Store.CreateRecoveryCodes(r.Context(), userID, hashes)
	}
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	s.Responder.PageData(w, r, core.TplRecoveryCodes, map[string]any{
		"title":          title,
		"recovery_codes": codes,
		"continue_url":   s.Opts.LoginRedirectURL,
	}, map[string]any{"recovery_codes": codes})
}
