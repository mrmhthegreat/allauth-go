package mfa

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/allauth-go/allauth-go/core"
)

// Service carries the mfa module.
type Service struct {
	core.Service
	// CompleteLogin finishes a pending MFA login. Wired to the account
	// service by the root package.
	CompleteLogin func(w http.ResponseWriter, r *http.Request, sess *core.Session, userID string) error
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

// mfaMethods reports the available second factors for a user.
func (s *Service) mfaMethods(ctx context.Context, userID string) []string {
	methods := []string{}
	if _, err := s.Store.GetTOTP(ctx, userID); err == nil {
		methods = append(methods, "totp")
	}
	if pks, err := s.Store.GetPasskeysForUser(ctx, userID); err == nil && len(pks) > 0 {
		methods = append(methods, "passkey")
	}
	return methods
}

// AuthenticatePage renders the second-factor prompt of the pending
// login.
func (s *Service) AuthenticatePage(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.MFA.Enabled {
		s.Responder.Error(w, r, core.WithStatus(404, fmt.Errorf("mfa is disabled")))
		return
	}
	sess := core.SessionFromRequest(r)
	uid := sess.Get(core.SessMFAPending)
	if uid == "" {
		s.Responder.Error(w, r, core.WithStatus(400,
			core.NewValidation("", "no_pending_login", "No login in progress.")))
		return
	}
	s.Responder.PageData(w, r, core.TplMFAAuth,
		map[string]any{
			"title":  "Two-factor authentication",
			"action": s.Opts.HTMLPrefix + "/mfa/authenticate",
		},
		map[string]any{"methods": s.mfaMethods(r.Context(), uid)},
	)
}

// Authenticate verifies a TOTP or recovery code and completes the login.
func (s *Service) Authenticate(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.MFA.Enabled {
		s.Responder.Error(w, r, core.WithStatus(404, fmt.Errorf("mfa is disabled")))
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
	if err := s.Opts.RateLimiter.Allow("mfa:" + core.ClientIP(r, true) + ":" + uid); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	ok := false
	if t, err := s.Store.GetTOTP(r.Context(), uid); err == nil && t.Confirmed {
		ok = Verify(t.Secret, code)
	}
	if !ok {
		ok = s.useRecoveryCode(r, uid, code)
	}
	if !ok {
		s.Responder.Error(w, r, core.NewValidation("code", "invalid", "That code is not valid."))
		return
	}
	s.Opts.RateLimiter.Reset("mfa:" + core.ClientIP(r, true) + ":" + uid)
	if s.CompleteLogin == nil {
		s.Responder.Error(w, r, core.WithStatus(500, fmt.Errorf("login completer not wired")))
		return
	}
	if err := s.CompleteLogin(w, r, sess, uid); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	sess = core.SessionFromRequest(r)
	var payload map[string]any
	if u, err := s.Store.GetUser(r.Context(), sess.UserID); err == nil {
		payload = map[string]any{"user": core.BuildUserPayload(u, nil, nil, true, 0)}
	}
	s.Responder.OK(w, r, s.Opts.LoginRedirectURL, "", payload)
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
			_ = s.Store.MarkRecoveryCodeUsed(r.Context(), codes[i].ID, now)
			return true
		}
	}
	return false
}

// TOTPSetupPage issues a secret and renders the enrollment screen.
func (s *Service) TOTPSetupPage(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.MFA.Enabled {
		s.Responder.Error(w, r, core.WithStatus(404, fmt.Errorf("mfa is disabled")))
		return
	}
	u := core.UserFromRequest(r)
	if u == nil {
		s.Responder.Error(w, r, core.WithStatus(401, core.ErrNotAuthenticated))
		return
	}
	if t, err := s.Store.GetTOTP(r.Context(), u.ID); err == nil && t.Confirmed {
		s.Responder.Error(w, r, core.WithStatus(400,
			core.NewValidation("", "already_enabled", "Two-factor authentication is already enabled.")))
		return
	}
	secret := GenerateSecret()
	t := &core.TOTP{UserID: u.ID, Secret: secret, Confirmed: false, CreatedAt: time.Now()}
	if err := s.Store.UpsertTOTP(r.Context(), t); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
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
		s.Responder.Error(w, r, core.WithStatus(404, fmt.Errorf("mfa is disabled")))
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
	if !Verify(t.Secret, form.String("code")) {
		s.Responder.Error(w, r, core.NewValidation("code", "invalid", "That code is not valid."))
		return
	}
	t.Confirmed = true
	if err := s.Store.UpsertTOTP(r.Context(), t); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	codes := s.generateRecoveryCodes(r, u.ID)
	s.Responder.OK(w, r, s.Opts.LoginRedirectURL, "Two-factor authentication enabled. Save your recovery codes.",
		map[string]any{"recovery_codes": codes})
}

// TOTPDisable removes the TOTP enrollment and recovery codes after
// verifying a current code.
func (s *Service) TOTPDisable(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.MFA.Enabled {
		s.Responder.Error(w, r, core.WithStatus(404, fmt.Errorf("mfa is disabled")))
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
	if !Verify(t.Secret, form.String("code")) {
		s.Responder.Error(w, r, core.NewValidation("code", "invalid", "That code is not valid."))
		return
	}
	_ = s.Store.DeleteTOTP(r.Context(), u.ID)
	_ = s.Store.DeleteRecoveryCodes(r.Context(), u.ID)
	s.Responder.OK(w, r, s.Opts.LoginRedirectURL, "Two-factor authentication disabled.", nil)
}

// RecoveryRegenerate replaces all fallback codes.
func (s *Service) RecoveryRegenerate(w http.ResponseWriter, r *http.Request) {
	if !s.Opts.MFA.Enabled {
		s.Responder.Error(w, r, core.WithStatus(404, fmt.Errorf("mfa is disabled")))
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
	if _, err := s.Store.GetTOTP(r.Context(), u.ID); err != nil {
		s.Responder.Error(w, r, core.WithStatus(400,
			core.NewValidation("", "totp_required", "Enable two-factor authentication first.")))
		return
	}
	codes := s.generateRecoveryCodes(r, u.ID)
	s.Responder.OK(w, r, s.Opts.LoginRedirectURL, "New recovery codes generated.",
		map[string]any{"recovery_codes": codes})
}

// generateRecoveryCodes (re)issues ten single-use codes, returns the
// plaintexts once.
func (s *Service) generateRecoveryCodes(r *http.Request, userID string) []string {
	_ = s.Store.DeleteRecoveryCodes(r.Context(), userID)
	codes := make([]string, 0, 10)
	hashes := make([]string, 0, 10)
	for i := 0; i < 10; i++ {
		c := core.GenerateRecoveryCode()
		codes = append(codes, c)
		hashes = append(hashes, core.HashRecoveryCode(c))
	}
	if err := s.Store.CreateRecoveryCodes(r.Context(), userID, hashes); err != nil {
		return nil
	}
	return codes
}
