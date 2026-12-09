package social

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/allauth-go/allauth-go/core"
)

// LoginBegin redirects the browser to the provider's consent screen.
// If the user is already signed in, the callback will *connect* the
// provider to their account instead of logging in.
func (s *Service) LoginBegin(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	p, ok := s.Registry.Get(name)
	if !ok {
		s.Responder.Error(w, r, core.WithStatus(404, core.ErrSocialNotFound))
		return
	}
	state := core.GenerateToken(24)
	sess := core.SessionFromRequest(r)
	sess.Set(core.SessSocialState, state)
	if sess.UserID != "" {
		sess.Set(core.SessSocialConnect, "1")
	} else {
		sess.Unset(core.SessSocialConnect)
	}
	http.Redirect(w, r, p.AuthCodeURL(state), http.StatusSeeOther)
}

// LoginCallback validates the state, exchanges the code and links or
// creates the local account.
func (s *Service) LoginCallback(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	p, ok := s.Registry.Get(name)
	if !ok {
		s.Responder.Error(w, r, core.WithStatus(404, core.ErrSocialNotFound))
		return
	}
	if err := r.ParseForm(); err != nil {
		s.Responder.Error(w, r, core.WithStatus(400, err))
		return
	}
	sess := core.SessionFromRequest(r)
	if r.Form.Get("error") != "" {
		s.Responder.Error(w, r, core.WithStatus(401,
			core.NewValidation("", "provider_error", "Provider error: "+r.Form.Get("error"))))
		return
	}
	state := r.Form.Get("state")
	if state == "" || state != sess.Get(core.SessSocialState) {
		s.Responder.Error(w, r, core.WithStatus(400, core.ErrInvalidState))
		return
	}
	sess.Unset(core.SessSocialState)
	connecting := sess.Get(core.SessSocialConnect) == "1"
	sess.Unset(core.SessSocialConnect)

	pu, err := p.FetchUser(r.Context(), r.Form.Get("code"))
	if err != nil {
		s.Responder.Error(w, r, core.WithStatus(401, err))
		return
	}

	if connecting {
		s.connect(w, r, sess, name, pu)
		return
	}
	s.login(w, r, sess, name, pu)
}

// login signs the user in via the provider, creating a local account
// when allowed.
func (s *Service) login(w http.ResponseWriter, r *http.Request, sess *core.Session, name string, pu *ProviderUser) {
	if acc, err := s.Store.GetSocialAccount(r.Context(), name, pu.UID); err == nil {
		s.completeLogin(w, r, sess, acc.UserID)
		return
	}
	email := core.NormalizeEmail(pu.Email)
	if email != "" {
		if e, err := s.Store.FindEmail(r.Context(), email); err == nil {
			if pu.EmailVerified || e.Verified || s.Opts.EmailVerification != core.VerificationMandatory {
				now := time.Now()
				acc := &core.SocialAccount{
					ID:        core.GenerateToken(16),
					UserID:    e.UserID,
					Provider:  name,
					UID:       pu.UID,
					ExtraData: map[string]any{"display_name": pu.DisplayName, "avatar": pu.AvatarURL},
					CreatedAt: now,
				}
				if err := s.Store.CreateSocialAccount(r.Context(), acc); err != nil {
					s.Responder.Error(w, r, err)
					return
				}
				s.completeLogin(w, r, sess, e.UserID)
				return
			}
			s.Responder.Error(w, r, core.WithStatus(400,
				core.NewValidation("email", "unverified",
					"Your email address is not confirmed yet.")))
			return
		}
	}
	// No existing account: sign up a new one.
	if !s.Opts.SignupEnabled {
		s.Responder.Error(w, r, core.WithStatus(403,
			core.NewValidation("", "signup_disabled", "Sign-up is disabled.")))
		return
	}
	username := pu.Username
	if username == "" && email != "" {
		username = strings.Split(email, "@")[0]
	}
	if username == "" {
		username = name + "_" + pu.UID
	}
	base := username
	for i := 1; ; i++ {
		if _, err := s.Store.GetUserByUsername(r.Context(), username); err != nil {
			break
		}
		username = base + "_" + pu.UID[:6] + itoa(i)
	}
	verified := pu.EmailVerified || s.Opts.EmailVerification == core.VerificationNone
	u, err := s.CreateUser(r.Context(), username, email, "")
	if err != nil {
		// Social users may have no email; allow empty-email accounts.
		if email == "" {
			var ve *core.ValidationError
			if !errorsAs(err, &ve) || !ve.HasField("email") {
				s.Responder.Error(w, r, err)
				return
			}
			u, err = s.createUserNoEmail(r.Context(), username, name, pu)
			if err != nil {
				s.Responder.Error(w, r, err)
				return
			}
		} else {
			s.Responder.Error(w, r, err)
			return
		}
	}
	// Social signups have no password.
	now := time.Now()
	_ = now
	if email != "" && verified {
		if e, err := s.Store.GetEmail(r.Context(), u.ID, email); err == nil && !e.Verified {
			e.Verified = true
			e.UpdatedAt = time.Now()
			_ = s.Store.UpdateEmail(r.Context(), e)
		}
	}
	acc := &core.SocialAccount{
		ID:        core.GenerateToken(16),
		UserID:    u.ID,
		Provider:  name,
		UID:       pu.UID,
		ExtraData: map[string]any{"display_name": pu.DisplayName, "avatar": pu.AvatarURL},
		CreatedAt: time.Now(),
	}
	if err := s.Store.CreateSocialAccount(r.Context(), acc); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	if s.Opts.EmailVerification == core.VerificationMandatory && !verified && email != "" {
		// Account exists but must confirm the address first.
		s.completeLogin(w, r, sess, u.ID)
		s.Responder.OK(w, r, s.Opts.HTMLPrefix+"/logout", "Please confirm your email address.", nil)
		return
	}
	s.completeLogin(w, r, sess, u.ID)
}

// createUserNoEmail handles providers that do not expose an email.
func (s *Service) createUserNoEmail(ctx context.Context, username, provider string, pu *ProviderUser) (*core.User, error) {
	now := time.Now()
	u := &core.User{
		ID:        core.GenerateToken(16),
		Username:  username,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.Store.CreateUser(ctx, u); err != nil {
		return nil, err
	}
	return u, nil
}

func (s *Service) completeLogin(w http.ResponseWriter, r *http.Request, sess *core.Session, userID string) {
	if s.Login == nil {
		s.Responder.Error(w, r, core.WithStatus(500, core.ErrInvalidState))
		return
	}
	u, err := s.Store.GetUser(r.Context(), userID)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	if err := s.Login(w, r, sess, userID); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	sess = core.SessionFromRequest(r)
	_ = u
	emails, _ := s.Store.GetEmailsForUser(r.Context(), userID)
	socials, _ := s.Store.GetSocialAccountsForUser(r.Context(), userID)
	totp, pks, _ := s.MFAState(r.Context(), userID)
	s.Responder.OK(w, r, nextOr(r, s.Opts.LoginRedirectURL), "",
		map[string]any{"user": core.BuildUserPayload(u, emails, socials, totp, pks)})
}

func nextOr(r *http.Request, fallback string) string {
	if n := r.URL.Query().Get("next"); n != "" && strings.HasPrefix(n, "/") && !strings.HasPrefix(n, "//") {
		return n
	}
	return fallback
}

// connect links the provider to the signed-in account.
func (s *Service) connect(w http.ResponseWriter, r *http.Request, sess *core.Session, name string, pu *ProviderUser) {
	if _, err := s.Store.GetSocialAccount(r.Context(), name, pu.UID); err == nil {
		s.Responder.Error(w, r, core.WithStatus(400, core.ErrSocialExists))
		return
	}
	acc := &core.SocialAccount{
		ID:        core.GenerateToken(16),
		UserID:    sess.UserID,
		Provider:  name,
		UID:       pu.UID,
		ExtraData: map[string]any{"display_name": pu.DisplayName, "avatar": pu.AvatarURL},
		CreatedAt: time.Now(),
	}
	if err := s.Store.CreateSocialAccount(r.Context(), acc); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	s.Responder.OK(w, r, s.Opts.HTMLPrefix+"/social/connections", "Provider connected.", nil)
}

// Connections lists the user's connected providers (HTML page + JSON).
func (s *Service) Connections(w http.ResponseWriter, r *http.Request) {
	sess := core.SessionFromRequest(r)
	if sess.UserID == "" {
		s.Responder.Error(w, r, core.WithStatus(401, core.ErrNotAuthenticated))
		return
	}
	accs, _ := s.Store.GetSocialAccountsForUser(r.Context(), sess.UserID)
	s.Responder.OK(w, r, "", "", map[string]any{"connections": accs})
}

// Disconnect unlinks a provider. The guard prevents locking users out:
// at least one other login method (password or another provider) must
// remain.
func (s *Service) Disconnect(w http.ResponseWriter, r *http.Request) {
	if err := core.CSRFVerify(r); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	sess := core.SessionFromRequest(r)
	if sess.UserID == "" {
		s.Responder.Error(w, r, core.WithStatus(401, core.ErrNotAuthenticated))
		return
	}
	if !s.Opts.AllowSocialAccountUnlinking {
		s.Responder.Error(w, r, core.WithStatus(403, core.ErrForbidden))
		return
	}
	form, err := core.ParseForm(r)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	name := form.String("provider")
	accs, _ := s.Store.GetSocialAccountsForUser(r.Context(), sess.UserID)
	u, err := s.Store.GetUser(r.Context(), sess.UserID)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	var target *core.SocialAccount
	for i := range accs {
		if accs[i].Provider == name {
			target = &accs[i]
			break
		}
	}
	if target == nil {
		s.Responder.Error(w, r, core.WithStatus(404, core.ErrSocialNotFound))
		return
	}
	if !core.HasPassword(u.Password) && len(accs) <= 1 {
		s.Responder.Error(w, r, core.WithStatus(400,
			core.NewValidation("provider", "last_login_method",
				"Removing this provider would leave your account without a way to sign in.")))
		return
	}
	if err := s.Store.DeleteSocialAccount(r.Context(), target.ID); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	s.Responder.OK(w, r, s.Opts.HTMLPrefix+"/social/connections", "Provider disconnected.", nil)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func errorsAs(err error, target **core.ValidationError) bool { return errors.As(err, target) }
