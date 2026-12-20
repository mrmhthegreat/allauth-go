package social

import (
	"context"
	"errors"
	"log"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mrmhthegreat/allauth-go/core"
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
	target := p.AuthCodeURL(state)
	if target == "" { // OIDC discovery failed
		s.Responder.Error(w, r, core.WithStatus(502,
			core.NewValidation("", "provider_unavailable", "This provider cannot be reached right now.")))
		return
	}
	sess := core.SessionFromRequest(r)
	// Bind the state to the provider so that a response from one provider
	// cannot be replayed at another's callback.
	sess.Set(core.SessSocialState, name+":"+state)
	if next := core.NextParam(r); next != "" {
		sess.Set(core.SessNext, next)
	} else {
		sess.Unset(core.SessNext)
	}
	if sess.UserID != "" {
		sess.Set(core.SessSocialConnect, "1")
	} else {
		sess.Unset(core.SessSocialConnect)
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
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
			core.NewValidation("", "provider_error", "The provider did not complete the sign-in.")))
		return
	}
	state := r.Form.Get("state")
	if state == "" || name+":"+state != sess.Get(core.SessSocialState) {
		s.Responder.Error(w, r, core.ErrInvalidState)
		return
	}
	sess.Unset(core.SessSocialState)
	connecting := sess.Get(core.SessSocialConnect) == "1"
	sess.Unset(core.SessSocialConnect)

	pu, err := p.FetchUser(r.Context(), r.Form.Get("code"))
	if err != nil {
		log.Printf("allauth: %s sign-in failed: %v", name, err)
		s.Responder.Error(w, r, core.WithStatus(401,
			core.NewValidation("", "provider_error", "The provider did not complete the sign-in.")))
		return
	}
	if pu.UID == "" {
		s.Responder.Error(w, r, core.WithStatus(401, core.ErrInvalidCredentials))
		return
	}

	if connecting && sess.UserID != "" {
		s.connect(w, r, sess, name, pu)
		return
	}
	s.login(w, r, name, pu)
}

// login signs the user in via the provider, creating a local account
// when allowed.
func (s *Service) login(w http.ResponseWriter, r *http.Request, name string, pu *ProviderUser) {
	ctx := r.Context()
	acc, err := s.Store.GetSocialAccount(ctx, name, pu.UID)
	if err == nil {
		s.complete(w, r, acc.UserID)
		return
	}
	if !errors.Is(err, core.ErrSocialNotFound) {
		s.Responder.Error(w, r, err)
		return
	}
	email := core.NormalizeEmail(pu.Email)
	if email != "" {
		if e, err := s.Store.FindEmail(ctx, email); err == nil {
			// Link only when both sides have proven the address. An
			// unverified provider email would let anyone claim the account;
			// an unverified local one may have been planted by someone else.
			if !pu.EmailVerified || !e.Verified {
				s.Responder.Error(w, r, core.WithStatus(409, core.NewValidation("email", "account_exists",
					"An account with this email address already exists. Sign in to it first, then connect this provider.")))
				return
			}
			if err := s.link(ctx, e.UserID, name, pu); err != nil {
				s.Responder.Error(w, r, err)
				return
			}
			s.complete(w, r, e.UserID)
			return
		}
	}
	if !s.Opts.SignupEnabled {
		s.Responder.Error(w, r, core.WithStatus(403,
			core.NewValidation("", "signup_disabled", "Sign-up is disabled.")))
		return
	}
	u, err := s.signup(ctx, name, email, pu)
	if err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	s.complete(w, r, u.ID)
}

// signup creates the local account for a first-time social login.
func (s *Service) signup(ctx context.Context, name, email string, pu *ProviderUser) (*core.User, error) {
	username, err := s.freeUsername(ctx, name, email, pu)
	if err != nil {
		return nil, err
	}
	var u *core.User
	if email == "" { // some providers share no address
		now := time.Now()
		u = &core.User{ID: core.GenerateToken(16), Username: username, CreatedAt: now, UpdatedAt: now}
		err = s.Store.CreateUser(ctx, u)
	} else {
		u, err = s.CreateUser(ctx, username, email, "")
	}
	if err != nil {
		return nil, err
	}
	if err := s.link(ctx, u.ID, name, pu); err != nil {
		return nil, err
	}
	if email == "" {
		return u, nil
	}
	if pu.EmailVerified {
		if e, err := s.Store.GetEmail(ctx, u.ID, email); err == nil && !e.Verified {
			e.Verified = true
			e.UpdatedAt = time.Now()
			_ = s.Store.UpdateEmail(ctx, e)
		}
	} else if s.Opts.EmailVerification == core.VerificationOptional {
		// In mandatory mode the login gate sends this mail.
		s.SendVerificationEmail(ctx, u.ID, email)
	}
	return u, nil
}

// freeUsername derives an unused, valid username from the profile.
func (s *Service) freeUsername(ctx context.Context, name, email string, pu *ProviderUser) (string, error) {
	base := ""
	for _, candidate := range []string{pu.Username, email} {
		candidate, _, _ = strings.Cut(candidate, "@")
		if base = core.CleanUsername(candidate); base != "" {
			break
		}
	}
	if base == "" {
		base = core.CleanUsername(name + "_user")
	}
	if rs := []rune(base); len(rs) > 120 { // leave room for a suffix
		base = string(rs[:120])
	}
	username := base
	for utf8.RuneCountInString(username) < s.Opts.UsernameMinLength {
		username += "_" + strconv.Itoa(rand.IntN(10_000))
	}
	for range 20 {
		_, err := s.Store.GetUserByUsername(ctx, username)
		if errors.Is(err, core.ErrUserNotFound) {
			return username, nil
		}
		if err != nil {
			return "", err
		}
		username = base + "_" + strconv.Itoa(rand.IntN(1_000_000_000))
	}
	return "", core.ErrDuplicateUsername
}

func (s *Service) link(ctx context.Context, userID, name string, pu *ProviderUser) error {
	return s.Store.CreateSocialAccount(ctx, &core.SocialAccount{
		ID:        core.GenerateToken(16),
		UserID:    userID,
		Provider:  name,
		UID:       pu.UID,
		ExtraData: map[string]any{"display_name": pu.DisplayName, "avatar": pu.AvatarURL},
		CreatedAt: time.Now(),
	})
}

// complete hands over to the shared login path, which applies email
// verification and the second factor and writes the response.
func (s *Service) complete(w http.ResponseWriter, r *http.Request, userID string) {
	if s.Login == nil {
		s.Responder.Error(w, r, errors.New("social: Login is not wired"))
		return
	}
	s.Login(w, r, userID)
}

// connect links the provider to the signed-in account.
func (s *Service) connect(w http.ResponseWriter, r *http.Request, sess *core.Session, name string, pu *ProviderUser) {
	if _, err := s.Store.GetSocialAccount(r.Context(), name, pu.UID); err == nil {
		s.Responder.Error(w, r, core.ErrSocialExists)
		return
	}
	if err := s.link(r.Context(), sess.UserID, name, pu); err != nil {
		s.Responder.Error(w, r, err)
		return
	}
	sess.Unset(core.SessNext)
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
	connected := map[string]bool{}
	for _, a := range accs {
		connected[a.Provider] = true
	}
	available := []core.SocialLink{}
	for _, n := range s.Registry.Names() {
		if !connected[n] {
			available = append(available, core.SocialLink{Name: n, URL: s.Opts.HTMLPrefix + "/social/login/" + n})
		}
	}
	s.Responder.PageData(w, r, core.TplConnections, map[string]any{
		"title":          "Connected accounts",
		"connections":    accs,
		"available":      available,
		"disconnect_url": s.Opts.HTMLPrefix + "/social/disconnect",
		"account_url":    s.Opts.HTMLPrefix + "/user",
	}, map[string]any{"connections": accs})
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
