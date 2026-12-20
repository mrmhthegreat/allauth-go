// Package mem provides a complete in-memory core.Storer. Use it for
// tests, prototypes and single-instance deployments that do not need
// persistence.
package mem

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/mrmhthegreat/allauth-go/core"
)

// Store implements core.Storer with maps guarded by a RWMutex.
type Store struct {
	mu             sync.RWMutex
	users          map[string]*core.User
	username       map[string]string // username -> user id
	emails         map[string]*core.EmailAddress
	emailIdx       map[string]string // email -> email id (unique across users)
	socials        map[string]*core.SocialAccount
	socialIx       map[string]string // provider:uid -> id
	tokens         map[string]*core.Token
	sessions       map[string]*core.Session
	totps          map[string]*core.TOTP
	recovery       map[string]*core.RecoveryCode
	passkeys       map[string]*core.Passkey // by credential id
	passkeysByUser map[string][]*core.Passkey
	passkeyIDs     map[string]string // id -> credential id
}

// New creates an empty store.
func New() *Store {
	return &Store{
		users:          map[string]*core.User{},
		username:       map[string]string{},
		emails:         map[string]*core.EmailAddress{},
		emailIdx:       map[string]string{},
		socials:        map[string]*core.SocialAccount{},
		socialIx:       map[string]string{},
		tokens:         map[string]*core.Token{},
		sessions:       map[string]*core.Session{},
		totps:          map[string]*core.TOTP{},
		recovery:       map[string]*core.RecoveryCode{},
		passkeys:       map[string]*core.Passkey{},
		passkeysByUser: map[string][]*core.Passkey{},
		passkeyIDs:     map[string]string{},
	}
}

var _ core.Storer = (*Store)(nil)

// Rows are copied on the way in and out: callers keep mutating their
// structs, and sharing them with other requests would be a data race.

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func clone[T any](v *T) *T {
	cp := *v
	return &cp
}

func cloneSession(s *core.Session) *core.Session {
	cp := clone(s)
	cp.Data = maps.Clone(s.Data)
	return cp
}

func cloneSocial(a *core.SocialAccount) *core.SocialAccount {
	cp := clone(a)
	cp.ExtraData = maps.Clone(a.ExtraData)
	return cp
}

func (s *Store) CreateUser(_ context.Context, u *core.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.username[u.Username]; dup {
		return core.ErrDuplicateUsername
	}
	s.users[u.ID] = clone(u)
	s.username[u.Username] = u.ID
	return nil
}

func (s *Store) GetUser(_ context.Context, id string) (*core.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[id]
	if !ok {
		return nil, core.ErrUserNotFound
	}
	cp := *u
	return &cp, nil
}

func (s *Store) GetUserByUsername(_ context.Context, username string) (*core.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.username[username]
	if !ok {
		return nil, core.ErrUserNotFound
	}
	cp := *s.users[id]
	return &cp, nil
}

func (s *Store) UpdateUser(_ context.Context, u *core.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.users[u.ID]
	if !ok {
		return core.ErrUserNotFound
	}
	if old.Username != u.Username {
		if _, dup := s.username[u.Username]; dup {
			return core.ErrDuplicateUsername
		}
		delete(s.username, old.Username)
		s.username[u.Username] = u.ID
	}
	s.users[u.ID] = clone(u)
	return nil
}

func (s *Store) DeleteUser(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[id]
	if !ok {
		return core.ErrUserNotFound
	}
	delete(s.username, u.Username)
	delete(s.users, id)
	return nil
}

func (s *Store) CreateEmail(_ context.Context, e *core.EmailAddress) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.emailIdx[e.Email]; dup {
		return core.ErrDuplicateEmail
	}
	s.emails[e.ID] = clone(e)
	s.emailIdx[e.Email] = e.ID
	return nil
}

func (s *Store) GetEmail(_ context.Context, userID, email string) (*core.EmailAddress, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.emailIdx[email]
	if !ok || s.emails[id].UserID != userID {
		return nil, core.ErrEmailNotFound
	}
	cp := *s.emails[id]
	return &cp, nil
}

func (s *Store) GetEmailByID(_ context.Context, id string) (*core.EmailAddress, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.emails[id]
	if !ok {
		return nil, core.ErrEmailNotFound
	}
	cp := *e
	return &cp, nil
}

func (s *Store) FindEmail(_ context.Context, email string) (*core.EmailAddress, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.emailIdx[email]
	if !ok {
		return nil, core.ErrEmailNotFound
	}
	cp := *s.emails[id]
	return &cp, nil
}

func (s *Store) GetEmailsForUser(_ context.Context, userID string) ([]core.EmailAddress, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []core.EmailAddress{}
	for _, e := range s.emails {
		if e.UserID == userID {
			out = append(out, *e)
		}
	}
	slices.SortFunc(out, func(a, b core.EmailAddress) int { // primary first, then oldest
		if a.Primary != b.Primary {
			return cmp.Compare(btoi(b.Primary), btoi(a.Primary))
		}
		return a.CreatedAt.Compare(b.CreatedAt)
	})
	return out, nil
}

func (s *Store) UpdateEmail(_ context.Context, e *core.EmailAddress) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.emails[e.ID]
	if !ok {
		return core.ErrEmailNotFound
	}
	if old.Email != e.Email {
		if _, dup := s.emailIdx[e.Email]; dup {
			return core.ErrDuplicateEmail
		}
		delete(s.emailIdx, old.Email)
		s.emailIdx[e.Email] = e.ID
	}
	s.emails[e.ID] = clone(e)
	return nil
}

func (s *Store) DeleteEmail(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.emails[id]
	if !ok {
		return core.ErrEmailNotFound
	}
	delete(s.emails, id)
	delete(s.emailIdx, e.Email)
	return nil
}

func socialKey(provider, uid string) string { return provider + ":" + uid }

func (s *Store) GetSocialAccount(_ context.Context, provider, uid string) (*core.SocialAccount, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.socialIx[socialKey(provider, uid)]
	if !ok {
		return nil, core.ErrSocialNotFound
	}
	return cloneSocial(s.socials[id]), nil
}

func (s *Store) GetSocialAccountsForUser(_ context.Context, userID string) ([]core.SocialAccount, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []core.SocialAccount{}
	for _, a := range s.socials {
		if a.UserID == userID {
			out = append(out, *cloneSocial(a))
		}
	}
	return out, nil
}

func (s *Store) CreateSocialAccount(_ context.Context, a *core.SocialAccount) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := socialKey(a.Provider, a.UID)
	if _, dup := s.socialIx[key]; dup {
		return core.ErrSocialExists
	}
	s.socials[a.ID] = cloneSocial(a)
	s.socialIx[key] = a.ID
	return nil
}

func (s *Store) UpdateSocialAccount(_ context.Context, a *core.SocialAccount) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.socials[a.ID]; !ok {
		return core.ErrSocialNotFound
	}
	s.socials[a.ID] = cloneSocial(a)
	return nil
}

func (s *Store) DeleteSocialAccount(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.socials[id]
	if !ok {
		return core.ErrSocialNotFound
	}
	delete(s.socialIx, socialKey(a.Provider, a.UID))
	delete(s.socials, id)
	return nil
}

func (s *Store) CreateToken(_ context.Context, t *core.Token) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[t.Key] = clone(t)
	return nil
}

func (s *Store) GetToken(_ context.Context, keyHash string) (*core.Token, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tokens[keyHash]
	if !ok {
		return nil, core.ErrTokenNotFound
	}
	cp := *t
	return &cp, nil
}

func (s *Store) DeleteToken(_ context.Context, keyHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tokens, keyHash)
	return nil
}

func (s *Store) DeleteTokensForUser(_ context.Context, userID, kind string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, t := range s.tokens {
		if t.UserID == userID && (kind == "" || t.Kind == kind) {
			delete(s.tokens, k)
		}
	}
	return nil
}

func (s *Store) CreateSession(_ context.Context, sess *core.Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[sess.ID] = cloneSession(sess)
	return nil
}

func (s *Store) GetSession(_ context.Context, id string) (*core.Session, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.sessions[id]
	if !ok {
		return nil, core.ErrSessionNotFound
	}
	return cloneSession(sess), nil
}

func (s *Store) UpdateSession(_ context.Context, sess *core.Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[sess.ID]; !ok {
		// Never recreate: the session may have been revoked mid-request.
		return core.ErrSessionNotFound
	}
	s.sessions[sess.ID] = cloneSession(sess)
	return nil
}

func (s *Store) DeleteSession(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, id)
	return nil
}

func (s *Store) GetSessionsForUser(_ context.Context, userID string) ([]core.Session, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []core.Session{}
	for _, sess := range s.sessions {
		if sess.UserID == userID {
			out = append(out, *cloneSession(sess))
		}
	}
	slices.SortFunc(out, func(a, b core.Session) int { return b.CreatedAt.Compare(a.CreatedAt) })
	return out, nil
}

func (s *Store) DeleteSessionsForUser(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, sess := range s.sessions {
		if sess.UserID == userID {
			delete(s.sessions, id)
		}
	}
	return nil
}

func (s *Store) UpsertTOTP(_ context.Context, t *core.TOTP) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.totps[t.UserID] = clone(t)
	return nil
}

func (s *Store) GetTOTP(_ context.Context, userID string) (*core.TOTP, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.totps[userID]
	if !ok {
		return nil, core.ErrTOTPNotFound
	}
	cp := *t
	return &cp, nil
}

func (s *Store) DeleteTOTP(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.totps, userID)
	return nil
}

func (s *Store) CreateRecoveryCodes(_ context.Context, userID string, hashes []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range hashes {
		s.recovery[userID+":"+h] = &core.RecoveryCode{
			ID:       core.GenerateToken(16),
			UserID:   userID,
			CodeHash: h,

			CreatedAt: time.Now(),
		}
	}
	return nil
}

func (s *Store) GetRecoveryCodes(_ context.Context, userID string) ([]core.RecoveryCode, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []core.RecoveryCode{}
	for _, rc := range s.recovery {
		if rc.UserID == userID {
			out = append(out, *rc)
		}
	}
	return out, nil
}

func (s *Store) MarkRecoveryCodeUsed(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rc := range s.recovery {
		if rc.ID == id && rc.UsedAt == nil {
			rc.UsedAt = &at
			return nil
		}
	}
	return core.ErrRecoveryCodeNotFound
}

func (s *Store) DeleteRecoveryCodes(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, rc := range s.recovery {
		if rc.UserID == userID {
			delete(s.recovery, k)
		}
	}
	return nil
}

func (s *Store) CreatePasskey(_ context.Context, p *core.Passkey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p = clone(p)
	s.passkeys[p.CredentialID] = p
	s.passkeyIDs[p.ID] = p.CredentialID
	s.passkeysByUser[p.UserID] = append(s.passkeysByUser[p.UserID], p)
	return nil
}

func (s *Store) GetPasskeysForUser(_ context.Context, userID string) ([]core.Passkey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []core.Passkey{}
	for _, p := range s.passkeysByUser[userID] {
		out = append(out, *p)
	}
	return out, nil
}

func (s *Store) GetPasskey(_ context.Context, credentialID string) (*core.Passkey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.passkeys[credentialID]
	if !ok {
		return nil, core.ErrPasskeyNotFound
	}
	cp := *p
	return &cp, nil
}

func (s *Store) UpdatePasskey(_ context.Context, p *core.Passkey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.passkeys[p.CredentialID]; !ok {
		return core.ErrPasskeyNotFound
	}
	p = clone(p)
	s.passkeys[p.CredentialID] = p
	for i, existing := range s.passkeysByUser[p.UserID] {
		if existing.CredentialID == p.CredentialID {
			s.passkeysByUser[p.UserID][i] = p
		}
	}
	return nil
}

func (s *Store) DeletePasskey(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cid, ok := s.passkeyIDs[id]
	if !ok {
		return core.ErrPasskeyNotFound
	}
	p := s.passkeys[cid]
	delete(s.passkeys, cid)
	delete(s.passkeyIDs, id)
	list := s.passkeysByUser[p.UserID]
	for i, existing := range list {
		if existing.CredentialID == cid {
			s.passkeysByUser[p.UserID] = append(list[:i], list[i+1:]...)
			break
		}
	}
	return nil
}
