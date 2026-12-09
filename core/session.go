package core

import (
	"context"
	"net/http"
	"time"
)

// SessionManager loads/saves server-side sessions behind an opaque
// cookie. It works with any framework because it operates purely on
// net/http types.
type SessionManager struct {
	Store    SessionStore
	Cookie   string
	Secure   bool
	Domain   string
	Lifetime time.Duration
	Path     string
}

// NewSessionManager builds the manager from Options.
func NewSessionManager(store SessionStore, o *Options) *SessionManager {
	return &SessionManager{
		Store:    store,
		Cookie:   o.SessionCookie,
		Secure:   o.CookieSecure,
		Domain:   o.CookieDomain,
		Lifetime: o.SessionLifetime,
		Path:     "/",
	}
}

// Load returns the session referenced by the request cookie, or nil.
func (m *SessionManager) Load(r *http.Request) *Session {
	c, err := r.Cookie(m.Cookie)
	if err != nil || c.Value == "" {
		return nil
	}
	s, err := m.Store.GetSession(r.Context(), c.Value)
	if err != nil || s.ExpiresAt.Before(time.Now()) {
		return nil
	}
	return s
}

// New creates an anonymous (not yet persisted) session.
func (m *SessionManager) New(r *http.Request) *Session {
	now := time.Now()
	return &Session{
		ID:         GenerateToken(32),
		Agent:      agentOf(r),
		IP:         ClientIP(r, true),
		Data:       map[string]string{},
		ExpiresAt:  now.Add(m.Lifetime),
		LastSeenAt: now,
		CreatedAt:  now,
	}
}

// Save persists the session and ensures a fresh cookie. The session ID
// is rotated on privilege changes (login/logout) to prevent fixation.
func (m *SessionManager) Save(w http.ResponseWriter, r *http.Request, s *Session) error {
	if s == nil {
		return nil
	}
	if err := m.Store.UpdateSession(r.Context(), s); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     m.Cookie,
		Value:    s.ID,
		Path:     m.Path,
		Domain:   m.Domain,
		Expires:  s.ExpiresAt,
		MaxAge:   int(time.Until(s.ExpiresAt).Seconds()),
		Secure:   m.Secure,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

// Create persists a brand-new session and writes the cookie.
func (m *SessionManager) Create(w http.ResponseWriter, r *http.Request, s *Session) error {
	if err := m.Store.CreateSession(r.Context(), s); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     m.Cookie,
		Value:    s.ID,
		Path:     m.Path,
		Domain:   m.Domain,
		Expires:  s.ExpiresAt,
		MaxAge:   int(time.Until(s.ExpiresAt).Seconds()),
		Secure:   m.Secure,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

// Rotate issues a new random ID for the session, deletes the old row and
// writes the new cookie. Call on login and logout.
func (m *SessionManager) Rotate(w http.ResponseWriter, r *http.Request, s *Session) (*Session, error) {
	old := s.ID
	*s = Session{
		ID:             GenerateToken(32),
		UserID:         s.UserID,
		ImpersonatorID: s.ImpersonatorID,
		Agent:          s.Agent,
		IP:             s.IP,
		Data:           s.Data,
		ExpiresAt:      time.Now().Add(m.Lifetime),
		LastSeenAt:     time.Now(),
		CreatedAt:      s.CreatedAt,
	}
	if err := m.Store.CreateSession(r.Context(), s); err != nil {
		return nil, err
	}
	_ = m.Store.DeleteSession(r.Context(), old)
	http.SetCookie(w, &http.Cookie{
		Name:     m.Cookie,
		Value:    s.ID,
		Path:     m.Path,
		Domain:   m.Domain,
		Expires:  s.ExpiresAt,
		MaxAge:   int(time.Until(s.ExpiresAt).Seconds()),
		Secure:   m.Secure,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	return s, nil
}

// Destroy removes the session row and expires the cookie.
func (m *SessionManager) Destroy(w http.ResponseWriter, r *http.Request, s *Session) {
	if s != nil && s.ID != "" {
		_ = m.Store.DeleteSession(r.Context(), s.ID)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     m.Cookie,
		Value:    "",
		Path:     m.Path,
		Domain:   m.Domain,
		MaxAge:   -1,
		Secure:   m.Secure,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// LoadOrCreate returns the request session or a new anonymous one.
func (m *SessionManager) LoadOrCreate(w http.ResponseWriter, r *http.Request) (*Session, bool, error) {
	if s := m.Load(r); s != nil {
		return s, false, nil
	}
	s := m.New(r)
	if err := m.Create(w, r, s); err != nil {
		return nil, false, err
	}
	return s, true, nil
}

// Middleware loads (or lazily creates) a session, injects it into the
// request context, and persists changes after the handler ran. Handlers
// obtain it via SessionFromRequest; the saved flag is exposed through
// the context session pointer (session methods mark themselves by
// comparing snapshots).
func (m *SessionManager) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, created, err := m.LoadOrCreate(w, r)
		if err != nil {
			http.Error(w, "session error", http.StatusInternalServerError)
			return
		}
		snapshot := cloneData(s.Data)
		r2 := r.WithContext(context.WithValue(r.Context(), ctxSession, s))
		next.ServeHTTP(w, r2)
		if created || !equalData(snapshot, s.Data) || s.UserID != "" {
			_ = m.Store.UpdateSession(r.Context(), s)
		}
	})
}

// Login binds a user to the session with ID rotation (fixation defense).
func (m *SessionManager) Login(w http.ResponseWriter, r *http.Request, s *Session, userID string) (*Session, error) {
	s.UserID = userID
	s.Unset(SessMFAPending)
	s.Unset(SessSocialState)
	s.Unset(SessSocialConnect)
	if _, err := m.Rotate(w, r, s); err != nil {
		return nil, err
	}
	return s, nil
}

// Logout unbinds the user and rotates the ID.
func (m *SessionManager) Logout(w http.ResponseWriter, r *http.Request, s *Session) (*Session, error) {
	s.UserID = ""
	s.ImpersonatorID = ""
	s.Unset(SessMFAPending)
	s.Unset(SessWebAuthnReg)
	s.Unset(SessWebAuthnLogin)
	if _, err := m.Rotate(w, r, s); err != nil {
		return nil, err
	}
	return s, nil
}

func agentOf(r *http.Request) string {
	ua := r.Header.Get("User-Agent")
	if len(ua) > 250 {
		ua = ua[:250]
	}
	return ua
}

func cloneData(m map[string]string) map[string]string {
	c := make(map[string]string, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

func equalData(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}
