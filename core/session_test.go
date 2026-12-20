package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSessionMiddlewareFlow(t *testing.T) {
	store := newTestSessionStore()
	o := DefaultOptions()
	o.CookieSecure = false
	o.Normalize()
	m := NewSessionManager(store, &o)

	var seenIDs []string
	h := m.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := SessionFromRequest(r)
		seenIDs = append(seenIDs, s.ID)
		CSRFToken(s)
		w.WriteHeader(200)
	}))

	// First request: anonymous session is created, CSRF generated.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	h.ServeHTTP(rec, req)
	require.Equal(t, 200, rec.Code)
	require.NotEmpty(t, seenIDs[0])

	// Row exists.
	found, err := store.GetSession(context.Background(), seenIDs[0])
	require.NoError(t, err)
	assert.True(t, found.ExpiresAt.After(time.Now()))

	// Second request with the cookie: same session.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("GET", "/", nil)
	req2.AddCookie(&http.Cookie{Name: o.SessionCookie, Value: seenIDs[0]})
	h.ServeHTTP(rec2, req2)
	require.Len(t, seenIDs, 2)
	assert.Equal(t, seenIDs[0], seenIDs[1], "session persists across requests")
}

func TestSessionLoginRotatesID(t *testing.T) {
	store := newTestSessionStore()
	o := DefaultOptions()
	o.CookieSecure = false
	o.Normalize()
	m := NewSessionManager(store, &o)

	s := m.New(httptest.NewRequest("GET", "/", nil))
	require.NoError(t, store.CreateSession(context.Background(), s))
	oldID := s.ID
	s.Set(SessMFAPending, "u1")

	ns, err := m.Login(httptest.NewRecorder(), httptest.NewRequest("POST", "/", nil), s, "u1")
	require.NoError(t, err)
	assert.Equal(t, "u1", ns.UserID)
	assert.NotEqual(t, oldID, ns.ID, "login must rotate the session id (fixation defense)")
	assert.Equal(t, "", ns.Get(SessMFAPending), "pending MFA state cleared")

	_, err = store.GetSession(context.Background(), oldID)
	assert.ErrorIs(t, err, ErrSessionNotFound, "old session destroyed")
}

func TestRateLimiterWindow(t *testing.T) {
	rl := NewMemoryRateLimiter(time.Minute, 3)
	key := "login:1.2.3.4:vic"
	for i := 0; i < 3; i++ {
		assert.NoError(t, rl.Allow(key))
	}
	assert.ErrorIs(t, rl.Allow(key), ErrRateLimited)
	assert.ErrorIs(t, rl.Allow(key), ErrRateLimited, "still limited")

	rl.Reset(key)
	assert.NoError(t, rl.Allow(key), "reset clears the window")
}

func TestCSRFVerify(t *testing.T) {
	s := &Session{Data: map[string]string{}}
	tok := CSRFToken(s)

	// HTML mode without token: denied.
	r := httptest.NewRequest("POST", "/accounts/login", nil)
	r = r.WithContext(context.WithValue(r.Context(), ctxMode, ModeHTML))
	r = r.WithContext(context.WithValue(r.Context(), ctxSession, s))
	assert.ErrorIs(t, CSRFVerify(r), ErrCSRF)

	// With the token: accepted.
	r2 := httptest.NewRequest("POST", "/accounts/login",
		strings.NewReader("csrf_token="+tok))
	r2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r2 = r2.WithContext(context.WithValue(r2.Context(), ctxMode, ModeHTML))
	r2 = r2.WithContext(context.WithValue(r2.Context(), ctxSession, s))
	assert.NoError(t, CSRFVerify(r2))

	// JSON mode: exempt.
	r3 := httptest.NewRequest("POST", "/api/auth/login", nil)
	r3 = r3.WithContext(context.WithValue(r3.Context(), ctxMode, ModeJSON))
	r3 = r3.WithContext(context.WithValue(r3.Context(), ctxSession, s))
	assert.NoError(t, CSRFVerify(r3))
}

func TestTemplatesParseAndRender(t *testing.T) {
	tr, err := NewTemplateRenderer(nil)
	require.NoError(t, err)
	for _, name := range []string{TplLogin, TplSignup, TplMFAAuth, TplTOTPSetup,
		TplEmails, TplSessions, TplChangePassword, TplResetRequest, TplResetConfirm,
		TplMessage, TplError, TplPasskeys} {
		out, err := tr.RenderToBuffer(name, map[string]any{
			"csrf_token": "t", "site_name": "Site", "title": "T",
			"sessions": []Session{}, "emails": []EmailAddress{},
			"flash_success": "ok",
		})
		require.NoError(t, err, name)
		require.Contains(t, out, "<!DOCTYPE html>", name)
	}
}

// newTestSessionStore is a minimal SessionStore for core's own tests
// (using store/mem here would create an import cycle).
func newTestSessionStore() *testSessionStore {
	return &testSessionStore{sessions: map[string]*Session{}}
}

type testSessionStore struct {
	mu       sync.RWMutex
	sessions map[string]*Session
}

func (s *testSessionStore) CreateSession(_ context.Context, sess *Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[sess.ID] = sess
	return nil
}

func (s *testSessionStore) GetSession(_ context.Context, id string) (*Session, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if sess, ok := s.sessions[id]; ok {
		return sess, nil
	}
	return nil, ErrSessionNotFound
}

func (s *testSessionStore) UpdateSession(_ context.Context, sess *Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[sess.ID] = sess
	return nil
}

func (s *testSessionStore) DeleteSession(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, id)
	return nil
}

func (s *testSessionStore) GetSessionsForUser(_ context.Context, userID string) ([]Session, error) {
	return nil, nil
}

func (s *testSessionStore) DeleteSessionsForUser(_ context.Context, userID string) error {
	return nil
}
