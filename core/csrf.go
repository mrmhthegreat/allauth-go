package core

import (
	"crypto/subtle"
	"net/http"
)

// CSRFToken returns the session's CSRF token, generating and storing
// one on first use.
func CSRFToken(s *Session) string {
	tok := s.Get(SessCSRF)
	if tok == "" {
		tok = GenerateToken(32)
		s.Set(SessCSRF, tok)
	}
	return tok
}

// CSRFVerify enforces the token for browser-mode unsafe methods.
// The token may arrive as the "csrf_token" form field or the
// "X-CSRF-Token" header. JSON-mode requests are exempt: they rely on
// SameSite=Lax cookies, and ParseForm only accepts application/json there,
// which a foreign origin cannot send without a CORS preflight.
func CSRFVerify(r *http.Request) error {
	if ModeOf(r) == ModeJSON {
		return nil
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return nil
	}
	s := SessionFromRequest(r)
	want := s.Get(SessCSRF)
	if want == "" {
		return ErrCSRF
	}
	_ = r.ParseForm()
	got := r.PostForm.Get("csrf_token")
	if got == "" {
		got = r.Header.Get("X-CSRF-Token")
	}
	if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return ErrCSRF
	}
	return nil
}
