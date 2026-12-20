package core

import (
	"context"
	"net/http"
)

type ctxKey int

const (
	ctxSession ctxKey = iota
	ctxMode
	ctxUser
)

// RequestMode distinguishes the two mount styles.
type RequestMode string

const (
	// ModeHTML renders templates and redirects (browser flows).
	ModeHTML RequestMode = "html"
	// ModeJSON always answers with JSON envelopes (headless flows).
	ModeJSON RequestMode = "json"
)

// WithMode tags a request with its rendering mode.
func WithMode(mode RequestMode, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxMode, mode)))
	})
}

// ModeOf returns the mode the handler was mounted under.
func ModeOf(r *http.Request) RequestMode {
	if m, ok := r.Context().Value(ctxMode).(RequestMode); ok {
		return m
	}
	return ModeHTML
}

// SessionFromRequest returns the request-scoped session (always non-nil
// after the session middleware ran).
func SessionFromRequest(r *http.Request) *Session {
	if s, ok := r.Context().Value(ctxSession).(*Session); ok {
		return s
	}
	return &Session{Data: map[string]string{}}
}

// WithSession injects a session into the request context.
func WithSession(s *Session, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxSession, s)))
	})
}

// WithUser injects the authenticated user (or nil) into the context.
func WithUser(u *User, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u != nil {
			r = r.WithContext(context.WithValue(r.Context(), ctxUser, u))
		}
		h.ServeHTTP(w, r)
	})
}

// UserFromRequest returns the user previously resolved by middleware.
func UserFromRequest(r *http.Request) *User {
	if u, ok := r.Context().Value(ctxUser).(*User); ok {
		return u
	}
	return nil
}

// Middleware is a standard net/http middleware type.
type Middleware func(http.Handler) http.Handler
