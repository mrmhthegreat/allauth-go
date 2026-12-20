// Package core provides the framework-agnostic foundation of allauth-go:
// data models, storage interfaces, error types, crypto helpers, session
// management, mailer and rate limiting abstractions. Every module in this
// project builds on top of core, and user-supplied storage backends
// implement its Storer interfaces.
package core

import (
	"errors"
	"fmt"
)

// Sentinel errors returned by Storer implementations and services.
// Stores should wrap/translate their driver errors onto these so that
// higher layers can react without knowing the storage technology.
var (
	ErrUserNotFound         = errors.New("user not found")
	ErrEmailNotFound        = errors.New("email address not found")
	ErrDuplicateUsername    = errors.New("username already exists")
	ErrDuplicateEmail       = errors.New("email address already exists")
	ErrTokenNotFound        = errors.New("token not found")
	ErrTokenExpired         = errors.New("token expired")
	ErrSessionNotFound      = errors.New("session not found")
	ErrInvalidCredentials   = errors.New("invalid credentials")
	ErrSocialNotFound       = errors.New("social account not found")
	ErrSocialExists         = errors.New("social account already exists")
	ErrTOTPNotFound         = errors.New("totp secret not found")
	ErrRecoveryCodeNotFound = errors.New("recovery code not found")
	ErrPasskeyNotFound      = errors.New("passkey not found")
	ErrRateLimited          = errors.New("too many attempts")
	ErrNoPrimaryEmail       = errors.New("no primary email address")
	ErrInvalidState         = errors.New("invalid state parameter")
	ErrNotAuthenticated     = errors.New("authentication required")
	ErrForbidden            = errors.New("forbidden")
	ErrCSRF                 = errors.New("csrf verification failed")
	ErrMFARequired          = errors.New("mfa required")
	ErrInvalidBody          = errors.New("invalid request body")
	ErrUnsupportedMedia     = errors.New("content type must be application/json")
	ErrDisabled             = errors.New("feature is disabled")
)

// FieldError is a validation failure bound to a form/JSON field.
type FieldError struct {
	Field   string `json:"param"`
	Message string `json:"message"`
	Code    string `json:"code"`
}

func (e *FieldError) Error() string { return e.Field + ": " + e.Message }

// ValidationError carries one or more field-level validation problems.
type ValidationError struct{ Errors []FieldError }

func (e *ValidationError) Error() string {
	if len(e.Errors) == 0 {
		return "validation error"
	}
	return e.Errors[0].Field + ": " + e.Errors[0].Message
}

// Add appends a field error to the validation error.
func (v *ValidationError) Add(field, code, message string) *ValidationError {
	v.Errors = append(v.Errors, FieldError{Field: field, Code: code, Message: message})
	return v
}

// HasField reports whether the validation error contains the given field.
func (v *ValidationError) HasField(field string) bool {
	for _, e := range v.Errors {
		if e.Field == field {
			return true
		}
	}
	return false
}

// NewValidation builds a ValidationError with a single field error.
func NewValidation(field, code, message string) *ValidationError {
	return &ValidationError{Errors: []FieldError{{Field: field, Code: code, Message: message}}}
}

// ErrField wraps a sentinel error as a field error, or returns nil when err
// is not a validation concern.
func ErrField(field string, err error) *FieldError {
	return &FieldError{Field: field, Code: "invalid", Message: err.Error()}
}

// AsValidationError converts any error into ValidationError form for responses.
func AsValidationError(err error) *ValidationError {
	var ve *ValidationError
	if errors.As(err, &ve) {
		return ve
	}
	var fe *FieldError
	if errors.As(err, &fe) {
		return &ValidationError{Errors: []FieldError{*fe}}
	}
	return &ValidationError{Errors: []FieldError{{Field: "", Code: "invalid", Message: err.Error()}}}
}

// httpStatusError carries an explicit HTTP status for error rendering.
type httpStatusError struct {
	Status  int
	Message string
	Err     error
}

func (e *httpStatusError) Error() string { return e.Message }

func (e *httpStatusError) Unwrap() error { return e.Err }

// WithStatus attaches an HTTP status code to an error.
func WithStatus(status int, err error) error {
	return &httpStatusError{Status: status, Message: err.Error(), Err: err}
}

// StatusOf inspects an error and returns the HTTP status that should be
// used when rendering it.
func StatusOf(err error) int {
	var hse *httpStatusError
	if errors.As(err, &hse) {
		return hse.Status
	}
	switch {
	case errors.Is(err, ErrNotAuthenticated), errors.Is(err, ErrInvalidCredentials):
		return 401
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrCSRF):
		return 403
	case errors.Is(err, ErrUserNotFound), errors.Is(err, ErrEmailNotFound),
		errors.Is(err, ErrTokenNotFound), errors.Is(err, ErrSessionNotFound),
		errors.Is(err, ErrSocialNotFound), errors.Is(err, ErrTOTPNotFound),
		errors.Is(err, ErrPasskeyNotFound), errors.Is(err, ErrNoPrimaryEmail):
		return 404
	case errors.Is(err, ErrRateLimited):
		return 429
	case errors.Is(err, ErrTokenExpired), errors.Is(err, ErrInvalidState),
		errors.Is(err, ErrInvalidBody):
		return 400
	case errors.Is(err, ErrDuplicateEmail), errors.Is(err, ErrDuplicateUsername),
		errors.Is(err, ErrSocialExists):
		return 409
	case errors.Is(err, ErrUnsupportedMedia):
		return 415
	case errors.Is(err, ErrDisabled):
		return 404
	}
	var ve *ValidationError
	if errors.As(err, &ve) {
		return 400
	}
	var fe *FieldError
	if errors.As(err, &fe) {
		return 400
	}
	return 500
}

// Formatted returns err with a stable prefix, used in server-side logs.
func Formatted(err error) string { return fmt.Sprintf("allauth: %v", err) }
