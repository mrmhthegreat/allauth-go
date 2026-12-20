package allauth_test

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mrmhthegreat/allauth-go/core"
	"github.com/mrmhthegreat/allauth-go/internal/testutil"
	"github.com/mrmhthegreat/allauth-go/mfa"
	"github.com/mrmhthegreat/allauth-go/social"
)

// fakeProvider is a fully controllable social.Provider for tests.
type fakeProvider struct {
	name  string
	users map[string]social.ProviderUser
}

func (p *fakeProvider) Name() string { return p.name }

func (p *fakeProvider) AuthCodeURL(state string) string {
	return "https://idp.example/auth?state=" + url.QueryEscape(state)
}

func (p *fakeProvider) FetchUser(_ context.Context, code string) (*social.ProviderUser, error) {
	u, ok := p.users[code]
	if !ok {
		return nil, core.WithStatus(401, core.ErrInvalidCredentials)
	}
	return &u, nil
}

func newFakeSocial(t *testing.T) (*testutil.Harness, *fakeProvider) {
	t.Helper()
	h := testutil.New()
	fake := &fakeProvider{name: "fakeidp", users: map[string]social.ProviderUser{}}
	h.Allauth.RegisterProvider(fake)
	return h, fake
}

func TestSocialLoginCreatesAccount(t *testing.T) {
	h, fake := newFakeSocial(t)
	defer h.Close()
	fake.users["code123"] = social.ProviderUser{
		UID: "google-user-9", Username: "googleuser",
		Email: "google.user@example.com", EmailVerified: true,
		DisplayName: "Google User",
	}

	// Begin: redirects to the provider.
	resp := h.Do("GET", h.HTMLURL("/social/login/fakeidp"), "", "")
	require.Equal(t, 303, resp.StatusCode)
	loc := resp.Header.Get("Location")
	require.Contains(t, loc, "https://idp.example/auth?state=")
	state := strings.TrimPrefix(loc, "https://idp.example/auth?state=")

	// Callback: logs in and creates the account.
	cb := h.HTMLURL("/social/login/fakeidp/callback") + "?state=" + url.QueryEscape(state) + "&code=code123"
	resp = h.Do("GET", cb, "", "")
	require.Equal(t, 303, resp.StatusCode, "social login redirects home")

	// Who am I.
	resp = h.JSONGet("/user")
	body := decode(t, resp)
	require.NotNil(t, body.User)
	assert.Equal(t, "google.user@example.com", body.User.Email)
	assert.False(t, body.User.HasPassword, "social-only account has no password")
	require.Len(t, body.User.SocialAccounts, 1)
	assert.Equal(t, "fakeidp", body.User.SocialAccounts[0].Provider)
}

func TestSocialCallbackRejectsBadState(t *testing.T) {
	h, _ := newFakeSocial(t)
	defer h.Close()

	cb := h.HTMLURL("/social/login/fakeidp/callback") + "?state=tampered&code=code123"
	resp := h.Do("GET", cb, "", "")
	assert.Equal(t, 400, resp.StatusCode, "state must match the session")

	// Unknown provider.
	resp = h.Do("GET", h.HTMLURL("/social/login/unknown"), "", "")
	assert.Equal(t, 404, resp.StatusCode)
}

func TestSocialDisconnectGuard(t *testing.T) {
	h, fake := newFakeSocial(t)
	defer h.Close()

	// Sign up + link provider while logged in.
	h.Signup("maryam", "maryam@example.com", "amber-lynx-8")
	require.Equal(t, 200, statusOf(h.Login("maryam@example.com", "amber-lynx-8")))

	fake.users["connect-code"] = social.ProviderUser{
		UID: "uid-77", Email: "maryam@example.com", EmailVerified: true,
	}
	resp := h.Do("GET", h.HTMLURL("/social/login/fakeidp"), "", "")
	require.Equal(t, 303, resp.StatusCode)
	state := strings.TrimPrefix(resp.Header.Get("Location"), "https://idp.example/auth?state=")
	cb := h.HTMLURL("/social/login/fakeidp/callback") + "?state=" + url.QueryEscape(state) + "&code=connect-code"
	resp = h.Do("GET", cb, "", "")
	require.Equal(t, 303, resp.StatusCode, "connected while signed in")

	// User has a password, so disconnect is allowed.
	resp = h.JSONPost("/social/disconnect", `{"provider":"fakeidp"}`)
	require.Equal(t, 200, resp.StatusCode)

	resp = h.JSONGet("/user")
	body := decode(t, resp)
	assert.Empty(t, body.User.SocialAccounts, "provider disconnected")
}

func TestTOTPAndRecoveryLogin(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("taha", "taha@example.com", "cobalt-dolphin-9")
	require.Equal(t, 200, statusOf(h.Login("taha@example.com", "cobalt-dolphin-9")))

	// Step 1: setup issues a secret.
	resp := h.JSONGet("/mfa/totp/setup")
	require.Equal(t, 200, resp.StatusCode)
	var setup struct {
		Status int    `json:"-"`
		Secret string `json:"secret"`
		URL    string `json:"otpauth_url"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&setup))
	resp.Body.Close()
	require.NotEmpty(t, setup.Secret)
	assert.Contains(t, setup.URL, "otpauth://totp/")

	// Step 2: activate with a live code.
	code := totpCodeNow(t, setup.Secret)
	resp = h.JSONPost("/mfa/totp/activate", `{"code":"`+code+`"}`)
	require.Equal(t, 200, resp.StatusCode)
	var activation struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&activation))
	resp.Body.Close()
	require.Len(t, activation.RecoveryCodes, 10, "ten recovery codes issued")

	// Login now requires the second factor.
	resp = h.Login("taha@example.com", "cobalt-dolphin-9")
	body := decode(t, resp)
	require.True(t, body.MFARequired, "MFA gate engaged")
	require.Contains(t, body.Methods, "totp")

	// Wrong code rejected.
	resp = h.JSONPost("/mfa/authenticate", `{"code":"000000"}`)
	assert.Equal(t, 400, resp.StatusCode)

	// Recovery code works (use the first one).
	resp = h.JSONPost("/mfa/authenticate", `{"code":"`+activation.RecoveryCodes[0]+`"}`)
	require.Equal(t, 200, resp.StatusCode)
	body = decode(t, resp)
	assert.Equal(t, "taha", body.User.Username, "recovery code completes login")

	// The same recovery code is single-use: log out and try again.
	_ = h.JSONPost("/logout", `{}`)
	resp = h.Login("taha@example.com", "cobalt-dolphin-9")
	body = decode(t, resp)
	require.True(t, body.MFARequired)
	resp = h.JSONPost("/mfa/authenticate", `{"code":"`+activation.RecoveryCodes[0]+`"}`)
	assert.Equal(t, 400, resp.StatusCode, "recovery code burned")

	// TOTP code path works too.
	code = totpCodeNow(t, setup.Secret)
	resp = h.JSONPost("/mfa/authenticate", `{"code":"`+code+`"}`)
	assert.Equal(t, 200, resp.StatusCode)
}

func TestTOTPDisable(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("hina", "hina@example.com", "jade-heron-3")
	require.Equal(t, 200, statusOf(h.Login("hina@example.com", "jade-heron-3")))

	resp := h.JSONGet("/mfa/totp/setup")
	var setup struct {
		Secret string `json:"secret"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&setup))
	resp.Body.Close()

	resp = h.JSONPost("/mfa/totp/activate", `{"code":"`+totpCodeNow(t, setup.Secret)+`"}`)
	require.Equal(t, 200, resp.StatusCode)

	// Disable with a live code.
	resp = h.JSONPost("/mfa/totp/disable", `{"code":"`+totpCodeNow(t, setup.Secret)+`"}`)
	require.Equal(t, 200, resp.StatusCode)

	resp = h.Login("hina@example.com", "jade-heron-3")
	body := decode(t, resp)
	assert.False(t, body.MFARequired, "MFA gate gone after disable")
}

func TestPasskeyBeginRequiresAuth(t *testing.T) {
	h := testutil.New()
	defer h.Close()

	// Anonymous: register/begin denied.
	resp := h.JSONPost("/mfa/passkeys/register/begin", `{"name":"Test key"}`)
	assert.Equal(t, 401, resp.StatusCode)

	// Login passkey begin (discoverable) is open and returns options.
	resp = h.JSONPost("/mfa/passkeys/login/begin", `{}`)
	require.Equal(t, 200, resp.StatusCode)
	defer resp.Body.Close()
	var begin struct {
		Status string `json:"status"`
		Data   struct {
			Options json.RawMessage `json:"options"`
		} `json:"data"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&begin))
	assert.Equal(t, "ok", begin.Status)
	assert.NotEmpty(t, begin.Data.Options, "publicKey options returned")

	// Finish without a prior begin: 401 (auth is checked first).
	resp = h.JSONPost("/mfa/passkeys/register/finish", `{}`)
	assert.Equal(t, 401, resp.StatusCode)
}

// totpCodeNow computes the current code for a secret through the mfa
// package's exported CodeFor.
func totpCodeNow(t *testing.T, secret string) string {
	t.Helper()
	code, err := mfa.CodeFor(secret, time.Now())
	require.NoError(t, err)
	return code
}
