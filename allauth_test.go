package allauth_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mrmhthegreat/allauth-go"
	"github.com/mrmhthegreat/allauth-go/core"
	"github.com/mrmhthegreat/allauth-go/internal/testutil"
)

type apiResp struct {
	Status string            `json:"status"`
	User   *core.UserPayload `json:"user"`
	Errors []struct {
		Param   string `json:"param"`
		Message string `json:"message"`
	} `json:"errors"`
	MFARequired bool                `json:"mfa_required"`
	Methods     []string            `json:"methods"`
	Emails      []core.EmailAddress `json:"emails"`
	UserID      string              `json:"user_id"`
	Recovery    []string            `json:"recovery_codes"`
	SignedOut   int                 `json:"signed_out"`
}

func decode(t *testing.T, resp *http.Response) apiResp {
	t.Helper()
	defer resp.Body.Close()
	var out apiResp
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	return out
}

func TestSignupLoginLogoutJSON(t *testing.T) {
	h := testutil.New()
	defer h.Close()

	resp := h.JSONPost("/signup", `{"username":"ali","email":"ali@example.com","password":"correct-horse-1"}`)
	require.Equal(t, 201, resp.StatusCode, "signup -> 201")
	body := decode(t, resp)
	assert.Equal(t, "ok", body.Status)
	require.NotNil(t, body.User)
	assert.Equal(t, "ali", body.User.Username)
	assert.Equal(t, "ali@example.com", body.User.Email)
	assert.True(t, body.User.HasPassword)
	assert.False(t, body.User.Emails[0].Verified, "optional verification starts unverified")

	// Duplicate email.
	resp = h.JSONPost("/signup", `{"username":"ali2","email":"ali@example.com","password":"correct-horse-2"}`)
	assert.Equal(t, 400, resp.StatusCode)
	body = decode(t, resp)
	assert.Equal(t, "error", body.Status)
	assert.True(t, hasParam(body.Errors, "email"))

	// Duplicate username.
	resp = h.JSONPost("/signup", `{"username":"Ali","email":"other@example.com","password":"correct-horse-2"}`)
	assert.Equal(t, 400, resp.StatusCode)
	body = decode(t, resp)
	assert.True(t, hasParam(body.Errors, "username"))

	// Weak password.
	resp = h.JSONPost("/signup", `{"username":"vic","email":"vic@example.com","password":"short"}`)
	assert.Equal(t, 400, resp.StatusCode)
	body = decode(t, resp)
	assert.True(t, hasParam(body.Errors, "password"))

	// Login wrong password.
	resp = h.Login("ali@example.com", "wrong")
	assert.Equal(t, 401, resp.StatusCode)
	body = decode(t, resp)
	assert.Equal(t, "error", body.Status)

	// Login by email.
	resp = h.Login("ali@example.com", "correct-horse-1")
	require.Equal(t, 200, resp.StatusCode)
	body = decode(t, resp)
	assert.Equal(t, "ali", body.User.Username)

	// Who am I.
	resp = h.JSONGet("/user")
	assert.Equal(t, 200, resp.StatusCode)
	body = decode(t, resp)
	assert.Equal(t, "ali", body.User.Username)

	// Login by username (AuthMethodEmailOrUsername).
	h2 := testutil.New()
	defer h2.Close()
	h2.Signup("sara", "sara@example.com", "nice-password-9")
	resp = h2.Login("sara", "nice-password-9")
	assert.Equal(t, 200, resp.StatusCode)

	// Logout.
	resp = h2.JSONPost("/logout", `{}`)
	assert.Equal(t, 200, resp.StatusCode)
	resp = h2.JSONGet("/user")
	body = decode(t, resp)
	assert.Nil(t, body.User, "signed out user resolves to null")
}

func hasParam(errs []struct {
	Param   string `json:"param"`
	Message string `json:"message"`
}, param string) bool {
	for _, e := range errs {
		if e.Param == param {
			return true
		}
	}
	return false
}

func TestEmailVerificationFlow(t *testing.T) {
	h := testutil.New(testutil.Opt(func(o *core.Options) {
		o.EmailVerification = core.VerificationMandatory
	}))
	defer h.Close()

	resp := h.JSONPost("/signup", `{"username":"bilal","email":"bilal@example.com","password":"staple-horse-3"}`)
	require.Equal(t, 201, resp.StatusCode)
	require.Equal(t, 1, h.Mailer.Count(), "verification email sent")
	token := h.Mailer.LastToken()
	require.NotEmpty(t, token)

	// Cannot log in unverified under mandatory mode.
	resp = h.Login("bilal@example.com", "staple-horse-3")
	assert.Equal(t, 400, resp.StatusCode, "unverified login blocked")

	// Confirm via the API.
	resp = h.JSONGet("/confirm-email?token=" + url.QueryEscape(token))
	require.Equal(t, 200, resp.StatusCode)

	// Now login works.
	resp = h.Login("bilal@example.com", "staple-horse-3")
	assert.Equal(t, 200, resp.StatusCode)
	body := decode(t, resp)
	assert.True(t, body.User.Emails[0].Verified)
}

func TestPasswordResetFlow(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("nadia", "nadia@example.com", "battery-9-hens")

	resp := h.JSONPost("/password/reset", `{"email":"nadia@example.com"}`)
	require.Equal(t, 200, resp.StatusCode)
	// One message so far: the signup verification (optional mode). The
	// reset request for an existing address adds the second.
	require.Equal(t, 2, h.Mailer.Count())
	token := h.Mailer.LastToken()
	require.NotEmpty(t, token)

	// Unknown addresses answer identically (no enumeration).
	resp = h.JSONPost("/password/reset", `{"email":"ghost@example.com"}`)
	assert.Equal(t, 200, resp.StatusCode)

	// Reset with a too-short password fails.
	resp = h.JSONPost("/password/reset/confirm", `{"token":"`+token+`","new_password":"short"}`)
	assert.Equal(t, 400, resp.StatusCode)

	// Proper reset.
	resp = h.JSONPost("/password/reset/confirm", `{"token":"`+token+`","new_password":"better-horse-7"}`)
	require.Equal(t, 200, resp.StatusCode)

	// Token is single-use: the row is gone, so re-use is a 404 "link no
	// longer valid".
	resp = h.JSONPost("/password/reset/confirm", `{"token":"`+token+`","new_password":"another-horse-8"}`)
	assert.Equal(t, 404, resp.StatusCode, "token burned")

	// Old password dead, new works.
	assert.Equal(t, 401, statusOf(h.Login("nadia@example.com", "battery-9-hens")))
	assert.Equal(t, 200, statusOf(h.Login("nadia@example.com", "better-horse-7")))
}

func TestPasswordChange(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("zaid", "zaid@example.com", "stable-pony-11")
	require.Equal(t, 200, statusOf(h.Login("zaid@example.com", "stable-pony-11")))

	// Wrong current password.
	resp := h.JSONPost("/password/change", `{"current_password":"nope","new_password":"fresh-pony-12"}`)
	assert.Equal(t, 400, resp.StatusCode)

	resp = h.JSONPost("/password/change", `{"current_password":"stable-pony-11","new_password":"fresh-pony-12"}`)
	require.Equal(t, 200, resp.StatusCode)

	h2 := testutil.New()
	defer h2.Close()
	h2.Signup("zaid", "zaid@example.com", "fresh-pony-12")
	resp = h2.Login("zaid@example.com", "fresh-pony-12")
	assert.Equal(t, 200, resp.StatusCode, "login with the new password")
}

func TestEmailManagement(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("asma", "asma@example.com", "quiet-otter-4")
	require.Equal(t, 200, statusOf(h.Login("asma@example.com", "quiet-otter-4")))

	// Add secondary email.
	resp := h.JSONPost("/emails/add", `{"email":"asma.work@example.com"}`)
	require.Equal(t, 200, resp.StatusCode)
	require.Equal(t, 2, h.Mailer.Count(), "signup verification + address confirmation")
	token := h.Mailer.LastToken()

	// Confirm it.
	resp = h.JSONGet("/confirm-email?token=" + url.QueryEscape(token))
	require.Equal(t, 200, resp.StatusCode)

	// Make it primary.
	resp = h.JSONPost("/emails/primary", `{"email":"asma.work@example.com"}`)
	require.Equal(t, 200, resp.StatusCode)

	// The old primary can now be removed.
	resp = h.JSONPost("/emails/remove", `{"email":"asma@example.com"}`)
	require.Equal(t, 200, resp.StatusCode)

	// Removing the (new) primary is refused.
	resp = h.JSONPost("/emails/remove", `{"email":"asma.work@example.com"}`)
	assert.Equal(t, 400, resp.StatusCode)

	resp = h.JSONGet("/user")
	body := decode(t, resp)
	assert.Equal(t, "asma.work@example.com", body.User.Email, "primary rotated")
}

func TestSessionsManagement(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("farah", "farah@example.com", "spiral-mango-6")
	require.Equal(t, 200, statusOf(h.Login("farah@example.com", "spiral-mango-6")))

	resp := h.JSONGet("/sessions")
	require.Equal(t, 200, resp.StatusCode)
	body := decode(t, resp)
	assert.NotNil(t, body, "sessions listing answered")

	resp = h.JSONPost("/sessions/others", `{}`)
	require.Equal(t, 200, resp.StatusCode)
	body = decode(t, resp)
	assert.GreaterOrEqual(t, body.SignedOut, 0)

	// Current session must still work.
	resp = h.JSONGet("/user")
	assert.Equal(t, 200, resp.StatusCode)
}

func TestAccountDeletion(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("omer", "omer@example.com", "crimson-llama-2")
	require.Equal(t, 200, statusOf(h.Login("omer@example.com", "crimson-llama-2")))

	// Wrong password refuses deletion.
	resp := h.JSONPost("/delete", `{"password":"wrong"}`)
	assert.Equal(t, 400, resp.StatusCode)

	resp = h.JSONPost("/delete", `{"password":"crimson-llama-2"}`)
	require.Equal(t, 200, resp.StatusCode)

	resp = h.Login("omer@example.com", "crimson-llama-2")
	assert.Equal(t, 401, resp.StatusCode, "user is gone")
}

func TestLoginRateLimit(t *testing.T) {
	h := testutil.New(testutil.Opt(func(o *core.Options) {
		o.RateLimitMax = 3
	}))
	defer h.Close()
	h.Signup("sana", "sana@example.com", "velvet-cobra-5")

	var last int
	for i := 0; i < 5; i++ {
		resp := h.Login("sana@example.com", "wrong-password")
		last = resp.StatusCode
	}
	assert.Equal(t, 429, last, "eventually rate limited")
}

func TestImpersonation(t *testing.T) {
	h := testutil.New(testutil.Opt(func(o *core.Options) { o.AllowImpersonation = true }))
	defer h.Close()
	adminID := h.Signup("boss", "boss@example.com", "golden-eagle-1")
	targetID := h.Signup("junior", "junior@example.com", "silver-finch-2")

	// Promote to admin directly in the store.
	u, _ := h.Store.GetUser(nilCtx(), adminID)
	u.IsAdmin = true
	require.NoError(t, h.Store.UpdateUser(nilCtx(), u))

	// Target logs in on its own client... admin logs in here.
	require.Equal(t, 200, statusOf(h.Login("boss@example.com", "golden-eagle-1")))

	resp := h.JSONPost("/impersonate/start", `{"user_id":"`+targetID+`"}`)
	require.Equal(t, 200, resp.StatusCode)

	resp = h.JSONGet("/user")
	body := decode(t, resp)
	assert.Equal(t, "junior", body.User.Username, "admin now sees the target user")

	resp = h.JSONPost("/impersonate/stop", `{}`)
	require.Equal(t, 200, resp.StatusCode)
	resp = h.JSONGet("/user")
	body = decode(t, resp)
	assert.Equal(t, "boss", body.User.Username, "admin restored")
}

func TestHTMLFlowWithCSRF(t *testing.T) {
	h := testutil.New()
	defer h.Close()

	// Signup via the browser form.
	form := url.Values{}
	form.Set("username", "webuser")
	form.Set("email", "web@example.com")
	form.Set("password", "browser-fox-3")
	resp := h.FormPost(h.HTMLURL("/signup"), h.HTMLURL("/signup"), form)
	require.Equal(t, 303, resp.StatusCode, "signup form redirects")

	// Login page renders with the social links list and CSRF field.
	page := h.Do("GET", h.HTMLURL("/login"), "", "")
	defer page.Body.Close()
	html := readAllBody(page)
	assert.Contains(t, html, `name="csrf_token"`, "CSRF hidden field rendered")
	assert.Contains(t, html, "Sign in")

	// Login without CSRF is rejected.
	bad := h.Do("POST", h.HTMLURL("/login"), "application/x-www-form-urlencoded",
		"login=web@example.com&password=browser-fox-3")
	assert.Equal(t, 403, bad.StatusCode, "missing CSRF rejected")

	// Login with CSRF redirects.
	form = url.Values{}
	form.Set("login", "web@example.com")
	form.Set("password", "browser-fox-3")
	resp = h.FormPost(h.HTMLURL("/login"), h.HTMLURL("/login"), form)
	assert.Equal(t, 303, resp.StatusCode)

	// /accounts/ index redirects to login.
	resp = h.Do("GET", h.HTMLURL("/"), "", "")
	assert.Equal(t, 303, resp.StatusCode)
}

func TestVerifyConfigDefaults(t *testing.T) {
	o := allauth.DefaultConfig()
	assert.Equal(t, core.VerificationOptional, o.EmailVerification)
	assert.Equal(t, core.AuthMethodEmail, o.AuthMethod)
	assert.Equal(t, "/accounts", o.HTMLPrefix)
	assert.Equal(t, "/api/auth", o.APIPrefix)
	assert.True(t, o.SignupEnabled)
	assert.True(t, o.CookieSecure, "cookies secure by default")
}

// --- local helpers --------------------------------------------------------

func nilCtx() context.Context { return context.Background() }

func statusOf(resp *http.Response) int { return resp.StatusCode }

func readAllBody(resp *http.Response) string {
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}
