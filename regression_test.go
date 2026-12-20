package allauth_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mrmhthegreat/allauth-go"
	"github.com/mrmhthegreat/allauth-go/core"
	"github.com/mrmhthegreat/allauth-go/internal/testutil"
	"github.com/mrmhthegreat/allauth-go/social"
)

// Each test below pins a bug that existed before v0.1.0.

// freshBrowser replaces the harness client with one that has no cookies.
func freshBrowser(h *testutil.Harness) {
	jar, _ := cookiejar.New(nil)
	h.Client = &http.Client{Jar: jar, CheckRedirect: h.Client.CheckRedirect}
}

func socialHarness(t *testing.T, users map[string]social.ProviderUser, mutate ...testutil.Opt) *testutil.Harness {
	t.Helper()
	h := testutil.New(mutate...)
	t.Cleanup(h.Close)
	h.Allauth.RegisterProvider(&fakeProvider{name: "fakeidp", users: users})
	return h
}

// socialLogin runs the whole browser round trip for a scripted code.
func socialLogin(t *testing.T, h *testutil.Harness, code, query string) *http.Response {
	t.Helper()
	resp := h.Do("GET", h.HTMLURL("/social/login/fakeidp")+query, "", "")
	require.Equal(t, 303, resp.StatusCode)
	loc, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	return h.Do("GET", h.HTMLURL("/social/login/fakeidp/callback")+
		"?state="+url.QueryEscape(loc.Query().Get("state"))+"&code="+code, "", "")
}

func whoami(t *testing.T, h *testutil.Harness) *core.UserPayload {
	t.Helper()
	return decode(t, h.JSONGet("/user")).User
}

func enrollTOTP(t *testing.T, h *testutil.Harness) string {
	t.Helper()
	var setup struct {
		Secret string `json:"secret"`
	}
	resp := h.JSONGet("/mfa/totp/setup")
	defer resp.Body.Close()
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&setup))
	require.Equal(t, 200, statusOf(h.JSONPost("/mfa/totp/activate", `{"code":"`+totpCodeNow(t, setup.Secret)+`"}`)))
	return setup.Secret
}

func TestSocialUnverifiedEmailCannotTakeOverAccount(t *testing.T) {
	h := socialHarness(t, map[string]social.ProviderUser{
		"evil": {UID: "attacker-1", Email: "victim@example.com", EmailVerified: false},
	})
	h.Signup("victim", "victim@example.com", "correct-horse-1")
	freshBrowser(h)
	socialLogin(t, h, "evil", "")
	assert.Nil(t, whoami(t, h), "an unverified provider email must not open an existing account")
}

func TestSocialLoginDoesNotLinkToUnverifiedLocalEmail(t *testing.T) {
	// Pre-hijacking: the attacker registers the victim's address with a
	// password and waits for the victim to arrive through a provider.
	h := socialHarness(t, map[string]social.ProviderUser{
		"real": {UID: "victim-uid", Email: "victim@example.com", EmailVerified: true},
	})
	attacker := h.Signup("squatter", "victim@example.com", "attacker-pass-1")
	freshBrowser(h)
	socialLogin(t, h, "real", "")
	accs, err := h.Store.GetSocialAccountsForUser(context.Background(), attacker)
	require.NoError(t, err)
	assert.Empty(t, accs, "must not link to an account that never proved it owns the address")
}

func TestSocialLoginHonorsMFA(t *testing.T) {
	h := socialHarness(t, map[string]social.ProviderUser{
		"c": {UID: "uid-mfa-1", Email: "mfa@example.com", EmailVerified: true},
	})
	h.Signup("mfauser", "mfa@example.com", "correct-horse-1")
	socialLogin(t, h, "c", "") // connect while signed in
	enrollTOTP(t, h)
	freshBrowser(h)
	resp := socialLogin(t, h, "c", "")
	assert.Equal(t, "/accounts/mfa/authenticate", resp.Header.Get("Location"))
	assert.Nil(t, whoami(t, h), "social login must not skip the second factor")
}

func TestSocialMandatoryVerificationBlocksLogin(t *testing.T) {
	h := socialHarness(t, map[string]social.ProviderUser{
		"c": {UID: "uid-unv-1", Username: "unver", Email: "unver@example.com"},
	}, func(o *core.Options) { o.EmailVerification = core.VerificationMandatory })
	socialLogin(t, h, "c", "")
	assert.Nil(t, whoami(t, h), "must confirm the address first")
	require.Equal(t, 1, h.Mailer.Count(), "verification email sent")
	require.Equal(t, 200, statusOf(h.JSONGet("/confirm-email?token="+h.Mailer.LastToken())))
	socialLogin(t, h, "c", "")
	assert.NotNil(t, whoami(t, h))
}

func TestSocialShortUIDAndUsernameCollision(t *testing.T) {
	h := socialHarness(t, map[string]social.ProviderUser{
		"a": {UID: "7", Username: "Taken", Email: "a@example.com", EmailVerified: true},
		"b": {UID: "8", Username: "x", Email: "b@example.com", EmailVerified: true},
	})
	h.Signup("taken", "taken@example.com", "correct-horse-1")
	for _, code := range []string{"a", "b"} {
		freshBrowser(h)
		socialLogin(t, h, code, "")
		assert.NotNil(t, whoami(t, h), "code %s", code)
	}
}

func TestSocialLoginKeepsNext(t *testing.T) {
	h := socialHarness(t, map[string]social.ProviderUser{
		"c": {UID: "uid-next", Username: "nexty", Email: "nexty@example.com", EmailVerified: true},
	})
	resp := socialLogin(t, h, "c", "?next=/dashboard")
	assert.Equal(t, "/dashboard", resp.Header.Get("Location"))
}

func TestSocialConnectionsPageRenders(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("conn", "conn@example.com", "correct-horse-1")
	assert.Equal(t, 200, statusOf(h.Do("GET", h.HTMLURL("/social/connections"), "", "")))
}

func TestUnconfirmedTOTPDoesNotLockAccount(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("peek", "peek@example.com", "correct-horse-1")
	require.Equal(t, 200, statusOf(h.JSONGet("/mfa/totp/setup"))) // looked, never activated
	body := decode(t, h.Login("peek@example.com", "correct-horse-1"))
	assert.False(t, body.MFARequired, "an unfinished enrollment is not a second factor")
}

func TestTOTPSetupKeepsSecretAcrossReloads(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("reload", "reload@example.com", "correct-horse-1")
	assert.Equal(t, readAllBody(h.JSONGet("/mfa/totp/setup")), readAllBody(h.JSONGet("/mfa/totp/setup")),
		"a typo must not invalidate the code the user already scanned")
}

func TestTOTPActivationShowsRecoveryCodesInBrowser(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("codes", "codes@example.com", "correct-horse-1")
	var setup struct {
		Secret string `json:"secret"`
	}
	resp := h.JSONGet("/mfa/totp/setup")
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&setup))
	resp = h.FormPost(h.HTMLURL("/mfa/totp/setup"), h.HTMLURL("/mfa/totp/activate"),
		url.Values{"code": {totpCodeNow(t, setup.Secret)}})
	assert.Regexp(t, `[2-9A-Z]{5}-[2-9A-Z]{5}`, readAllBody(resp), "browser users must see their codes")
}

func TestMFAPromptWinsOverNext(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("nextmfa", "nextmfa@example.com", "correct-horse-1")
	secret := enrollTOTP(t, h)
	freshBrowser(h)
	page := h.HTMLURL("/login") + "?next=/private"
	resp := h.FormPost(page, page, url.Values{"login": {"nextmfa"}, "password": {"correct-horse-1"}})
	require.Equal(t, "/accounts/mfa/authenticate", resp.Header.Get("Location"))
	resp = h.FormPost(h.HTMLURL("/mfa/authenticate"), h.HTMLURL("/mfa/authenticate"),
		url.Values{"code": {totpCodeNow(t, secret)}})
	assert.Equal(t, "/private", resp.Header.Get("Location"))
}

func TestLoginFormCarriesNext(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	assert.Contains(t, readAllBody(h.Do("GET", h.HTMLURL("/login")+"?next=/private", "", "")), "next=%2Fprivate")
}

func TestOpenRedirectRejected(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("redir", "redir@example.com", "correct-horse-1")
	for _, next := range []string{`/\evil.example`, `//evil.example`, `https://evil.example`, "/\t/evil.example"} {
		freshBrowser(h)
		page := h.HTMLURL("/login")
		resp := h.FormPost(page, page+"?next="+url.QueryEscape(next),
			url.Values{"login": {"redir"}, "password": {"correct-horse-1"}})
		assert.Equal(t, "/", resp.Header.Get("Location"), "next=%q", next)
	}
}

func TestRateLimitIgnoresSpoofedForwardedFor(t *testing.T) {
	h := testutil.New(func(o *core.Options) { o.RateLimitMax = 3 })
	defer h.Close()
	last := 0
	for i := 0; i < 6; i++ {
		req, _ := http.NewRequest("POST", h.API("/login"), strings.NewReader(`{"login":"a@b.co","password":"nope-nope"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", "10.0.0."+string(rune('1'+i)))
		resp, err := h.Client.Do(req)
		require.NoError(t, err)
		last = resp.StatusCode
	}
	assert.Equal(t, 429, last, "header must be ignored unless TrustProxyHeaders is set")
}

func TestSuccessfulLoginsAreNotRateLimited(t *testing.T) {
	h := testutil.New(func(o *core.Options) { o.RateLimitMax = 2 })
	defer h.Close()
	h.Signup("busy", "busy@example.com", "correct-horse-1")
	for i := 0; i < 4; i++ {
		assert.Equal(t, 200, statusOf(h.Login("busy@example.com", "correct-horse-1")), "login %d", i)
	}
}

func TestSignupRequiresPassword(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	assert.Equal(t, 400, statusOf(h.JSONPost("/signup", `{"username":"nopass","email":"nopass@example.com"}`)))
}

func TestMalformedJSONRejected(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("badjson", "badjson@example.com", "correct-horse-1")
	assert.Contains(t, readAllBody(h.JSONPost("/login", `{"login":`)), "invalid_body")
}

func TestJSONAPIRejectsFormBodies(t *testing.T) {
	// Form posts need no CORS preflight, so the CSRF-exempt API must not
	// accept them.
	h := testutil.New()
	defer h.Close()
	resp := h.Do("POST", h.API("/signup"), "application/x-www-form-urlencoded",
		"username=formy&email=formy@example.com&password=correct-horse-1")
	assert.Equal(t, 415, resp.StatusCode)
}

func TestSessionListHidesCookieValues(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("leak", "leak@example.com", "correct-horse-1")
	u, _ := url.Parse(h.Server.URL)
	body := readAllBody(h.JSONGet("/sessions"))
	for _, c := range h.Client.Jar.Cookies(u) {
		assert.NotContains(t, body, c.Value, "the API must not expose the HttpOnly session cookie")
	}
	assert.NotContains(t, body, "_csrf")
}

func TestPasswordChangeSignsOutOtherSessions(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("change", "change@example.com", "correct-horse-1")
	other := h.Client
	freshBrowser(h)
	require.Equal(t, 200, statusOf(h.Login("change", "correct-horse-1")))
	require.Equal(t, 200, statusOf(h.JSONPost("/password/change",
		`{"current_password":"correct-horse-1","new_password":"battery-staple-2"}`)))
	assert.NotNil(t, whoami(t, h), "current session survives")
	h.Client = other
	assert.Nil(t, whoami(t, h), "a stolen session must die with the old password")
}

func TestPasswordResetSignsOutCurrentSession(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("reset", "reset@example.com", "correct-horse-1")
	require.Equal(t, 200, statusOf(h.JSONPost("/password/reset", `{"email":"reset@example.com"}`)))
	first := h.Mailer.LastToken()
	require.Equal(t, 200, statusOf(h.JSONPost("/password/reset", `{"email":"reset@example.com"}`)))
	second := h.Mailer.LastToken()
	require.Equal(t, 200, statusOf(h.JSONPost("/password/reset/confirm", `{"token":"`+second+`","new_password":"battery-staple-2"}`)))
	assert.Nil(t, whoami(t, h), "deleted session must not come back")
	assert.Equal(t, 404, statusOf(h.JSONPost("/password/reset/confirm", `{"token":"`+first+`","new_password":"battery-staple-3"}`)),
		"older reset links die too")
}

func TestLoginClearsImpersonator(t *testing.T) {
	h := testutil.New(func(o *core.Options) { o.AllowImpersonation = true })
	defer h.Close()
	target := h.Signup("target", "target@example.com", "correct-horse-1")
	h.Signup("mallory", "mallory@example.com", "correct-horse-1")
	admin := h.Signup("root", "root@example.com", "correct-horse-1")
	u, _ := h.Store.GetUser(context.Background(), admin)
	u.IsAdmin = true
	require.NoError(t, h.Store.UpdateUser(context.Background(), u))
	require.Equal(t, 200, statusOf(h.JSONPost("/impersonate/start", `{"user_id":"`+target+`"}`)))
	require.Equal(t, 200, statusOf(h.Login("mallory", "correct-horse-1")))
	h.JSONPost("/impersonate/stop", `{}`)
	assert.Equal(t, "mallory", whoami(t, h).Username, "must not become the admin")
}

func TestExpiredSessionIDIsRejected(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	id := h.Signup("late", "late@example.com", "correct-horse-1")
	require.NoError(t, h.Store.CreateSession(context.Background(), &core.Session{
		ID: "expired", UserID: id, ExpiresAt: time.Now().Add(-time.Hour)}))
	assert.Nil(t, h.Allauth.UserFromSessionID("expired"))
}

func TestSignedOutBrowserGoesToLogin(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	req, _ := http.NewRequest("GET", h.HTMLURL("/emails"), nil)
	req.Header.Set("Referer", h.HTMLURL("/emails"))
	resp, err := h.Client.Do(req)
	require.NoError(t, err)
	assert.Equal(t, "/accounts/login?next=%2Faccounts%2Femails", resp.Header.Get("Location"),
		"redirecting to the Referer here loops forever")
}

func TestErrorNeverRedirectsToForeignReferer(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	req, _ := http.NewRequest("POST", h.HTMLURL("/login"), nil)
	req.Header.Set("Referer", "https://evil.example/x")
	resp, err := h.Client.Do(req)
	require.NoError(t, err)
	assert.NotContains(t, resp.Header.Get("Location"), "evil.example")
}

func TestSignupPageShowsSocialButtons(t *testing.T) {
	h := socialHarness(t, nil)
	assert.Contains(t, readAllBody(h.Do("GET", h.HTMLURL("/signup"), "", "")), "/accounts/social/login/fakeidp")
}

func TestPasswordChangePageExists(t *testing.T) {
	h := testutil.New()
	defer h.Close()
	h.Signup("pwpage", "pwpage@example.com", "correct-horse-1")
	assert.Contains(t, readAllBody(h.Do("GET", h.HTMLURL("/password/change"), "", "")), "current_password")
}

func TestConfigValidation(t *testing.T) {
	for name, mutate := range map[string]func(*core.Options){
		"verification typo": func(o *core.Options) { o.EmailVerification = "Mandatory" },
		"auth method typo":  func(o *core.Options) { o.AuthMethod = "mail" },
	} {
		o := allauth.DefaultConfig()
		mutate(&o)
		_, err := allauth.New(o, testutil.NewStore())
		assert.Error(t, err, name)
	}
	o := allauth.DefaultConfig()
	o.BaseURL = "https://app.example/"
	a, err := allauth.New(o, testutil.NewStore())
	require.NoError(t, err)
	assert.Equal(t, "https://app.example/accounts/social/login/google/callback", a.Social.CallbackURLFor("google"))
}

func TestHeadlessOnlyLinksResolve(t *testing.T) {
	h := testutil.New(func(o *core.Options) { o.HTMLPrefix = "" })
	defer h.Close()
	h.Signup("headless", "headless@example.com", "correct-horse-1")
	assert.Contains(t, h.Mailer.Messages[0].Body, "/api/auth/confirm-email?token=")
	assert.Contains(t, h.Allauth.Social.CallbackURLFor("google"), "/api/auth/social/login/google/callback")
}

func TestConcurrentRequestsOnOneSession(t *testing.T) {
	// Run with -race: the memory store used to share its maps with handlers.
	h := testutil.New()
	defer h.Close()
	h.Signup("racy", "racy@example.com", "correct-horse-1")
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp := h.Do("GET", h.HTMLURL("/login"), "", "")
			resp.Body.Close()
		}()
	}
	wg.Wait()
}
