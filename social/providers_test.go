package social

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

func serve(t *testing.T, routes map[string]string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestGitHubReportsVerification(t *testing.T) {
	for _, tc := range []struct {
		emails, want string
		verified     bool
	}{
		{`[{"email":"a@x.io","primary":false,"verified":true},{"email":"B@x.io","primary":true,"verified":false}]`, "b@x.io", false},
		{`[{"email":"b@x.io","primary":true,"verified":true}]`, "b@x.io", true},
		{`[]`, "public@x.io", false},
	} {
		srv := serve(t, map[string]string{
			"/user": `{"id":42,"login":"octo","email":"public@x.io"}`, "/user/emails": tc.emails})
		old := gitHubAPI
		gitHubAPI = srv.URL
		u, err := fetchGitHub(context.Background(), &oauth2.Config{}, &oauth2.Token{AccessToken: "t"})
		gitHubAPI = old
		require.NoError(t, err)
		assert.Equal(t, tc.want, u.Email)
		assert.Equal(t, tc.verified, u.EmailVerified, tc.emails)
	}
}

func TestOIDC(t *testing.T) {
	routes := map[string]string{
		"/token":    `{"access_token":"t","token_type":"Bearer"}`,
		"/userinfo": `{"sub":"s1","email":"A@x.io","email_verified":"true","preferred_username":"a"}`,
	}
	srv := serve(t, routes)
	routes["/.well-known/openid-configuration"] = `{"issuer":"` + srv.URL + `/","authorization_endpoint":"` + srv.URL +
		`/auth","token_endpoint":"` + srv.URL + `/token","userinfo_endpoint":"` + srv.URL + `/userinfo"}`
	p := NewOIDC("idp", ProviderConfig{Issuer: srv.URL, RedirectOverride: "https://me.example/cb"}, "https://ignored.example")
	assert.Contains(t, p.AuthCodeURL("st"), "redirect_uri=https%3A%2F%2Fme.example%2Fcb")
	u, err := p.FetchUser(context.Background(), "code")
	require.NoError(t, err)
	assert.True(t, u.EmailVerified, "string booleans are accepted")
	assert.Equal(t, "a@x.io", u.Email)
}

func TestOIDCDiscoveryFailure(t *testing.T) {
	srv := serve(t, map[string]string{"/.well-known/openid-configuration": `{"issuer":"https://other.example"}`})
	p := NewOIDC("idp", ProviderConfig{Issuer: srv.URL}, "https://me.example/cb")
	assert.Empty(t, p.AuthCodeURL("st"), "a foreign issuer is rejected")
}
