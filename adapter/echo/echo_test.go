package echoadapter

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mrmhthegreat/allauth-go"
	"github.com/mrmhthegreat/allauth-go/store/mem"
)

func TestEchoMountServesAuthPages(t *testing.T) {
	opts := allauth.DefaultConfig()
	opts.CookieSecure = false
	a, err := allauth.New(opts, mem.New())
	require.NoError(t, err)

	e := echo.New()
	Mount(e, a)

	ts := httptest.NewServer(e)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/accounts/signup")
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Equal(t, 200, resp.StatusCode)

	resp2, err := http.Post(ts.URL+"/api/auth/login", "application/json", nil)
	require.NoError(t, err)
	resp2.Body.Close()
	assert.Equal(t, 400, resp2.StatusCode, "JSON API reachable through echo")
}
