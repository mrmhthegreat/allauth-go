package ginadapter

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/allauth-go/allauth-go"
	"github.com/allauth-go/allauth-go/store/mem"
)

func TestGinMountServesAuthPages(t *testing.T) {
	gin.SetMode(gin.TestMode)
	opts := allauth.DefaultConfig()
	opts.CookieSecure = false
	a, err := allauth.New(opts, mem.New())
	require.NoError(t, err)

	r := gin.New()
	Mount(r, a)

	ts := httptest.NewServer(r)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/accounts/login")
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Equal(t, 200, resp.StatusCode)

	req, _ := http.NewRequest("POST", ts.URL+"/api/auth/login", nil)
	resp2, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	resp2.Body.Close()
	assert.Equal(t, 400, resp2.StatusCode, "JSON API reachable through gin")
}
