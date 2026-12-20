package fiberadapter

import (
	"io"
	"net/http"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mrmhthegreat/allauth-go"
	"github.com/mrmhthegreat/allauth-go/store/mem"
)

func TestFiberMountServesAuthPages(t *testing.T) {
	opts := allauth.DefaultConfig()
	opts.CookieSecure = false
	a, err := allauth.New(opts, mem.New())
	require.NoError(t, err)

	app := fiber.New()
	Mount(app, a)

	resp, err := app.Test(getReq("/accounts/login"))
	require.NoError(t, err)
	assert.Equal(t, 200, resp.StatusCode)
	b, _ := io.ReadAll(resp.Body)
	assert.Contains(t, string(b), "Sign in")

	resp2, err := app.Test(postReq("/api/auth/login", "{}"))
	require.NoError(t, err)
	assert.Equal(t, 400, resp2.StatusCode, "JSON API reachable through fiber")
	_ = utils.CopyString
}

func getReq(path string) *http.Request {
	req, _ := http.NewRequest("GET", path, nil)
	return req
}

func postReq(path, body string) *http.Request {
	req, _ := http.NewRequest("POST", path, nil)
	return req
}
