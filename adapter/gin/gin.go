// Package ginadapter mounts an allauth-go handler into a Gin router.
//
//	r := gin.Default()
//	ginadapter.Mount(r, a)
package ginadapter

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/mrmhthegreat/allauth-go"
)

// Mount registers the allauth HTML and API routes on the Gin engine.
// The allauth handler receives the full request path, so its internal
// mux resolves routes exactly as in net/http.
func Mount(r gin.IRouter, a *allauth.Allauth) {
	h := a.Handler()
	if a.Config.HTMLPrefix != "" {
		r.Any(a.Config.HTMLPrefix+"/*path", gin.WrapH(h))
	}
	if a.Config.APIPrefix != "" {
		r.Any(a.Config.APIPrefix+"/*path", gin.WrapH(h))
	}
}

// Middleware loads the session for your own Gin routes. Afterwards
// a.User(c.Request) returns the signed-in user or nil.
func Middleware(a *allauth.Allauth) gin.HandlerFunc { return wrap(a.Middleware()) }

// RequireUser is Middleware, but stops requests without a signed-in user:
// browsers go to the login page, other clients get a 401.
func RequireUser(a *allauth.Allauth) gin.HandlerFunc { return wrap(a.RequireUser()) }

func wrap(mw func(http.Handler) http.Handler) gin.HandlerFunc {
	return func(c *gin.Context) {
		passed := false
		mw(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			passed = true
			c.Request = r
			c.Next()
		})).ServeHTTP(c.Writer, c.Request)
		if !passed {
			c.Abort()
		}
	}
}
