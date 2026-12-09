// Package ginadapter mounts an allauth-go handler into a Gin router.
//
//	r := gin.Default()
//	allauthadapter.Mount(r, a)
package ginadapter

import (
	"github.com/gin-gonic/gin"

	"github.com/allauth-go/allauth-go"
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
