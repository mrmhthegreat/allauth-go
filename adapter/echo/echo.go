// Package echoadapter mounts an allauth-go handler into an Echo router.
//
//	e := echo.New()
//	echoadapter.Mount(e, a)
package echoadapter

import (
	"github.com/labstack/echo/v4"

	"github.com/mrmhthegreat/allauth-go"
)

// Mount registers the allauth HTML and API routes on the Echo engine.
func Mount(e *echo.Echo, a *allauth.Allauth) {
	h := a.Handler()
	if a.Config.HTMLPrefix != "" {
		e.Any(a.Config.HTMLPrefix+"/*", echo.WrapHandler(h))
	}
	if a.Config.APIPrefix != "" {
		e.Any(a.Config.APIPrefix+"/*", echo.WrapHandler(h))
	}
}
