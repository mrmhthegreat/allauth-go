// Package fiberadapter mounts an allauth-go handler into a Fiber app
// through the official net/http bridge (gofiber/adaptor).
//
//	app := fiber.New()
//	fiberadapter.Mount(app, a)
//
// Fiber does not use net/http internally, so to resolve the signed-in
// user inside your Fiber handlers use:
//
//	u := fiberadapter.User(c, a)
package fiberadapter

import (
	"github.com/gofiber/adaptor/v2"
	"github.com/gofiber/fiber/v2"

	"github.com/mrmhthegreat/allauth-go"
	"github.com/mrmhthegreat/allauth-go/core"
)

// Mount registers the allauth HTML and API routes on the Fiber app.
func Mount(app *fiber.App, a *allauth.Allauth) {
	h := a.Handler()
	if a.Config.HTMLPrefix != "" {
		app.All(a.Config.HTMLPrefix+"/*", adaptor.HTTPHandler(h))
	}
	if a.Config.APIPrefix != "" {
		app.All(a.Config.APIPrefix+"/*", adaptor.HTTPHandler(h))
	}
}

// User returns the signed-in user of a Fiber request, or nil.
func User(c *fiber.Ctx, a *allauth.Allauth) *core.User {
	return a.UserFromSessionID(c.Cookies(a.Config.SessionCookie))
}
