// Package chiadapter mounts an allauth-go handler into a chi router.
//
//	r := chi.NewRouter()
//	allauthadapter.Mount(r, a)
package chiadapter

import (
	"github.com/go-chi/chi/v5"

	"github.com/allauth-go/allauth-go"
)

// Mount registers the allauth HTML and API routes on the chi router.
func Mount(r chi.Router, a *allauth.Allauth) {
	h := a.Handler()
	if a.Config.HTMLPrefix != "" {
		r.Handle(a.Config.HTMLPrefix+"/*", h)
	}
	if a.Config.APIPrefix != "" {
		r.Handle(a.Config.APIPrefix+"/*", h)
	}
}
