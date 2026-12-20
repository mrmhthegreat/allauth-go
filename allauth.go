// Package allauth is the composition layer: it wires the account,
// social and mfa modules onto your Storer and exposes a single
// http.Handler with both browser (HTML) and headless (JSON) routes.
//
// It is intentionally framework-agnostic: the handler works with
// net/http natively and with Gin, Echo, Chi and Fiber through the
// thin adapters in adapter/.
package allauth

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/mrmhthegreat/allauth-go/account"
	"github.com/mrmhthegreat/allauth-go/core"
	"github.com/mrmhthegreat/allauth-go/mfa"
	"github.com/mrmhthegreat/allauth-go/social"
)

// Config re-exports core.Options so users only import this package for
// configuration.
type Config = core.Options

// DefaultConfig returns the default configuration (see core.Options).
func DefaultConfig() Config { return core.DefaultOptions() }

// Allauth is the assembled application.
type Allauth struct {
	Config   *core.Options
	Store    core.Storer
	Sessions *core.SessionManager

	Account *account.Service
	Social  *social.Service
	MFA     *mfa.Service

	mux *http.ServeMux
}

// New validates options, builds all services and mounts the routes.
//
//	opts := allauth.DefaultConfig()
//	opts.BaseURL = "https://example.com"
//	opts.Mailer = core.NewSMTPMailer(...)
//
//	a, err := allauth.New(opts, store)
//	a.RegisterGoogle(clientID, clientSecret)
//	http.Handle("/", a.Handler())
func New(opts Config, store core.Storer) (*Allauth, error) {
	opts.Normalize()
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	renderer, err := core.NewTemplateRenderer(opts.Templates)
	if err != nil {
		return nil, err
	}
	deps := core.Deps{Store: store, Opts: &opts, Templates: renderer}
	sessions := core.NewSessionManager(store, &opts)

	acct := account.New(deps, sessions)
	soc := social.New(deps, social.NewRegistry())
	mfaSvc := mfa.New(deps)

	// Wire cross-module login completion (avoids import cycles).
	soc.Login = acct.Login
	mfaSvc.CompleteLogin = acct.FinishLogin

	a := &Allauth{
		Config:   &opts,
		Store:    store,
		Sessions: sessions,
		Account:  acct,
		Social:   soc,
		MFA:      mfaSvc,
	}
	if err := a.mountRoutes(); err != nil {
		return nil, err
	}
	return a, nil
}

// Handler returns the fully-wired http.Handler (sessions, user
// resolution, both mounts). Serve it at your server root.
func (a *Allauth) Handler() http.Handler {
	return a.withMiddleware(a.mux)
}

// Mux exposes the raw route multiplexer (rarely needed).
func (a *Allauth) Mux() *http.ServeMux { return a.mux }

// User resolves the authenticated user of a request. Works in any
// framework once the session middleware has run (see Middleware).
func (a *Allauth) User(r *http.Request) *core.User {
	if u := core.UserFromRequest(r); u != nil {
		return u
	}
	sess := core.SessionFromRequest(r)
	if sess.UserID == "" {
		return nil
	}
	u, err := a.Store.GetUser(r.Context(), sess.UserID)
	if err != nil {
		return nil
	}
	return u
}

// UserFromSessionID resolves a user directly from a session cookie
// value. This is the recommended path under Fiber, where bridged
// requests are not directly accessible.
func (a *Allauth) UserFromSessionID(sid string) *core.User {
	if sid == "" {
		return nil
	}
	ctx := context.Background()
	sess, err := a.Store.GetSession(ctx, sid)
	if err != nil || sess.UserID == "" || sess.ExpiresAt.Before(time.Now()) {
		return nil
	}
	u, err := a.Store.GetUser(ctx, sess.UserID)
	if err != nil {
		return nil
	}
	return u
}

// Middleware returns the net/http middleware (session load/save +
// user resolution) so applications can protect their own routes:
//
//	r.Use(allauth.Middleware())          // chi / stdlib
//	e.Use(echo.WrapMiddleware(a.Middleware()))
//	r.Use(ginadapter.Middleware(a))
func (a *Allauth) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return a.withMiddleware(next)
	}
}

// RequireUser is Middleware plus a gate: anonymous browsers are sent to
// the login page and come back afterwards. Requests that do not accept
// HTML get a 401 JSON error.
func (a *Allauth) RequireUser() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return a.withMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u := a.User(r)
			if u != nil {
				core.WithUser(u, next).ServeHTTP(w, r)
				return
			}
			mode := core.ModeJSON
			if a.Config.HTMLPrefix != "" && strings.Contains(r.Header.Get("Accept"), "text/html") {
				mode = core.ModeHTML
			}
			core.WithMode(mode, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				a.Account.Responder.Error(w, r, core.ErrNotAuthenticated)
			})).ServeHTTP(w, r)
		}))
	}
}

// SessionUser returns (session, user, ok) from a request.
func (a *Allauth) SessionUser(r *http.Request) (*core.Session, *core.User) {
	sess := core.SessionFromRequest(r)
	if sess.UserID == "" {
		return sess, nil
	}
	u, err := a.Store.GetUser(r.Context(), sess.UserID)
	if err != nil {
		return sess, nil
	}
	return sess, u
}

// --- internal wiring -----------------------------------------------------

func (a *Allauth) mountRoutes() error {
	mux := http.NewServeMux()
	routes := append(a.Account.Routes(), a.Social.Routes()...)
	routes = append(routes, a.MFA.Routes()...)

	if a.Config.HTMLPrefix != "" {
		for _, rt := range routes {
			mux.HandleFunc(rt.Method+" "+a.Config.HTMLPrefix+rt.Path,
				a.chain(rt.Handler, core.ModeHTML))
		}
		// /accounts/ index redirects to the login page.
		mux.HandleFunc("GET "+a.Config.HTMLPrefix+"/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == a.Config.HTMLPrefix+"/" {
				http.Redirect(w, r, a.Config.HTMLPrefix+"/login", http.StatusSeeOther)
				return
			}
			http.NotFound(w, r)
		})
	}
	if a.Config.APIPrefix != "" {
		for _, rt := range routes {
			if !rt.JSON {
				continue
			}
			mux.HandleFunc(rt.Method+" "+a.Config.APIPrefix+rt.Path,
				a.chain(rt.Handler, core.ModeJSON))
		}
	}
	a.mux = mux
	return nil
}

// chain wraps a handler with mode injection and user resolution (the
// session middleware wraps the whole mux already).
func (a *Allauth) chain(h http.HandlerFunc, mode core.RequestMode) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, core.MaxBodyBytes)
		sess := core.SessionFromRequest(r)
		var user *core.User
		if sess.UserID != "" {
			user, _ = a.Store.GetUser(r.Context(), sess.UserID)
		}
		inner := http.HandlerFunc(h)
		if user != nil {
			wrapped := core.WithUser(user, inner)
			inner = wrapped.ServeHTTP
		}
		core.WithMode(mode, inner).ServeHTTP(w, r)
	}
}

func (a *Allauth) withMiddleware(next http.Handler) http.Handler {
	return a.Sessions.Middleware(next)
}

// providerLabel renders a friendly button label.
func providerLabel(name string) string {
	switch name {
	case "google":
		return "Continue with Google"
	case "github":
		return "Continue with GitHub"
	case "facebook":
		return "Continue with Facebook"
	case "linkedin":
		return "Continue with LinkedIn"
	}
	if name == "" {
		return "Continue"
	}
	return "Continue with " + strings.ToUpper(name[:1]) + name[1:]
}

// --- Provider registration ------------------------------------------------

// registerProvider wires a provider and adds its login button.
func (a *Allauth) registerProvider(name string, p social.Provider) {
	_, replaced := a.Social.Registry.Get(name)
	a.Social.Registry.Register(p)
	if replaced {
		return // the button exists already
	}
	a.Account.SocialLinks = append(a.Account.SocialLinks, core.SocialLink{
		Name:  name,
		Label: providerLabel(name),
		URL:   a.Config.HTMLPrefix + "/social/login/" + name,
	})
}

// RegisterGoogle enables Google sign-in.
func (a *Allauth) RegisterGoogle(clientID, clientSecret string) {
	a.registerProvider("google", social.NewGoogle(
		social.ProviderConfig{ClientID: clientID, ClientSecret: clientSecret},
		a.Social.CallbackURLFor("google")))
}

// RegisterGitHub enables GitHub sign-in.
func (a *Allauth) RegisterGitHub(clientID, clientSecret string) {
	a.registerProvider("github", social.NewGitHub(
		social.ProviderConfig{ClientID: clientID, ClientSecret: clientSecret},
		a.Social.CallbackURLFor("github")))
}

// RegisterFacebook enables Facebook sign-in.
func (a *Allauth) RegisterFacebook(clientID, clientSecret string) {
	a.registerProvider("facebook", social.NewFacebook(
		social.ProviderConfig{ClientID: clientID, ClientSecret: clientSecret},
		a.Social.CallbackURLFor("facebook")))
}

// RegisterLinkedIn enables LinkedIn (OpenID Connect) sign-in.
func (a *Allauth) RegisterLinkedIn(clientID, clientSecret string) {
	a.registerProvider("linkedin", social.NewLinkedIn(
		social.ProviderConfig{ClientID: clientID, ClientSecret: clientSecret},
		a.Social.CallbackURLFor("linkedin")))
}

// RegisterOIDC enables any OpenID Connect provider (Auth0, Keycloak,
// Zitadel, Okta, ...). The name appears in URLs; the issuer is the IdP
// base URL, e.g. "https://tenant.auth0.com".
func (a *Allauth) RegisterOIDC(name, clientID, clientSecret, issuer string) {
	a.registerProvider(name, social.NewOIDC(name,
		social.ProviderConfig{ClientID: clientID, ClientSecret: clientSecret, Issuer: issuer},
		a.Social.CallbackURLFor(name)))
}

// RegisterProvider plugs in a fully custom social.Provider.
func (a *Allauth) RegisterProvider(p social.Provider) {
	a.registerProvider(p.Name(), p)
}
