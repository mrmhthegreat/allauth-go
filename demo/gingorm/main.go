// Demo: Gin + GORM + SQLite (pure-Go driver, no cgo).
//
//	go run ./demo/gingorm
//
// then open http://localhost:8080 — sign up, verify (see terminal
// log for the email link), log in, enable TOTP, manage sessions.
package main

import (
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"

	"github.com/allauth-go/allauth-go"
	ginadapter "github.com/allauth-go/allauth-go/adapter/gin"
	"github.com/allauth-go/allauth-go/core"
	"github.com/allauth-go/allauth-go/store/gormstore"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func main() {
	db, err := gorm.Open(sqlite.Open("demo.db"), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		log.Fatal(err)
	}
	store, err := gormstore.New(db)
	if err != nil {
		log.Fatal(err)
	}

	opts := allauth.DefaultConfig()
	opts.SiteName = "allauth-go demo (Gin + GORM)"
	opts.BaseURL = "http://localhost:8080"
	opts.CookieSecure = false // localhost http
	opts.AuthMethod = core.AuthMethodEmailOrUsername
	opts.MFA.Enabled = true
	opts.Passkey.Enabled = true
	opts.Passkey.RPID = "localhost"
	opts.Passkey.RPOrigins = []string{"http://localhost:8080"}
	opts.EmailVerification = core.VerificationOptional
	opts.TrustProxyHeaders = true

	a, err := allauth.New(opts, store)
	if err != nil {
		log.Fatal(err)
	}
	// Optional social sign-in (client credentials from env):
	if id, secret := os.Getenv("GOOGLE_CLIENT_ID"), os.Getenv("GOOGLE_CLIENT_SECRET"); id != "" {
		a.RegisterGoogle(id, secret)
	}

	tpl := template.Must(template.New("home").Parse(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>allauth-go demo</title>
<style>body{font:15px/1.6 -apple-system,Roboto,Arial,sans-serif;max-width:640px;margin:8vh auto;padding:0 16px;color:#1a1d23}
a{color:#3b5bdb}nav a{margin-right:14px}</style></head><body>
<h1>{{.Site}}</h1>
{{if .User}}<p>Signed in as <b>{{.User}}</b>.</p>
<nav><a href="/accounts/emails">Emails</a><a href="/accounts/sessions">Sessions</a><a href="/accounts/mfa/totp/setup">Enable 2FA</a><a href="/accounts/mfa/passkeys">Passkeys</a>
<form method="post" action="/accounts/logout" style="display:inline"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button type="submit" style="border:0;background:none;color:#3b5bdb;padding:0;font:inherit;cursor:pointer;text-decoration:underline">Sign out</button></form></nav>
{{else}}<p>You are signed out.</p>
<nav><a href="/accounts/login">Sign in</a><a href="/accounts/signup">Sign up</a></nav>{{end}}
<hr style="margin-top:22px;border:0;border-top:1px solid #e3e6ea">
<p style="color:#6b7280;font-size:13px">JSON API lives under <code>/api/auth</code> — e.g. <code>POST /api/auth/login</code> with {"login":"...","password":"..."}.</p>
</body></html>`))

	r := gin.New()
	r.Use(gin.Recovery())
	ginadapter.Mount(r, a)

	r.GET("/", func(c *gin.Context) {
		var user, csrf string
		if u := a.User(c.Request); u != nil {
			user = u.Username
		}
		if s := core.SessionFromRequest(c.Request); s != nil {
			csrf = core.CSRFToken(s)
		}
		_ = tpl.Execute(c.Writer, map[string]any{
			"Site": opts.SiteName, "User": user, "CSRF": csrf,
		})
	})
	// Example: protecting an app route with the session middleware.
	private := a.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		u := a.User(req)
		if u == nil {
			http.Redirect(w, req, "/accounts/login?next=/private", http.StatusSeeOther)
			return
		}
		fmt.Fprintf(w, "<h1>Private page</h1><p>Hello %s, this route is protected by the allauth session middleware.</p>", u.Username)
	}))
	r.GET("/private", gin.WrapH(private))

	log.Println("listening on http://localhost:8080 — Gin + GORM demo")
	if err := r.Run(":8080"); err != nil {
		log.Fatal(err)
	}
}
