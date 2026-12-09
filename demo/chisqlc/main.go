// Demo: Chi + sqlc + SQLite (modernc.org/sqlite, pure Go, no cgo).
//
//	go run ./demo/chisqlc
//
// then open http://localhost:8081 — same features as the Gin+GORM
// demo, but storage goes through the sqlc-generated Queries.
package main

import (
	"database/sql"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"

	_ "modernc.org/sqlite"

	"github.com/go-chi/chi/v5"

	"github.com/allauth-go/allauth-go"
	chiadapter "github.com/allauth-go/allauth-go/adapter/chi"
	"github.com/allauth-go/allauth-go/core"
	"github.com/allauth-go/allauth-go/store/sqlcstore"
)

func main() {
	db, err := sql.Open("sqlite", "demo-sqlc.db")
	if err != nil {
		log.Fatal(err)
	}
	if err := sqlcstore.Migrate(db); err != nil {
		log.Fatal(err)
	}
	store := sqlcstore.NewStore(db)

	opts := allauth.DefaultConfig()
	opts.SiteName = "allauth-go demo (Chi + sqlc)"
	opts.BaseURL = "http://localhost:8081"
	opts.CookieSecure = false
	opts.AuthMethod = core.AuthMethodEmailOrUsername
	opts.MFA.Enabled = true
	opts.Passkey.Enabled = true
	opts.Passkey.RPID = "localhost"
	opts.Passkey.RPOrigins = []string{"http://localhost:8081"}
	opts.EmailVerification = core.VerificationOptional

	a, err := allauth.New(opts, store)
	if err != nil {
		log.Fatal(err)
	}
	if id, secret := os.Getenv("GITHUB_CLIENT_ID"), os.Getenv("GITHUB_CLIENT_SECRET"); id != "" {
		a.RegisterGitHub(id, secret)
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
<p style="color:#6b7280;font-size:13px">Storage: sqlc-generated Queries over database/sql. JSON API under <code>/api/auth</code>.</p>
</body></html>`))

	r := chi.NewRouter()
	chiadapter.Mount(r, a)

	r.Get("/", func(w http.ResponseWriter, req *http.Request) {
		var user, csrf string
		if u := a.User(req); u != nil {
			user = u.Username
		}
		if s := core.SessionFromRequest(req); s != nil {
			csrf = core.CSRFToken(s)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = tpl.Execute(w, map[string]any{
			"Site": opts.SiteName, "User": user, "CSRF": csrf,
		})
	})

	// Example: a protected application route.
	r.With(a.Middleware()).Get("/private", func(w http.ResponseWriter, req *http.Request) {
		u := a.User(req)
		if u == nil {
			http.Redirect(w, req, "/accounts/login?next=/private", http.StatusSeeOther)
			return
		}
		fmt.Fprintf(w, "<h1>Private page</h1><p>Hello %s, this route is protected by the allauth session middleware.</p>", u.Username)
	})

	log.Println("listening on http://localhost:8081 — Chi + sqlc demo")
	if err := http.ListenAndServe(":8081", r); err != nil {
		log.Fatal(err)
	}
}
