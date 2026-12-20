# Getting started

This guide builds a small app with signup, login, password reset,
two-factor authentication, passkeys and one page that requires a login.
allauth-go needs Go 1.26 or newer.

## 1. Create a module

```bash
mkdir myapp && cd myapp
go mod init myapp
go get github.com/mrmhthegreat/allauth-go
```

## 2. Write the app

Save this as `main.go`:

```go
package main

import (
	"database/sql"
	"fmt"
	"log"
	"net/http"

	_ "modernc.org/sqlite"

	"github.com/mrmhthegreat/allauth-go"
	"github.com/mrmhthegreat/allauth-go/store/sqlcstore"
)

func main() {
	db, err := sql.Open("sqlite", "app.db")
	if err != nil {
		log.Fatal(err)
	}
	if err := sqlcstore.Migrate(db); err != nil {
		log.Fatal(err)
	}

	opts := allauth.DefaultConfig()
	opts.SiteName = "My App"
	opts.BaseURL = "http://localhost:8080"
	opts.CookieSecure = false // only for http://localhost
	opts.MFA.Enabled = true
	opts.Passkey.Enabled = true

	a, err := allauth.New(opts, sqlcstore.NewStore(db))
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/accounts/", a.Handler())
	mux.Handle("/api/auth/", a.Handler())
	mux.Handle("/", a.RequireUser()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "Hello %s", a.User(r).Username)
	})))
	log.Fatal(http.ListenAndServe(":8080", mux))
}
```

## 3. Run it

```bash
go mod tidy
go run .
```

Open <http://localhost:8080>. The app sends you to the login page. Create an
account and you return to the home page, signed in.

Emails are printed to the terminal until you configure a
[mailer](email.md), so look there for the confirmation link.

## The pages you now have

| Page | Purpose |
| --- | --- |
| `/accounts/signup` | Create an account |
| `/accounts/login` | Sign in |
| `/accounts/user` | Account overview, with links to the pages below |
| `/accounts/emails` | Add, confirm and remove email addresses |
| `/accounts/password/change` | Change the password |
| `/accounts/password/reset` | Request a reset link |
| `/accounts/mfa/totp/setup` | Set up an authenticator app |
| `/accounts/mfa/passkeys` | Manage passkeys |
| `/accounts/social/connections` | Connect and disconnect providers |
| `/accounts/sessions` | See signed-in devices |

Each flow is also available as [JSON](headless.md) under `/api/auth`.

## Next steps

- [Use Gin, Echo, Chi or Fiber](adapters.md)
- [Use Postgres or MySQL](storage.md)
- [Add Google, GitHub or another provider](social.md)
- [Match the pages to your design](templates.md)
- [Prepare for production](production.md)
