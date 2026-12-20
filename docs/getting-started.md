# Getting started

You need Go 1.26 or newer.

```bash
go get github.com/mrmhthegreat/allauth-go
```

## A complete app

This program has signup, login, password reset, two-factor and passkeys,
and one page that requires a login. Save it as `main.go`:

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

```bash
go mod tidy && go run .
```

Open <http://localhost:8080>. You are sent to the login page; create an
account and you come back signed in. Emails are printed to the terminal
until you configure a [mailer](configuration.md#email).

## The pages you now have

| Page | What it does |
| --- | --- |
| `/accounts/signup`, `/accounts/login` | Create an account, sign in |
| `/accounts/user` | Account overview with links to everything below |
| `/accounts/emails` | Add, confirm and remove addresses |
| `/accounts/password/change`, `/accounts/password/reset` | Change or reset the password |
| `/accounts/mfa/totp/setup` | Authenticator app and recovery codes |
| `/accounts/mfa/passkeys` | Passkeys |
| `/accounts/social/connections` | Connected providers |
| `/accounts/sessions` | Signed-in devices |

The same flows are available as a [JSON API](headless.md).

## Before you go live

- Set `BaseURL` to your `https://` address and remove `CookieSecure = false`.
- Configure a [mailer](configuration.md#email).
- Decide on [`EmailVerification`](configuration.md#identity-signup).
  `"mandatory"` is the safest choice.
- Behind a reverse proxy, set
  [`TrustProxyHeaders`](configuration.md#behind-a-reverse-proxy).
- Read the [security notes](security.md).

## Next steps

- [Use it with Gin, Echo, Chi or Fiber](adapters.md)
- [Add Google, GitHub or another provider](social.md)
- [Use Postgres or MySQL](storage.md)
