# allauth-go

[![CI](https://github.com/mrmhthegreat/allauth-go/actions/workflows/ci.yml/badge.svg)](https://github.com/mrmhthegreat/allauth-go/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/mrmhthegreat/allauth-go.svg)](https://pkg.go.dev/github.com/mrmhthegreat/allauth-go)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Authentication for Go web apps. allauth-go adds signup, login, email
verification, password reset, social login, two-factor and passkeys. It is a
plain `http.Handler` and stores users in your own database.

**[Documentation](https://mrmhthegreat.github.io/allauth-go/)** |
[Getting started](https://mrmhthegreat.github.io/allauth-go/getting-started/) |
[Configuration](https://mrmhthegreat.github.io/allauth-go/configuration/) |
[JSON API](https://mrmhthegreat.github.io/allauth-go/headless/)

## Features

- **Accounts:** login by email or username, email verification, several
  addresses per user, password reset and change, account deletion
- **Social login:** Google, GitHub, Facebook, LinkedIn and any OpenID Connect
  provider
- **Two-factor:** authenticator apps, recovery codes and passkeys
- **Sessions:** stored on the server, with a device list and "sign out others"
- **Two interfaces:** ready-made pages you can restyle, and a JSON API with
  the same flows
- **Protection:** Argon2id password hashes, CSRF tokens, rate limiting and
  session rotation

## Installation

Go 1.26 or newer is required.

```bash
go get github.com/mrmhthegreat/allauth-go
```

## Quick start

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

	a, err := allauth.New(opts, sqlcstore.NewStore(db))
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/accounts/", a.Handler()) // pages
	mux.Handle("/api/auth/", a.Handler()) // JSON API
	mux.Handle("/", a.RequireUser()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "Hello %s", a.User(r).Username)
	})))
	log.Fatal(http.ListenAndServe(":8080", mux))
}
```

Open <http://localhost:8080> and create an account. Emails are printed to the
terminal until you configure a mailer.

## Supported frameworks and databases

| Framework | Package |
| --- | --- |
| net/http | built in |
| Gin | `adapter/gin` |
| Echo | `adapter/echo` |
| Chi | `adapter/chi` |
| Fiber | `adapter/fiber` |

| Storage | Package |
| --- | --- |
| SQLite, Postgres, MySQL, SQL Server (GORM) | `store/gormstore` |
| SQLite (sqlc) | `store/sqlcstore` |
| In memory, for tests | `store/mem` |
| Your own | implement `core.Storer` |

## Examples

```bash
go run ./demo/gingorm   # Gin, GORM and SQLite on port 8080
go run ./demo/chisqlc   # Chi, sqlc and SQLite on port 8081
```

## Project status

allauth-go is in early development. Before version 1.0, a minor version can
change the API. The library has not had an external security audit, so read
the [security notes](https://mrmhthegreat.github.io/allauth-go/security/)
before using it in production. Changes are listed in the
[releases](https://github.com/mrmhthegreat/allauth-go/releases).

## Support and contributing

Report bugs in the [issues](https://github.com/mrmhthegreat/allauth-go/issues).
For anything else, write to
[mrmhthegreat@gmail.com](mailto:mrmhthegreat@gmail.com). Report security
problems as described in [SECURITY.md](SECURITY.md).

Pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
