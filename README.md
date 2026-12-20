# allauth-go

[![CI](https://github.com/mrmhthegreat/allauth-go/actions/workflows/ci.yml/badge.svg)](https://github.com/mrmhthegreat/allauth-go/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/mrmhthegreat/allauth-go.svg)](https://pkg.go.dev/github.com/mrmhthegreat/allauth-go)

[Documentation](https://mrmhthegreat.github.io/allauth-go/)

**Integrated authentication for Go, in the spirit of [django-allauth](https://docs.allauth.org/).**
Local accounts, social login, MFA and passkeys — one library, any framework, any database.

```go
a, _ := allauth.New(opts, store)
http.Handle("/", a.Handler())          // net/http, Gin, Echo, Chi, Fiber...
```

```bash
go get github.com/mrmhthegreat/allauth-go
```

## Why

django-allauth is the gold standard for Django: signup, login, email
verification, password reset, social providers, MFA and passkeys, all
batteries-included. Go has nothing comparable — the ecosystem is split
between thin libraries (Goth: social only), underadopted frameworks
(Authboss) and external services (Ory Kratos, Casdoor).

**allauth-go fills that gap**: one import that does what allauth does,
built for Go's reality — no framework monopoly, no ORM monopoly. The
core is pure `net/http` with a storage interface; thin adapters glue
it into your stack.

## Feature matrix

| django-allauth feature | allauth-go | Where |
| --- | --- | --- |
| Signup with username + email | ✅ | `account` |
| Login by email / username / both | ✅ | `core.Options.AuthMethod` |
| Email verification (mandatory / optional / none) | ✅ | `core.Options.EmailVerification` |
| Multiple email addresses, primary switching | ✅ | `account` |
| Password reset (single-use hashed tokens) | ✅ | `account` |
| Password change / set (social-only accounts) | ✅ | `account` |
| Account deletion | ✅ | `account` |
| Login rate limiting / throttling | ✅ | `core.RateLimiter` |
| Active session list + "sign out others" | ✅ | `account` |
| Admin impersonation | ✅ | `account` (opt-in) |
| Social login: Google, GitHub, Facebook, LinkedIn | ✅ | `social` |
| Generic OIDC connector (Auth0, Keycloak, Zitadel, Okta...) | ✅ | `social.NewOIDC` |
| Social account connect / disconnect (with lockout guard) | ✅ | `social` |
| Pluggable custom providers | ✅ | `social.Provider` |
| TOTP two-factor (in-house RFC 4226/6238, no deps) | ✅ | `mfa` |
| Recovery codes (single-use, hashed) | ✅ | `mfa` |
| Passkeys / WebAuthn (discoverable logins) | ✅ | `mfa` |
| Headless JSON API | ✅ | every flow under `/api/auth` |
| Server-rendered pages (embedded templates, overridable) | ✅ | `/accounts` |
| Sessions: server-side, rotation on login/logout, CSRF | ✅ | `core` |
| SAML | 🚧 roadmap | see `docs/roadmap.md` |

## Framework & storage support

| | Status |
| --- | --- |
| net/http (stdlib) | ✅ native — `a.Handler()` |
| Gin | ✅ `adapter/gin` |
| Echo | ✅ `adapter/echo` |
| Chi | ✅ `adapter/chi` |
| Fiber | ✅ `adapter/fiber` (via gofiber/adaptor) |
| | |
| In-memory | ✅ `store/mem` (tests, single instance) |
| GORM (SQLite/Postgres/MySQL/SQLServer) | ✅ `store/gormstore` |
| sqlc (SQLite) | ✅ `store/sqlcstore` (schema + queries + generated code committed) |
| Custom backend | ✅ implement `core.Storer` (~30 methods; embed `core.UnimplementedStorer` and override what you need) |

## Quickstart (Gin + GORM + SQLite)

```go
package main

import (
    "github.com/gin-gonic/gin"
    "github.com/glebarez/sqlite"

    ginadapter "github.com/mrmhthegreat/allauth-go/adapter/gin"
    "github.com/mrmhthegreat/allauth-go"
    "github.com/mrmhthegreat/allauth-go/core"
    "github.com/mrmhthegreat/allauth-go/store/gormstore"
    "gorm.io/gorm"
)

func main() {
    db, _ := gorm.Open(sqlite.Open("app.db"), &gorm.Config{})
    store, _ := gormstore.New(db) // creates tables

    opts := allauth.DefaultConfig()
    opts.SiteName = "My App"
    opts.BaseURL = "http://localhost:8080"     // used for email links + social redirects
    opts.CookieSecure = false                  // only for http://localhost
    opts.AuthMethod = core.AuthMethodEmailOrUsername
    opts.MFA.Enabled = true
    opts.Passkey.Enabled = true                // RPID/origins derive from BaseURL

    a, err := allauth.New(opts, store)
    if err != nil {
        panic(err)
    }
    a.RegisterGoogle("client-id", "client-secret") // optional; also GitHub/Facebook/LinkedIn/OIDC

    r := gin.Default()
    ginadapter.Mount(r, a)

    // Protect your own routes.
    r.GET("/private", ginadapter.RequireUser(a), func(c *gin.Context) {
        c.String(200, "Hello %s", a.User(c.Request).Username)
    })

    r.Run(":8080")
}
```

Run it and you have:

- `http://localhost:8080/accounts/user` (account overview), `/accounts/login`, `/accounts/signup`, `/accounts/password/reset`, `/accounts/emails`, `/accounts/sessions`, `/accounts/mfa/totp/setup`, `/accounts/mfa/passkeys`
- a headless JSON API at `/api/auth/*` with the exact same flows
- emails printed to the log (swap in `core.NewSMTPMailer(...)`)

## Quickstart (stdlib + sqlc)

```go
db, _ := sql.Open("sqlite", "app.db")
sqlcstore.Migrate(db)                    // runs schema.sql
a, _ := allauth.New(opts, sqlcstore.NewStore(db))
http.Handle("/", a.Handler())
http.ListenAndServe(":8080", nil)
```

## Headless JSON examples

```bash
API=http://localhost:8080/api/auth
JSON='Content-Type: application/json'

# Sign up
curl -c jar -b jar -H "$JSON" $API/signup \
  -d '{"username":"ali","email":"a@b.co","password":"correct-horse"}'
# {"status":"ok","user":{"id":"...","username":"ali",...}}

# Log in (returns the user, or mfa_required)
curl -c jar -b jar -H "$JSON" $API/login -d '{"login":"ali","password":"correct-horse"}'

# Who am I
curl -b jar $API/user

# With a second factor, login answers
# {"status":"ok","mfa_required":true,"methods":["totp","passkey"]}
curl -c jar -b jar -H "$JSON" $API/mfa/authenticate -d '{"code":"123456"}'
```

Full endpoint table: [JSON API](https://mrmhthegreat.github.io/allauth-go/headless/).

## Package layout

```
allauth.go          composition: Config, New, RegisterGoogle..., Handler, Middleware
core/               models, Storer interfaces, crypto (argon2id), sessions,
                    CSRF, mailer, rate limiting, templates, dual-mode responder
account/            signup, login, email verification, passwords, emails,
                    sessions, deletion, impersonation
social/             provider interface + Google/GitHub/Facebook/LinkedIn/OIDC,
                    connect/disconnect flows
mfa/                TOTP (RFC 4226/6238), recovery codes, WebAuthn passkeys
store/mem           in-memory reference backend
store/gormstore     GORM backend (auto-migrates)
store/sqlcstore     sqlc backend (schema.sql + queries.sql + generated code,
                    regenerate with `sqlc generate -f sqlc.yaml`)
adapter/{gin,echo,chi,fiber}
demo/gingorm        runnable demo: Gin + GORM + SQLite  (port 8080)
demo/chisqlc        runnable demo: Chi + sqlc + SQLite (port 8081)
internal/testutil   test harness (internal)
```

## Tests

```bash
go test ./...     # unit + integration: RFC 4226 vectors, full HTTP flows,
                  # fake OAuth provider, TOTP/recovery login gate,
                  # both SQL stores, all four framework adapters
```

The suite covers signup→verify→login, password reset (single-use
tokens), email management, session management, account deletion,
rate limiting, impersonation, the MFA gate with TOTP + recovery
codes, social login with a scripted provider, CSRF enforcement in
browser mode, and every storage backend.

## Documentation

The full docs are at <https://mrmhthegreat.github.io/allauth-go/>. Their
source is in [`docs/`](docs); run `make docs` to preview them.

## Status

Pre-1.0: the API can still change between minor versions, see the
[changelog](CHANGELOG.md). The security-sensitive code uses standard
building blocks (Argon2id, hashed one-time tokens, server-side sessions
with rotation), but it has not had an outside audit. Read the
[security notes](docs/security.md) before production use.

Contributions are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT — see [LICENSE](LICENSE).
