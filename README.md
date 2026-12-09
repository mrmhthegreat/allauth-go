# allauth-go

**Integrated authentication for Go, in the spirit of [django-allauth](https://docs.allauth.org/).**
Local accounts, social login, MFA and passkeys — one library, any framework, any database.

```go
a, _ := allauth.New(opts, store)
http.Handle("/", a.Handler())          // net/http, Gin, Echo, Chi, Fiber...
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
| Gin | ✅ `adapter/ginadapter` |
| Echo | ✅ `adapter/echoadapter` |
| Chi | ✅ `adapter/chiadapter` |
| Fiber | ✅ `adapter/fiberadapter` (via gofiber/adaptor) |
| | |
| In-memory | ✅ `store/mem` (tests, single instance) |
| GORM (SQLite/Postgres/MySQL/SQLServer) | ✅ `store/gormstore` |
| sqlc / database/sql | ✅ `store/sqlcstore` (schema + queries + generated code committed) |
| Custom backend | ✅ implement `core.Storer` (~30 methods; embed `core.UnimplementedStorer` and override what you need) |

## Quickstart (Gin + GORM + SQLite)

```go
package main

import (
    "github.com/gin-gonic/gin"
    "github.com/glebarez/sqlite"

    ginadapter "github.com/allauth-go/allauth-go/adapter/gin"
    "github.com/allauth-go/allauth-go"
    "github.com/allauth-go/allauth-go/core"
    "github.com/allauth-go/allauth-go/store/gormstore"
    "gorm.io/gorm"
)

func main() {
    db, _ := gorm.Open(sqlite.Open("app.db"), &gorm.Config{})
    store, _ := gormstore.New(db) // creates tables

    opts := allauth.DefaultConfig()
    opts.SiteName = "My App"
    opts.BaseURL = "https://myapp.example"     // used for email links + social redirects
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

    // Protect your own routes with the session middleware.
    r.GET("/private", gin.WrapH(a.Middleware()(ginHandler(a))))

    r.Run(":8080")
}
```

Run it and you have:

- `http://localhost:8080/accounts/login`, `/accounts/signup`, `/accounts/password/reset`, `/accounts/emails`, `/accounts/sessions`, `/accounts/mfa/totp/setup`, `/accounts/mfa/passkeys`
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
# Sign up
curl -X POST /api/auth/signup -d '{"username":"ali","email":"a@b.c","password":"correct-horse"}'
# {"status":"ok","user":{"id":"...","username":"ali",...}}

# Log in (returns 200 + user, or mfa_required)
curl -X POST /api/auth/login -d '{"login":"ali","password":"correct-horse"}'

# Who am I (send the session cookie)
curl -b cookies /api/auth/user

# MFA-gated login answers:
# {"status":"ok","mfa_required":true,"methods":["totp","passkey"]}
curl -X POST /api/auth/mfa/authenticate -d '{"code":"123456"}'
```

Full endpoint table: `docs/headless.md`.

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

- `docs/configuration.md` — every option
- `docs/headless.md` — JSON API reference
- `docs/social.md` — provider setup incl. redirect URIs
- `docs/mfa.md` — TOTP, recovery codes, passkeys
- `docs/storage.md` — GORM, sqlc, custom backends
- `docs/adapters.md` — Gin, Echo, Chi, Fiber, stdlib
- `docs/security.md` — threat model and hardening choices
- `docs/roadmap.md` — SAML, email templates, and what's next

## Status

v0.1.0 — feature-complete for the matrix above, full test suite green.
Security-sensitive code (crypto, tokens, sessions) is deliberately
boring and standard: Argon2id, hashed one-time tokens, server-side
sessions with rotation, CSRF in browser mode, rate limiting on the
sensitive endpoints. See `docs/security.md` before production use —
and get an audit if your threat model warrants it.

> **Publishing under your own namespace?** The module path is the
> placeholder `github.com/allauth-go/allauth-go`. Change the first
> line of `go.mod` to your path, then
> `find . -name '*.go' -exec sed -i 's|github.com/allauth-go/allauth-go|YOUR/PATH|g' {} +`
> and `go mod tidy`.

## License

MIT — see [LICENSE](LICENSE).
