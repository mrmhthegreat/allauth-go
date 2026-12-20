# Configuration

`allauth.New(opts, store)` takes a `core.Options` (aliased as
`allauth.Config`). Start from `allauth.DefaultConfig()` and adjust:

```go
opts := allauth.DefaultConfig()
opts.SiteName = "My App"
```

## Identity & signup

| Option | Default | Meaning |
| --- | --- | --- |
| `SignupEnabled` | `true` | Allows new accounts, including first-time social logins. |
| `EmailVerification` | `"optional"` | `"mandatory"` (confirm before login), `"optional"` (login immediately), `"none"` (auto-verify). |
| `AuthMethod` | `"email"` | `"email"`, `"username"` or `"email_or_username"`. |
| `UsernameMinLength` | `3` | Signup validation. |
| `PasswordMinLength` | `8` | Signup/reset/change validation. |

## URLs & redirects

| Option | Default | Meaning |
| --- | --- | --- |
| `BaseURL` | `""` | Absolute origin, e.g. `https://app.example`. Required for email links, social redirect URIs and passkeys. |
| `HTMLPrefix` | `/accounts` | Browser routes. Set `""` to disable (headless-only deployments). |
| `APIPrefix` | `/api/auth` | JSON routes. Set `""` for browser-only deployments. |
| `LoginRedirectURL` / `LogoutRedirectURL` / `SignupRedirectURL` | `/` | Redirect destinations in browser mode; a same-site `next` parameter wins. |
| `EmailConfirmURL` / `PasswordResetURL` | `""` | Pages of your own frontend to link from emails instead of the built-in ones. The token is added as `?token=`. |

## Sessions & cookies

| Option | Default | Meaning |
| --- | --- | --- |
| `SessionLifetime` | `14d` | Session TTL (server-side rows + cookie). |
| `SessionCookie` | `allauth_session` | Cookie name. |
| `CookieSecure` | `true` | Secure flag. Set `false` only for local http development. |
| `CookieDomain` | `""` | Optional cookie domain (subdomain-wide sessions). |

## Email

`opts.Mailer` defaults to a log mailer (verification links appear in
your process log). For real delivery:

```go
opts.Mailer = core.NewSMTPMailer("smtp.example.com:587", "user", "pass", "no-reply@example.com")
```

Or capture messages for a queue:

```go
opts.Mailer = core.TemplateMailer(func(m core.MailMessage) error {
    return myQueue.Publish(m)
})
```

## Rate limiting

`opts.RateLimitWindow` (default 5m) and `opts.RateLimitMax` (default
10) configure the built-in in-memory limiter applied to login, reset,
verification-resend, signup, password and MFA attempts. Provide your own Redis-backed
implementation via `core.RateLimiter` for multi-instance deployments.

## MFA & passkeys

```go
opts.MFA.Enabled = true        // TOTP + recovery code endpoints
opts.MFA.ForceMFA = true       // send users without a second factor to setup
opts.Passkey.Enabled = true
opts.Passkey.RPID = "example.com"            // defaults to host of BaseURL
opts.Passkey.RPOrigins = []string{"https://example.com"}
```

## Templates

`opts.Templates` is an `fs.FS` with the same file names as
[`core/tpl/*.gohtml`](https://github.com/mrmhthegreat/allauth-go/tree/main/core/tpl).
Provide one file or all of them; missing files fall back to the embedded
set. Each page template defines a `content` block rendered inside
`base.gohtml`. Pages with passkey buttons also use the built-in
`passkey_js` block.

## Behind a reverse proxy

`TrustProxyHeaders = true` takes the client IP for rate limiting and
session records from `X-Forwarded-For`. It uses the **last** entry, the
one your proxy appended. Leave it off when the app is reachable directly,
because clients can forge the header.

## Validation

`allauth.New` returns an error for settings that would weaken or break
authentication silently: unknown `EmailVerification` or `AuthMethod`
values, a relative `BaseURL`, equal prefixes, or passkeys without a
relying party ID.
