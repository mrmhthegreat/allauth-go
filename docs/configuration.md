# Configuration

`allauth.New` takes an `allauth.Config`, which is another name for
`core.Options`. Start from the defaults and change what you need:

```go
opts := allauth.DefaultConfig()
opts.SiteName = "My App"
opts.BaseURL = "https://app.example.com"

a, err := allauth.New(opts, store)
```

## General

| Option | Default | Description |
| --- | --- | --- |
| `SiteName` | `"allauth-go"` | Name shown on pages, in emails and in authenticator apps. |
| `BaseURL` | `""` | Public address, such as `https://app.example.com`. Needed for email links, social login and passkeys. |
| `HTMLPrefix` | `"/accounts"` | Path of the built-in pages. `""` turns them off. |
| `APIPrefix` | `"/api/auth"` | Path of the JSON API. `""` turns it off. |
| `Templates` | built-in | File system with your own [templates](templates.md). |

## Accounts

| Option | Default | Description |
| --- | --- | --- |
| `SignupEnabled` | `true` | Allows new accounts, including first-time social logins. |
| `EmailVerification` | `"optional"` | `"mandatory"`, `"optional"` or `"none"`. See [email verification](accounts.md#email-verification). |
| `AuthMethod` | `"email"` | `"email"`, `"username"` or `"email_or_username"`. |
| `UsernameMinLength` | `3` | Minimum username length. |
| `PasswordMinLength` | `8` | Minimum password length. |
| `AllowSocialAccountUnlinking` | `true` | Lets users disconnect a provider. |
| `AllowImpersonation` | `false` | Adds the [impersonation](accounts.md#admin-impersonation) endpoints. |

## Redirects

These apply to the built-in pages. A `next` parameter that points to the same
site takes precedence.

| Option | Default | Description |
| --- | --- | --- |
| `LoginRedirectURL` | `"/"` | Where to go after login. |
| `LogoutRedirectURL` | `"/"` | Where to go after logout. |
| `SignupRedirectURL` | `"/"` | Where to go after signup. |

## Sessions

| Option | Default | Description |
| --- | --- | --- |
| `SessionLifetime` | 14 days | How long a login lasts. |
| `SessionCookie` | `"allauth_session"` | Cookie name. |
| `CookieSecure` | `true` | Sends the cookie over HTTPS only. Use `false` only for `http://localhost`. |
| `CookieDomain` | `""` | Set it to share the login across subdomains. |

## Email

| Option | Default | Description |
| --- | --- | --- |
| `Mailer` | log | How [email is sent](email.md). |
| `EmailConfirmURL` | `""` | Confirmation page of your own frontend. |
| `PasswordResetURL` | `""` | Password reset page of your own frontend. |

## Rate limiting

| Option | Default | Description |
| --- | --- | --- |
| `RateLimitMax` | `10` | Attempts allowed per window. |
| `RateLimitWindow` | 5 minutes | Length of the window. |
| `RateLimiter` | in memory | Replace it when you run [several instances](production.md#more-than-one-instance). |
| `TrustProxyHeaders` | `false` | Reads the client address from `X-Forwarded-For`. See [reverse proxies](production.md#behind-a-reverse-proxy). |

The limit covers login, signup, password reset, confirmation emails, added
addresses, password checks and second-factor codes.

## Two-factor and passkeys

| Option | Default | Description |
| --- | --- | --- |
| `MFA.Enabled` | `false` | Authenticator apps and recovery codes. |
| `MFA.ForceMFA` | `false` | Sends users without a second factor to the setup page. See [its limits](mfa.md#require-a-second-factor). |
| `Passkey.Enabled` | `false` | Passkeys. |
| `Passkey.RPID` | host of `BaseURL` | Domain that passkeys belong to, without scheme or port. |
| `Passkey.RPOrigins` | origin of `BaseURL` | Origins allowed to use them. |
| `Passkey.RPName` | `SiteName` | Name shown by the device. |

!!! warning "Choose `RPID` before launch"
    Passkeys are bound to this domain. Existing passkeys stop working when it
    changes.

## Validation

`allauth.New` returns an error for:

- an unknown `EmailVerification` or `AuthMethod`
- a `BaseURL` that is not an absolute `http` or `https` address
- identical `HTMLPrefix` and `APIPrefix`
- passkeys without a `BaseURL` or `Passkey.RPID`
- a template that does not parse
