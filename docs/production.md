# Going to production

## Checklist

- `BaseURL` is your public `https://` address.
- `CookieSecure` is `true`, the default.
- A real [mailer](email.md) is configured.
- `EmailVerification` is `core.VerificationMandatory`, unless you have a
  reason not to.
- `TrustProxyHeaders` matches your setup, as described below.
- Provider callback URLs are registered for the
  [production address](social.md#callback-url).
- Expired sessions are deleted regularly.
- You have read the [security notes](security.md).

A typical configuration:

```go
opts := allauth.DefaultConfig()
opts.SiteName = "My App"
opts.BaseURL = "https://app.example.com"
opts.EmailVerification = core.VerificationMandatory
opts.TrustProxyHeaders = true // behind one reverse proxy
opts.MFA.Enabled = true
opts.Passkey.Enabled = true
opts.Mailer = mailer
```

## Behind a reverse proxy

`TrustProxyHeaders = true` takes the client address for rate limits and
session records from `X-Forwarded-For`. It uses the last entry, the one your
proxy added.

- Leave it off when the app can be reached directly. Clients can forge the
  header.
- With two proxies in a row, the last entry is the address of the first
  proxy. All visitors behind it then share one address.

## More than one instance

Sessions live in the database, so any instance can serve any request. The
built-in rate limiter counts in memory, which multiplies the limit by the
number of instances. Share the count by implementing `core.RateLimiter` on a
store such as Redis:

```go
type RateLimiter interface {
	// Allow returns core.ErrRateLimited when the key is over the limit.
	Allow(key string) error
	// Reset clears the key after a successful attempt.
	Reset(key string)
}
```

```go
opts.RateLimiter = myLimiter
```

## Delete expired sessions

An expired session is removed when its cookie is used again. Sessions that
never come back stay in the table, including those of anonymous visitors to
a route behind the middleware. Run a cleanup once a day:

=== "GORM"

    ```go
    db.Where("expires_at < ?", time.Now()).Delete(&gormstore.Session{})
    db.Where("expires_at < ?", time.Now()).Delete(&gormstore.Token{})
    ```

=== "sqlc"

    ```go
    now := time.Now()
    db.ExecContext(ctx, "DELETE FROM sessions WHERE expires_at < ?", now)
    db.ExecContext(ctx, "DELETE FROM tokens WHERE expires_at < ?", now)
    ```

## Content Security Policy

The built-in layout has an inline style sheet, and pages with passkey buttons
have an inline script. If your app sends a strict policy, allow them for
`/accounts/` or [override the templates](templates.md).

## Upgrades

Before version 1.0, a minor version can change the API. Read the
[release notes](https://github.com/mrmhthegreat/allauth-go/releases) before
upgrading. `gormstore.New` and `sqlcstore.Migrate` add new columns when the
app starts.
