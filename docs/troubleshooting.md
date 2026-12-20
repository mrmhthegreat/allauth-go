# Troubleshooting

## Login succeeds, but the user is still signed out

The browser probably dropped the cookie. `CookieSecure` is `true` by default,
and some browsers refuse such cookies over plain HTTP. Set it to `false` for
`http://localhost` only. Also check that `CookieDomain`, if set, matches the
address in the browser.

## `a.User(r)` is always `nil`

The route is not behind `a.Middleware()` or `a.RequireUser()`. Gin needs the
versions from `ginadapter`, and Fiber needs `fiberadapter.User(c, a)`. See
[Frameworks](adapters.md#protect-your-own-routes).

## Pages under `/accounts` are not found

The handler must see the full path. Remove `http.StripPrefix`, and do not
mount it inside a route group with a prefix. With `net/http`, the pattern
needs the trailing slash: `/accounts/`.

## The provider reports a redirect URI mismatch

The [callback URL](social.md#callback-url) registered with the provider must
match exactly, including `http` or `https`, the port and the path. It is built
from `BaseURL`.

## Emails do not arrive

Without a `Mailer`, emails are printed to the log. With one, look in the log
for lines that start with `allauth: sending`. Port 465 is
[not supported](email.md#smtp).

## Links in emails have no host

`BaseURL` is empty.

## Passkeys do not work

- The page must use HTTPS or `http://localhost`. An IP address does not work.
- `Passkey.RPID` must be the domain in the address bar or a parent of it.
- `Passkey.RPOrigins` must contain the exact origin, including the port.

## Posting a form returns 403

The form does not contain the session's
[CSRF token](adapters.md#forms-on-your-own-pages).

## The API returns 415

Send the body with `Content-Type: application/json`.

## Everyone is rate limited at once

Behind a proxy, all visitors share the proxy's address unless
`TrustProxyHeaders` is on. See
[reverse proxies](production.md#behind-a-reverse-proxy).

Still stuck? [Ask for help](support.md).
