# Changelog

Later versions are described in the
[GitHub releases](https://github.com/mrmhthegreat/allauth-go/releases).

## v0.1.0

First tagged release. The module path is now
`github.com/mrmhthegreat/allauth-go`, so `go get` works.

### Security

- Social login could open an existing account using an email address the
  provider had not verified. Linking now needs both sides to be verified.
- Social login skipped the second factor and mandatory email verification.
- The login rate limit could be bypassed with a forged `X-Forwarded-For`.
- The sessions endpoint returned the values of all session cookies.
- `?next=/\evil.com` redirected to another site.
- A login during impersonation kept the link to the admin, so "stop
  impersonating" turned that user into the admin.
- Changing the password left other sessions signed in, and older reset
  links kept working after a reset.
- Expired sessions were accepted by `UserFromSessionID` (Fiber).
- The JSON API accepted form posts, which need no CORS preflight.
- GitHub and Facebook addresses were treated as verified without proof.
- Passkey login now requires user verification, and challenges are
  single-use.

### Fixed

- Passkeys did not work on the built-in page, and synced passkeys (iCloud,
  Google) could never sign in.
- Opening the two-factor setup page without finishing locked the account.
- Recovery codes were never shown in the browser.
- Signup without a password created an account nobody could sign in to.
- Signing in often enough triggered the rate limit even when every login
  succeeded.
- Social signup failed for short or mixed-case usernames, and could panic
  for short provider IDs.
- Signed-out visitors could end up in a redirect loop.
- `next` was lost on the login page, with a second factor and with social
  login.
- The connected accounts page was a 404; there was no page to change the
  password.
- The GORM store used a reserved word unquoted, which MySQL rejects.
- The in-memory store shared its data with running requests and revived
  deleted sessions.
- `ForceMFA` only applied at signup.
- Email links and social callbacks pointed nowhere without browser routes.

### Added

- `RequireUser` middleware, `ginadapter.Middleware`,
  `ginadapter.RequireUser` and `fiberadapter.User`.
- Account overview, connected accounts, recovery codes and two-factor
  management pages; passkey buttons on the login and two-factor pages.
- `EmailConfirmURL` and `PasswordResetURL` for your own frontend.
- `allauth.New` rejects invalid configuration.

### Changed

- `social.Service.Login` and `mfa.Service.CompleteLogin` have new
  signatures. This only matters if you wire the modules yourself.
- Custom stores must persist `Passkey.BackupEligible` and `BackupState`.
  `sqlcstore.Migrate` and `gormstore.New` add the columns.
- Usernames may contain letters, digits, `.`, `_` and `-`.
- Signed-out browser requests are redirected to the login page instead of
  showing a 401 page.
