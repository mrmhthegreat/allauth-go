# Security notes

Read this before production. The design follows django-allauth's
hardened defaults where applicable.

## Passwords

- Argon2id (m=64MB, t=3, p=2), PHC-format hashes, constant-time
  verification, per-user random salt. No plaintext ever persists.
- Login takes the same time whether or not the account exists.
- Minimum length 8 by default (adjust `PasswordMinLength`).

## Tokens

Email-verification and password-reset tokens are 256-bit random values.
Only their SHA-256 hash is stored; consumption is delete-on-read;
reset tokens expire after 1 hour, verification after 3 days. Password
reset terminates **all** user sessions and other reset links, and a
password change signs out every other session.

## Sessions

- Server-side rows; the cookie carries only an opaque 256-bit ID
  (HttpOnly, SameSite=Lax, Secure by default).
- **Session ID rotation on login and logout** (fixation defense).
- Session table enables "sign out other devices".

## CSRF

Browser-mode unsafe methods require a per-session token (form field
`csrf_token` or `X-CSRF-Token` header). JSON mode is exempt. It
relies on SameSite=Lax cookies and accepts only `application/json`, which
other origins cannot send without a CORS preflight. Do not answer
preflights for origins you do not trust.

## Rate limiting

Login, reset requests, verification resends and MFA attempts are
limited by an in-memory window limiter (10 attempts / 5 minutes by
default). Login is keyed by client IP and identifier, so it does not stop
a guess spread over many addresses. Second-factor attempts are keyed by
user. For multi-instance deployments
implement `core.RateLimiter` over Redis.

## Enumeration

Password-reset and verification-resend endpoints answer identically
whether or not the address exists. Signup does reveal that an address is
taken.

## Social

State parameter stored server-side in the session and validated on
callback. Disconnect refuses to remove the account's last login method.
A provider is linked to an existing account by email only when both the
provider and the local account have verified the address. Social logins
go through email verification and the second factor like any other.

## WebAuthn

Attestation and assertion verification is delegated to
`go-webauthn/webauthn` (a widely audited implementation). Origin and
RPID checks come from `opts.Passkey`.

## Known limits

- The in-memory rate limiter and OIDC discovery cache are per-process.
- A TOTP code can be used again within its validity window (about 90
  seconds).
- New recovery codes can be generated from any signed-in session, without
  asking for a code again.
- SAML, email-domain deny-lists and admin tooling are not implemented.
- Audit: like any auth library, get an independent security review
  before handling high-value accounts. The code is deliberately small,
  boring and readable to make that review easy.

## Reporting a vulnerability

Please report privately through
[GitHub security advisories](https://github.com/mrmhthegreat/allauth-go/security/advisories/new),
not in a public issue.
