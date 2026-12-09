# Security notes

Read this before production. The design follows django-allauth's
hardened defaults where applicable.

## Passwords

- Argon2id (m=64MB, t=3, p=2), PHC-format hashes, constant-time
  verification, per-user random salt. No plaintext ever persists.
- Minimum length 8 by default (adjust `PasswordMinLength`).

## Tokens

Email-verification and password-reset tokens are 256-bit random values.
Only their SHA-256 hash is stored; consumption is delete-on-read;
reset tokens expire after 1 hour, verification after 3 days. Password
reset terminates **all** user sessions.

## Sessions

- Server-side rows; the cookie carries only an opaque 256-bit ID
  (HttpOnly, SameSite=Lax, Secure by default).
- **Session ID rotation on login and logout** (fixation defense).
- Session table enables "sign out other devices".

## CSRF

Browser-mode unsafe methods require a per-session token (form field
`csrf_token` or `X-CSRF-Token` header). JSON mode is exempt and relies
on SameSite=Lax cookies — if you serve a same-site SPA and want belt
and braces, add your own origin check in front of the API prefix.

## Rate limiting

Login, reset requests, verification resends and MFA attempts are
limited per (client IP, identifier) by an in-memory window limiter
(10 attempts / 5 minutes by default). For multi-instance deployments
implement `core.RateLimiter` over Redis.

## Enumeration

Password-reset and verification-resend endpoints answer identically
whether or not the address exists.

## Social

State parameter stored server-side in the session and validated on
callback. Disconnect refuses to remove the account's last login method.
Provider emails are only trusted as verified when the provider reports
`email_verified`.

## WebAuthn

Attestation and assertion verification is delegated to
`go-webauthn/webauthn` (a widely audited implementation). Origin and
RPID checks come from `opts.Passkey`.

## Threat model caveats (v0.1)

- The in-memory rate limiter and OIDC discovery cache are per-process.
- SAML, email-domain deny-lists and admin tooling are not implemented.
- Audit: like any auth library, get an independent security review
  before handling high-value accounts. The code is deliberately small,
  boring and readable to make that review easy.
