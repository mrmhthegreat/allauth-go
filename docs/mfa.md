# MFA: TOTP, recovery codes, passkeys

## TOTP (authenticator apps)

1. `GET /api/auth/mfa/totp/setup` (or `/accounts/mfa/totp/setup`)
   returns a `secret` and an `otpauth://` URL for QR apps. The secret
   is stored **unconfirmed** until first use.
2. `POST /mfa/totp/activate` with a live `code` confirms enrollment and
   issues **ten recovery codes** — returned once, stored hashed.
3. Login flow: password OK → session enters `mfa_pending` state → the
   user must supply a TOTP code or any unused recovery code.

Implementation is a dependency-free RFC 4226/6238 (HMAC-SHA1, 6 digits,
30-second step, ±1 step drift tolerance), verified against the RFC 4226
test vectors in the test suite.

## Recovery codes

- Format `XXXXX-XXXXX`, alphabet without ambiguous characters.
- Single-use, stored SHA-256-hashed, accepted with or without dashes,
  case-insensitive.
- `POST /mfa/recovery/regenerate` replaces the full set.

## Passkeys (WebAuthn)

Registration and login wrap `github.com/go-webauthn/webauthn`:

| Endpoint | Ceremony |
| --- | --- |
| `POST /mfa/passkeys/register/begin` / `finish` | attestation (signed in) |
| `POST /mfa/passkeys/login/begin` / `finish` | discoverable assertion (no username) |

Configure the relying party:

```go
opts.Passkey.Enabled = true
opts.Passkey.RPID = "example.com"                      // no scheme/port
opts.Passkey.RPOrigins = []string{"https://example.com"}
```

The embedded passkeys page ships the browser-side ceremony script; SPAs
call the four endpoints directly and pass the resulting
`navigator.credentials` objects back as JSON.

Passkeys also satisfy the MFA gate: a password login with passkeys
enrolled lists `"passkey"` among the available methods, and a passkey
login bypasses the password entirely.

## ForceMFA

`opts.MFA.ForceMFA = true` redirects fresh signups to the TOTP setup
page (browser mode) so every account has a second factor.
