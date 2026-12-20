# MFA: TOTP, recovery codes, passkeys

## TOTP (authenticator apps)

1. `GET /api/auth/mfa/totp/setup` (or `/accounts/mfa/totp/setup`)
   returns a `secret` and an `otpauth://` URL for QR apps. The secret
   is stored **unconfirmed** until first use.
2. `POST /mfa/totp/activate` with a live `code` confirms enrollment and
   issues **ten recovery codes**, shown once and stored hashed. Until
   then the account has no second factor, and reloading the setup page
   keeps the same secret.
3. Login flow: password or social login OK → session enters `mfa_pending` state → the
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

The built-in login, two-factor and passkeys pages ship the browser-side ceremony script; SPAs
call the four endpoints directly and pass the resulting
`navigator.credentials` objects back as JSON.

Passkeys also satisfy the MFA gate: a password login with passkeys
enrolled lists `"passkey"` among the available methods, and a passkey
login replaces the password entirely. For that reason the device must
verify the user (PIN or biometrics), and credentials are registered as
discoverable.

Synced passkeys (iCloud Keychain, Google Password Manager) are supported.
Custom stores must persist `Passkey.BackupEligible` and `BackupState`, or
those logins fail.

## ForceMFA

`opts.MFA.ForceMFA = true` sends users without a second factor to the
TOTP setup page after signup and after each login. JSON responses carry
`"mfa_setup_required": true`. It does not block your own routes, so check
there if a second factor must be in place.
