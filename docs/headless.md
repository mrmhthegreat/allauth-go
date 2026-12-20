# Headless JSON API

Every flow is available at `APIPrefix` (default `/api/auth`). The same
handlers power the browser routes — the mode is decided by the mount.
JSON requests skip the CSRF token, because they rely on `SameSite=Lax`
cookies and must be sent as `Content-Type: application/json`. Form
bodies get a 415. Browser POSTs require the `csrf_token` form field.

## Envelope

Success: `{"status":"ok", ...fields}` with 200/201.
Errors: `{"status":"error","errors":[{"param":"email","code":"unique","message":"..."}]}`
with a matching HTTP status (400/401/403/404/409/415/429).

## Endpoints

### Local account

| Method & path | Body | Notes |
| --- | --- | --- |
| POST `/signup` | `username, email, password` | 201; logs in unless verification is mandatory. |
| POST `/login` | `login, password` | 200 + `user`, or `{mfa_required:true, methods:[...]}`, or 401. Adds `mfa_setup_required` when `ForceMFA` applies. |
| POST `/logout` | – | Destroys the session. |
| GET `/user` | – | Current user or `{"user":null}`. |
| GET `/confirm-email?token=…` | – | Confirms the address. |
| POST `/confirm-email/resend` | `email` | Rate limited, no enumeration. |
| POST `/password/reset` | `email` | Always 200 (no enumeration). |
| POST `/password/reset/confirm` | `token, new_password` | Single-use token; kills all sessions. |
| POST `/password/change` | `current_password, new_password` | Auth required; signs out all other sessions. |
| POST `/password/set` | `new_password` | Social-only accounts. |

### Email addresses

| Method & path | Body |
| --- | --- |
| GET `/emails` | – |
| POST `/emails/add` | `email` (sends confirmation) |
| POST `/emails/primary` | `email` (must be verified) |
| POST `/emails/remove` | `email` (not primary) |

### Sessions

| Method & path | Body |
| --- | --- |
| GET `/sessions` | – (each entry has `current`; IDs are not the cookie values) |
| POST `/sessions/others` | – (signs out every other session) |

### Social

| Method & path | Notes |
| --- | --- |
| GET `/social/login/{provider}` | 303 to the provider (state in the session). |
| GET `/social/login/{provider}/callback` | Provider redirects here; logs in / signs up. |
| GET `/social/connections` | List connected providers. |
| POST `/social/disconnect` | `{"provider":"google"}` with lockout guard. |

Headless social flows: open the login URL in the system browser (or an
in-app webview); the callback lands on the browser routes and redirects
to `LoginRedirectURL`.

### MFA

| Method & path | Body | Notes |
| --- | --- | --- |
| GET `/mfa/authenticate` | – | Second-factor prompt state. |
| POST `/mfa/authenticate` | `code` | TOTP or recovery code; completes login. |
| GET `/mfa/totp/setup` | – | Returns `secret` + `otpauth_url`. |
| POST `/mfa/totp/activate` | `code` | Returns ten `recovery_codes` (shown once). |
| POST `/mfa/totp/disable` | `code` | |
| POST `/mfa/recovery/regenerate` | – | New ten codes. |
| GET `/mfa/passkeys` | – | List credentials. |
| POST `/mfa/passkeys/register/begin` | `name` | WebAuthn options (auth required). |
| POST `/mfa/passkeys/register/finish?name=…` | attestation JSON | Stores the credential under an optional label. |
| POST `/mfa/passkeys/login/begin` | – | Discoverable (usernameless) options. |
| POST `/mfa/passkeys/login/finish` | assertion JSON | Signs in; returns `user` and `redirect`. |
| POST `/mfa/passkeys/delete` | `id` | |

## Example

```bash
API=http://localhost:8080/api/auth

curl -c jar -b jar -H 'Content-Type: application/json' $API/signup \
  -d '{"username":"ali","email":"a@b.co","password":"correct-horse"}'

curl -c jar -b jar -H 'Content-Type: application/json' $API/login \
  -d '{"login":"a@b.co","password":"correct-horse"}'

curl -b jar $API/user
```

## Without the built-in pages

With `HTMLPrefix = ""`, set `PasswordResetURL` to a page of your frontend
that reads `token` from the query string and posts it to
`/password/reset/confirm`. Confirmation links work without extra setup:
they open the JSON endpoint unless you set `EmailConfirmURL`.
