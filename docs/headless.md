# Headless JSON API

Every flow is available at `APIPrefix` (default `/api/auth`). The same
handlers power the browser routes — the mode is decided by the mount.
JSON requests skip CSRF (they rely on `SameSite=Lax` session cookies);
browser POSTs require the `csrf_token` form field.

## Envelope

Success: `{"status":"ok", ...fields}` with 200/201.
Errors: `{"status":"error","errors":[{"param":"email","code":"unique","message":"..."}]}`
with a matching HTTP status (400/401/403/404/429).

## Endpoints

### Local account

| Method & path | Body | Notes |
| --- | --- | --- |
| POST `/signup` | `username, email, password` | 201; logs in unless verification is mandatory. |
| POST `/login` | `login, password` | 200 + `user`, or `{mfa_required:true, methods:[...]}`, or 401. |
| POST `/logout` | – | Destroys the session. |
| GET `/user` | – | Current user or `{"user":null}`. |
| GET `/confirm-email?token=…` | – | Confirms the address. |
| POST `/confirm-email/resend` | `email` | Rate limited, no enumeration. |
| POST `/password/reset` | `email` | Always 200 (no enumeration). |
| POST `/password/reset/confirm` | `token, new_password` | Single-use token; kills all sessions. |
| POST `/password/change` | `current_password, new_password` | Auth required. |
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
| GET `/sessions` | – |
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
| POST `/mfa/passkeys/register/finish` | attestation JSON | Stores the credential. |
| POST `/mfa/passkeys/login/begin` | – | Discoverable (usernameless) options. |
| POST `/mfa/passkeys/login/finish` | assertion JSON | Signs in. |
| POST `/mfa/passkeys/delete` | `id` | |
