# JSON API

Every flow is available as JSON under `APIPrefix`, `/api/auth` by default.
Paths on this page are relative to it.

## Conventions

- Send request bodies as `Content-Type: application/json`. Other types get a
  415 error.
- The login is kept in a cookie. Browser code must send it, for example with
  `credentials: "include"`.
- No CSRF token is needed.

A successful response has status 200, or 201 after signup:

```json
{"status": "ok", "user": {"id": "...", "username": "jane"}}
```

An error has a matching HTTP status and at least one entry in `errors`. Use
`code` in your program and show `message` to people. `param` names the field,
if there is one.

```json
{
  "status": "error",
  "errors": [
    {"param": "email", "code": "unique", "message": "This email address is already in use."}
  ]
}
```

## Example

```bash
API=http://localhost:8080/api/auth

# Create an account. The session cookie is saved in "jar".
curl -c jar -b jar -H 'Content-Type: application/json' $API/signup \
  -d '{"username":"jane","email":"jane@example.com","password":"correct-horse"}'

# Show the current user.
curl -b jar $API/user

# Sign out, then sign in again.
curl -c jar -b jar -X POST $API/logout
curl -c jar -b jar -H 'Content-Type: application/json' $API/login \
  -d '{"login":"jane@example.com","password":"correct-horse"}'
```

## Local account

| Request | Body | Result |
| --- | --- | --- |
| `POST /signup` | `username`, `email`, `password` | Creates the account and signs in. With mandatory verification, `user` is `null` and `verification_required` is `true`. |
| `POST /login` | `login`, `password` | `user`, or `mfa_required` with the available `methods`. |
| `POST /logout` | | Ends the session. |
| `GET /user` | | `user`, or `null` when signed out. |
| `GET /confirm-email?token=` | | Confirms an address. |
| `POST /confirm-email/resend` | `email` | Sends a new link. The answer is the same for unknown addresses. |
| `POST /password/reset` | `email` | Sends a reset link. The answer is the same for unknown addresses. |
| `GET /password/reset/confirm?token=` | | Checks that a reset link is still valid. |
| `POST /password/reset/confirm` | `token`, `new_password` | Sets the password and ends all sessions. |
| `POST /password/change` | `current_password`, `new_password` | Changes the password and ends all other sessions. |
| `POST /password/set` | `new_password` | Adds a password to an account without one. |
| `POST /delete` | `password` | Deletes the account. The password is not needed if the account has none. |

## Email addresses

| Request | Body | Result |
| --- | --- | --- |
| `GET /emails` | | `emails` |
| `POST /emails/add` | `email` | Adds an address and sends a link. |
| `POST /emails/primary` | `email` | Makes a verified address the primary one. |
| `POST /emails/remove` | `email` | Removes an address that is not primary. |

## Sessions

| Request | Body | Result |
| --- | --- | --- |
| `GET /sessions` | | `sessions`. The one in use has `current: true`. |
| `POST /sessions/others` | | Ends all other sessions. `signed_out` is the count. |

## Social login

| Request | Body | Result |
| --- | --- | --- |
| `GET /social/login/{provider}` | | Redirects to the provider. |
| `GET /social/connections` | | `connections` |
| `POST /social/disconnect` | `provider` | Disconnects a provider. |

Open the login address as a page, not with `fetch`. The provider returns to
the [callback URL](social.md#callback-url), and the built-in routes then send
the browser to `LoginRedirectURL`. Without the built-in pages, the callback
answers with JSON.

## Two-factor

When login answers with `mfa_required`, finish it with a code or a passkey:

```json
{"status": "ok", "mfa_required": true, "methods": ["totp", "passkey"]}
```

| Request | Body | Result |
| --- | --- | --- |
| `GET /mfa/authenticate` | | `methods` of the login in progress. |
| `POST /mfa/authenticate` | `code` | Accepts an authenticator or recovery code and returns `user`. |
| `GET /mfa/totp/setup` | | `secret` and `otpauth_url` |
| `POST /mfa/totp/activate` | `code` | Turns two-factor on and returns `recovery_codes`. |
| `POST /mfa/totp/disable` | `code` | Turns it off. Recovery codes are not accepted here. |
| `POST /mfa/recovery/regenerate` | | New `recovery_codes` |

## Passkeys

| Request | Body | Result |
| --- | --- | --- |
| `GET /mfa/passkeys` | | `passkeys` |
| `POST /mfa/passkeys/register/begin` | | `data.options` for `navigator.credentials.create()` |
| `POST /mfa/passkeys/register/finish?name=` | the new credential | `data.passkey_id`. The name is optional. |
| `POST /mfa/passkeys/login/begin` | | `data.options` for `navigator.credentials.get()` |
| `POST /mfa/passkeys/login/finish` | the credential | `user` and `redirect` |
| `POST /mfa/passkeys/delete` | `id` | Removes a passkey. |

The options and credentials contain binary values encoded as base64url. The
[built-in script](https://github.com/mrmhthegreat/allauth-go/blob/main/core/tpl/passkey_js.gohtml)
shows the conversion.

## Impersonation

Available with `AllowImpersonation`, for users with `IsAdmin`.

| Request | Body | Result |
| --- | --- | --- |
| `POST /impersonate/start` | `user_id` | Continues as that user. |
| `POST /impersonate/stop` | | Returns to the administrator. |

## Error codes

| Status | Codes |
| --- | --- |
| 400 | `required`, `invalid`, `min_length`, `unique`, `unverified`, `primary`, `already_set`, `already_enabled`, `totp_required`, `no_pending_login`, `last_login_method`, `token_expired`, `invalid_state`, `invalid_body` |
| 401 | `invalid_credentials`, `not_authenticated`, `provider_error` |
| 403 | `forbidden`, `signup_disabled` |
| 404 | `not_found`, `token_not_found`, `disabled` |
| 409 | `account_exists`, `social_exists`, `duplicate_email`, `duplicate_username` |
| 415 | `unsupported_media_type` |
| 429 | `rate_limited` |
| 502 | `provider_unavailable` |

Passkey ceremonies use the code `webauthn` with various statuses.

## A separate frontend

To use only the API, turn the built-in pages off and point the reset link to
your frontend:

```go
opts.HTMLPrefix = ""
opts.PasswordResetURL = "https://app.example.com/reset"
opts.EmailConfirmURL = "https://app.example.com/confirm"
```

The frontend and the API must be on the same site, such as `app.example.com`
and `api.example.com`, because the cookie uses `SameSite=Lax`. If their
origins differ, add CORS headers that allow credentials, for your own
frontend only. allauth-go does not send CORS headers.
