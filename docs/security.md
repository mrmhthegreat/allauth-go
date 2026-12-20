# Security

This page describes how allauth-go protects accounts, and what it does not
do. Read it before you use the library in production.

!!! warning "No external audit yet"
    The library has not been reviewed by an outside security firm. Get an
    independent review before you use it for high-value accounts.

## What happens at login

Password and social logins follow the same steps:

1. The password or the provider's answer is checked.
2. If verification is mandatory, the email address must be confirmed.
3. If the user has a second factor, it is asked for.
4. The session gets a new ID, so an ID planted before the login is useless.

A passkey login checks the passkey and then goes to step 4.

## Passwords

Passwords are hashed with Argon2id (64 MB, 3 passes, 2 lanes) and a random
salt. Login does the same amount of hashing whether or not the account
exists.

## Tokens

Confirmation and reset tokens are random 256-bit values. Only their SHA-256
hash is stored, and each works once. Reset links expire after one hour,
confirmation links after three days.

## Sessions

The cookie contains a random 256-bit ID. It is `HttpOnly`, `SameSite=Lax` and
`Secure` by default. The ID changes at login and logout.

The ID is stored as is, so treat the `sessions` table, and its backups, like
passwords.

## CSRF

Forms need a token from the session, in the `csrf_token` field or the
`X-CSRF-Token` header. The JSON API accepts only `application/json`, which
another site cannot send without a CORS preflight. Do not allow origins you
do not trust.

## Rate limiting

Attempts are limited to 10 per five minutes by default. Login attempts are
counted per client address and identifier, and second-factor codes per user.

## Revealing accounts

Password reset and confirmation requests give the same answer whether or not
the address exists. Signup does tell people that an address is taken.

## Social login

The `state` parameter is stored in the session and tied to one provider. An
account is linked by email only when both sides have verified the address.

## Passkeys

Passkeys are checked by the
[go-webauthn](https://github.com/go-webauthn/webauthn) library. Devices must
verify the user, and each challenge works once.

## Known limits

- Login limits are per address and account. They do not stop a guess spread
  over many addresses.
- The built-in rate limiter counts per process. See
  [more than one instance](production.md#more-than-one-instance).
- Password reset sends the email during the request, so response times can
  reveal that an address exists. [Use a queue](email.md#an-email-api-or-a-queue)
  to avoid it.
- An authenticator code can be used again while it is valid, about 90
  seconds.
- New recovery codes can be generated from any signed-in session, without a
  code or password.
- Authenticator secrets are stored unencrypted, because the server needs them
  to check codes.
- `ForceMFA` does not block your own routes.
- OAuth logins do not use PKCE yet.

## Report a vulnerability

Do not open a public issue. Use
[GitHub security advisories](https://github.com/mrmhthegreat/allauth-go/security/advisories/new)
or write to [mrmhthegreat@gmail.com](mailto:mrmhthegreat@gmail.com). Include
the version, your configuration without secrets, and steps to reproduce.
