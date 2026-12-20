# Accounts and sessions

This page describes how local accounts behave. All options mentioned here
are listed in the [configuration reference](configuration.md).

## Signup

Signup asks for a username, an email address and a password. The username
is always required, including when people sign in by email.

- Usernames are stored in lower case. They may contain letters, digits, `.`,
  `_` and `-`, up to 150 characters.
- An email address can belong to one account only.
- Set `SignupEnabled = false` to close registration. This also stops
  first-time social logins from creating accounts.

## Login identifier

`AuthMethod` decides what people type in the first field of the login form:

```go
opts.AuthMethod = core.AuthMethodEmail           // default
opts.AuthMethod = core.AuthMethodUsername
opts.AuthMethod = core.AuthMethodEmailOrUsername
```

## Email verification

| `EmailVerification` | Behavior |
| --- | --- |
| `core.VerificationMandatory` | The address must be confirmed before the first login. |
| `core.VerificationOptional` | A link is sent, and login works immediately. This is the default. |
| `core.VerificationNone` | No link is sent, and the address is marked as verified at signup. |

Confirmation links are valid for three days. With mandatory verification, a
login attempt with an unconfirmed address sends a new link.

!!! warning "`VerificationNone` trusts whatever people type"
    Addresses count as verified without proof, so a social login with the
    same verified address is linked to that account. Use this mode only when
    you verify addresses some other way.

## Several addresses per user

A user can add more addresses. One of them is the primary address, which
must be verified to be chosen and cannot be removed while it is primary.
Login by email works with any address on the account.

## Passwords

- **Reset:** the link is valid for one hour and works once. A reset signs the
  user out everywhere.
- **Change:** needs the current password and signs out every other session.
- **Set:** lets users who signed up through a social provider add a password.

## Sessions

Sessions are rows in your database. The cookie holds a random ID and nothing
else. A session lasts for `SessionLifetime`, 14 days by default, counted from
the login.

Users can see their sessions and sign out all other devices. To end every
session of a user from your own code:

```go
err := a.Store.DeleteSessionsForUser(ctx, userID)
```

## Account deletion

`POST /delete` removes the user with all addresses, sessions, linked
providers and second factors. It asks for the password if the account has
one. Your own tables are not touched, so clean those up yourself.

## Admin impersonation

Impersonation lets an administrator use the app as another user, for example
to reproduce a support case. It is off by default:

```go
opts.AllowImpersonation = true
```

This adds `POST /impersonate/start`, which takes a `user_id`, and
`POST /impersonate/stop`. Only users with `IsAdmin` may start. Nothing in
the library sets that flag, so your code has to:

```go
u, err := a.Store.GetUser(ctx, id)
if err != nil {
	return err
}
u.IsAdmin = true
err = a.Store.UpdateUser(ctx, u)
```

During impersonation the session's `ImpersonatorID` is the administrator's
ID. Use it to show a banner or write an audit log:

```go
if core.SessionFromRequest(r).ImpersonatorID != "" {
	// an administrator is acting as this user
}
```
