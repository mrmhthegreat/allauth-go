# Two-factor and passkeys

Both features are off by default:

```go
opts.MFA.Enabled = true     // authenticator apps and recovery codes
opts.Passkey.Enabled = true // passkeys
```

When a user has set up a second factor, every password and social login asks
for it before the session starts.

## Authenticator apps

1. The user opens `/accounts/mfa/totp/setup` and adds the secret to their app.
2. They enter a code to confirm. Until then, two-factor is not active.
3. They receive ten recovery codes, which are shown once.

Codes have six digits and change every 30 seconds. The previous and next code
are accepted too, to allow for clocks that differ slightly.

The built-in page shows the secret and an `otpauth://` address as text. To
show a QR code, encode that address on
[your own version of the page](templates.md).

## Recovery codes

A recovery code replaces the authenticator code when the user has lost their
device. Each code works once. Users can generate a new set, which replaces
the old one.

## Passkeys

Users add passkeys at `/accounts/mfa/passkeys`. A passkey then works in two
ways:

- **Instead of the password:** "Sign in with a passkey" on the login page
  needs no username, password or second factor.
- **As the second factor** after a password or social login.

Devices must check the user with a PIN or biometrics. Synced passkeys, such
as those in iCloud Keychain or Google Password Manager, are supported.

The domain and origin come from `BaseURL`. Set them yourself if your app runs
on several subdomains:

```go
opts.Passkey.RPID = "example.com" // no scheme or port
opts.Passkey.RPOrigins = []string{
	"https://app.example.com",
	"https://admin.example.com",
}
```

Browsers allow passkeys on HTTPS and on `http://localhost` only.

## Require a second factor

```go
opts.MFA.Enabled = true
opts.MFA.ForceMFA = true
```

Users without a second factor are sent to the setup page after signup and
after each login. JSON responses contain `"mfa_setup_required": true`.

!!! warning "This does not protect your own routes"
    A user can leave the setup page and keep using the app. Where a second
    factor is essential, check for it in your code:

    ```go
    methods, err := a.Account.SecondFactors(r.Context(), a.User(r).ID)
    if err != nil || len(methods) == 0 {
    	http.Redirect(w, r, "/accounts/mfa/totp/setup", http.StatusSeeOther)
    	return
    }
    ```
