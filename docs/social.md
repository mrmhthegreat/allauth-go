# Social login

## Built-in providers

```go
a.RegisterGoogle(id, secret)
a.RegisterGitHub(id, secret)
a.RegisterFacebook(id, secret)
a.RegisterLinkedIn(id, secret)
a.RegisterOIDC("myidp", id, secret, "https://tenant.auth0.com") // any OIDC IdP
a.RegisterProvider(myProvider) // fully custom
```

## Redirect URIs

Register this URL with each provider console:

```
{BaseURL}{HTMLPrefix}/social/login/{provider}/callback
```

e.g. `https://app.example/accounts/social/login/google/callback`.

## How login resolves

On callback (after state validation):

1. Existing social account (provider + uid) → sign in.
2. The email matches a local account, and **both** the provider and the
   local account have verified it → link the provider and sign in. If
   either side is unverified, the user is asked to sign in and connect the
   provider from their account page.
3. No match → **if signup is enabled**, create a local user (no
   password) with the provider email (marked verified when the provider
   reports it so), then sign in. If `EmailVerification` is mandatory and
   the provider address is unverified, the account is created but the
   user must confirm before signing in.

Every path then goes through the same checks as a password login,
including the second factor.

## Connect / disconnect

Signed-in users visiting a provider login URL **connect** it to their
account instead of signing in. `POST /social/disconnect` with
`{"provider":"google"}` unlinks — guarded: the last login method
(password or single provider) cannot be removed.

## Custom provider

```go
type myProvider struct{}

func (p *myProvider) Name() string { return "myidp" }
func (p *myProvider) AuthCodeURL(state string) string { /* provider consent URL */ }
func (p *myProvider) FetchUser(ctx context.Context, code string) (*social.ProviderUser, error) {
    // exchange code, fetch profile, normalize:
    return &social.ProviderUser{
        UID: "123", Username: "jane", Email: "jane@example.com",
        EmailVerified: true, DisplayName: "Jane Doe",
    }, nil
}

a.RegisterProvider(&myProvider{})
```

See `social/providers.go` for complete, small examples. Return
`EmailVerified: true` only if your provider really checked the address.

## Provider options

For custom scopes or a different callback URL, build the provider
yourself:

```go
a.RegisterProvider(social.NewFacebook(social.ProviderConfig{
    ClientID: id, ClientSecret: secret,
    Scopes:           []string{"email"},
    RedirectOverride: "https://app.example/fb/callback",
}, a.Social.CallbackURLFor("facebook")))
```

Facebook does not report whether an address is verified, so it counts as
unverified. `TrustEmail: true` changes that. Only use it for an identity
provider you control: whoever can choose an address there can sign in to
the matching local account.

## Notes on the generic OIDC connector

Discovery (`{issuer}/.well-known/openid-configuration`) is fetched once
per issuer and cached in-process. The document's `issuer` must match the
one you configured. Scopes default to
`openid email profile`. The provider `sub` is the stable UID; an email
is required for automatic account linking.
