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
2. Verified email match → link the provider to that account and sign in.
3. No match → **if signup is enabled**, create a local user (no
   password) with the provider email (marked verified when the provider
   reports it so), then sign in. If `EmailVerification` is mandatory and
   the provider address is unverified, the account is created but the
   user must confirm before signing in.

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

The `google.go` / `github.go` implementations in this repo are
complete, small examples.

## Notes on the generic OIDC connector

Discovery (`{issuer}/.well-known/openid-configuration`) is fetched once
per issuer and cached in-process. Scopes default to
`openid email profile`. The provider `sub` is the stable UID; an email
is required for automatic account linking.
