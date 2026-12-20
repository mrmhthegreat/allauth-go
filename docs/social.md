# Social login

Register a provider after `allauth.New`. Its button appears on the login and
signup pages.

```go
a.RegisterGoogle(clientID, clientSecret)
a.RegisterGitHub(clientID, clientSecret)
a.RegisterFacebook(clientID, clientSecret)
a.RegisterLinkedIn(clientID, clientSecret)
```

## Callback URL

Create an OAuth app with the provider and enter this callback URL:

```text
{BaseURL}/accounts/social/login/{provider}/callback
```

For Google on `https://app.example.com` that is:

```text
https://app.example.com/accounts/social/login/google/callback
```

The path starts with your `HTMLPrefix`. If the built-in pages are turned off,
it starts with `APIPrefix` instead.

## OpenID Connect

Any identity provider that supports OpenID Connect discovery works, including
Auth0, Keycloak, Okta and Zitadel:

```go
a.RegisterOIDC("company", clientID, clientSecret, "https://login.example.com")
```

The first argument is the name used in URLs and on the button. The last is
the issuer, which must match the one in the provider's discovery document.

## How an account is chosen

1. The provider account is already linked: that user is signed in.
2. The email address matches a local account, and both the provider and the
   local account have verified it: the two are linked and the user is signed
   in. If one side is unverified, the user is asked to sign in first and
   connect the provider from the account page.
3. Otherwise a new account without a password is created, if signup is open.

Email verification and the second factor then apply as they do for a password
login.

## Connect and disconnect

A signed-in user who opens a provider's login URL connects that provider to
their account. `/accounts/social/connections` lists the connected providers.

The last provider cannot be disconnected from an account without a password.

## Scopes and other options

Build the provider yourself to change its options:

```go
a.RegisterProvider(social.NewGitHub(social.ProviderConfig{
	ClientID:     clientID,
	ClientSecret: clientSecret,
	Scopes:       []string{"read:user", "user:email", "read:org"},
}, a.Social.CallbackURLFor("github")))
```

| Field | Description |
| --- | --- |
| `Scopes` | Replaces the default scopes. |
| `Issuer` | Issuer address, for OpenID Connect only. |
| `RedirectOverride` | Uses a different callback URL. |
| `TrustEmail` | Treats every address from this provider as verified. |

!!! danger "Use `TrustEmail` only for a provider you control"
    Anyone who can choose an address at that provider can sign in to the
    matching local account. Facebook does not report whether an address is
    verified, so its addresses count as unverified by default.

## A custom provider

Implement three methods:

```go
type myProvider struct{}

func (p *myProvider) Name() string { return "myidp" }

func (p *myProvider) AuthCodeURL(state string) string {
	// return the address of the consent page, including state
}

func (p *myProvider) FetchUser(ctx context.Context, code string) (*social.ProviderUser, error) {
	// exchange the code, load the profile, then:
	return &social.ProviderUser{
		UID:           "123",
		Username:      "jane",
		Email:         "jane@example.com",
		EmailVerified: true, // only if the provider really checked it
		DisplayName:   "Jane Doe",
	}, nil
}
```

```go
a.RegisterProvider(&myProvider{})
```

`UID` must never change for a user. The built-in providers in
[`social/providers.go`](https://github.com/mrmhthegreat/allauth-go/blob/main/social/providers.go)
are short examples.
