# Roadmap

Plans can change. To suggest or discuss a feature, open a
[GitHub issue](https://github.com/mrmhthegreat/allauth-go/issues).

## Version 0.2

- SAML login
- Microsoft Entra ID provider
- PKCE for OAuth logins
- Replay protection for authenticator codes
- Password check before sensitive changes
- Allowed and blocked email domains
- QR code on the authenticator setup page
- Rate limiter backed by the database

## Version 0.3

- Passkey suggestions in the login field
- Rename sessions and end them one by one
- Email address change with confirmation
- Translated pages

## Version 1.0

- External security audit
- Stable API with a deprecation policy
- Adapters as separate modules, to reduce dependencies

## Not planned

- A web framework. allauth-go remains a set of HTTP handlers.
- A component library. The built-in pages stay simple and replaceable.
