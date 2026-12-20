# Roadmap

## v0.2 — near term

- SAML enterprise login (behind the same social.Provider seam)
- Microsoft Entra ID provider
- PKCE for the OAuth flows
- TOTP replay protection
- Ask for the password again before sensitive changes
- Email domain allow/deny lists
- QR code on the TOTP setup page
- Database-backed rate limiter

## v0.3 — medium term

- WebAuthn PRF / conditional mediation (autofill UI)
- Device-management API (rename/kill individual sessions)
- Account email change flow (double opt-in)
- i18n of embedded templates

## v1.0

- External security audit
- Semantic versioning + deprecation policy
- Split adapter modules (optional downloads) if the dependency
  footprint bothers users

## Non-goals

- Becoming a framework. allauth-go stays a library of http handlers.
- Shipping a UI framework. The embedded templates are intentionally
  minimal and replaceable.
