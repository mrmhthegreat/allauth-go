package social

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"

	"golang.org/x/oauth2"
)

// NewGoogle builds the Google provider (OpenID Connect endpoints).
func NewGoogle(cfg ProviderConfig, redirectURI string) Provider {
	return &oauth2Provider{
		name: "google",
		conf: &oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  cfg.redirect(redirectURI),
			Scopes:       defaultScopes(cfg.Scopes, "openid", "email", "profile"),
			Endpoint: oauth2.Endpoint{
				AuthURL:  "https://accounts.google.com/o/oauth2/v2/auth",
				TokenURL: "https://oauth2.googleapis.com/token",
			},
		},
		fetch:      fetchGoogle,
		trustEmail: cfg.TrustEmail,
	}
}

func fetchGoogle(ctx context.Context, c *oauth2.Config, tok *oauth2.Token) (*ProviderUser, error) {
	var raw struct {
		Sub           string   `json:"sub"`
		Email         string   `json:"email"`
		EmailVerified flexBool `json:"email_verified"`
		Name          string   `json:"name"`
		Picture       string   `json:"picture"`
	}
	if err := getJSON(ctx, c.Client(ctx, tok), "https://openidconnect.googleapis.com/v1/userinfo", &raw); err != nil {
		return nil, err
	}
	if raw.Sub == "" {
		return nil, fmt.Errorf("google: empty subject")
	}
	return &ProviderUser{
		UID:           raw.Sub,
		Username:      strings.Split(raw.Email, "@")[0],
		Email:         strings.ToLower(raw.Email),
		EmailVerified: bool(raw.EmailVerified),
		DisplayName:   raw.Name,
		AvatarURL:     raw.Picture,
	}, nil
}

// NewGitHub builds the GitHub provider. GitHub hides the email behind a
// separate endpoint, so the fetcher merges both calls.
func NewGitHub(cfg ProviderConfig, redirectURI string) Provider {
	return &oauth2Provider{
		name: "github",
		conf: &oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  cfg.redirect(redirectURI),
			Scopes:       defaultScopes(cfg.Scopes, "read:user", "user:email"),
			Endpoint: oauth2.Endpoint{
				AuthURL:  "https://github.com/login/oauth/authorize",
				TokenURL: "https://github.com/login/oauth/access_token",
			},
		},
		fetch:      fetchGitHub,
		trustEmail: cfg.TrustEmail,
	}
}

var gitHubAPI = "https://api.github.com" // replaced in tests

func fetchGitHub(ctx context.Context, c *oauth2.Config, tok *oauth2.Token) (*ProviderUser, error) {
	client := c.Client(ctx, tok)
	var raw struct {
		ID        int64  `json:"id"`
		Login     string `json:"login"`
		Name      string `json:"name"`
		AvatarURL string `json:"avatar_url"`
		Email     string `json:"email"`
	}
	if err := getJSON(ctx, client, gitHubAPI+"/user", &raw); err != nil {
		return nil, err
	}
	// The profile email is whatever the user chose to show publicly. Only
	// the emails endpoint says which address is primary and verified.
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	email, verified := strings.ToLower(raw.Email), false
	if err := getJSON(ctx, client, gitHubAPI+"/user/emails", &emails); err == nil {
		for _, e := range emails {
			if e.Primary {
				email, verified = strings.ToLower(e.Email), e.Verified
			}
		}
	}
	if raw.ID == 0 {
		return nil, fmt.Errorf("github: empty id")
	}
	return &ProviderUser{
		UID:           fmt.Sprintf("%d", raw.ID),
		Username:      raw.Login,
		Email:         email,
		EmailVerified: verified,
		DisplayName:   raw.Name,
		AvatarURL:     raw.AvatarURL,
	}, nil
}

// NewFacebook builds the Facebook provider (Graph API v19.0).
func NewFacebook(cfg ProviderConfig, redirectURI string) Provider {
	return &oauth2Provider{
		name: "facebook",
		conf: &oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  cfg.redirect(redirectURI),
			Scopes:       defaultScopes(cfg.Scopes, "email", "public_profile"),
			Endpoint: oauth2.Endpoint{
				AuthURL:  "https://www.facebook.com/v19.0/dialog/oauth",
				TokenURL: "https://graph.facebook.com/v19.0/oauth/access_token",
			},
		},
		fetch:      fetchFacebook,
		trustEmail: cfg.TrustEmail,
	}
}

func fetchFacebook(ctx context.Context, c *oauth2.Config, tok *oauth2.Token) (*ProviderUser, error) {
	var raw struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Email   string `json:"email"`
		Picture struct {
			Data struct {
				URL string `json:"url"`
			} `json:"data"`
		} `json:"picture"`
	}
	url := "https://graph.facebook.com/v19.0/me?fields=id,name,email,picture.type(large)"
	if err := getJSON(ctx, c.Client(ctx, tok), url, &raw); err != nil {
		return nil, err
	}
	if raw.ID == "" {
		return nil, fmt.Errorf("facebook: empty id")
	}
	return &ProviderUser{
		UID:      raw.ID,
		Username: strings.Split(raw.Email, "@")[0],
		Email:    strings.ToLower(raw.Email),
		// Facebook does not say whether the address was verified, so it is
		// treated as unverified; see ProviderConfig.TrustEmail.
		DisplayName: raw.Name,
		AvatarURL:   raw.Picture.Data.URL,
	}, nil
}

// NewLinkedIn builds the LinkedIn provider (OpenID Connect since 2023).
func NewLinkedIn(cfg ProviderConfig, redirectURI string) Provider {
	return &oauth2Provider{
		name: "linkedin",
		conf: &oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  cfg.redirect(redirectURI),
			Scopes:       defaultScopes(cfg.Scopes, "openid", "profile", "email"),
			Endpoint: oauth2.Endpoint{
				AuthURL:  "https://www.linkedin.com/oauth/v2/authorization",
				TokenURL: "https://www.linkedin.com/oauth/v2/accessToken",
			},
		},
		fetch:      fetchLinkedIn,
		trustEmail: cfg.TrustEmail,
	}
}

func fetchLinkedIn(ctx context.Context, c *oauth2.Config, tok *oauth2.Token) (*ProviderUser, error) {
	var raw struct {
		Sub           string   `json:"sub"`
		Email         string   `json:"email"`
		EmailVerified flexBool `json:"email_verified"`
		Name          string   `json:"name"`
		Picture       string   `json:"picture"`
	}
	if err := getJSON(ctx, c.Client(ctx, tok), "https://api.linkedin.com/v2/userinfo", &raw); err != nil {
		return nil, err
	}
	if raw.Sub == "" {
		return nil, fmt.Errorf("linkedin: empty subject")
	}
	return &ProviderUser{
		UID:           raw.Sub,
		Username:      strings.Split(raw.Email, "@")[0],
		Email:         strings.ToLower(raw.Email),
		EmailVerified: bool(raw.EmailVerified),
		DisplayName:   raw.Name,
		AvatarURL:     raw.Picture,
	}, nil
}

// --- Generic OIDC connector -------------------------------------------

type discoveryDoc struct {
	Issuer      string `json:"issuer"`
	AuthURL     string `json:"authorization_endpoint"`
	TokenURL    string `json:"token_endpoint"`
	UserinfoURL string `json:"userinfo_endpoint"`
}

var discCache sync.Map // issuer -> discoveryDoc

// oidcProvider is the generic OpenID Connect connector. The discovery
// document (issuer + /.well-known/openid-configuration) is fetched once
// and cached per issuer. Works with Auth0, Keycloak, Zitadel, Okta and
// any other OIDC identity provider.
type oidcProvider struct {
	name        string
	issuer      string
	cfg         ProviderConfig
	redirectURI string
}

// NewOIDC builds a provider for any OIDC identity provider.
func NewOIDC(name string, cfg ProviderConfig, redirectURI string) Provider {
	return &oidcProvider{
		name:        name,
		issuer:      strings.TrimRight(cfg.Issuer, "/"),
		cfg:         cfg,
		redirectURI: cfg.redirect(redirectURI),
	}
}

func (p *oidcProvider) Name() string { return p.name }

func (p *oidcProvider) conf(doc discoveryDoc) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     p.cfg.ClientID,
		ClientSecret: p.cfg.ClientSecret,
		RedirectURL:  p.redirectURI,
		Scopes:       defaultScopes(p.cfg.Scopes, "openid", "email", "profile"),
		Endpoint:     oauth2.Endpoint{AuthURL: doc.AuthURL, TokenURL: doc.TokenURL},
	}
}

func (p *oidcProvider) AuthCodeURL(state string) string {
	doc, err := loadDiscovery(context.Background(), p.issuer)
	if err != nil {
		log.Printf("allauth: %s: %v", p.name, err)
		return ""
	}
	return p.conf(doc).AuthCodeURL(state)
}

func (p *oidcProvider) FetchUser(ctx context.Context, code string) (*ProviderUser, error) {
	ctx = context.WithValue(ctx, oauth2.HTTPClient, httpClient)
	doc, err := loadDiscovery(ctx, p.issuer)
	if err != nil {
		return nil, err
	}
	conf := p.conf(doc)
	tok, err := conf.Exchange(ctx, code)
	if err != nil {
		return nil, fmt.Errorf("token exchange failed: %w", err)
	}
	var raw struct {
		Sub           string   `json:"sub"`
		Email         string   `json:"email"`
		EmailVerified flexBool `json:"email_verified"`
		Name          string   `json:"name"`
		PreferredUser string   `json:"preferred_username"`
		Picture       string   `json:"picture"`
	}
	if err := getJSON(ctx, conf.Client(ctx, tok), doc.UserinfoURL, &raw); err != nil {
		return nil, err
	}
	if raw.Sub == "" {
		return nil, fmt.Errorf("%s: empty subject", p.name)
	}
	username := raw.PreferredUser
	if username == "" && raw.Email != "" {
		username = strings.Split(raw.Email, "@")[0]
	}
	return &ProviderUser{
		Provider:      p.name,
		UID:           raw.Sub,
		Username:      username,
		Email:         strings.ToLower(raw.Email),
		EmailVerified: bool(raw.EmailVerified) || (p.cfg.TrustEmail && raw.Email != ""),
		DisplayName:   raw.Name,
		AvatarURL:     raw.Picture,
	}, nil
}

func loadDiscovery(ctx context.Context, issuer string) (discoveryDoc, error) {
	if d, ok := discCache.Load(issuer); ok {
		return d.(discoveryDoc), nil
	}
	var doc discoveryDoc
	if err := getJSON(ctx, httpClient, issuer+"/.well-known/openid-configuration", &doc); err != nil {
		return doc, fmt.Errorf("OIDC discovery failed: %w", err)
	}
	if strings.TrimRight(doc.Issuer, "/") != issuer {
		return doc, fmt.Errorf("OIDC discovery: issuer is %q, want %q", doc.Issuer, issuer)
	}
	if doc.AuthURL == "" || doc.TokenURL == "" || doc.UserinfoURL == "" {
		return doc, fmt.Errorf("OIDC discovery: %s lacks a required endpoint", issuer)
	}
	discCache.Store(issuer, doc)
	return doc, nil
}

func defaultScopes(scopes []string, def ...string) []string {
	if len(scopes) > 0 {
		return scopes
	}
	return def
}
