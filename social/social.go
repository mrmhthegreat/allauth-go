// Package social implements third-party (social) account login and
// account connections, mirroring django-allauth's "socialaccount"
// module. Providers are pluggable; five are built in: Google, GitHub,
// Facebook, LinkedIn (OpenID Connect) and a generic OIDC connector.
package social

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"

	"github.com/mrmhthegreat/allauth-go/core"
)

// ProviderConfig supplies client credentials for a provider.
type ProviderConfig struct {
	ClientID     string
	ClientSecret string
	// Scopes optionally overrides the provider defaults.
	Scopes []string
	// Issuer is used by the generic OIDC provider only.
	Issuer string
	// RedirectOverride replaces the computed callback URL.
	RedirectOverride string
	// TrustEmail treats addresses as verified although the provider does
	// not say so. Only set it for an identity provider you control: whoever
	// can pick an address there can sign in to the matching local account.
	TrustEmail bool
}

func (c ProviderConfig) redirect(computed string) string {
	if c.RedirectOverride != "" {
		return c.RedirectOverride
	}
	return computed
}

// ProviderUser is the normalized profile returned by a provider.
type ProviderUser struct {
	Provider      string
	UID           string
	Username      string
	Email         string
	EmailVerified bool
	DisplayName   string
	AvatarURL     string
	Raw           map[string]any
}

// Provider abstracts an OAuth2/OIDC identity source.
type Provider interface {
	Name() string
	AuthCodeURL(state string) string
	FetchUser(ctx context.Context, code string) (*ProviderUser, error)
}

// oauth2Provider is the shared OAuth2 plumbing; each built-in provider
// contributes endpoints, scopes and a profile fetcher.
type oauth2Provider struct {
	name              string
	conf              *oauth2.Config
	trustEmail        bool
	fetch             func(ctx context.Context, c *oauth2.Config, tok *oauth2.Token) (*ProviderUser, error)
	fetchUserOverride func(ctx context.Context, code string) (*ProviderUser, error)
}

func (p *oauth2Provider) Name() string { return p.name }

func (p *oauth2Provider) AuthCodeURL(state string) string {
	return p.conf.AuthCodeURL(state)
}

func (p *oauth2Provider) FetchUser(ctx context.Context, code string) (*ProviderUser, error) {
	if p.fetchUserOverride != nil {
		return p.fetchUserOverride(ctx, code)
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, httpClient)
	tok, err := p.conf.Exchange(ctx, code)
	if err != nil {
		return nil, fmt.Errorf("token exchange failed: %w", err)
	}
	pu, err := p.fetch(ctx, p.conf, tok)
	if err != nil {
		return nil, err
	}
	pu.Provider = p.name
	if p.trustEmail && pu.Email != "" {
		pu.EmailVerified = true
	}
	return pu, nil
}

// httpClient bounds every provider call; a hanging provider must not pin
// request goroutines.
var httpClient = &http.Client{Timeout: 10 * time.Second}

// flexBool decodes true and "true": some identity providers (Amazon
// Cognito, for one) send email_verified as a string.
type flexBool bool

func (b *flexBool) UnmarshalJSON(data []byte) error {
	*b = flexBool(strings.EqualFold(strings.Trim(string(data), `"`), "true"))
	return nil
}

func getJSON(ctx context.Context, client *http.Client, url string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("provider API %s: %s", resp.Status, string(body))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

// Registry holds the active providers.
type Registry struct {
	mu        sync.RWMutex
	providers map[string]Provider
}

func NewRegistry() *Registry {
	return &Registry{providers: map[string]Provider{}}
}

// Register adds a provider.
func (reg *Registry) Register(p Provider) {
	reg.mu.Lock()
	reg.providers[p.Name()] = p
	reg.mu.Unlock()
}

// Get returns a provider by name.
func (reg *Registry) Get(name string) (Provider, bool) {
	reg.mu.RLock()
	defer reg.mu.RUnlock()
	p, ok := reg.providers[name]
	return p, ok
}

// Names lists registered providers in stable order.
func (reg *Registry) Names() []string {
	reg.mu.RLock()
	defer reg.mu.RUnlock()
	names := make([]string, 0, len(reg.providers))
	for n := range reg.providers {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// Service carries the social module.
type Service struct {
	core.Service
	Registry *Registry
	// Login continues after the provider has identified the user and writes
	// the response. The root package wires it to account.Service.Login.
	Login func(w http.ResponseWriter, r *http.Request, userID string)
}

// New builds the social service; providers are registered separately
// via the per-provider constructors and Registry.Register.
func New(d core.Deps, reg *Registry) *Service {
	return &Service{
		Service: core.Service{Store: d.Store, Opts: d.Opts, Templates: d.Templates,
			Responder: core.NewResponder(d.Opts, d.Templates)},
		Registry: reg,
	}
}

// Routes returns the module's route set. The {provider} segment is a
// single path wildcard.
func (s *Service) Routes() []core.RouteDef {
	return []core.RouteDef{
		{Method: "GET", Path: "/social/login/{provider}", JSON: true, Handler: s.LoginBegin},
		{Method: "GET", Path: "/social/login/{provider}/callback", JSON: true, Handler: s.LoginCallback},
		{Method: "POST", Path: "/social/disconnect", JSON: true, Handler: s.Disconnect},
		{Method: "GET", Path: "/social/connections", JSON: true, Handler: s.Connections},
	}
}

// CallbackURL computes the provider redirect URI.
func (s *Service) CallbackURL(p Provider) string {
	return s.CallbackURLFor(p.Name())
}

// CallbackURLFor computes the redirect URI for a provider name.
func (s *Service) CallbackURLFor(name string) string {
	return s.Opts.BaseURL + s.Opts.LinkPrefix() + "/social/login/" + name + "/callback"
}
