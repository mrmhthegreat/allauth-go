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
	"sync"

	"golang.org/x/oauth2"

	"github.com/allauth-go/allauth-go/core"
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
	tok, err := p.conf.Exchange(ctx, code)
	if err != nil {
		return nil, fmt.Errorf("token exchange failed: %w", err)
	}
	pu, err := p.fetch(ctx, p.conf, tok)
	if err != nil {
		return nil, err
	}
	pu.Provider = p.name
	return pu, nil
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
	return json.NewDecoder(resp.Body).Decode(out)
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
	// simple alphabetical order
	for i := 1; i < len(names); i++ {
		for j := i; j > 0 && names[j] < names[j-1]; j-- {
			names[j], names[j-1] = names[j-1], names[j]
		}
	}
	return names
}

// Service carries the social module.
type Service struct {
	core.Service
	Registry *Registry
	// Login completes a login after a successful flow. The root package
	// wires this to the account service.
	Login func(w http.ResponseWriter, r *http.Request, sess *core.Session, userID string) error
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
	return s.Opts.BaseURL + s.Opts.HTMLPrefix + "/social/login/" + p.Name() + "/callback"
}

// CallbackURLFor computes the redirect URI for a provider name.
func (s *Service) CallbackURLFor(name string) string {
	return s.Opts.BaseURL + s.Opts.HTMLPrefix + "/social/login/" + name + "/callback"
}
