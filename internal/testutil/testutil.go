// Package testutil provides shared helpers for allauth-go's own tests.
// It is internal and cannot be imported by library users.
package testutil

import (
	"context"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/mrmhthegreat/allauth-go"
	"github.com/mrmhthegreat/allauth-go/core"
	"github.com/mrmhthegreat/allauth-go/store/mem"
)

// MailCapture is a Mailer that records every message and exposes the
// last one-time token it saw.
type MailCapture struct {
	mu       sync.Mutex
	Messages []core.MailMessage
}

// Send implements core.Mailer.
func (m *MailCapture) Send(msg core.MailMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Messages = append(m.Messages, msg)
	return nil
}

// Count returns the number of captured messages.
func (m *MailCapture) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.Messages)
}

// LastToken returns the token query parameter of the most recent email.
func (m *MailCapture) LastToken() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.Messages) == 0 {
		return ""
	}
	body := m.Messages[len(m.Messages)-1].Body
	for _, line := range strings.Split(body, "\n") {
		if i := strings.Index(line, "token="); i >= 0 {
			return strings.TrimSpace(line[i+len("token="):])
		}
	}
	return ""
}

// Harness assembles an Allauth app over the memory store with a token
// capturing mailer, plus a test server and cookie-jar client.
type Harness struct {
	Allauth *allauth.Allauth
	Store   *mem.Store
	Mailer  *MailCapture
	Server  *httptest.Server
	Client  *http.Client
}

// Opt mutates the config after defaults are applied.
type Opt func(o *core.Options)

// New builds the harness.
func New(mutate ...Opt) *Harness {
	opts := allauth.DefaultConfig()
	opts.BaseURL = "http://app.example"
	opts.CookieSecure = false
	opts.EmailVerification = core.VerificationOptional
	opts.AuthMethod = core.AuthMethodEmailOrUsername
	opts.MFA.Enabled = true
	opts.Passkey.Enabled = true
	opts.Passkey.RPID = "app.example"
	opts.Passkey.RPOrigins = []string{"http://app.example"}
	opts.RateLimitWindow = 5 * 60 * 1000000000
	opts.RateLimitMax = 10
	for _, m := range mutate {
		m(&opts)
	}
	mailer := &MailCapture{}
	opts.Mailer = mailer

	store := mem.New()
	a, err := allauth.New(opts, store)
	if err != nil {
		panic(err)
	}
	srv := httptest.NewServer(a.Handler())
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse // do not follow redirects automatically
	}}
	return &Harness{Allauth: a, Store: store, Mailer: mailer, Server: srv, Client: client}
}

// Close shuts the test server down.
func (h *Harness) Close() { h.Server.Close() }

// API builds an API URL.
func (h *Harness) API(path string) string { return h.Server.URL + "/api/auth" + path }

// HTMLURL builds a browser URL.
func (h *Harness) HTMLURL(path string) string { return h.Server.URL + "/accounts" + path }

// JSONPost posts a JSON body and returns the response.
func (h *Harness) JSONPost(path string, body string) *http.Response {
	return h.Do("POST", h.API(path), "application/json", body)
}

// JSONGet gets an API URL.
func (h *Harness) JSONGet(path string) *http.Response {
	return h.Do("GET", h.API(path), "", "")
}

// Login performs a JSON login and returns the response.
func (h *Harness) Login(login, password string) *http.Response {
	return h.JSONPost("/login", fmt.Sprintf(`{"login":%q,"password":%q}`, login, password))
}

// Do performs a request with the shared client.
func (h *Harness) Do(method, target, contentType, body string) *http.Response {
	var rdr *strings.Reader
	if body == "" {
		rdr = strings.NewReader("")
	} else {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, target, rdr)
	if err != nil {
		panic(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := h.Client.Do(req)
	if err != nil {
		panic(err)
	}
	return resp
}

// Signup creates a user through the public API and returns the id.
func (h *Harness) Signup(username, email, password string) (userID string) {
	resp := h.JSONPost("/signup", fmt.Sprintf(`{"username":%q,"email":%q,"password":%q}`, username, email, password))
	if resp.StatusCode != 201 {
		panic(fmt.Sprintf("signup failed: %d", resp.StatusCode))
	}
	u, err := h.Store.GetUserByUsername(context.Background(), username)
	if err != nil {
		panic(err)
	}
	return u.ID
}

// CSRF fetches the CSRF token out of an HTML form page.
func (h *Harness) CSRF(pageURL string) string {
	resp := h.Do("GET", pageURL, "", "")
	defer resp.Body.Close()
	body := readAll(resp)
	re := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	m := re.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return m[1]
}

// FormPost submits an HTML form with the CSRF token.
func (h *Harness) FormPost(pageURL, actionURL string, form url.Values) *http.Response {
	if form.Get("csrf_token") == "" {
		form.Set("csrf_token", h.CSRF(pageURL))
	}
	return h.Do("POST", actionURL, "application/x-www-form-urlencoded", form.Encode())
}

// NewStore returns an empty in-memory store.
func NewStore() *mem.Store { return mem.New() }
