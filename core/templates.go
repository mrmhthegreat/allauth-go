package core

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"io"
	"io/fs"
)

//go:embed tpl/*.gohtml
var tplFS embed.FS

// TemplateRenderer parses and renders the HTML template set. Each page
// gets its own template set (base + page) so that the per-page
// "content" blocks stay isolated. Supply your own fs.FS via
// Options.Templates to override any file (same file names).
type TemplateRenderer struct {
	sets map[string]*template.Template
}

// All template names in the default set.
const (
	TplBase           = "base.gohtml"
	TplLogin          = "login.gohtml"
	TplSignup         = "signup.gohtml"
	TplMFAAuth        = "mfa_authenticate.gohtml"
	TplTOTPSetup      = "totp_setup.gohtml"
	TplEmails         = "emails.gohtml"
	TplSessions       = "sessions.gohtml"
	TplChangePassword = "change_password.gohtml"
	TplResetRequest   = "reset_request.gohtml"
	TplResetConfirm   = "reset_confirm.gohtml"
	TplMessage        = "message.gohtml"
	TplError          = "error.gohtml"
	TplPasskeys       = "passkeys.gohtml"
	TplAccount        = "account.gohtml"
	TplConnections    = "connections.gohtml"
	TplRecoveryCodes  = "recovery_codes.gohtml"
	TplTOTPManage     = "totp_manage.gohtml"

	// tplPasskeyJS holds the shared WebAuthn browser code.
	tplPasskeyJS = "passkey_js.gohtml"
)

// NewTemplateRenderer builds templates from the override FS or the
// embedded defaults. Overrides replace files by name; any file not
// present in the override falls back to the embedded version.
func NewTemplateRenderer(override fs.FS) (*TemplateRenderer, error) {
	base, err := fs.ReadFile(tplFS, "tpl/"+TplBase)
	if err != nil {
		return nil, err
	}
	if override != nil {
		if b, err := fs.ReadFile(override, TplBase); err == nil {
			base = b
		}
	}
	files := []string{TplLogin, TplSignup, TplMFAAuth, TplTOTPSetup,
		TplEmails, TplSessions, TplChangePassword, TplResetRequest,
		TplResetConfirm, TplMessage, TplError, TplPasskeys,
		TplAccount, TplConnections, TplRecoveryCodes, TplTOTPManage}
	passkeyJS, err := fs.ReadFile(tplFS, "tpl/"+tplPasskeyJS)
	if err != nil {
		return nil, err
	}
	sets := map[string]*template.Template{}
	for _, f := range files {
		content, err := fs.ReadFile(tplFS, "tpl/"+f)
		if err != nil {
			return nil, err
		}
		if override != nil {
			if b, err := fs.ReadFile(override, f); err == nil {
				content = b
			}
		}
		set := template.New(f)
		if _, err := set.New(TplBase).Parse(string(base)); err != nil {
			return nil, fmt.Errorf("parse %s: %w", TplBase, err)
		}
		if _, err := set.New(tplPasskeyJS).Parse(string(passkeyJS)); err != nil {
			return nil, fmt.Errorf("parse %s: %w", tplPasskeyJS, err)
		}
		if _, err := set.Parse(string(content)); err != nil {
			return nil, fmt.Errorf("parse %s: %w", f, err)
		}
		sets[f] = set
	}
	return &TemplateRenderer{sets: sets}, nil
}

// Render writes the named template page (executed over base) with data.
func (tr *TemplateRenderer) Render(w io.Writer, name string, data map[string]any) error {
	if data == nil {
		data = map[string]any{}
	}
	set, ok := tr.sets[name]
	if !ok {
		return fmt.Errorf("unknown template %q", name)
	}
	return set.ExecuteTemplate(w, TplBase, data)
}

// RenderToBuffer renders into memory (handy for testing).
func (tr *TemplateRenderer) RenderToBuffer(name string, data map[string]any) (string, error) {
	var buf bytes.Buffer
	if err := tr.Render(&buf, name, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// SafeHTML marks a string as trusted for template output.
func SafeHTML(s string) template.HTML { return template.HTML(s) }
