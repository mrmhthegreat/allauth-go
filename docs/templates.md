# Customizing the pages

The built-in pages are plain HTML with a small style sheet. You can replace
any of them, or only the shared layout.

## Override a template

`opts.Templates` takes a file system with the same file names as the
[built-in templates](https://github.com/mrmhthegreat/allauth-go/tree/main/core/tpl).
Files you leave out keep their built-in version.

```go
//go:embed templates/*.gohtml
var files embed.FS

templates, err := fs.Sub(files, "templates")
if err != nil {
	log.Fatal(err)
}
opts.Templates = templates
```

Start with `base.gohtml`. Changing it restyles every page:

```html
{{define "base.gohtml"}}<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.title}} | {{.site_name}}</title>
  <link rel="stylesheet" href="/static/app.css">
</head>
<body>
  <main>
    <h1>{{.title}}</h1>
    {{with .flash_success}}<p class="success">{{.}}</p>{{end}}
    {{with .flash_error}}<p class="error" role="alert">{{.}}</p>{{end}}
    {{template "content" .}}
  </main>
</body>
</html>{{end}}
```

!!! note "Pages you do not override"
    The built-in pages use the CSS variables `--fg`, `--muted`, `--accent`,
    `--card`, `--border` and `--err`, and class names such as `btn-sm` and
    `badge`. Define them in your style sheet, or override those pages too.

## Write a page

Every other file defines a `content` block. All pages receive `site_name`,
`title`, `csrf_token`, and `flash_success` or `flash_error` when there is a
message. Each form that posts must include the CSRF token:

```html
{{define "content"}}
<form method="post" action="{{.action}}">
  <input type="hidden" name="csrf_token" value="{{.csrf_token}}">
  <label for="email">Email</label>
  <input type="email" id="email" name="email" required>
  <button type="submit">Send reset link</button>
</form>
{{end}}
```

## Template files

| File | Page |
| --- | --- |
| `base.gohtml` | Shared layout |
| `login.gohtml`, `signup.gohtml` | Sign in, sign up |
| `account.gohtml` | Account overview |
| `emails.gohtml` | Email addresses |
| `change_password.gohtml` | Change or set a password |
| `reset_request.gohtml`, `reset_confirm.gohtml` | Password reset |
| `sessions.gohtml` | Signed-in devices |
| `connections.gohtml` | Connected providers |
| `mfa_authenticate.gohtml` | Second-factor prompt |
| `totp_setup.gohtml`, `totp_manage.gohtml` | Authenticator app |
| `recovery_codes.gohtml` | New recovery codes |
| `passkeys.gohtml` | Passkeys |
| `error.gohtml` | Error page |

The built-in file shows which variables a page receives. Pages with passkey
buttons include the browser code with `{{template "passkey_js" .}}`, which is
always available.

Templates are parsed once, in `allauth.New`. A syntax error is returned
there.
