# Sending email

allauth-go sends two kinds of email: confirmation links and password reset
links. By default they are written to the log, which suits development only.

## SMTP

```go
opts.Mailer = core.NewSMTPMailer(
	"smtp.example.com:587",
	os.Getenv("SMTP_USER"),
	os.Getenv("SMTP_PASSWORD"),
	"My App <no-reply@example.com>",
)
```

The connection is upgraded with STARTTLS when the server offers it. Servers
that expect TLS from the first byte, usually on port 465, are not supported.

## An email API or a queue

`core.TemplateMailer` turns a function into a mailer:

```go
opts.Mailer = core.TemplateMailer(func(m core.MailMessage) error {
	return queue.Publish(m)
})
```

| Field | Content |
| --- | --- |
| `To` | Recipient address |
| `Subject` | Subject line, starting with your `SiteName` |
| `Body` | Plain text, including the link |
| `Data["link"]` | The link on its own, for your own HTML email |
| `Data["email"]` | The address the link is for |

!!! tip "Prefer a queue in production"
    Email is sent while the request is being handled. A slow mail server
    slows the response down, and the extra time can reveal that a reset was
    requested for an existing address. A queue avoids both.

Sending errors are logged and not shown to the user.

## Links to your own frontend

Links point to the built-in pages under `BaseURL`. To use pages of your own:

```go
opts.EmailConfirmURL = "https://app.example.com/confirm"
opts.PasswordResetURL = "https://app.example.com/reset"
```

The one-time token is added as `?token=`. The page then sends it to the
[JSON API](headless.md#local-account).
