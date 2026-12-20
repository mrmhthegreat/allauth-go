package core

import (
	"bytes"
	"fmt"
	"log"
	"mime"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
)

// MailMessage is a transactional email rendered by the library.
type MailMessage struct {
	Subject string
	To      string
	Body    string // plain text body
	// Data carries template context to custom mailers.
	Data map[string]any
}

// Mailer sends messages. Implementations must be safe for concurrent use.
type Mailer interface {
	Send(msg MailMessage) error
}

// LogMailer writes messages to the standard logger. It is the default so
// that development setups never silently drop verification emails.
type LogMailer struct{ Logger *log.Logger }

// NewLogMailer returns a mailer that logs to stderr.
func NewLogMailer() *LogMailer { return &LogMailer{} }

func (m *LogMailer) Send(msg MailMessage) error {
	logger := m.Logger
	if logger == nil {
		logger = log.Default()
	}
	logger.Printf("[allauth] mail to=%s subject=%q\n%s", msg.To, msg.Subject, msg.Body)
	return nil
}

// SMTPMailer sends mail through a plain SMTP server.
type SMTPMailer struct {
	Host     string // e.g. "smtp.example.com:587"
	Username string
	Password string
	From     string
}

// NewSMTPMailer builds an SMTP mailer.
func NewSMTPMailer(host, username, password, from string) *SMTPMailer {
	return &SMTPMailer{Host: host, Username: username, Password: password, From: from}
}

func (m *SMTPMailer) Send(msg MailMessage) error {
	addr := m.Host
	if !strings.Contains(addr, ":") {
		addr += ":587"
	}
	host := addr
	if i := strings.LastIndex(addr, ":"); i > 0 {
		host = addr[:i]
	}
	var auth smtp.Auth
	if m.Username != "" {
		auth = smtp.PlainAuth("", m.Username, m.Password, host)
	}
	// From may carry a display name; the SMTP envelope wants the bare address.
	from, err := mail.ParseAddress(m.From)
	if err != nil {
		return fmt.Errorf("invalid From address %q: %w", m.From, err)
	}
	if strings.ContainsAny(msg.To, "\r\n") {
		return fmt.Errorf("invalid recipient address")
	}
	buf := &bytes.Buffer{}
	fmt.Fprintf(buf, "From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nDate: %s\r\n\r\n%s",
		from.String(), msg.To, mime.QEncoding.Encode("utf-8", msg.Subject), time.Now().Format(time.RFC1123Z), msg.Body)
	return smtp.SendMail(addr, auth, from.Address, []string{msg.To}, buf.Bytes())
}

// TemplateMailer lets the application own all sending (queues, APIs).
type TemplateMailer func(MailMessage) error

func (f TemplateMailer) Send(msg MailMessage) error { return f(msg) }
