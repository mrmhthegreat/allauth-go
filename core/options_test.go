package core

import (
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestClientIP(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.9")
	assert.Equal(t, "192.0.2.1", ClientIP(r, false), "header ignored by default")
	assert.Equal(t, "203.0.113.9", ClientIP(r, true), "only the entry our proxy added counts")
}

func TestValidEmail(t *testing.T) {
	for _, ok := range []string{"a@b.co", "first.last+tag@sub.example.com"} {
		assert.True(t, ValidEmail(ok), ok)
	}
	for _, bad := range []string{"", "a", "a@b", "@b.co", "a@b.", "Name <a@b.co>", "a@b.co,c@d.co", "a@b.co\r\nBcc: x@y.co"} {
		assert.False(t, ValidEmail(bad), bad)
	}
}

func TestVerifyPasswordFailsClosed(t *testing.T) {
	for _, h := range []string{"", "x", "$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$", "$argon2id$v=19$m=64,t=0,p=0$c2FsdHNhbHQ$AAAA"} {
		assert.False(t, VerifyPassword(h, "pw"), h)
	}
}
