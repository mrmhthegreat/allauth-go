package mfa

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// RFC 4226 Appendix D test vectors (HOTP-SHA1, 6 digits) for the shared
// secret "12345678901234567890" (base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ).
var rfc4226 = struct {
	secret string
	codes  []string
}{
	secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
	codes: []string{
		"755224", "287082", "359152", "969429", "338314",
		"254676", "287922", "162583", "399871", "520489",
	},
}

func TestHOTPRFC4226(t *testing.T) {
	for i, want := range rfc4226.codes {
		secret, err := b32.DecodeString(rfc4226.secret)
		require.NoError(t, err)
		got := hotp(secret, uint64(i), 6)
		assert.Equal(t, want, got, "counter %d", i)
	}
}

func TestTOTPGenerateVerify(t *testing.T) {
	secret := GenerateSecret()
	require.Len(t, secret, 32, "160-bit secret is 32 base32 chars")

	// Code for now verifies.
	code, err := CodeFor(secret, time.Now())
	require.NoError(t, err)
	require.Len(t, code, 6)
	assert.True(t, Verify(secret, code), "current code accepted")

	// Codes for adjacent steps verify (clock drift tolerance).
	prev, _ := CodeFor(secret, time.Now().Add(-30*time.Second))
	next, _ := CodeFor(secret, time.Now().Add(30*time.Second))
	assert.True(t, Verify(secret, prev), "-1 step accepted")
	assert.True(t, Verify(secret, next), "+1 step accepted")

	// Far-future codes are rejected.
	far, _ := CodeFor(secret, time.Now().Add(5*time.Minute))
	assert.False(t, Verify(secret, far), "+10 steps rejected")

	// Garbage input is rejected.
	assert.False(t, Verify(secret, "000000x"))
	assert.False(t, Verify("not-base32!!", "123456"))
	assert.False(t, Verify(secret, ""))
}

func TestOTPAuthURL(t *testing.T) {
	u := OTPAuthURL("My Site", "ali@example.com", "JBSWY3DPEHPK3PXP")
	assert.Contains(t, u, "otpauth://totp/")
	assert.Contains(t, u, "secret=JBSWY3DPEHPK3PXP")
	assert.Contains(t, u, "issuer=My+Site")
	assert.Contains(t, u, "period=30")
}
