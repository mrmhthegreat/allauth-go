// Package mfa implements django-allauth's second-factor modules:
// TOTP authenticator apps, recovery codes and FIDO2/WebAuthn passkeys.
package mfa

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	totpStep    = 30
	totpDigits  = 6
	totpDrift   = 1 // allow ±1 step of clock skew
	totpSkewMax = 5
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateSecret creates a fresh 160-bit TOTP secret (base32, no
// padding) suitable for authenticator apps.
func GenerateSecret() string {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic("allauth: crypto/rand failure: " + err.Error())
	}
	return b32.EncodeToString(b)
}

// hotp computes the RFC 4226 code for a counter.
func hotp(secret []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[off])&0x7f)<<24 |
		(uint32(sum[off+1])&0xff)<<16 |
		(uint32(sum[off+2])&0xff)<<8 |
		(uint32(sum[off+3]) & 0xff)
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, code%mod)
}

// CodeFor returns the expected code at time t (used by tests).
func CodeFor(secretBase32 string, t time.Time) (string, error) {
	secret, err := b32.DecodeString(strings.ToUpper(secretBase32))
	if err != nil {
		return "", err
	}
	return hotp(secret, uint64(t.Unix()/totpStep), totpDigits), nil
}

// Verify checks a submitted code against the current and adjacent time
// steps (±totpDrift). Codes are compared in constant time.
func Verify(secretBase32, code string) bool {
	code = strings.TrimSpace(code)
	if len(code) != totpDigits {
		return false
	}
	secret, err := b32.DecodeString(strings.ToUpper(secretBase32))
	if err != nil {
		return false
	}
	now := time.Now().Unix() / totpStep
	for d := int64(-totpDrift); d <= totpDrift; d++ {
		want := hotp(secret, uint64(int64(now)+d), totpDigits)
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

// OTPAuthURL builds the otpauth:// provisioning URI that authenticator
// apps understand.
func OTPAuthURL(issuer, accountName, secret string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(accountName)
	v := url.Values{}
	v.Set("secret", secret)
	v.Set("issuer", issuer)
	v.Set("algorithm", "SHA1")
	v.Set("digits", fmt.Sprint(totpDigits))
	v.Set("period", fmt.Sprint(totpStep))
	return "otpauth://totp/" + label + "?" + v.Encode()
}

// hashNothing keeps sha256 imported for future algorithms.
var _ = sha256.New
