package core

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"
)

// Argon2id parameters (OWASP-recommended profile).
const (
	argonMemory  = 64 * 1024 // 64 MB
	argonTime    = 3
	argonThreads = 2
	argonKeyLen  = 32
	argonSaltLen = 16
)

// HashPassword hashes a plaintext password with Argon2id and returns a
// PHC-formatted string, e.g.
// $argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>.
func HashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return "$argon2id$v=19$m=" + fmt.Sprint(argonMemory) +
		",t=" + fmt.Sprint(argonTime) +
		",p=" + fmt.Sprint(argonThreads) +
		"$" + base64.RawStdEncoding.EncodeToString(salt) +
		"$" + base64.RawStdEncoding.EncodeToString(key), nil
}

// VerifyPassword reports whether the plaintext password matches a
// previously produced PHC hash. Unknown formats fail closed.
func VerifyPassword(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false
	}
	var m, t, p uint32
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}
	if len(want) == 0 || t == 0 || p == 0 || p > 255 {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, t, m, uint8(p), uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

var dummyHash = sync.OnceValue(func() string {
	h, _ := HashPassword(GenerateToken(16))
	return h
})

// FakeVerifyPassword spends the time of a real verification. Call it when
// the account does not exist (or has no password) so that response times
// do not reveal which addresses are registered.
func FakeVerifyPassword(password string) { VerifyPassword(dummyHash(), password) }

// HasPassword reports whether a user has a usable password.
func HasPassword(hash string) bool { return hash != "" }

// GenerateToken returns a URL-safe random token with n bytes of entropy.
func GenerateToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("allauth: crypto/rand failure: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// HashToken returns the hex-encoded SHA-256 digest of a token key.
// Tokens are always stored hashed so that database leaks do not leak
// usable one-time links.
func HashToken(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// GenerateRecoveryCode returns a human-friendly recovery code such as
// 7K4W-92XA (characters chosen to avoid lookalikes and vowels).
func GenerateRecoveryCode() string {
	const alphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		panic("allauth: crypto/rand failure: " + err.Error())
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	code := string(b)
	return code[:5] + "-" + code[5:]
}

// HashRecoveryCode normalizes (upper case, strip dashes) and hashes a
// recovery code for storage.
func HashRecoveryCode(code string) string {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(code), "-", ""))
	return HashToken(norm)
}

// NormalizeEmail lower-cases and trims an email address; all storage
// comparisons are done on the normalized form.
func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// NormalizeUsername trims and lower-cases a username (usernames are
// case-insensitive).
func NormalizeUsername(username string) string {
	return strings.ToLower(strings.TrimSpace(username))
}
