package core

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHashPasswordRoundtrip(t *testing.T) {
	hash, err := HashPassword("s3cret-pass")
	require.NoError(t, err)

	assert.True(t, strings.HasPrefix(hash, "$argon2id$v=19$"), "PHC header")
	assert.True(t, VerifyPassword(hash, "s3cret-pass"), "correct password verifies")
	assert.False(t, VerifyPassword(hash, "s3cret-pass "), "wrong password fails")
	assert.False(t, VerifyPassword(hash, ""), "empty password fails")
	assert.False(t, VerifyPassword("garbage", "s3cret-pass"), "garbage hash fails closed")
	assert.False(t, VerifyPassword("", "x"), "empty hash fails closed")
}

func TestHashPasswordUniqueSalts(t *testing.T) {
	h1, _ := HashPassword("same-password")
	h2, _ := HashPassword("same-password")
	assert.NotEqual(t, h1, h2, "salts must differ")
}

func TestPasswordRules(t *testing.T) {
	hash, err := HashPassword("another-one-1")
	require.NoError(t, err)
	assert.True(t, HasPassword(hash))
	assert.False(t, HasPassword(""))
}

func TestTokens(t *testing.T) {
	tok := GenerateToken(32)
	assert.Len(t, tok, 43, "32 bytes -> 43 base64url chars")
	assert.NotEqual(t, tok, GenerateToken(32), "tokens are random")

	h := HashToken(tok)
	assert.Len(t, h, 64, "sha256 hex")
	assert.Equal(t, h, HashToken(tok), "deterministic")
	assert.NotEqual(t, h, HashToken(tok+"x"))
}

func TestRecoveryCodes(t *testing.T) {
	c := GenerateRecoveryCode()
	assert.Regexp(t, `^[2-9A-HJKMNP-Z]{5}-[2-9A-HJKMNP-Z]{5}$`, c)
	assert.NotEqual(t, c, GenerateRecoveryCode())
	assert.NotContains(t, "OIL", strings.ToUpper(c)[:5], "no ambiguous vowels/I/L")

	// HashRecoveryCode is normalization-insensitive.
	assert.Equal(t, HashRecoveryCode("abcde-fghij"), HashRecoveryCode("ABCDEFGHIJ"))
	assert.Equal(t, HashRecoveryCode("abcde-fghij"), HashRecoveryCode(" abcde-FGHIJ "))
	assert.NotEqual(t, HashRecoveryCode("abcde-fghij"), HashRecoveryCode("abcde-fghik"))
	assert.NotContains(t, strings.ToUpper(GenerateRecoveryCode()), "O", "alphabet excludes O")
}

func TestNormalize(t *testing.T) {
	assert.Equal(t, "user@example.com", NormalizeEmail(" User@Example.COM "))
	assert.Equal(t, "ali", NormalizeUsername("  Ali "))
}

func TestValidationErrorHelpers(t *testing.T) {
	ve := NewValidation("email", "unique", "taken")
	assert.True(t, ve.HasField("email"))
	assert.False(t, ve.HasField("username"))
	assert.Len(t, AsValidationError(ve).Errors, 1)
	assert.Equal(t, 400, StatusOf(ve))

	assert.Equal(t, 401, StatusOf(WithStatus(401, ErrNotAuthenticated)))
	assert.Equal(t, 429, StatusOf(ErrRateLimited))
	assert.Equal(t, 404, StatusOf(ErrTokenNotFound))
	assert.Equal(t, 403, StatusOf(ErrCSRF))
}
