// Package storetest is the behavior every core.Storer must share.
package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mrmhthegreat/allauth-go/core"
)

// Run checks an empty store against the contract.
func Run(t *testing.T, s core.Storer) {
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)

	u := &core.User{ID: "u1", Username: "ali", Password: "h", CreatedAt: now, UpdatedAt: now}
	require.NoError(t, s.CreateUser(ctx, u))
	u.Username = "mutated"
	got, err := s.GetUser(ctx, "u1")
	require.NoError(t, err)
	assert.Equal(t, "ali", got.Username, "the store must not share memory with callers")
	assert.ErrorIs(t, s.CreateUser(ctx, &core.User{ID: "u2", Username: "ali"}), core.ErrDuplicateUsername)
	_, err = s.GetUser(ctx, "nope")
	assert.ErrorIs(t, err, core.ErrUserNotFound)

	require.NoError(t, s.CreateEmail(ctx, &core.EmailAddress{ID: "e1", UserID: "u1", Email: "old@x.io", CreatedAt: now}))
	require.NoError(t, s.CreateEmail(ctx, &core.EmailAddress{ID: "e2", UserID: "u1", Email: "main@x.io", Primary: true, CreatedAt: now.Add(time.Minute)}))
	assert.ErrorIs(t, s.CreateEmail(ctx, &core.EmailAddress{ID: "e3", UserID: "u9", Email: "main@x.io"}), core.ErrDuplicateEmail)
	emails, err := s.GetEmailsForUser(ctx, "u1")
	require.NoError(t, err)
	require.Len(t, emails, 2)
	assert.Equal(t, "main@x.io", emails[0].Email, "primary first")

	acc := &core.SocialAccount{ID: "s1", UserID: "u1", Provider: "github", UID: "7", ExtraData: map[string]any{"a": "b"}, CreatedAt: now}
	require.NoError(t, s.CreateSocialAccount(ctx, acc))
	assert.ErrorIs(t, s.CreateSocialAccount(ctx, &core.SocialAccount{ID: "s2", UserID: "u2", Provider: "github", UID: "7"}), core.ErrSocialExists)

	require.NoError(t, s.CreateToken(ctx, &core.Token{Key: "k1", UserID: "u1", Kind: core.TokenResetPassword, ExpiresAt: now}))
	require.NoError(t, s.CreateToken(ctx, &core.Token{Key: "k2", UserID: "u1", Kind: core.TokenConfirmEmail, ExpiresAt: now}))
	require.NoError(t, s.DeleteTokensForUser(ctx, "u1", core.TokenResetPassword))
	_, err = s.GetToken(ctx, "k1")
	assert.ErrorIs(t, err, core.ErrTokenNotFound)
	_, err = s.GetToken(ctx, "k2")
	require.NoError(t, err)
	require.NoError(t, s.DeleteTokensForUser(ctx, "u1", ""))
	_, err = s.GetToken(ctx, "k2")
	assert.ErrorIs(t, err, core.ErrTokenNotFound)

	sess := &core.Session{ID: "c1", UserID: "u1", Data: map[string]string{"a": "1"}, ExpiresAt: now.Add(time.Hour), CreatedAt: now}
	require.NoError(t, s.CreateSession(ctx, sess))
	sess.Set("a", "2")
	stored, err := s.GetSession(ctx, "c1")
	require.NoError(t, err)
	assert.Equal(t, "1", stored.Get("a"), "session data must be copied")
	require.NoError(t, s.DeleteSession(ctx, "c1"))
	_ = s.UpdateSession(ctx, sess)
	_, err = s.GetSession(ctx, "c1")
	assert.ErrorIs(t, err, core.ErrSessionNotFound, "updating must not revive a revoked session")

	require.NoError(t, s.UpsertTOTP(ctx, &core.TOTP{UserID: "u1", Secret: "S", CreatedAt: now}))
	require.NoError(t, s.UpsertTOTP(ctx, &core.TOTP{UserID: "u1", Secret: "S", Confirmed: true, CreatedAt: now}))
	totp, err := s.GetTOTP(ctx, "u1")
	require.NoError(t, err)
	assert.True(t, totp.Confirmed)

	require.NoError(t, s.CreateRecoveryCodes(ctx, "u1", []string{"h1", "h2"}))
	codes, err := s.GetRecoveryCodes(ctx, "u1")
	require.NoError(t, err)
	require.Len(t, codes, 2)
	require.NoError(t, s.MarkRecoveryCodeUsed(ctx, codes[0].ID, now))
	assert.ErrorIs(t, s.MarkRecoveryCodeUsed(ctx, codes[0].ID, now), core.ErrRecoveryCodeNotFound, "single use")

	pk := &core.Passkey{ID: "p1", UserID: "u1", CredentialID: "cred", PublicKey: []byte{1}, BackupEligible: true, CreatedAt: now}
	require.NoError(t, s.CreatePasskey(ctx, pk))
	pk.SignCount, pk.BackupState = 5, true
	require.NoError(t, s.UpdatePasskey(ctx, pk))
	gotPK, err := s.GetPasskey(ctx, "cred")
	require.NoError(t, err)
	assert.Equal(t, uint32(5), gotPK.SignCount)
	assert.True(t, gotPK.BackupEligible && gotPK.BackupState)
	require.NoError(t, s.DeletePasskey(ctx, "p1"))
	pks, err := s.GetPasskeysForUser(ctx, "u1")
	require.NoError(t, err)
	assert.Empty(t, pks)
}
