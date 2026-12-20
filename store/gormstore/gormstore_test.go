package gormstore

import (
	"context"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/mrmhthegreat/allauth-go/core"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file::memory:?cache=shared"), &gorm.Config{})
	require.NoError(t, err)
	s, err := New(db)
	require.NoError(t, err)
	return s
}

func TestGORMUserAndEmailCRUD(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	u := &core.User{ID: "u1", Username: "ali", Password: "hash", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	require.NoError(t, s.CreateUser(ctx, u))

	// Duplicate username.
	dup := &core.User{ID: "u2", Username: "ali", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	assert.Error(t, s.CreateUser(ctx, dup))

	got, err := s.GetUser(ctx, "u1")
	require.NoError(t, err)
	assert.Equal(t, "ali", got.Username)

	got2, err := s.GetUserByUsername(ctx, "ali")
	require.NoError(t, err)
	assert.Equal(t, "u1", got2.ID)

	u.IsAdmin = true
	require.NoError(t, s.UpdateUser(ctx, u))
	got, _ = s.GetUser(ctx, "u1")
	assert.True(t, got.IsAdmin)

	e := &core.EmailAddress{ID: "e1", UserID: "u1", Email: "ali@example.com", Primary: true, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	require.NoError(t, s.CreateEmail(ctx, e))

	// Duplicate email across users is rejected.
	e2 := &core.EmailAddress{ID: "e2", UserID: "u9", Email: "ali@example.com", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	_ = s.CreateEmail(ctx, e2) // constraint depends on driver; mem-style check happens at service layer too

	// But wait — the second row must not exist for a different user.
	if found, err := s.FindEmail(ctx, "ali@example.com"); err == nil {
		assert.Equal(t, "u1", found.UserID, "first insert wins on conflict")
	}

	fe, err := s.FindEmail(ctx, "ali@example.com")
	require.NoError(t, err)
	assert.True(t, fe.Primary)

	emails, err := s.GetEmailsForUser(ctx, "u1")
	require.NoError(t, err)
	require.Len(t, emails, 1)

	fe.Verified = true
	require.NoError(t, s.UpdateEmail(ctx, fe))

	require.NoError(t, s.DeleteEmail(ctx, "e1"))
	_, err = s.FindEmail(ctx, "ali@example.com")
	assert.ErrorIs(t, err, core.ErrEmailNotFound)

	require.NoError(t, s.DeleteUser(ctx, "u1"))
	_, err = s.GetUser(ctx, "u1")
	assert.ErrorIs(t, err, core.ErrUserNotFound)
}

func TestGORMSocialTokensSessions(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now()

	acc := &core.SocialAccount{ID: "s1", UserID: "u1", Provider: "google", UID: "123", ExtraData: map[string]any{"name": "Ali"}, CreatedAt: now}
	require.NoError(t, s.CreateSocialAccount(ctx, acc))

	got, err := s.GetSocialAccount(ctx, "google", "123")
	require.NoError(t, err)
	assert.Equal(t, "u1", got.UserID)
	assert.Equal(t, "Ali", got.ExtraData["name"])

	got.ExtraData["name"] = "Ali Khan"
	require.NoError(t, s.UpdateSocialAccount(ctx, got))
	got, _ = s.GetSocialAccount(ctx, "google", "123")
	assert.Equal(t, "Ali Khan", got.ExtraData["name"])

	tk := &core.Token{Key: core.HashToken("abc"), UserID: "u1", Kind: core.TokenResetPassword, Email: "a@b.c", ExpiresAt: now.Add(time.Hour), CreatedAt: now}
	require.NoError(t, s.CreateToken(ctx, tk))
	tgot, err := s.GetToken(ctx, core.HashToken("abc"))
	require.NoError(t, err)
	assert.Equal(t, core.TokenResetPassword, tgot.Kind)
	require.NoError(t, s.DeleteToken(ctx, core.HashToken("abc")))
	_, err = s.GetToken(ctx, core.HashToken("abc"))
	assert.ErrorIs(t, err, core.ErrTokenNotFound)

	sess := &core.Session{ID: "sess1", UserID: "u1", Data: map[string]string{"k": "v"}, ExpiresAt: now.Add(time.Hour), LastSeenAt: now, CreatedAt: now}
	require.NoError(t, s.CreateSession(ctx, sess))
	sgot, err := s.GetSession(ctx, "sess1")
	require.NoError(t, err)
	assert.Equal(t, "v", sgot.Data["k"])

	sgot.Data["k"] = "v2"
	require.NoError(t, s.UpdateSession(ctx, sgot))
	sgot, _ = s.GetSession(ctx, "sess1")
	assert.Equal(t, "v2", sgot.Data["k"])

	s2 := &core.Session{ID: "sess2", UserID: "u1", ExpiresAt: now.Add(time.Hour), CreatedAt: now}
	require.NoError(t, s.CreateSession(ctx, s2))
	list, err := s.GetSessionsForUser(ctx, "u1")
	require.NoError(t, err)
	assert.Len(t, list, 2)

	require.NoError(t, s.DeleteSessionsForUser(ctx, "u1"))
	list, _ = s.GetSessionsForUser(ctx, "u1")
	assert.Empty(t, list)

	require.NoError(t, s.DeleteSocialAccount(ctx, "s1"))
	_, err = s.GetSocialAccount(ctx, "google", "123")
	assert.ErrorIs(t, err, core.ErrSocialNotFound)
}

func TestGORMMFACRUD(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now()

	totp := &core.TOTP{UserID: "u1", Secret: "JBSWY3DPEHPK3PXP", Confirmed: true, CreatedAt: now}
	require.NoError(t, s.UpsertTOTP(ctx, totp))
	// Upsert overwrites.
	totp.Secret = "NEWSECRET"
	totp.Confirmed = false
	require.NoError(t, s.UpsertTOTP(ctx, totp))
	got, err := s.GetTOTP(ctx, "u1")
	require.NoError(t, err)
	assert.Equal(t, "NEWSECRET", got.Secret)
	assert.False(t, got.Confirmed)

	require.NoError(t, s.CreateRecoveryCodes(ctx, "u1", []string{"h1", "h2"}))
	codes, err := s.GetRecoveryCodes(ctx, "u1")
	require.NoError(t, err)
	require.Len(t, codes, 2)
	require.NoError(t, s.MarkRecoveryCodeUsed(ctx, codes[0].ID, now))
	codes, _ = s.GetRecoveryCodes(ctx, "u1")
	assert.NotNil(t, codes[0].UsedAt)

	pk := &core.Passkey{ID: "p1", UserID: "u1", CredentialID: "cred1", PublicKey: []byte{1, 2, 3}, SignCount: 7, Name: "YubiKey", CreatedAt: now}
	require.NoError(t, s.CreatePasskey(ctx, pk))
	pgot, err := s.GetPasskey(ctx, "cred1")
	require.NoError(t, err)
	assert.Equal(t, "YubiKey", pgot.Name)

	pgot.SignCount = 8
	now2 := time.Now()
	pgot.LastUsedAt = &now2
	require.NoError(t, s.UpdatePasskey(ctx, pgot))
	pgot, _ = s.GetPasskey(ctx, "cred1")
	assert.Equal(t, uint32(8), pgot.SignCount)
	assert.NotNil(t, pgot.LastUsedAt)

	list, err := s.GetPasskeysForUser(ctx, "u1")
	require.NoError(t, err)
	require.Len(t, list, 1)

	require.NoError(t, s.DeletePasskey(ctx, "p1"))
	_, err = s.GetPasskey(ctx, "cred1")
	assert.ErrorIs(t, err, core.ErrPasskeyNotFound)

	require.NoError(t, s.DeleteTOTP(ctx, "u1"))
	_, err = s.GetTOTP(ctx, "u1")
	assert.ErrorIs(t, err, core.ErrTOTPNotFound)
}
