package sqlcstore

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"

	"github.com/mrmhthegreat/allauth-go/core"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	db, err := sql.Open("sqlite", "file::memory:?cache=private")
	require.NoError(t, err)
	require.NoError(t, Migrate(db))
	return NewStore(db)
}

func TestSQLCUserAndEmailCRUD(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	u := &core.User{ID: "u1", Username: "sara", Password: "hash", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	require.NoError(t, s.CreateUser(ctx, u))

	got, err := s.GetUser(ctx, "u1")
	require.NoError(t, err)
	assert.Equal(t, "sara", got.Username)

	got2, err := s.GetUserByUsername(ctx, "sara")
	require.NoError(t, err)
	assert.Equal(t, "u1", got2.ID)

	last := time.Now()
	u.LastLogin = &last
	u.IsAdmin = true
	require.NoError(t, s.UpdateUser(ctx, u))
	got, _ = s.GetUser(ctx, "u1")
	assert.True(t, got.IsAdmin)
	require.NotNil(t, got.LastLogin)

	e := &core.EmailAddress{ID: "e1", UserID: "u1", Email: "sara@example.com", Primary: true, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	require.NoError(t, s.CreateEmail(ctx, e))

	// Unique email constraint.
	e2 := &core.EmailAddress{ID: "e2", UserID: "u1", Email: "sara@example.com", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	err = s.CreateEmail(ctx, e2)
	assert.ErrorIs(t, err, core.ErrDuplicateEmail, "unique email constraint maps to sentinel")

	fe, err := s.FindEmail(ctx, "sara@example.com")
	require.NoError(t, err)
	assert.True(t, fe.Primary)

	emails, err := s.GetEmailsForUser(ctx, "u1")
	require.NoError(t, err)
	require.Len(t, emails, 1)

	e3 := &core.EmailAddress{ID: "e3", UserID: "u1", Email: "alt@example.com", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	require.NoError(t, s.CreateEmail(ctx, e3))
	list, _ := s.GetEmailsForUser(ctx, "u1")
	assert.Len(t, list, 2)
	// Primary first ordering.
	assert.Equal(t, "sara@example.com", list[0].Email)

	fe.Verified = true
	require.NoError(t, s.UpdateEmail(ctx, fe))
	fe, _ = s.FindEmail(ctx, "sara@example.com")
	assert.True(t, fe.Verified)

	require.NoError(t, s.DeleteEmail(ctx, "e3"))
	_, err = s.GetEmailByID(ctx, "e3")
	assert.ErrorIs(t, err, core.ErrEmailNotFound)
}

func TestSQLCSocialTokensSessions(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now()

	acc := &core.SocialAccount{ID: "s1", UserID: "u1", Provider: "github", UID: "42", ExtraData: map[string]any{"login": "sara"}, CreatedAt: now}
	require.NoError(t, s.CreateSocialAccount(ctx, acc))

	got, err := s.GetSocialAccount(ctx, "github", "42")
	require.NoError(t, err)
	assert.Equal(t, "sara", got.ExtraData["login"])

	list, err := s.GetSocialAccountsForUser(ctx, "u1")
	require.NoError(t, err)
	require.Len(t, list, 1)

	require.NoError(t, s.UpdateSocialAccount(ctx, got))
	require.NoError(t, s.DeleteSocialAccount(ctx, "s1"))
	_, err = s.GetSocialAccount(ctx, "github", "42")
	assert.ErrorIs(t, err, core.ErrSocialNotFound)

	tk := &core.Token{Key: core.HashToken("k"), UserID: "u1", Kind: core.TokenConfirmEmail, Email: "sara@example.com", ExpiresAt: now.Add(time.Hour), CreatedAt: now}
	require.NoError(t, s.CreateToken(ctx, tk))
	tgot, err := s.GetToken(ctx, core.HashToken("k"))
	require.NoError(t, err)
	assert.Equal(t, core.TokenConfirmEmail, tgot.Kind)
	require.NoError(t, s.DeleteTokensForUser(ctx, "u1", core.TokenConfirmEmail))
	_, err = s.GetToken(ctx, core.HashToken("k"))
	assert.ErrorIs(t, err, core.ErrTokenNotFound)

	sess := &core.Session{ID: "se1", UserID: "u1", Data: map[string]string{"a": "1"}, ExpiresAt: now.Add(time.Hour), LastSeenAt: now, CreatedAt: now}
	require.NoError(t, s.CreateSession(ctx, sess))
	sgot, err := s.GetSession(ctx, "se1")
	require.NoError(t, err)
	assert.Equal(t, "1", sgot.Data["a"])

	sgot.Data["a"] = "2"
	require.NoError(t, s.UpdateSession(ctx, sgot))
	sgot, _ = s.GetSession(ctx, "se1")
	assert.Equal(t, "2", sgot.Data["a"])

	s2 := &core.Session{ID: "se2", UserID: "u1", ExpiresAt: now.Add(time.Hour), CreatedAt: now}
	require.NoError(t, s.CreateSession(ctx, s2))
	sessions, _ := s.GetSessionsForUser(ctx, "u1")
	require.Len(t, sessions, 2)

	require.NoError(t, s.DeleteSession(ctx, "se1"))
	require.NoError(t, s.DeleteSessionsForUser(ctx, "u1"))
	sessions, _ = s.GetSessionsForUser(ctx, "u1")
	assert.Empty(t, sessions)
}

func TestSQLCMFACRUD(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now()

	totp := &core.TOTP{UserID: "u1", Secret: "JBSWY3DPEHPK3PXP", Confirmed: false, CreatedAt: now}
	require.NoError(t, s.UpsertTOTP(ctx, totp))
	totp.Confirmed = true
	totp.Secret = "NEW2"
	require.NoError(t, s.UpsertTOTP(ctx, totp)) // upsert path
	got, err := s.GetTOTP(ctx, "u1")
	require.NoError(t, err)
	assert.True(t, got.Confirmed)
	assert.Equal(t, "NEW2", got.Secret)

	require.NoError(t, s.CreateRecoveryCodes(ctx, "u1", []string{"h1", "h2", "h3"}))
	codes, err := s.GetRecoveryCodes(ctx, "u1")
	require.NoError(t, err)
	require.Len(t, codes, 3)
	require.NoError(t, s.MarkRecoveryCodeUsed(ctx, codes[0].ID, now))
	require.NoError(t, s.DeleteRecoveryCodes(ctx, "u1"))
	codes, _ = s.GetRecoveryCodes(ctx, "u1")
	assert.Empty(t, codes)

	pk := &core.Passkey{ID: "p1", UserID: "u1", CredentialID: "cred1", PublicKey: []byte{9, 9}, SignCount: 3, AAGUID: "AA", Name: "TPM", CreatedAt: now}
	require.NoError(t, s.CreatePasskey(ctx, pk))
	pgot, err := s.GetPasskey(ctx, "cred1")
	require.NoError(t, err)
	assert.Equal(t, "TPM", pgot.Name)

	pgot.SignCount = 4
	require.NoError(t, s.UpdatePasskey(ctx, pgot))
	pks, err := s.GetPasskeysForUser(ctx, "u1")
	require.NoError(t, err)
	require.Len(t, pks, 1)

	require.NoError(t, s.DeletePasskey(ctx, "p1"))
	_, err = s.GetPasskey(ctx, "cred1")
	assert.ErrorIs(t, err, core.ErrPasskeyNotFound)

	require.NoError(t, s.DeleteTOTP(ctx, "u1"))
	_, err = s.GetTOTP(ctx, "u1")
	assert.ErrorIs(t, err, core.ErrTOTPNotFound)
}
