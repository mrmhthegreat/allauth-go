// Package gormstore implements core.Storer on top of GORM (any driver:
// SQLite, Postgres, MySQL, SQL Server).
package gormstore

import (
	"context"
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/mrmhthegreat/allauth-go/core"
)

// User is the GORM model for core.User.
type User struct {
	ID        string `gorm:"primaryKey;size:36"`
	Username  string `gorm:"uniqueIndex;size:150"`
	Password  string `gorm:"size:255"`
	IsAdmin   bool   `gorm:"default:false"`
	LastLogin *time.Time
	CreatedAt time.Time
	UpdatedAt time.Time
}

// EmailAddress is the GORM model for core.EmailAddress.
type EmailAddress struct {
	ID        string `gorm:"primaryKey;size:36"`
	UserID    string `gorm:"index;size:36"`
	Email     string `gorm:"uniqueIndex;size:320"`
	Verified  bool
	Primary   bool
	CreatedAt time.Time
	UpdatedAt time.Time
}

// SocialAccount is the GORM model for core.SocialAccount.
type SocialAccount struct {
	ID        string   `gorm:"primaryKey;size:36"`
	UserID    string   `gorm:"index;size:36"`
	Provider  string   `gorm:"uniqueIndex:idx_social_uid;size:50"`
	UID       string   `gorm:"uniqueIndex:idx_social_uid;size:255"`
	ExtraData ExtraMap `gorm:"type:text"`
	CreatedAt time.Time
}

// Token is the GORM model for core.Token.
type Token struct {
	Key       string `gorm:"primaryKey;size:64"`
	UserID    string `gorm:"index;size:36"`
	Kind      string `gorm:"size:40"`
	Email     string `gorm:"size:320"`
	ExpiresAt time.Time
	UsedAt    *time.Time
	CreatedAt time.Time
}

// Session is the GORM model for core.Session.
type Session struct {
	ID             string    `gorm:"primaryKey;size:64"`
	UserID         string    `gorm:"index;size:36"`
	ImpersonatorID string    `gorm:"size:36"`
	Agent          string    `gorm:"size:250"`
	IP             string    `gorm:"size:64"`
	Data           Map       `gorm:"type:text"`
	ExpiresAt      time.Time `gorm:"index"`
	LastSeenAt     time.Time
	CreatedAt      time.Time
}

// TOTP is the GORM model for core.TOTP.
type TOTP struct {
	UserID    string `gorm:"primaryKey;size:36"`
	Secret    string `gorm:"size:64"`
	Confirmed bool
	CreatedAt time.Time
}

// RecoveryCode is the GORM model for core.RecoveryCode.
type RecoveryCode struct {
	ID        string `gorm:"primaryKey;size:36"`
	UserID    string `gorm:"index;size:36"`
	CodeHash  string `gorm:"size:64"`
	UsedAt    *time.Time
	CreatedAt time.Time
}

// Passkey is the GORM model for core.Passkey.
type Passkey struct {
	ID              string `gorm:"primaryKey;size:36"`
	UserID          string `gorm:"index;size:36"`
	CredentialID    string `gorm:"uniqueIndex;size:255"`
	PublicKey       []byte
	AttestationType string
	Transport       string
	AAGUID          string `gorm:"size:64"`
	SignCount       uint32
	CloneWarning    bool
	BackupEligible  bool
	BackupState     bool
	Name            string
	CreatedAt       time.Time
	LastUsedAt      *time.Time
}

// AllModels lists every model for AutoMigrate.
func AllModels() []any {
	return []any{
		&User{}, &EmailAddress{}, &SocialAccount{}, &Token{},
		&Session{}, &TOTP{}, &RecoveryCode{}, &Passkey{},
	}
}

// Store implements core.Storer via GORM.
type Store struct{ DB *gorm.DB }

// New builds the store and auto-migrates the schema.
func New(db *gorm.DB) (*Store, error) {
	if err := db.AutoMigrate(AllModels()...); err != nil {
		return nil, err
	}
	return &Store{DB: db}, nil
}

// NewWithoutMigration builds the store assuming the schema exists.
func NewWithoutMigration(db *gorm.DB) *Store { return &Store{DB: db} }

var _ core.Storer = (*Store)(nil)

func notFound(err error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return core.ErrUserNotFound
	}
	return err
}

func mapErr(err error, sentinel error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return sentinel
	}
	return err
}

func (s *Store) CreateUser(ctx context.Context, u *core.User) error {
	row := User{
		ID: u.ID, Username: u.Username, Password: u.Password,
		IsAdmin: u.IsAdmin, LastLogin: u.LastLogin,
		CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt,
	}
	if err := s.DB.WithContext(ctx).Create(&row).Error; err != nil {
		return dupErr(err, core.ErrDuplicateUsername)
	}
	return nil
}

func (s *Store) GetUser(ctx context.Context, id string) (*core.User, error) {
	var row User
	if err := s.DB.WithContext(ctx).First(&row, "id = ?", id).Error; err != nil {
		return nil, notFound(err)
	}
	return &core.User{
		ID: row.ID, Username: row.Username, Password: row.Password,
		IsAdmin: row.IsAdmin, LastLogin: row.LastLogin,
		CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt,
	}, nil
}

func (s *Store) GetUserByUsername(ctx context.Context, username string) (*core.User, error) {
	var row User
	if err := s.DB.WithContext(ctx).First(&row, "username = ?", username).Error; err != nil {
		return nil, notFound(err)
	}
	return &core.User{
		ID: row.ID, Username: row.Username, Password: row.Password,
		IsAdmin: row.IsAdmin, LastLogin: row.LastLogin,
		CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt,
	}, nil
}

func (s *Store) UpdateUser(ctx context.Context, u *core.User) error {
	return s.DB.WithContext(ctx).Model(&User{}).Where("id = ?", u.ID).Updates(map[string]any{
		"username":   u.Username,
		"password":   u.Password,
		"is_admin":   u.IsAdmin,
		"last_login": u.LastLogin,
		"updated_at": time.Now(),
	}).Error
}

func (s *Store) DeleteUser(ctx context.Context, id string) error {
	return s.DB.WithContext(ctx).Delete(&User{}, "id = ?", id).Error
}

func (s *Store) CreateEmail(ctx context.Context, e *core.EmailAddress) error {
	row := EmailAddress{
		ID: e.ID, UserID: e.UserID, Email: e.Email,
		Verified: e.Verified, Primary: e.Primary,
		CreatedAt: e.CreatedAt, UpdatedAt: e.UpdatedAt,
	}
	if err := s.DB.WithContext(ctx).Create(&row).Error; err != nil {
		return dupErr(err, core.ErrDuplicateEmail)
	}
	return nil
}

func (s *Store) GetEmail(ctx context.Context, userID, email string) (*core.EmailAddress, error) {
	var row EmailAddress
	if err := s.DB.WithContext(ctx).First(&row, "user_id = ? AND email = ?", userID, email).Error; err != nil {
		return nil, mapErr(err, core.ErrEmailNotFound)
	}
	return emailOut(row), nil
}

func (s *Store) GetEmailByID(ctx context.Context, id string) (*core.EmailAddress, error) {
	var row EmailAddress
	if err := s.DB.WithContext(ctx).First(&row, "id = ?", id).Error; err != nil {
		return nil, mapErr(err, core.ErrEmailNotFound)
	}
	return emailOut(row), nil
}

func (s *Store) FindEmail(ctx context.Context, email string) (*core.EmailAddress, error) {
	var row EmailAddress
	if err := s.DB.WithContext(ctx).First(&row, "email = ?", email).Error; err != nil {
		return nil, mapErr(err, core.ErrEmailNotFound)
	}
	return emailOut(row), nil
}

func (s *Store) GetEmailsForUser(ctx context.Context, userID string) ([]core.EmailAddress, error) {
	var rows []EmailAddress
	if err := s.DB.WithContext(ctx).Where("user_id = ?", userID).Order(clause.OrderBy{Columns: []clause.OrderByColumn{
		{Column: clause.Column{Name: "primary"}, Desc: true}, {Column: clause.Column{Name: "created_at"}}}}).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]core.EmailAddress, len(rows))
	for i, r := range rows {
		out[i] = *emailOut(r)
	}
	return out, nil
}

func (s *Store) UpdateEmail(ctx context.Context, e *core.EmailAddress) error {
	return s.DB.WithContext(ctx).Model(&EmailAddress{}).Where("id = ?", e.ID).Updates(map[string]any{
		"verified":   e.Verified,
		"primary":    e.Primary,
		"updated_at": time.Now(),
	}).Error
}

func (s *Store) DeleteEmail(ctx context.Context, id string) error {
	return s.DB.WithContext(ctx).Delete(&EmailAddress{}, "id = ?", id).Error
}

func (s *Store) GetSocialAccount(ctx context.Context, provider, uid string) (*core.SocialAccount, error) {
	var row SocialAccount
	if err := s.DB.WithContext(ctx).First(&row, "provider = ? AND uid = ?", provider, uid).Error; err != nil {
		return nil, mapErr(err, core.ErrSocialNotFound)
	}
	return &core.SocialAccount{
		ID: row.ID, UserID: row.UserID, Provider: row.Provider,
		UID: row.UID, ExtraData: row.ExtraData, CreatedAt: row.CreatedAt,
	}, nil
}

func (s *Store) GetSocialAccountsForUser(ctx context.Context, userID string) ([]core.SocialAccount, error) {
	var rows []SocialAccount
	if err := s.DB.WithContext(ctx).Where("user_id = ?", userID).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]core.SocialAccount, len(rows))
	for i, r := range rows {
		out[i] = core.SocialAccount{
			ID: r.ID, UserID: r.UserID, Provider: r.Provider,
			UID: r.UID, ExtraData: r.ExtraData, CreatedAt: r.CreatedAt,
		}
	}
	return out, nil
}

func (s *Store) CreateSocialAccount(ctx context.Context, a *core.SocialAccount) error {
	row := SocialAccount{
		ID: a.ID, UserID: a.UserID, Provider: a.Provider,
		UID: a.UID, ExtraData: ExtraMap(a.ExtraData), CreatedAt: a.CreatedAt,
	}
	if err := s.DB.WithContext(ctx).Create(&row).Error; err != nil {
		return dupErr(err, core.ErrSocialExists)
	}
	return nil
}

func (s *Store) UpdateSocialAccount(ctx context.Context, a *core.SocialAccount) error {
	return s.DB.WithContext(ctx).Model(&SocialAccount{}).Where("id = ?", a.ID).
		Update("extra_data", ExtraMap(a.ExtraData)).Error
}

func (s *Store) DeleteSocialAccount(ctx context.Context, id string) error {
	return s.DB.WithContext(ctx).Delete(&SocialAccount{}, "id = ?", id).Error
}

func (s *Store) CreateToken(ctx context.Context, t *core.Token) error {
	return s.DB.WithContext(ctx).Create(&Token{
		Key: t.Key, UserID: t.UserID, Kind: t.Kind, Email: t.Email,
		ExpiresAt: t.ExpiresAt, UsedAt: t.UsedAt, CreatedAt: t.CreatedAt,
	}).Error
}

// keyIs lets GORM quote the column: KEY is a reserved word in MySQL.
func keyIs(hash string) clause.Eq {
	return clause.Eq{Column: clause.Column{Name: "key"}, Value: hash}
}

func (s *Store) GetToken(ctx context.Context, keyHash string) (*core.Token, error) {
	var row Token
	if err := s.DB.WithContext(ctx).Where(keyIs(keyHash)).First(&row).Error; err != nil {
		return nil, mapErr(err, core.ErrTokenNotFound)
	}
	return &core.Token{
		Key: row.Key, UserID: row.UserID, Kind: row.Kind, Email: row.Email,
		ExpiresAt: row.ExpiresAt, UsedAt: row.UsedAt, CreatedAt: row.CreatedAt,
	}, nil
}

func (s *Store) DeleteToken(ctx context.Context, keyHash string) error {
	return s.DB.WithContext(ctx).Where(keyIs(keyHash)).Delete(&Token{}).Error
}

func (s *Store) DeleteTokensForUser(ctx context.Context, userID, kind string) error {
	q := s.DB.WithContext(ctx).Where("user_id = ?", userID)
	if kind != "" {
		q = q.Where("kind = ?", kind)
	}
	return q.Delete(&Token{}).Error
}

func (s *Store) CreateSession(ctx context.Context, sess *core.Session) error {
	return s.DB.WithContext(ctx).Create(&Session{
		ID: sess.ID, UserID: sess.UserID, ImpersonatorID: sess.ImpersonatorID,
		Agent: sess.Agent, IP: sess.IP, Data: Map(sess.Data),
		ExpiresAt: sess.ExpiresAt, LastSeenAt: sess.LastSeenAt,
		CreatedAt: sess.CreatedAt,
	}).Error
}

func (s *Store) GetSession(ctx context.Context, id string) (*core.Session, error) {
	var row Session
	if err := s.DB.WithContext(ctx).First(&row, "id = ?", id).Error; err != nil {
		return nil, mapErr(err, core.ErrSessionNotFound)
	}
	return &core.Session{
		ID: row.ID, UserID: row.UserID, ImpersonatorID: row.ImpersonatorID,
		Agent: row.Agent, IP: row.IP, Data: row.Data,
		ExpiresAt: row.ExpiresAt, LastSeenAt: row.LastSeenAt,
		CreatedAt: row.CreatedAt,
	}, nil
}

func (s *Store) UpdateSession(ctx context.Context, sess *core.Session) error {
	return s.DB.WithContext(ctx).Model(&Session{}).Where("id = ?", sess.ID).Updates(map[string]any{
		"user_id":         sess.UserID,
		"impersonator_id": sess.ImpersonatorID,
		"data":            Map(sess.Data),
		"expires_at":      sess.ExpiresAt,
		"last_seen_at":    time.Now(),
	}).Error
}

func (s *Store) DeleteSession(ctx context.Context, id string) error {
	return s.DB.WithContext(ctx).Delete(&Session{}, "id = ?", id).Error
}

func (s *Store) GetSessionsForUser(ctx context.Context, userID string) ([]core.Session, error) {
	var rows []Session
	if err := s.DB.WithContext(ctx).Where("user_id = ?", userID).Order("created_at DESC").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]core.Session, len(rows))
	for i, r := range rows {
		out[i] = core.Session{
			ID: r.ID, UserID: r.UserID, ImpersonatorID: r.ImpersonatorID,
			Agent: r.Agent, IP: r.IP, Data: r.Data,
			ExpiresAt: r.ExpiresAt, LastSeenAt: r.LastSeenAt,
			CreatedAt: r.CreatedAt,
		}
	}
	return out, nil
}

func (s *Store) DeleteSessionsForUser(ctx context.Context, userID string) error {
	return s.DB.WithContext(ctx).Where("user_id = ?", userID).Delete(&Session{}).Error
}

func (s *Store) UpsertTOTP(ctx context.Context, t *core.TOTP) error {
	return s.DB.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "user_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"secret", "confirmed"}),
	}).Create(&TOTP{
		UserID: t.UserID, Secret: t.Secret, Confirmed: t.Confirmed,
		CreatedAt: t.CreatedAt,
	}).Error
}

func (s *Store) GetTOTP(ctx context.Context, userID string) (*core.TOTP, error) {
	var row TOTP
	if err := s.DB.WithContext(ctx).First(&row, "user_id = ?", userID).Error; err != nil {
		return nil, mapErr(err, core.ErrTOTPNotFound)
	}
	return &core.TOTP{UserID: row.UserID, Secret: row.Secret,
		Confirmed: row.Confirmed, CreatedAt: row.CreatedAt}, nil
}

func (s *Store) DeleteTOTP(ctx context.Context, userID string) error {
	return s.DB.WithContext(ctx).Delete(&TOTP{}, "user_id = ?", userID).Error
}

func (s *Store) CreateRecoveryCodes(ctx context.Context, userID string, hashes []string) error {
	rows := make([]RecoveryCode, len(hashes))
	for i, h := range hashes {
		rows[i] = RecoveryCode{ID: core.GenerateToken(16), UserID: userID,
			CodeHash: h, CreatedAt: time.Now()}
	}
	if len(rows) == 0 {
		return nil
	}
	return s.DB.WithContext(ctx).Create(&rows).Error
}

func (s *Store) GetRecoveryCodes(ctx context.Context, userID string) ([]core.RecoveryCode, error) {
	var rows []RecoveryCode
	if err := s.DB.WithContext(ctx).Where("user_id = ?", userID).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]core.RecoveryCode, len(rows))
	for i, r := range rows {
		out[i] = core.RecoveryCode{ID: r.ID, UserID: r.UserID,
			CodeHash: r.CodeHash, UsedAt: r.UsedAt, CreatedAt: r.CreatedAt}
	}
	return out, nil
}

func (s *Store) MarkRecoveryCodeUsed(ctx context.Context, id string, at time.Time) error {
	res := s.DB.WithContext(ctx).Model(&RecoveryCode{}).
		Where("id = ? AND used_at IS NULL", id).Update("used_at", at)
	if res.Error == nil && res.RowsAffected == 0 {
		return core.ErrRecoveryCodeNotFound // unknown or already used
	}
	return res.Error
}

func (s *Store) DeleteRecoveryCodes(ctx context.Context, userID string) error {
	return s.DB.WithContext(ctx).Where("user_id = ?", userID).Delete(&RecoveryCode{}).Error
}

func (s *Store) CreatePasskey(ctx context.Context, p *core.Passkey) error {
	return s.DB.WithContext(ctx).Create(&Passkey{
		ID: p.ID, UserID: p.UserID, CredentialID: p.CredentialID,
		PublicKey: p.PublicKey, AttestationType: p.AttestationType,
		Transport: p.Transport, AAGUID: p.AAGUID, SignCount: p.SignCount,
		CloneWarning: p.CloneWarning, Name: p.Name,
		BackupEligible: p.BackupEligible, BackupState: p.BackupState,
		CreatedAt: p.CreatedAt, LastUsedAt: p.LastUsedAt,
	}).Error
}

func (s *Store) GetPasskeysForUser(ctx context.Context, userID string) ([]core.Passkey, error) {
	var rows []Passkey
	if err := s.DB.WithContext(ctx).Where("user_id = ?", userID).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]core.Passkey, len(rows))
	for i, r := range rows {
		out[i] = *passkeyOut(r)
	}
	return out, nil
}

func (s *Store) GetPasskey(ctx context.Context, credentialID string) (*core.Passkey, error) {
	var row Passkey
	if err := s.DB.WithContext(ctx).First(&row, "credential_id = ?", credentialID).Error; err != nil {
		return nil, mapErr(err, core.ErrPasskeyNotFound)
	}
	return passkeyOut(row), nil
}

func (s *Store) UpdatePasskey(ctx context.Context, p *core.Passkey) error {
	return s.DB.WithContext(ctx).Model(&Passkey{}).Where("id = ?", p.ID).Updates(map[string]any{
		"sign_count":    p.SignCount,
		"clone_warning": p.CloneWarning,
		"backup_state":  p.BackupState,
		"last_used_at":  p.LastUsedAt,
	}).Error
}

func (s *Store) DeletePasskey(ctx context.Context, id string) error {
	return s.DB.WithContext(ctx).Delete(&Passkey{}, "id = ?", id).Error
}

// dupErr maps unique-constraint violations, best effort across drivers.
func dupErr(err, sentinel error) error {
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return sentinel
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "unique") || strings.Contains(msg, "duplicate") {
		return sentinel
	}
	return err
}
