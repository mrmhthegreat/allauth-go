package gormstore

import (
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/mrmhthegreat/allauth-go/internal/storetest"
)

func TestContract(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(t.TempDir()+"/t.db"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { sqlDB.Close() }) // Windows cannot delete open files
	s, err := New(db)
	require.NoError(t, err)
	storetest.Run(t, s)
}
