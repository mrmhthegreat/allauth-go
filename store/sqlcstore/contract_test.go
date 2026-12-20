package sqlcstore

import (
	"database/sql"
	"testing"

	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"

	"github.com/mrmhthegreat/allauth-go/internal/storetest"
)

func TestContract(t *testing.T) {
	db, err := sql.Open("sqlite", t.TempDir()+"/t.db")
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	// A passkeys table from before the backup columns existed.
	_, err = db.Exec(`CREATE TABLE passkeys (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, credential_id TEXT NOT NULL UNIQUE,
		public_key BLOB NOT NULL, attestation_type TEXT NOT NULL DEFAULT '', transport TEXT NOT NULL DEFAULT '',
		aaguid TEXT NOT NULL DEFAULT '', sign_count INTEGER NOT NULL DEFAULT 0, clone_warning INTEGER NOT NULL DEFAULT 0,
		name TEXT NOT NULL DEFAULT '', created_at DATETIME NOT NULL, last_used_at DATETIME)`)
	require.NoError(t, err)
	require.NoError(t, Migrate(db))
	require.NoError(t, Migrate(db), "idempotent")
	storetest.Run(t, NewStore(db))
}
