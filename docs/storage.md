# Storage backends

All backends implement `core.Storer` (user, email, social, token,
session and MFA sub-interfaces). Swap freely — the rest of the library
never knows which one you use.

## mem — in-memory

```go
store := mem.New()
```

For tests and single-instance prototypes. Everything is lost on
restart; sessions survive only within the process.

## gormstore — GORM

```go
db, _ := gorm.Open(postgres.Open(dsn), &gorm.Config{})
store, _ := gormstore.New(db)          // + AutoMigrate
// or gormstore.NewWithoutMigration(db) if you manage migrations yourself
```

Works with every GORM driver. Models live in the package; JSON columns
(`extra_data`, session `data`) use a small Valuer/Scanner type — no
driver-specific types.

## sqlcstore — sqlc / database/sql

```go
db, _ := sql.Open("sqlite", "app.db")   // any database/sql driver
sqlcstore.Migrate(db)                   // idempotent schema.sql
store := sqlcstore.NewStore(db)
```

The package contains `schema.sql`, `queries.sql` and `sqlc.yaml` plus a
committed `generated.go` mirroring `sqlc generate` output — you do not
need the sqlc binary. Change the SQL, regenerate with
`sqlc generate -f sqlc.yaml`, and the store keeps working (or extend
`store.go` if you add queries).

## Custom backend

Embed `core.UnimplementedStorer` and implement what you need:

```go
type MyStore struct {
    core.UnimplementedStorer
    // your fields
}

func (s *MyStore) CreateUser(ctx context.Context, u *core.User) error { ... }
// ... implement the rest of the methods you use.
```

Unimplemented methods return a clear 501 error, so enabling a feature
without support fails loudly instead of silently.

## Data model

Eight tables: `users`, `email_addresses` (unique per address, one
primary per user), `social_accounts` (unique provider+uid), `tokens`
(hashed keys, kinds: confirm-email / reset-password), `sessions`
(server-side rows; cookie holds only the opaque ID), `totps`,
`recovery_codes` (hashed), `passkeys` (credential id, public key, sign
count). See `store/sqlcstore/schema.sql` for the canonical DDL.
