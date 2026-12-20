# Storage

Users, sessions and everything else are stored through one interface,
`core.Storer`. Three implementations are included.

| Package | Databases | Use it for |
| --- | --- | --- |
| `store/gormstore` | SQLite, Postgres, MySQL, SQL Server | Most apps, with or without GORM elsewhere |
| `store/sqlcstore` | SQLite | Apps on `database/sql` |
| `store/mem` | None | Tests and experiments. Data is lost on restart. |

## GORM

```go
db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
if err != nil {
	log.Fatal(err)
}
store, err := gormstore.New(db) // creates or updates the tables
```

To manage migrations yourself, use `gormstore.NewWithoutMigration(db)`.

The automated tests run on SQLite. Test your own flows when you use another
database.

!!! warning "Table names"
    The tables have plain names such as `users` and `sessions`. If your
    database already has a `users` table, give allauth-go its own `*gorm.DB`
    with a prefix, so that the migration leaves yours alone:

    ```go
    db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{
    	NamingStrategy: schema.NamingStrategy{TablePrefix: "auth_"},
    })
    ```

## sqlc

```go
db, err := sql.Open("sqlite", "app.db")
if err != nil {
	log.Fatal(err)
}
if err := sqlcstore.Migrate(db); err != nil { // creates or updates the tables
	log.Fatal(err)
}
store := sqlcstore.NewStore(db)
```

The generated code is part of the package, so you do not need the `sqlc`
tool. The SQL is written for SQLite; use GORM for Postgres and MySQL.

## In memory

```go
store := mem.New()
```

## Your own backend

Embed `core.UnimplementedStorer` and add the methods your features use.
Methods you leave out return a 501 error.

```go
type MyStore struct {
	core.UnimplementedStorer
	// your fields
}

func (s *MyStore) CreateUser(ctx context.Context, u *core.User) error {
	// ...
}
```

The library relies on these rules:

- Return the errors defined in `core`, such as `core.ErrUserNotFound` and
  `core.ErrDuplicateEmail`, not driver errors.
- `UpdateSession` must not recreate a deleted session. Otherwise a running
  request can undo "sign out other devices".
- `MarkRecoveryCodeUsed` must fail when the code was already used.
- Store `Passkey.BackupEligible` and `Passkey.BackupState`. Synced passkeys
  cannot sign in without them.
- Copy the values you receive. Do not keep the pointers.

The full interface is in
[`core/store.go`](https://github.com/mrmhthegreat/allauth-go/blob/main/core/store.go).

## Tables

| Table | Content |
| --- | --- |
| `users` | Username, password hash, admin flag |
| `email_addresses` | Addresses, each unique across all users |
| `social_accounts` | Linked providers, unique per provider and user ID |
| `tokens` | Hashes of confirmation and reset tokens |
| `sessions` | Sessions, including those of anonymous visitors |
| `totps` | Authenticator app secrets |
| `recovery_codes` | Hashes of recovery codes |
| `passkeys` | Public keys and counters |

Column definitions are in
[`schema.sql`](https://github.com/mrmhthegreat/allauth-go/blob/main/store/sqlcstore/schema.sql).
