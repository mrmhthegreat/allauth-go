# Contributing

Bug reports and pull requests are welcome. For larger changes, please open an
issue first. Questions can go to
[mrmhthegreat@gmail.com](mailto:mrmhthegreat@gmail.com).

```bash
make check     # gofmt, go vet, all tests
make docs      # preview the documentation
make demo-gin  # try it at http://localhost:8080
```

- Add a test for every bug fix. Behavior that all stores share belongs in
  `internal/storetest`.
- Every login path must go through `account.Service.Login`, which enforces
  email verification and the second factor.

## Releases

Every push to `main` that changes the library is tested and then released
automatically. Commit messages since the last tag pick the version:

| Commit | Before v1 | From v1 |
| --- | --- | --- |
| `feat: ...` | minor | minor |
| `feat!: ...` or a `BREAKING CHANGE:` line | minor | major |
| anything else | patch | patch |

Changes to docs, tests and demos alone release nothing. Put
`[skip release]` in the latest commit message to hold a release back, or
run the CI workflow by hand to choose the bump yourself.
