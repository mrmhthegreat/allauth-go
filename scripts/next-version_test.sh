#!/usr/bin/env bash
# Tests next-version.sh in a throwaway repository.
set -euo pipefail
script=$(cd "$(dirname "$0")" && pwd)/next-version.sh
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT; cd "$dir"
git init -q .; git config user.name t; git config user.email t@example.com
git config commit.gpgsign false; git config tag.gpgsign false
echo 'module example.com/m' > go.mod

commit() { echo "$RANDOM$RANDOM" >> "$1"; git add -A; git commit -q -m "$2"; }
expect() {
  local got; got=$("$script" "${@:2}" 2>/dev/null || echo ERROR)
  [ "$got" = "$1" ] || { echo "FAIL line ${BASH_LINENO[0]}: got '$got', want '$1'"; exit 1; }
}

commit a.go "first";                  expect v0.1.0
git tag v0.1.0;                       expect ""
commit README.md "docs: typo";        expect ""
commit a_test.go "test: more";        expect ""
commit a.go "Fix a crash";            expect v0.1.1
commit a.go "feat(core): option";     expect v0.2.0
commit a.go "refactor!: rename";      expect v0.2.0
expect v0.1.1 patch
expect v1.0.0 major
commit a.go "fix: x [skip release]";  expect ""
git tag v1.4.2;                       commit a.go "fix: y"; expect v1.4.3
commit a.go "feat!: z";               expect ERROR
echo 'module example.com/m/v2' > go.mod; commit a.go "move"; expect v2.0.0
echo "next-version: ok"
