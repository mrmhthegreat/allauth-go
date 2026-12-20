#!/usr/bin/env bash
# Prints the next release tag, or nothing when there is nothing to release.
#
#   scripts/next-version.sh [patch|minor|major]
#
# Without an argument the bump follows the commits since the last tag that
# changed the library itself (Go code, templates, SQL, go.mod):
#   "feat: ..."                          minor
#   "feat!: ..." or "BREAKING CHANGE:"   minor before v1, major after
#   anything else                        patch
# "[skip release]" in the latest commit message holds the release back.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

bump=${1:-}
last=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' 2>/dev/null || true)
if [ -z "$bump" ] && git log -1 --format=%B | grep -qF '[skip release]'; then
  exit 0
fi
if [ -z "$last" ]; then
  echo v0.1.0
  exit 0
fi

IFS=. read -r major minor patch <<<"${last#v}"
if [ -z "$bump" ]; then
  log=$(git log --format=%B "$last..HEAD" -- '*.go' '*.gohtml' '*.sql' go.mod \
    ':!*_test.go' ':!demo' ':!internal')
  [ -n "$log" ] || exit 0
  bump=patch
  if grep -qE '^feat(\([^)]*\))?: ' <<<"$log"; then bump=minor; fi
  if grep -qE '^[a-z]+(\([^)]*\))?!: |^BREAKING CHANGE: ' <<<"$log"; then
    bump=major
    if [ "$major" = 0 ]; then bump=minor; fi
  fi
fi

case $bump in
  patch) patch=$((patch + 1)) ;;
  minor) minor=$((minor + 1)) patch=0 ;;
  major) major=$((major + 1)) minor=0 patch=0 ;;
  *) echo "unknown bump: $bump" >&2; exit 1 ;;
esac
# Go requires a /vN module path from v2 on; tagging without it is useless.
if [ "$major" -ge 2 ] && ! grep -qE "^module .*/v$major\$" go.mod; then
  echo "v$major needs the module path in go.mod to end in /v$major" >&2
  exit 1
fi
echo "v$major.$minor.$patch"
