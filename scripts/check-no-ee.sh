#!/bin/sh
# Fails the build if Docmost Enterprise code is present (FOSS-877).
# Every file under a directory named "ee" must be listed in ee-stub-manifest.txt
# and start with the clean-room stub marker; the private server ee submodule
# must stay empty; no file may carry the Docmost Enterprise License text.
set -eu

ROOT="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
MANIFEST="$ROOT/ee-stub-manifest.txt"
MARKER="// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code."
SERVER_EE="$ROOT/apps/server/src/ee"
LC_ALL=C
export LC_ALL

failures=0
fail() {
  echo "check-no-ee: $1" >&2
  failures=$((failures + 1))
}

[ -f "$MANIFEST" ] || { echo "check-no-ee: missing $MANIFEST" >&2; exit 1; }

workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT

(
  cd "$ROOT"
  find . \( -name node_modules -o -name .git -o -name dist -o -name .nx \) -prune -o \
    \( -type f -o -type l \) -path '*/ee/*' -print | sed 's|^\./||' | sort -u
) > "$workdir/found"

grep -v '^[[:space:]]*\(#.*\)\{0,1\}$' "$MANIFEST" | sort -u > "$workdir/manifest"

comm -23 "$workdir/found" "$workdir/manifest" | while IFS= read -r path; do
  echo "check-no-ee: not in manifest: $path" >&2
done
unlisted=$(comm -23 "$workdir/found" "$workdir/manifest" | wc -l | tr -d ' ')
[ "$unlisted" -eq 0 ] || fail "$unlisted file(s) under an ee/ path are not in the stub manifest"

missing=$(comm -13 "$workdir/found" "$workdir/manifest" | wc -l | tr -d ' ')
[ "$missing" -eq 0 ] || fail "$missing manifest entr(y/ies) do not exist: $(comm -13 "$workdir/found" "$workdir/manifest" | tr '\n' ' ')"

while IFS= read -r path; do
  first_line=$(head -n 1 "$ROOT/$path" 2>/dev/null || true)
  [ "$first_line" = "$MARKER" ] || fail "missing clean-room marker: $path"
done < "$workdir/manifest"

if [ -d "$SERVER_EE" ] && [ -n "$(ls -A "$SERVER_EE")" ]; then
  fail "apps/server/src/ee is populated; the enterprise submodule must stay uninitialised"
fi

[ ! -e "$ROOT/packages/ee" ] || fail "packages/ee must not exist"
[ ! -e "$ROOT/packages/base-formula" ] || fail "packages/base-formula is Docmost Enterprise licensed and must not exist"

licensed=$(grep -rIl --exclude-dir=node_modules --exclude-dir=.git --exclude-dir=dist --exclude-dir=.nx \
  --exclude=check-no-ee.sh "The Docmost Enterprise License" "$ROOT" || true)
[ -z "$licensed" ] || fail "Docmost Enterprise License text found in: $(echo "$licensed" | tr '\n' ' ')"

if [ "$failures" -gt 0 ]; then
  echo "check-no-ee: FAILED ($failures problem(s))" >&2
  exit 1
fi

echo "check-no-ee: OK ($(wc -l < "$workdir/manifest" | tr -d ' ') stub files, no enterprise code)"
