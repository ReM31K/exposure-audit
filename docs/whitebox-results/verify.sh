#!/usr/bin/env bash
# Verifies a commit of exposure-audit: go test, go vet and gobco branch coverage
# with all tests of every package. Expected for the fixed code: TOTAL 440/440.
#
# Usage (from anywhere inside the repository):
#   docs/whitebox-results/verify.sh                       # origin/whitebox-fixes (PR #8)
#   docs/whitebox-results/verify.sh origin/main           # main, after merging PR #8
#
# Needs go1.27.x and gobco v1.3.4 (go install github.com/rillig/gobco@v1.3.4).
# Your working copy is not touched: the commit is checked out in a temporary worktree.
set -euo pipefail

REF=${1:-origin/whitebox-fixes}
FIXED=97385ea85b4805be7fade90465bedbd0a4319656
REPO=$(git rev-parse --show-toplevel)
TMP=$(mktemp -d)

git -C "$REPO" fetch -q origin
git -C "$REPO" worktree add -q --detach "$TMP" "$REF"
trap 'git -C "$REPO" worktree remove --force "$TMP"' EXIT
cd "$TMP"

echo "ref:    $REF"
echo "commit: $(git rev-parse HEAD)"
go version
if git merge-base --is-ancestor "$FIXED" HEAD; then
  echo "fixes:  commit ${FIXED:0:7} (F1-F3 and tests) is included"
else
  echo "fixes:  commit ${FIXED:0:7} is NOT included"
fi

echo; echo "== go test -count=1 ./..."
go test -count=1 ./...
echo; echo "== go vet ./..."
go vet ./...

echo; echo "== gobco -branch (all tests)"
covered=0; total=0
for p in internal/domain internal/cli internal/dns internal/tls internal/http internal/audit cmd/exposure-audit; do
  if ! out=$( (cd "$p" && gobco -branch .) 2>&1 ); then
    echo "$out"; echo "gobco failed in $p"; exit 1
  fi
  line=$(grep -m1 'Branch coverage:' <<<"$out")
  printf '%-20s %s\n' "$p" "$line"
  c=${line##*: }; covered=$((covered + ${c%/*})); total=$((total + ${c#*/}))
done
echo "TOTAL $covered/$total"
if [ "$covered" -eq "$total" ] && [ "$total" -eq 440 ]; then
  echo OK
else
  echo "expected 440/440"; exit 1
fi
