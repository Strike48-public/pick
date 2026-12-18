#!/usr/bin/env bash
# ghcr-prune.test.sh - Regression tests for scripts/ghcr-prune.sh (pick#445).
#
# Hermetic: the package listing, the registry manifests and main's history come
# from fixtures (the script's GHCR_PRUNE_* test hooks), and `gh` is a stub on
# PATH that records every call, so no network or token is needed and a DELETE
# can never reach ghcr.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
readonly PRUNE="${SCRIPT_DIR}/ghcr-prune.sh"

WORK="$(mktemp -d)"
readonly WORK
trap 'rm -rf "$WORK"' EXIT

fail=0
pass() { echo "ok   - $1"; }
bad() {
  echo "FAIL - $1"
  fail=1
}

# --- stub gh: records calls, never talks to GitHub ---------------------------------
mkdir -p "$WORK/bin"
cat >"$WORK/bin/gh" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$GH_CALLS"
exit 0
STUB
chmod +x "$WORK/bin/gh"
export PATH="$WORK/bin:$PATH"
export GH_CALLS="$WORK/gh-calls.txt"

# --- fixtures -------------------------------------------------------------------------
OLD="2026-01-01T00:00:00Z"
NEW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
MAIN_SHA="1111111aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
printf '%s\n' "$MAIN_SHA" "2222222bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" >"$WORK/main-shas.txt"

d() { printf 'sha256:%064d' "$1"; }

cat >"$WORK/versions.json" <<JSON
[
  {"id": 1,  "name": "$(d 1)",  "updated_at": "$OLD", "tags": ["0.1.14", "0.1", "da05f5b"]},
  {"id": 2,  "name": "$(d 2)",  "updated_at": "$OLD", "tags": []},
  {"id": 3,  "name": "$(d 3)",  "updated_at": "$OLD", "tags": []},
  {"id": 4,  "name": "$(d 4)",  "updated_at": "$OLD", "tags": ["latest", "main", "sha-1111111", "1111111"]},
  {"id": 5,  "name": "$(d 5)",  "updated_at": "$OLD", "tags": ["pr-12", "abcdef1"]},
  {"id": 6,  "name": "$(d 6)",  "updated_at": "$OLD", "tags": []},
  {"id": 7,  "name": "$(d 7)",  "updated_at": "$NEW", "tags": ["pr-99", "fedcba9"]},
  {"id": 8,  "name": "$(d 8)",  "updated_at": "$OLD", "tags": ["0abc123"]},
  {"id": 9,  "name": "$(d 9)",  "updated_at": "$OLD", "tags": ["2222222"]},
  {"id": 10, "name": "$(d 10)", "updated_at": "$OLD", "tags": []},
  {"id": 11, "name": "$(d 11)", "updated_at": "$OLD", "tags": ["0.1.15-rc.4", "3333333"]},
  {"id": 12, "name": "$(d 12)", "updated_at": "$OLD", "tags": ["pr-7", "v0.2.0"]},
  {"id": 13, "name": "$(d 13)", "updated_at": "$OLD", "tags": ["buildcache-amd64"]},
  {"id": 14, "name": "$(d 14)", "updated_at": "$NEW", "tags": []},
  {"id": 15, "name": "$(d 15)", "updated_at": "$OLD", "tags": ["pr-3", "latest"]}
]
JSON

# Manifests: 1 (release) and 5 (PR) are indexes with children; everything else
# is a single-arch manifest with no children.
mkdir -p "$WORK/manifests"
for n in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
  echo '{"mediaType": "application/vnd.oci.image.manifest.v1+json"}' >"$WORK/manifests/$(d "$n").json"
done
echo "{\"manifests\": [{\"digest\": \"$(d 2)\"}, {\"digest\": \"$(d 3)\"}]}" >"$WORK/manifests/$(d 1).json"
echo "{\"manifests\": [{\"digest\": \"$(d 6)\"}]}" >"$WORK/manifests/$(d 5).json"

export GHCR_PRUNE_VERSIONS_FILE="$WORK/versions.json"
export GHCR_PRUNE_MANIFEST_DIR="$WORK/manifests"
export GHCR_PRUNE_MAIN_SHAS_FILE="$WORK/main-shas.txt"

# Expected: 5 (old pr + non-main sha), 6 (its untagged child), 8 (old non-main
# sha only), 10 (old untagged orphan).
readonly EXPECTED="5 6 8 10"

# --- case 1: dry run (the default) lists, never deletes -----------------------------
: >"$GH_CALLS"
OUT="$("$PRUNE" --keep-days 14 2>&1)"
RC=$?
if [[ $RC -eq 0 ]] && grep -q '^would delete: 4$' <<<"$OUT" && grep -q 'dry run: nothing deleted' <<<"$OUT"; then
  pass "dry run selects 4 versions and exits 0"
else
  bad "dry run: rc=$RC output:"$'\n'"$OUT"
fi
if grep -q 'DELETE' "$GH_CALLS"; then
  bad "dry run called gh DELETE: $(cat "$GH_CALLS")"
else
  pass "dry run sends no DELETE"
fi
got="$(awk -F'\t' '/^  [0-9]+\t/ {print $1+0}' <<<"$OUT" | sort -n | tr '\n' ' ' | sed 's/ $//')"
if [[ "$got" == "$EXPECTED" ]]; then
  pass "dry run lists exactly ids ${EXPECTED}"
else
  bad "dry run listed ids '${got}', want '${EXPECTED}'"
fi
for want in "keep:protected-tag: 5" "keep:child-of-kept-index: 2" "keep:other-tag: 2" "keep:inside-window: 2"; do
  if grep -qF "  ${want}" <<<"$OUT"; then
    pass "count ${want}"
  else
    bad "missing count '${want}' in:"$'\n'"$OUT"
  fi
done

# --- case 2: --delete deletes exactly the candidates, by id, indexes first ----------
: >"$GH_CALLS"
OUT="$("$PRUNE" --delete --keep-days 14 2>&1)"
RC=$?
deleted="$(sed -n 's#^api -X DELETE /orgs/Strike48-public/packages/container/pick/versions/\([0-9]*\)$#\1#p' "$GH_CALLS" | tr '\n' ' ' | sed 's/ $//')"
if [[ $RC -eq 0 ]] && [[ "$(tr ' ' '\n' <<<"$deleted" | sort -n | tr '\n' ' ' | sed 's/ $//')" == "$EXPECTED" ]]; then
  pass "--delete deletes exactly ids ${EXPECTED}"
else
  bad "--delete: rc=$RC deleted='${deleted}'"$'\n'"$OUT"
fi
seen_untagged=0
order_ok=1
for id in $deleted; do
  if [[ "$id" == 6 || "$id" == 10 ]]; then seen_untagged=1; fi
  if [[ "$id" == 5 || "$id" == 8 ]] && [[ $seen_untagged -eq 1 ]]; then order_ok=0; fi
done
if [[ $order_ok -eq 1 ]]; then
  pass "tagged versions are deleted before untagged ones"
else
  bad "a tagged version was deleted after an untagged one (order: ${deleted})"
fi
kept_ok=1
for keep in 1 2 3 4 7 9 11 12 13 14 15; do
  if grep -qE "/versions/${keep}$" "$GH_CALLS"; then
    bad "protected version ${keep} was deleted"
    kept_ok=0
  fi
done
[[ $kept_ok -eq 1 ]] && pass "release, latest/main, release children, in-window, main-sha, prerelease, mixed and cache versions are never deleted"

# --- case 3: a kept index that cannot be fetched fails closed -------------------------
: >"$GH_CALLS"
mv "$WORK/manifests/$(d 1).json" "$WORK/release-index.json"
OUT="$("$PRUNE" --delete --keep-days 14 2>&1)"
RC=$?
mv "$WORK/release-index.json" "$WORK/manifests/$(d 1).json"
if [[ $RC -ne 0 ]] && ! grep -q 'DELETE' "$GH_CALLS" && grep -q 'deleting nothing' <<<"$OUT"; then
  pass "an unreadable kept index aborts the run before any DELETE"
else
  bad "unreadable kept index: rc=$RC calls=$(cat "$GH_CALLS")"$'\n'"$OUT"
fi

# --- case 4: a zero retention window is rejected -----------------------------------
OUT="$("$PRUNE" --keep-days 0 2>&1)"
RC=$?
if [[ $RC -eq 2 ]]; then
  pass "--keep-days 0 is rejected"
else
  bad "--keep-days 0: rc=$RC"
fi

exit "$fail"
