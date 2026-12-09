#!/usr/bin/env bash
# ghcr-prune.sh - GHCR retention for ghcr.io/strike48-public/pick (pick#445).
#
# Lists every version of the container package through the GitHub Packages
# REST API, selects the ephemeral ones, and (only with --delete) deletes them
# by version id. ghcr does not accept registry-API manifest DELETE; deletion
# goes through DELETE /orgs/{org}/packages/container/{pkg}/versions/{id}.
#
# Selection. A version is a candidate when it is older than --keep-days (by
# updated_at, so a tag that just moved onto an old digest restarts the clock)
# AND one of:
#   - it is untagged, or
#   - every tag on it is ephemeral, and at least one is `pr-*`, or
#   - every tag on it is a bare short sha that is NOT a first-parent commit of
#     --main-ref (a PR build whose `pr-N` tag moved on to a newer build).
# Ephemeral tags are `pr-*` and a bare 7-hex short sha that is not a
# first-parent main commit. docker-multiarch.yml tags every PR build with both
# `pr-N` and the bare short sha, so "all tags pr-*" alone matches nothing; and
# main builds made before the `sha-` tag existed carry only the bare short sha,
# which is why the main-history check is needed to keep them.
#
# Never deleted, whatever the age:
#   - a version carrying any protected tag: semver X.Y.Z (with optional `v` and
#     prerelease), the X.Y float, `latest`, `main`;
#   - a version carrying any tag that is not ephemeral (sha-*, buildcache-*,
#     branch names, a main short sha, anything unrecognized);
#   - a child manifest (per-arch image or attestation) referenced by the index
#     of any version that is kept. Every multi-arch release is an index whose
#     per-arch children are untagged versions; deleting them would break the
#     release pull. If an index of a kept version cannot be fetched, the run
#     fails before deleting anything.
# A final assertion re-checks every candidate against the protected tags and
# aborts the run before any DELETE if one slipped through.
#
# Usage:
#   scripts/ghcr-prune.sh [--dry-run | --delete] [--keep-days N]
#                         [--org ORG] [--package PKG] [--main-ref REF]
#   Default is --dry-run: list what would be deleted and delete nothing.
#
# Needs: gh (authenticated with read:packages; delete:packages for --delete,
# or GITHUB_TOKEN with packages: read/write in Actions), jq, curl, and a git
# checkout of this repo with --main-ref's first-parent history.
#
# Test hooks (scripts/ghcr-prune.test.sh): GHCR_PRUNE_VERSIONS_FILE replaces the
# API listing with a JSON array; GHCR_PRUNE_MANIFEST_DIR replaces registry
# manifest fetches with files named <digest>.json; GHCR_PRUNE_MAIN_SHAS_FILE
# replaces the main history with a file of full or short shas.

set -euo pipefail

ORG="Strike48-public"
PACKAGE="pick"
IMAGE="strike48-public/pick"
KEEP_DAYS=14
MAIN_REF="origin/main"
MODE="dry-run"

usage() {
  sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed -e '$d' -e 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) MODE="dry-run" ;;
    --delete) MODE="delete" ;;
    --keep-days)
      KEEP_DAYS="${2:?--keep-days needs a value}"
      shift
      ;;
    --org)
      ORG="${2:?--org needs a value}"
      shift
      ;;
    --package)
      PACKAGE="${2:?--package needs a value}"
      shift
      ;;
    --main-ref)
      MAIN_REF="${2:?--main-ref needs a value}"
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      exit 2
      ;;
  esac
  shift
done

if ! [[ "$KEEP_DAYS" =~ ^[0-9]+$ ]] || [[ "$KEEP_DAYS" -lt 1 ]]; then
  echo "error: --keep-days must be a positive integer" >&2
  exit 2
fi
IMAGE="$(printf '%s/%s' "$ORG" "$PACKAGE" | tr '[:upper:]' '[:lower:]')"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# --- 1. All package versions -------------------------------------------------
if [[ -n "${GHCR_PRUNE_VERSIONS_FILE:-}" ]]; then
  cp "$GHCR_PRUNE_VERSIONS_FILE" "$WORK/versions.json"
else
  gh api --paginate \
    "/orgs/${ORG}/packages/container/${PACKAGE}/versions?per_page=100" \
    --jq '.[] | {id, name, updated_at, tags: .metadata.container.tags}' \
    | jq -s '.' >"$WORK/versions.json"
fi
total="$(jq 'length' "$WORK/versions.json")"
if [[ "$total" -eq 0 ]]; then
  echo "error: the package listing is empty; refusing to continue" >&2
  exit 1
fi

# --- 2. First-parent main history (short shas) ----------------------------------
if [[ -n "${GHCR_PRUNE_MAIN_SHAS_FILE:-}" ]]; then
  cut -c1-7 "$GHCR_PRUNE_MAIN_SHAS_FILE" >"$WORK/main-shas.txt"
else
  git rev-list --first-parent "$MAIN_REF" | cut -c1-7 >"$WORK/main-shas.txt"
fi
if [[ ! -s "$WORK/main-shas.txt" ]]; then
  echo "error: no first-parent history for ${MAIN_REF}; refusing to continue" >&2
  exit 1
fi
jq -R -s 'split("\n") | map(select(length > 0)) | map({(.): true}) | add' \
  "$WORK/main-shas.txt" >"$WORK/main-shas.json"

# --- 3. Classify ----------------------------------------------------------------
cutoff="$(date -u -d "-${KEEP_DAYS} days" +%Y-%m-%dT%H:%M:%SZ)"

# shellcheck disable=SC2016  # jq program, not shell
JQ_CLASSIFY='
  def protected: test("^v?[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?$")
    or test("^[0-9]+\\.[0-9]+$") or . == "latest" or . == "main";
  def pr: test("^pr-");
  def nonmain_sha: test("^[0-9a-f]{7}$") and ($main[0][.] | not);
  def ephemeral: pr or nonmain_sha;
  map(. + {tags: (.tags // [])})
  | map(. + {
      reason: (
        if (.tags | any(protected)) then "keep:protected-tag"
        elif (.tags | length) > 0 and (.tags | all(ephemeral) | not) then "keep:other-tag"
        elif .updated_at >= $cutoff then "keep:inside-window"
        elif (.tags | length) == 0 then "candidate:untagged"
        elif (.tags | any(pr)) then "candidate:pr"
        else "candidate:pr-sha-only"
        end)
    })'
jq --arg cutoff "$cutoff" --slurpfile main "$WORK/main-shas.json" \
  "$JQ_CLASSIFY" "$WORK/versions.json" >"$WORK/classified.json"

# --- 4. Protect children of every kept index ------------------------------------
registry_token() {
  local scope="repository:${IMAGE}:pull" tok=""
  if [[ -n "${GH_TOKEN:-${GITHUB_TOKEN:-}}" ]]; then
    tok="$(curl -fsS -u "x:${GH_TOKEN:-${GITHUB_TOKEN:-}}" \
      "https://ghcr.io/token?scope=${scope}" 2>/dev/null | jq -r '.token // empty' || true)"
  fi
  if [[ -z "$tok" ]]; then
    tok="$(curl -fsS "https://ghcr.io/token?scope=${scope}" | jq -r '.token // empty')"
  fi
  printf '%s' "$tok"
}

# Print the child digests of manifest $1 (nothing for a single-arch manifest).
# Exit non-zero if the manifest cannot be fetched.
children_of() {
  local digest="$1" body
  if [[ -n "${GHCR_PRUNE_MANIFEST_DIR:-}" ]]; then
    body="$(cat "${GHCR_PRUNE_MANIFEST_DIR}/${digest}.json")" || return 1
  else
    body="$(curl -fsS -H "Authorization: Bearer ${TOKEN}" \
      -H "Accept: application/vnd.oci.image.index.v1+json,application/vnd.docker.distribution.manifest.list.v2+json,application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json" \
      "https://ghcr.io/v2/${IMAGE}/manifests/${digest}")" || return 1
  fi
  jq -r '.manifests[]?.digest' <<<"$body"
}

TOKEN=""
if [[ -z "${GHCR_PRUNE_MANIFEST_DIR:-}" ]]; then
  TOKEN="$(registry_token)"
  if [[ -z "$TOKEN" ]]; then
    echo "error: could not get a ghcr pull token" >&2
    exit 1
  fi
fi

: >"$WORK/protected-children.txt"
while IFS= read -r digest; do
  if ! children_of "$digest" >>"$WORK/protected-children.txt"; then
    echo "error: cannot fetch manifest ${digest} of a kept version; cannot prove its children are safe, deleting nothing" >&2
    exit 1
  fi
done < <(jq -r '.[] | select((.reason | startswith("keep:")) and (.tags | length) > 0) | .name' \
  "$WORK/classified.json")
sort -u -o "$WORK/protected-children.txt" "$WORK/protected-children.txt"
jq -R -s 'split("\n") | map(select(length > 0)) | map({(.): true}) | add // {}' \
  "$WORK/protected-children.txt" >"$WORK/protected-children.json"

jq --slurpfile kids "$WORK/protected-children.json" '
  map(if (.reason | startswith("candidate:")) and ($kids[0][.name] // false)
      then .reason = "keep:child-of-kept-index" else . end)' \
  "$WORK/classified.json" >"$WORK/final.json"

# --- 5. Hard assertion: no candidate carries a protected tag ---------------------
leaked="$(jq '[.[] | select(.reason | startswith("candidate:"))
  | select(.tags | any(test("^v?[0-9]+\\.[0-9]+(\\.[0-9]+.*)?$") or . == "latest" or . == "main"))]
  | length' "$WORK/final.json")"
if [[ "$leaked" -ne 0 ]]; then
  echo "error: ${leaked} candidate(s) carry a release/latest/main tag; aborting before any DELETE" >&2
  exit 1
fi

# --- 6. Report ------------------------------------------------------------------
echo "GHCR retention for ghcr.io/${IMAGE} (mode: ${MODE}, keep ${KEEP_DAYS} days, cutoff ${cutoff})"
echo "versions listed: ${total}"
jq -r 'group_by(.reason) | .[] | "  \(.[0].reason): \(length)"' "$WORK/final.json"
candidates="$(jq '[.[] | select(.reason | startswith("candidate:"))] | length' "$WORK/final.json")"
echo "would delete: ${candidates}"
jq -r '.[] | select(.reason | startswith("candidate:"))
  | "  \(.id)\t\(.name[7:19])\t\(.updated_at[:10])\t\(.reason)\t\(.tags | join(","))"' \
  "$WORK/final.json"

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo "### GHCR retention (${MODE})"
    echo
    echo "| | count |"
    echo "|---|---|"
    echo "| versions listed | ${total} |"
    jq -r 'group_by(.reason) | .[] | "| \(.[0].reason) | \(length) |"' "$WORK/final.json"
    echo "| **would delete** | **${candidates}** |"
  } >>"$GITHUB_STEP_SUMMARY"
fi

if [[ "$MODE" != "delete" ]]; then
  echo "dry run: nothing deleted"
  exit 0
fi

# --- 7. Delete by version id (indexes first, then their children) ---------------
deleted=0
failed=0
while IFS= read -r id; do
  if gh api -X DELETE "/orgs/${ORG}/packages/container/${PACKAGE}/versions/${id}" >/dev/null; then
    deleted=$((deleted + 1))
  else
    echo "error: DELETE version ${id} failed" >&2
    failed=$((failed + 1))
  fi
done < <(jq -r '[.[] | select(.reason | startswith("candidate:"))]
  | sort_by((.tags | length) == 0) | .[].id' "$WORK/final.json")
echo "deleted: ${deleted}, failed: ${failed}"
[[ "$failed" -eq 0 ]]
