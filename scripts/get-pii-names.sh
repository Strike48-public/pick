#!/usr/bin/env bash
# get-pii-names.sh - Pull the shared PII name list for scripts/check-pii.sh.
#
# The list must never live in this public repo, so it is shared out-of-band:
# a sops-encrypted YAML file (a `names:` list) in Strike48/dev-secrets,
# encrypted to every developer's key. Fetched with the gh CLI and decrypted
# locally with sops, so you need repo access and a recipient key.
# To change the list, edit it in dev-secrets with `sops`, then re-run this.
#
# Writes ${XDG_CONFIG_HOME:-~/.config}/strike48/pii-names (mode 600), which
# check-pii.sh reads in every Strike48 repo on this machine: one pull covers all.
#
# Decryption key: an age identity you already configured (SOPS_AGE_KEY_FILE,
# SOPS_AGE_KEY, SOPS_AGE_KEY_CMD or SOPS_AGE_SSH_PRIVATE_KEY_FILE) is used
# as is. Otherwise ~/.ssh/id_ed25519 is used: SOPS_AGE_SSH_PRIVATE_KEY_FILE
# points at it, and, because most recipients are ssh-to-age conversions of
# that key (plain age1... recipients, which an SSH identity cannot open),
# SOPS_AGE_KEY_CMD derives its age identity with ssh-to-age, if installed.
#
# Source overrides (env or flags):
#   PII_NAMES_REPO   OWNER/REPO holding the list (default: Strike48/dev-secrets)
#   PII_NAMES_PATH   path to the file (default: secrets/pii/names.sops.yaml)
#   PII_NAMES_REF    optional branch/tag/SHA (default: repo default branch)
#
# Usage: scripts/get-pii-names.sh [--ref REF]   (or: just pii-pull)

set -euo pipefail

readonly DEST_DIR="${XDG_CONFIG_HOME:-${HOME:-}/.config}/strike48"
readonly DEST="${DEST_DIR}/pii-names"
readonly DEFAULT_SSH_KEY="${HOME:-}/.ssh/id_ed25519"

# Source: the sops file in dev-secrets. Override with env or flags.
SRC_REPO="${PII_NAMES_REPO:-Strike48/dev-secrets}"
SRC_PATH="${PII_NAMES_PATH:-secrets/pii/names.sops.yaml}"
SRC_REF="${PII_NAMES_REF:-}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --repo) SRC_REPO="${2:?--repo needs OWNER/REPO}"; shift 2 ;;
        --path) SRC_PATH="${2:?--path needs a value}"; shift 2 ;;
        --ref)  SRC_REF="${2:?--ref needs a value}"; shift 2 ;;
        -h|--help) sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; exit 2 ;;
    esac
done

for tool in gh sops jq; do
    command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: $tool not found." >&2; exit 2; }
done

# Pick the decryption identity. Record what was tried (paths and variable
# names only - never key material) for the error message.
tried=()
if [[ -n "${SOPS_AGE_KEY_FILE:-}" ]]; then tried+=("SOPS_AGE_KEY_FILE=${SOPS_AGE_KEY_FILE}"); fi
if [[ -n "${SOPS_AGE_KEY:-}" ]]; then tried+=("SOPS_AGE_KEY (set)"); fi
if [[ -n "${SOPS_AGE_KEY_CMD:-}" ]]; then tried+=("SOPS_AGE_KEY_CMD (set)"); fi
if [[ -n "${SOPS_AGE_SSH_PRIVATE_KEY_FILE:-}" ]]; then
    tried+=("SOPS_AGE_SSH_PRIVATE_KEY_FILE=${SOPS_AGE_SSH_PRIVATE_KEY_FILE}")
fi
if [[ ${#tried[@]} -eq 0 ]]; then
    # No identity configured: fall back to the SSH key. sops reads every
    # identity it is given, so set both forms of it.
    if [[ -f "$DEFAULT_SSH_KEY" ]]; then
        # Opens recipients added as ssh-ed25519 keys.
        export SOPS_AGE_SSH_PRIVATE_KEY_FILE="$DEFAULT_SSH_KEY"
        tried+=("SSH key ${DEFAULT_SSH_KEY}")
        # Opens recipients added as `ssh-to-age` conversions of the key (age1...).
        if command -v ssh-to-age >/dev/null 2>&1; then
            export SOPS_AGE_KEY_CMD="ssh-to-age -private-key -i ${DEFAULT_SSH_KEY}"
            tried+=("age identity derived from ${DEFAULT_SSH_KEY} by ssh-to-age")
        else
            tried+=("age identity from ${DEFAULT_SSH_KEY}: skipped, ssh-to-age not installed")
        fi
    else
        tried+=("SSH key ${DEFAULT_SSH_KEY} (not found)")
    fi
    # sops also reads its default age key file on its own.
    tried+=("sops' default age key file, if present")
fi

api="repos/${SRC_REPO}/contents/${SRC_PATH}"
[[ -n "$SRC_REF" ]] && api="${api}?ref=${SRC_REF}"

# Owner-only: the destination directory, and the decrypted list from the
# moment it exists.
umask 077
work="$(mktemp -d)"
tmp=""
trap 'rm -rf "$work"; [[ -z "$tmp" ]] || rm -f "$tmp"' EXIT
enc="${work}/names.sops.yaml"

if ! gh api "$api" -H "Accept: application/vnd.github.raw" > "$enc" 2>/dev/null; then
    echo "ERROR: could not fetch ${SRC_PATH} from ${SRC_REPO}." >&2
    echo "Check the repo/path and that you have access." >&2
    exit 2
fi

if ! mkdir -p "$DEST_DIR"; then
    echo "ERROR: could not create ${DEST_DIR}." >&2
    exit 2
fi
# Decrypt into a temp file NEXT TO the destination, so the final mv is an
# atomic rename on the same filesystem: readers see the old list or the new
# one, never a partial file, and any failure leaves the old list in place.
tmp="$(mktemp "${DEST_DIR}/.pii-names.XXXXXX")"

# sops errors name the file and key, never a value; jq gets only decrypted JSON.
# No `jq -e`: an empty names: list must reach the empty check below, which
# reports it accurately. A missing names: key still fails here (null[] errors).
if ! sops -d --output-type json "$enc" | jq -r '.names[] | select(type == "string")' > "$tmp"; then
    echo "ERROR: could not decrypt ${SRC_PATH} or read its names: list." >&2
    echo "Identities tried:" >&2
    printf '  - %s\n' "${tried[@]}" >&2
    echo "Your key must be a recipient of the file in ${SRC_REPO}. To use another" >&2
    echo "key, set SOPS_AGE_KEY_FILE (age) or SOPS_AGE_SSH_PRIVATE_KEY_FILE (SSH)." >&2
    exit 2
fi

# Refuse to overwrite the list with an empty/whitespace-only result.
if ! grep -qE '[^[:space:]]' "$tmp"; then
    echo "ERROR: fetched list from ${SRC_REPO}/${SRC_PATH} is empty; not overwriting ${DEST}." >&2
    exit 2
fi

chmod 600 "$tmp"
mv -f "$tmp" "$DEST"
tmp=""
names="$(grep -vcE '^[[:space:]]*(#|$)' "$DEST" || true)"
echo "Wrote ${DEST} from ${SRC_REPO}/${SRC_PATH} (${names} name(s)). Names not printed."
echo "check-pii.sh reads this file in every Strike48 repo on this machine."
