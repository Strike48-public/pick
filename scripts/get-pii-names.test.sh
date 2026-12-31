#!/usr/bin/env bash
# Regression tests for scripts/get-pii-names.sh (`just pii-pull`).
#
# Runs the script with stub gh and sops on PATH, and HOME / XDG_CONFIG_HOME
# pointed at a temp tree, so it never touches your real shared list or keys.
# Covers: the shared destination (XDG and ~/.config), the fetch + decrypt path,
# the refusal paths (fetch failure, decrypt failure, empty list, no names:
# key), dropping non-string entries, --ref, which decryption identity reaches
# sops, the error that lists the identities tried, the atomic owner-only
# write, and that no name is ever printed. All names here are fake.
#
# Needs jq (as the script does). Exit 0 if all pass, 1 otherwise.
# ok/no always return 0, so `cond && ok || no` cannot run both arms.
# shellcheck disable=SC2015

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SRC="${SCRIPT_DIR}/get-pii-names.sh"

pass=0
fail=0
ok() { echo "  ok   $1"; pass=$((pass + 1)); }
no() { echo "  FAIL $1" >&2; fail=$((fail + 1)); }

T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/homedir/.ssh"
readonly XDG="$T/xdg"
readonly DEST_DIR="$XDG/strike48"
readonly DEST="$DEST_DIR/pii-names"
readonly SSH_KEY="$T/homedir/.ssh/id_ed25519"

# gh: records its argv, prints a fake ciphertext, exits $GH_RC.
cat >"$T/bin/gh" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >"$T/gh.argv"
echo "names: [ENC[stub]]"
exit "\${GH_RC:-0}"
EOF
# sops: records the SOPS_AGE_* variables it was given, what the destination
# held while it ran and whether a 600 temp file was staged next to it, prints \$SOPS_JSON as the decrypted document, exits \$SOPS_RC.
cat >"$T/bin/sops" <<EOF
#!/usr/bin/env bash
env | grep '^SOPS_AGE_' | sort >"$T/sops.env"
cat "$DEST" >"$T/dest-during-decrypt" 2>/dev/null || : >"$T/dest-during-decrypt"
find "$DEST_DIR" -name '.pii-names.*' -perm 600 2>/dev/null | wc -l | tr -d ' ' >"$T/staged-during-decrypt"
[[ "\${SOPS_RC:-0}" == 0 ]] || { echo "sops: no matching key" >&2; exit "\$SOPS_RC"; }
printf '%s' "\${SOPS_JSON:-}"
EOF
# ssh-to-age: present by default (a stub; sops is a stub too, so it never runs).
mkdir -p "$T/s2a" "$T/sys"
printf '#!/usr/bin/env bash\nexit 0\n' >"$T/s2a/ssh-to-age"
chmod +x "$T/bin/gh" "$T/bin/sops" "$T/s2a/ssh-to-age"
# A PATH without ssh-to-age: only the tools the script and stubs need.
for tool in bash env jq grep sed sort cat find wc tr mktemp mkdir chmod mv rm; do
    ln -s "$(command -v "$tool")" "$T/sys/$tool"
done

# run [--no-xdg] [--no-ssh-to-age] [ENV=VAL...] [-- args]: runs the script
# with a clean key environment (no SOPS_AGE_* from the caller), HOME and
# XDG_CONFIG_HOME in the temp tree (--no-xdg leaves XDG_CONFIG_HOME unset;
# --no-ssh-to-age runs on a PATH without ssh-to-age). Output in $T/out, exit
# status in $rc.
run() {
    local xdg=(XDG_CONFIG_HOME="$XDG") envs=() path="$T/bin:$T/s2a:$PATH"
    if [[ "${1:-}" == "--no-xdg" ]]; then xdg=(); shift; fi
    if [[ "${1:-}" == "--no-ssh-to-age" ]]; then path="$T/bin:$T/sys"; shift; fi
    while [[ $# -gt 0 && "$1" != "--" ]]; do envs+=("$1"); shift; done
    [[ "${1:-}" == "--" ]] && shift
    rc=0
    env -u SOPS_AGE_KEY_FILE -u SOPS_AGE_KEY -u SOPS_AGE_KEY_CMD -u SOPS_AGE_SSH_PRIVATE_KEY_FILE \
        -u XDG_CONFIG_HOME PATH="$path" HOME="$T/homedir" "${xdg[@]}" "${envs[@]}" \
        bash "$SRC" "$@" >"$T/out" 2>&1 || rc=$?
}
# GNU stat first: on Linux `stat -f` means filesystem status and succeeds,
# so the BSD form must be the fallback, not the first try.
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
inode() { stat -c %i "$1" 2>/dev/null || stat -f %i "$1"; }
leftovers() { find "$DEST_DIR" -name '.pii-names.*' 2>/dev/null | wc -l | tr -d ' '; }
no_names_printed() { ! grep -qE 'Zyx|Qvw' "$T/out"; }

readonly GOOD='{"names":["Zyx Planted One","Qvw Planted Two"]}'

# --- shared destination ---
run SOPS_JSON="$GOOD"
if [[ $rc == 0 && "$(cat "$DEST" 2>/dev/null)" == $'Zyx Planted One\nQvw Planted Two' ]]; then
    ok "writes \$XDG_CONFIG_HOME/strike48/pii-names, one name per line"
else
    no "writes \$XDG_CONFIG_HOME/strike48/pii-names, one name per line (rc=$rc)"
fi
grep -q '(2 name(s))' "$T/out" && ok "reports the count" || no "reports the count"
no_names_printed && ok "no name is printed" || no "a name was printed"
[[ -f "$DEST" && "$(mode "$DEST")" == 600 && "$(mode "$DEST_DIR")" == 700 ]] \
    && ok "the list is 600 and a new strike48/ dir is 700" || no "the list is 600 and a new strike48/ dir is 700"
grep -q '^api repos/Strike48/dev-secrets/contents/secrets/pii/names.sops.yaml ' "$T/gh.argv" 2>/dev/null \
    && ok "defaults to the dev-secrets file" || no "defaults to the dev-secrets file"

rm -rf "$T/homedir/.config"
run --no-xdg SOPS_JSON="$GOOD"
[[ $rc == 0 && -s "$T/homedir/.config/strike48/pii-names" ]] \
    && ok "without XDG_CONFIG_HOME writes ~/.config/strike48/pii-names" \
    || no "without XDG_CONFIG_HOME writes ~/.config/strike48/pii-names (rc=$rc)"

run SOPS_JSON="$GOOD" -- --ref my-branch
grep -q 'names.sops.yaml?ref=my-branch ' "$T/gh.argv" 2>/dev/null && ok "--ref reaches the API path" || no "--ref reaches the API path"

# --- atomic, owner-only replacement ---
printf 'old list\n' >"$DEST"
chmod 644 "$DEST"
ln "$DEST" "$T/old-link"
old_inode="$(inode "$DEST")"
run SOPS_JSON="$GOOD"
if [[ $rc == 0 && "$(cat "$T/dest-during-decrypt" 2>/dev/null)" == "old list" \
    && "$(cat "$T/old-link")" == "old list" && "$(inode "$DEST")" != "$old_inode" \
    && "$(cat "$T/staged-during-decrypt")" == 1 \
    && "$(mode "$DEST")" == 600 && "$(leftovers)" == 0 ]]; then
    ok "atomic replace: staged 600 next to the list, renamed over it, old list intact until then"
else
    no "atomic replace: staged 600 next to the list, renamed over it, old list intact until then (rc=$rc)"
fi
rm -f "$T/old-link"

# --- refusal paths leave the old list in place ---
printf 'keep me\n' >"$DEST"
run GH_RC=1 SOPS_JSON="$GOOD"
[[ $rc == 2 && "$(cat "$DEST")" == "keep me" && "$(leftovers)" == 0 ]] \
    && ok "fetch failure: exit 2, list untouched" || no "fetch failure: exit 2, list untouched (rc=$rc)"

touch "$SSH_KEY"
run SOPS_RC=1
[[ $rc == 2 && "$(cat "$DEST")" == "keep me" && "$(leftovers)" == 0 ]] && grep -q 'could not decrypt' "$T/out" \
    && ok "decrypt failure: exit 2, list untouched, no temp left" \
    || no "decrypt failure: exit 2, list untouched, no temp left (rc=$rc)"
grep -qF "SSH key $SSH_KEY" "$T/out" && no_names_printed \
    && ok "decrypt failure names the identities tried, not the names" \
    || no "decrypt failure names the identities tried, not the names"

run SOPS_JSON='{"names":[]}'
[[ $rc == 2 && "$(cat "$DEST")" == "keep me" && "$(leftovers)" == 0 ]] && grep -q 'is empty; not overwriting' "$T/out" \
    && ok "empty list: exit 2, says empty, list untouched" \
    || no "empty list: exit 2, says empty, list untouched (rc=$rc)"

run SOPS_JSON='{"other":["x"]}'
[[ $rc == 2 && "$(cat "$DEST")" == "keep me" ]] && ok "no names: key: exit 2, list untouched" \
    || no "no names: key: exit 2, list untouched (rc=$rc)"

run SOPS_JSON='{"names":[123,"Zyx Planted Three"]}'
[[ $rc == 0 && "$(cat "$DEST")" == "Zyx Planted Three" ]] && grep -q '(1 name(s))' "$T/out" \
    && ok "non-string entries are dropped" || no "non-string entries are dropped (rc=$rc)"

# --- which identity reaches sops ---
run SOPS_JSON="$GOOD"
[[ $rc == 0 && "$(cat "$T/sops.env")" == "SOPS_AGE_KEY_CMD=ssh-to-age -private-key -i $SSH_KEY"$'\n'"SOPS_AGE_SSH_PRIVATE_KEY_FILE=$SSH_KEY" ]] \
    && ok "no age identity: sops gets ~/.ssh/id_ed25519 as an SSH key and via ssh-to-age" \
    || no "no age identity: sops gets ~/.ssh/id_ed25519 as an SSH key and via ssh-to-age (got: $(tr '\n' ' ' <"$T/sops.env" 2>/dev/null))"

run --no-ssh-to-age SOPS_RC=1
[[ $rc == 2 && "$(cat "$T/sops.env")" == "SOPS_AGE_SSH_PRIVATE_KEY_FILE=$SSH_KEY" ]] \
    && grep -q 'skipped, ssh-to-age not installed' "$T/out" \
    && ok "no ssh-to-age: SSH key only, and the error says ssh-to-age is missing" \
    || no "no ssh-to-age: SSH key only, and the error says ssh-to-age is missing (rc=$rc)"

run SOPS_AGE_KEY_FILE=/x/keys.txt SOPS_JSON="$GOOD"
[[ $rc == 0 && "$(cat "$T/sops.env")" == "SOPS_AGE_KEY_FILE=/x/keys.txt" ]] \
    && ok "SOPS_AGE_KEY_FILE set: passed as is, no SSH key added" \
    || no "SOPS_AGE_KEY_FILE set: passed as is, no SSH key added (got: $(tr '\n' ' ' <"$T/sops.env" 2>/dev/null))"

run SOPS_AGE_KEY=AGE-SECRET-KEY-STUB SOPS_JSON="$GOOD"
[[ $rc == 0 && "$(cat "$T/sops.env")" == "SOPS_AGE_KEY=AGE-SECRET-KEY-STUB" ]] \
    && ok "SOPS_AGE_KEY set: passed as is, no SSH key added" \
    || no "SOPS_AGE_KEY set: passed as is, no SSH key added"

run SOPS_AGE_KEY_CMD="echo stub" SOPS_JSON="$GOOD"
[[ $rc == 0 && "$(cat "$T/sops.env")" == "SOPS_AGE_KEY_CMD=echo stub" ]] \
    && ok "SOPS_AGE_KEY_CMD set: passed as is, no SSH key added" \
    || no "SOPS_AGE_KEY_CMD set: passed as is, no SSH key added"

run SOPS_AGE_SSH_PRIVATE_KEY_FILE=/x/other_key SOPS_JSON="$GOOD"
[[ $rc == 0 && "$(cat "$T/sops.env")" == "SOPS_AGE_SSH_PRIVATE_KEY_FILE=/x/other_key" ]] \
    && ok "SOPS_AGE_SSH_PRIVATE_KEY_FILE set: kept, not replaced by the default" \
    || no "SOPS_AGE_SSH_PRIVATE_KEY_FILE set: kept, not replaced by the default"

run SOPS_AGE_KEY=AGE-SECRET-KEY-STUB SOPS_RC=1
grep -q 'SOPS_AGE_KEY (set)' "$T/out" && ! grep -q 'AGE-SECRET-KEY-STUB' "$T/out" \
    && ok "decrypt failure names SOPS_AGE_KEY without printing the key" \
    || no "decrypt failure names SOPS_AGE_KEY without printing the key"

rm -f "$SSH_KEY"
run SOPS_RC=1
[[ $rc == 2 && ! -s "$T/sops.env" ]] && grep -qF "SSH key $SSH_KEY (not found)" "$T/out" \
    && ok "no SSH key on disk: nothing set, error says it was not found" \
    || no "no SSH key on disk: nothing set, error says it was not found (rc=$rc)"

echo "$pass passed, $fail failed"
[[ $fail == 0 ]]
