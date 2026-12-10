#!/usr/bin/env bash
# check-pii.test.sh - Regression tests for scripts/check-pii.sh.
#
# Focus (#336 review blocker): operator-supplied names are matched as LITERAL
# fixed strings, never as regexes. A name containing an ERE metacharacter must
# not (a) corrupt the scan into a silent no-op that passes while scanning
# nothing, nor (b) introduce false positives. Baseline detection and the
# whole-word boundary are also pinned so the fix does not regress behavior.
#
# Hermetic: each case supplies its own $PII_NAMES, so no repository secret is
# needed and this runs in CI on every PR (including fork PRs).

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
readonly SCANNER="${SCRIPT_DIR}/check-pii.sh"
readonly LOCAL_NAMES_FILE="${SCRIPT_DIR}/../.pii-names.local"

# Never read the developer's real shared list (see the source order in
# check-pii.sh); the cases below build their own sources under $PII_T.
PII_T="$(mktemp -d)"
export XDG_CONFIG_HOME="$PII_T/xdg-empty"
trap 'rm -rf "$PII_T"' EXIT

fail=0

# assert_exit <description> <expected-exit> <PII_NAMES> <input-text>
assert_exit() {
    local desc="$1" expected="$2" names="$3" input="$4" actual
    printf '%s\n' "$input" | PII_NAMES="$names" PII_NAMES_FILE="" "$SCANNER" >/dev/null 2>&1
    actual=$?
    if [[ "$actual" == "$expected" ]]; then
        printf 'ok   - %s (exit %s)\n' "$desc" "$actual"
    else
        printf 'FAIL - %s (expected exit %s, got %s)\n' "$desc" "$expected" "$actual"
        fail=1
    fi
}

# --- The blocker this guards: names with regex metacharacters ---

# An unbalanced paren must still be DETECTED literally, not silently turned into
# a broken regex that errors out and passes while scanning nothing.
assert_exit "unbalanced-paren name is detected literally" 1 'foo(bar' 'leak: foo(bar here'

# A malformed name must not corrupt matching of a second, valid name in the list.
assert_exit "one metachar name does not disable the whole list" 1 $'foo(bar\nacme' 'this mentions acme only'

# A '.' in a name must match literally, NOT as regex "any character".
assert_exit "dot in name does not false-positive on any char" 0 'a.c' 'the axc token'
assert_exit "dot in name still matches the literal" 1 'a.c' 'contains a.c literally'

# --- Baseline behavior preserved ---
assert_exit "plain name is detected" 1 'acme' 'built for acme corp'
assert_exit "whole-word boundary avoids substring hit" 0 'acme' 'the acmecorp release'
assert_exit "clean input passes" 0 'acme' 'no customer names here'

# fail-loud on an empty list - only assert when no ambient local list can supply
# names (the scanner falls back to .pii-names.local, which exists on some dev
# checkouts but never in CI).
if [[ ! -f "$LOCAL_NAMES_FILE" ]]; then
    assert_exit "empty name list fails loud (exit 2)" 2 '' 'anything'
else
    printf 'skip - empty-list fail-loud (.pii-names.local present locally)\n'
fi

# --- Name-list sources and hook messages ---
# A copy of the scanner and both hooks runs in a throwaway git repo under
# $PII_T, so this checkout's .pii-names.local and your real shared list are
# never read. All names are fake.
pt_ok() { pass=$((${pass:-0} + 1)); printf 'ok   - %s\n' "$1"; }
pt_no() { fail=$((${fail:-0} + 1)); printf 'FAIL - %s\n' "$1" >&2; }
PT_REPO="$PII_T/repo"
PT_XDG="$PII_T/xdg"
PT_SHARED="$PT_XDG/strike48/pii-names"
mkdir -p "$PT_REPO/scripts" "$PT_REPO/.githooks" "$PT_XDG/strike48" "$PII_T/homedir/.config/strike48"
cp "$SCANNER" "$PT_REPO/scripts/check-pii.sh"
cp "$SCRIPT_DIR/../.githooks/pre-commit" "$SCRIPT_DIR/../.githooks/commit-msg" "$PT_REPO/.githooks/"
chmod +x "$PT_REPO/scripts/check-pii.sh" "$PT_REPO/.githooks/"*
git -C "$PT_REPO" init -q

# pt_scan <input> [--no-xdg] [ENV=VAL...]: scanner exit status, stderr in
# $PII_T/err. PII_NAMES and PII_NAMES_FILE are unset unless passed;
# XDG_CONFIG_HOME is $PT_XDG, or unset with --no-xdg.
pt_scan() {
    local input="$1" rc=0 xdg=(XDG_CONFIG_HOME="$PT_XDG")
    shift
    if [[ "${1:-}" == "--no-xdg" ]]; then xdg=(); shift; fi
    printf '%s\n' "$input" | env -u PII_NAMES -u PII_NAMES_FILE -u XDG_CONFIG_HOME "${xdg[@]}" "$@" \
        "$PT_REPO/scripts/check-pii.sh" >/dev/null 2>"$PII_T/err" || rc=$?
    echo "$rc"
}
# pt_only <winner> [ENV=VAL...]: true when, of the four planted names, only
# <winner> is banned under that configuration.
pt_only() {
    local winner="$1" n want
    shift
    for n in Zyxenv Zyxfile Zyxlocal Zyxshared; do
        want=0
        [[ "$n" == "$winner" ]] && want=1
        [[ "$(pt_scan "mentions $n" "$@")" == "$want" ]] || return 1
    done
}

printf 'Zyxshared\n' >"$PT_SHARED"
if [[ "$(pt_scan 'mentions Zyxshared')" == 1 && "$(pt_scan 'clean text')" == 0 ]]; then
    pt_ok "shared list \$XDG_CONFIG_HOME/strike48/pii-names is read when nothing else is set"
else
    pt_no "shared list \$XDG_CONFIG_HOME/strike48/pii-names is read when nothing else is set"
fi

printf 'Zyxhome\n' >"$PII_T/homedir/.config/strike48/pii-names"
if [[ "$(pt_scan 'mentions Zyxhome' --no-xdg HOME="$PII_T/homedir")" == 1 ]]; then
    pt_ok "without XDG_CONFIG_HOME the shared list is ~/.config/strike48/pii-names"
else
    pt_no "without XDG_CONFIG_HOME the shared list is ~/.config/strike48/pii-names"
fi

# Walk down the chain, removing the winning source each step.
printf 'Zyxfile\n' >"$PII_T/file-list"
printf 'Zyxlocal\n' >"$PT_REPO/.pii-names.local"
if pt_only Zyxenv PII_NAMES=Zyxenv PII_NAMES_FILE="$PII_T/file-list" \
    && pt_only Zyxfile PII_NAMES_FILE="$PII_T/file-list" \
    && pt_only Zyxlocal && grep -q 'overrides the shared list' "$PII_T/err" \
    && rm "$PT_REPO/.pii-names.local" && pt_only Zyxshared; then
    pt_ok "precedence: PII_NAMES > PII_NAMES_FILE > .pii-names.local (with a note) > shared list"
else
    pt_no "precedence: PII_NAMES > PII_NAMES_FILE > .pii-names.local (with a note) > shared list"
fi
rm -f "$PT_REPO/.pii-names.local" "$PT_SHARED"

# pt_hook <pre-commit|commit-msg> [ENV=VAL...]: runs the hook in the throwaway
# repo against a staged file / message containing "Zyxhook"; output in
# $PII_T/hook.out, exit status echoed.
printf 'adds Zyxhook\n' >"$PT_REPO/note.txt"
git -C "$PT_REPO" add note.txt
printf 'msg: adds Zyxhook\n' >"$PII_T/msg"
pt_hook() {
    local hook="$1" rc=0 args=()
    shift
    [[ "$hook" == commit-msg ]] && args=("$PII_T/msg")
    (cd "$PT_REPO" && env -u PII_NAMES -u PII_NAMES_FILE XDG_CONFIG_HOME="$PII_T/no-such-dir" "$@" \
        ".githooks/$hook" "${args[@]}") >"$PII_T/hook.out" 2>&1 || rc=$?
    echo "$rc"
}
# The backticks below are literal text in the hook message, not expansions.
# shellcheck disable=SC2016
for hook in pre-commit commit-msg; do
    if [[ "$(pt_hook "$hook")" == 1 ]] \
        && grep -qF 'no PII name list available; run `just pii-pull` (needs dev-secrets access)' "$PII_T/hook.out" \
        && ! grep -qi 'names (PII) found' "$PII_T/hook.out" \
        && [[ "$(pt_hook "$hook" PII_NAMES=Zyxhook)" == 1 ]] \
        && grep -q 'customer names (PII) found' "$PII_T/hook.out" \
        && ! grep -q 'no PII name list available' "$PII_T/hook.out"; then
        pt_ok "$hook: no list blocks with 'run just pii-pull', not 'found'; a hit still says 'found'"
    else
        pt_no "$hook: no list blocks with 'run just pii-pull', not 'found'; a hit still says 'found'"
    fi
done

if [[ "$fail" -ne 0 ]]; then
    echo "PII scanner regression tests FAILED" >&2
    exit 1
fi
echo "All PII scanner regression tests passed."
