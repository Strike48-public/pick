#!/usr/bin/env bash
# check-tenant-ids.test.sh - Regression tests for scripts/check-tenant-ids.sh.
#
# Every tenant ID below is assembled at run time from made-up names, so this
# file holds no literal one and the scanner passes on it.
#
# No external dependencies (no bats). Exit 0 if all pass, 1 otherwise.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCANNER="${SCRIPT_DIR}/check-tenant-ids.sh"

pass=0
fail=0
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# id <region> <name> [sep] -> <region><sep>prd<sep>c<sep><name>
id() {
    local sep="${3:--}"
    printf '%s%sprd%sc%s%s' "$1" "$sep" "$sep" "$sep" "$2"
}

# check <desc> <detail> <command...>: pass if the command succeeds.
check() {
    local desc="$1" detail="$2"
    shift 2
    if "$@"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL: %s (%s)\n' "$desc" "$detail" >&2
    fi
}

contains() { [[ "$1" == *"$2"* ]]; }
lacks() { [[ "$1" != *"$2"* ]]; }

# expect_exit <want> <desc> <input>: scan <input> on stdin, assert the exit code.
expect_exit() {
    local want="$1" desc="$2" input="$3" rc=0
    printf '%s\n' "$input" | env -u PII_REDACT "$SCANNER" >/dev/null 2>&1 || rc=$?
    check "$desc" "want exit $want, got $rc" test "$rc" = "$want"
}

# --- what counts as a customer tenant ID ---
expect_exit 1 "region, prd, c, name"          "tenant $(id use acmefake) here"
expect_exit 1 "another region"                "$(id euw acmefake)"
expect_exit 1 "namespace prefix"              "ns workflows-$(id use acmefake)"
expect_exit 1 "inside a hostname"             "https://$(id use acmefake).example.invalid/x"
expect_exit 1 "upper case"                    "$(id USE ACMEFAKE)"
expect_exit 1 "underscore form"               "TENANT=$(id USE ACMEFAKE _)"
expect_exit 1 "hyphenated customer name"      "$(id use acme-fake-co)"
expect_exit 1 "no region prefix"              "$(printf 'prd-c-%s' acmefake)"
expect_exit 1 "quoted"                        "tenant: \"$(id use acmefake)\""
expect_exit 1 "second of several lines"       $'line one\n'"$(id use acmefake)"$'\nline three'

# --- what must pass ---
expect_exit 0 "clean text"                    "nothing to see here"
expect_exit 0 "empty input"                   ""
expect_exit 0 "neutral <customer> form"       "use-prd-c-<customer>"
expect_exit 0 "documented placeholder"        "$(id use your-tenant)"
expect_exit 0 "placeholder, other case"       "$(id USE YOUR_TENANT _)"
expect_exit 0 "non-customer tenant"           "use-non-c-acmefake"
expect_exit 0 "prd-c glued to a word"         "xprd-c-acmefake"
expect_exit 0 "prd-c with no name"            "the prd-c- prefix"

# --- a placeholder never hides a real ID ---
expect_exit 1 "placeholder then real ID"      "$(id use your-tenant) and $(id euw acmefake)"
expect_exit 1 "name that starts like the placeholder" "$(id use your-tenant-acmefake)"

# --- bytes that trip grep ---
# BSD grep in a UTF-8 locale skips a line with an invalid byte; a NUL byte can
# turn grep output into a "Binary file matches" notice.
rc=0
printf 'caf\xe9 %s\n' "$(id use acmefake)" | LC_ALL=en_US.UTF-8 "$SCANNER" >/dev/null 2>&1 || rc=$?
check "invalid UTF-8 line" "got $rc" test "$rc" = 1
rc=0
printf 'a\0b\n%s\n' "$(id use acmefake)" | "$SCANNER" >/dev/null 2>&1 || rc=$?
check "NUL byte in input" "got $rc" test "$rc" = 1

# --- modes ---
rc=0
"$SCANNER" --text "$(id use acmefake)" >/dev/null 2>&1 || rc=$?
check "--text mode" "got $rc" test "$rc" = 1
rc=0
"$SCANNER" --text >/dev/null 2>&1 || rc=$?
check "--text without argument" "got $rc" test "$rc" = 2

printf 'clean\n' > "${work}/clean.txt"
printf 'one\n%s\n' "$(id use acmefake)" > "${work}/a=b.txt"
rc=0
(cd "$work" && "$SCANNER" clean.txt "a=b.txt") >/dev/null 2>"${work}/err" || rc=$?
check "file mode, hit in second file" "got $rc" test "$rc" = 1
check "file mode reports file and line" "$(head -1 "${work}/err")" grep -q '^a=b.txt:2:' "${work}/err"

# --- redaction ---
err="$(printf 'x\n%s\n' "$(id use acmefake)" | PII_REDACT=1 "$SCANNER" 2>&1 >/dev/null)"
check "redact prints location" "$err" contains "$err" "stdin:2: [tenant ID redacted]"
check "redact hides the ID" "name leaked" lacks "$err" acmefake
err="$(printf '%s\n' "$(id use acmefake)" | env -u PII_REDACT "$SCANNER" 2>&1 >/dev/null)"
check "unredacted shows the line" "$err" contains "$err" acmefake

# --- --diff: what a real git diff adds ---
repo="${work}/repo"
g() { git -C "$repo" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false "$@"; }
mkdir -p "$repo"
check "--diff: set up a git repo" "git init failed" g init -q
printf 'keep %s\nold\n' "$(id use acmefake)" > "${repo}/a.txt"
printf 'binary-ish\n' > "${repo}/b.txt"
printf 'old\n' > "${repo}/$(id euw acmefake).old"
check "--diff: base commit" "git commit failed" g commit -qm base --allow-empty
g add -A && g commit -qm base2

# diff_exit <want> <desc>: stage everything, scan the staged diff with --diff.
diff_exit() {
    local want="$1" desc="$2" rc=0 d="${work}/staged.diff"
    if ! g add -A || ! g diff --cached --text --no-color --no-ext-diff --no-textconv > "$d"; then
        check "--diff: $desc" "git failed" false
        return
    fi
    "$SCANNER" --diff < "$d" >/dev/null 2>&1 || rc=$?
    check "--diff: $desc" "want exit $want, got $rc" test "$rc" = "$want"
    g reset -q --hard
    g clean -qfd
}

diff_exit 0 "empty diff"
printf 'new line\n' >> "${repo}/a.txt"
diff_exit 0 "context line holding an ID is not scanned"
printf 'old\n' > "${repo}/a.txt"
diff_exit 0 "removing an ID is not blocked"
printf 'added %s\n' "$(id use acmefake)" >> "${repo}/b.txt"
diff_exit 1 "added line"
printf '+%s\n' "$(id use acmefake)" >> "${repo}/b.txt"
diff_exit 1 "added line that starts with '+'"
printf '++ %s\n' "$(id use acmefake)" >> "${repo}/b.txt"
diff_exit 1 "added line that looks like a '+++' header"
printf 'nul\0 %s\n' "$(id use acmefake)" >> "${repo}/b.txt"
diff_exit 1 "added line holding a NUL byte"
printf '*.txt -diff\n' > "${repo}/.gitattributes"
printf 'added %s\n' "$(id use acmefake)" >> "${repo}/b.txt"
diff_exit 1 "file marked -diff in .gitattributes"
printf 'x\n' > "${repo}/$(id use acmefake).txt"
diff_exit 1 "new file named with an ID"
g mv b.txt "$(id use acmefake).md"
diff_exit 1 "rename to a name with an ID"
printf 'x\n' > "${repo}/$(id use your-tenant).txt"
diff_exit 0 "new file named with the placeholder"
touch "${repo}/$(id use acmefake).empty"
diff_exit 1 "empty new file named with an ID"
g rm -q "$(id euw acmefake).old"
diff_exit 0 "deleting a file named with an ID is not blocked"
g mv "$(id euw acmefake).old" renamed.old
diff_exit 0 "renaming away from an ID is not blocked"

# --- fail loud when a tool fails ---
mkdir -p "${work}/shim"
# Each case is "<tool> <mode>"; an empty mode is plain stdin. The input is an
# added line, so a failure that read as clean would exit 0, not 2.
for case in "grep " "awk " "grep --diff" "awk --diff" "tr --diff"; do
    tool="${case%% *}"
    mode="${case#* }"
    rm -f "${work}/shim/"*
    printf '#!/bin/sh\nexit 2\n' > "${work}/shim/${tool}"
    chmod +x "${work}/shim/${tool}"
    rc=0
    printf '@@ -0,0 +1 @@\n+%s\n' "$(id use acmefake)" \
        | PATH="${work}/shim:$PATH" "$SCANNER" ${mode:+"$mode"} >/dev/null 2>&1 || rc=$?
    check "${tool} failure exits 2 (${mode:-stdin})" "got $rc" test "$rc" = 2
done

printf '%d passed, %d failed\n' "$pass" "$fail"
[[ "$fail" -eq 0 ]]
