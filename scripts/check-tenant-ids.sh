#!/usr/bin/env bash
# check-tenant-ids.sh - Block customer tenant IDs from public text.
#
# Usage:
#   scripts/check-tenant-ids.sh [file ...]           # Scan one or more files
#   echo "text" | scripts/check-tenant-ids.sh        # Scan stdin
#   scripts/check-tenant-ids.sh --text "some text"   # Scan inline text
#   git diff --text ... | scripts/check-tenant-ids.sh --diff
#                                   # Scan what a unified diff adds: added lines,
#                                   # new file paths and rename/copy targets.
#                                   # Removed and context lines are not scanned,
#                                   # so deleting a tenant ID is never blocked.
#
# Known gaps: an ID whose region is glued to 'prd' with no separator, and
# non-ASCII dashes. With --diff, a file git shows as binary is not scanned:
# produce the diff with --text so it is.
#
# Exit codes:
#   0 - No customer tenant ID found
#   1 - A customer tenant ID was found
#   2 - Usage error, or the scan itself failed
#
# A customer tenant ID has the form <region>-prd-c-<name>, where <name> is the
# customer. The format is not secret, so unlike check-pii.sh this scanner needs
# no name list and runs everywhere, fork PRs included. It matches 'prd-c-'
# (or 'prd_c_', any case) after a non-alphanumeric character or the start of a
# line, followed by a name. Neutral forms pass: 'use-prd-c-<customer>', and the
# placeholder names listed in PLACEHOLDERS.
#
# Set PII_REDACT=1 (CI does this) to print only the location of a hit and never
# the matched text, so a tenant ID never reaches a public CI log. Unset (local
# dev) the offending line is shown so the developer can find and fix it.

set -euo pipefail

readonly REDACT="${PII_REDACT:-0}"

# Names that are documentation placeholders, not customers. Compared after
# lowercasing and turning '_' into '-'.
readonly PLACEHOLDERS="your-tenant"

# ASCII only, so it means the same in every locale; matched in the C locale so
# BSD grep (macOS) does not skip a line holding a byte that is invalid UTF-8.
readonly PATTERN='(^|[^a-z0-9])prd[-_]c[-_][a-z0-9][a-z0-9_-]*'

# The scan failed. FAIL LOUD: never let it read as "clean" (exit 0).
scan_failed() {
    echo "ERROR: tenant-ID scanner could not process ${1}." >&2
    exit 2
}

# Scan one file. Returns 1 if a tenant ID was found, 0 if clean; exits 2 on
# failure. The caller runs this under '||', which turns 'set -e' off in here,
# so each step is checked by hand.
scan_file() {
    local label="$1" src="$2" out rc=0 lines
    # -E extended regex, -i case-insensitive, -o one line per match, -n line
    # numbers, -a so a NUL byte cannot turn the output into a one-line
    # "Binary file matches" notice.
    out="$(LC_ALL=C grep -Eioan -- "$PATTERN" "$src")" || rc=$?
    case "$rc" in
        0) ;;
        1) return 0 ;;
        *)
            echo "ERROR: tenant-ID scanner grep failed (exit $rc) while scanning ${label}." >&2
            exit 2
            ;;
    esac

    # Keep the line numbers of matches whose name is not a placeholder.
    lines="$(TENANT_PLACEHOLDERS="$PLACEHOLDERS" LC_ALL=C awk '
        BEGIN { n = split(ENVIRON["TENANT_PLACEHOLDERS"], p, " "); for (i = 1; i <= n; i++) ok[p[i]] = 1 }
        {
            num = substr($0, 1, index($0, ":") - 1)
            name = tolower(substr($0, index($0, ":") + 1))
            sub(/^.*prd[-_]c[-_]/, "", name)
            gsub(/_/, "-", name)
            sub(/-+$/, "", name)
            if (!(name in ok)) print num
        }
    ' <<< "$out")" || scan_failed "$label"
    [[ -z "$lines" ]] && return 0

    # Emit each hit line once on stderr. awk reads an operand like 'a=b.txt' as
    # a variable assignment, not a file, so a relative path is anchored with
    # './'. The label goes in through the environment: 'awk -v' would process
    # escape sequences in it.
    local awk_src="$src"
    [[ "$awk_src" == /* ]] || awk_src="./${awk_src}"
    TENANT_LABEL="$label" LC_ALL=C awk -v redact="$REDACT" '
        BEGIN { label = ENVIRON["TENANT_LABEL"] }
        NR == FNR { hit[$1] = 1; next }
        !(FNR in hit) { next }
        redact == "1" { printf "%s:%d: [tenant ID redacted]\n", label, FNR; next }
        { printf "%s:%d:%s\n", label, FNR, $0 }
    ' - "$awk_src" <<< "$lines" >&2 || scan_failed "$label"
    return 1
}

# Keep what a unified diff on stdin adds, one line per output line: the text of
# each added line (a hunk line starting with '+', whatever follows it), and the
# new path of each file that is not deleted. The path is the 'b/' side of the
# 'diff --git' line, which every file has, an empty new one included (it gets
# no '+++' line). Header lines are told apart from hunk lines by position: a
# header runs from 'diff --git' to the first '@@'. NUL bytes become spaces
# first: macOS awk ends a line at a NUL and would drop the rest of it.
added_from_diff() {
    LC_ALL=C tr '\000' ' ' | LC_ALL=C awk '
        function flush() { if (path != "") print path; path = "" }
        /^diff --git / {
            flush()
            in_hunk = 0
            # The new path follows the last " b/" (or " \"b/" when quoted).
            rest = $0; cut = 0
            while ((i = index(rest, " b/")) > 0 || (i = index(rest, " \"b/")) > 0) {
                cut += i; rest = substr(rest, i + 1)
            }
            path = cut ? substr($0, cut + 1) : $0
            next
        }
        /^deleted file mode/ && !in_hunk { path = ""; next }
        /^@@/ { flush(); in_hunk = 1; next }
        in_hunk && /^\+/ { print substr($0, 2); next }
        END { flush() }
    '
}

main() {
    local work found=0
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT

    if [[ "${1:-}" == "--diff" ]]; then
        added_from_diff > "${work}/input" || scan_failed "the diff"
        scan_file "diff" "${work}/input" || found=1
    elif [[ $# -eq 0 ]]; then
        cat > "${work}/input" || scan_failed "stdin"
        scan_file "stdin" "${work}/input" || found=1
    elif [[ "$1" == "--text" ]]; then
        if [[ $# -lt 2 ]]; then
            echo "Error: --text requires an argument" >&2
            exit 2
        fi
        printf '%s\n' "$2" > "${work}/input" || scan_failed "text"
        scan_file "text" "${work}/input" || found=1
    else
        local file
        for file in "$@"; do
            if [[ ! -f "$file" ]]; then
                echo "Warning: $file is not a regular file, skipping" >&2
                continue
            fi
            scan_file "$file" "$file" || found=1
        done
    fi

    if [[ $found -eq 1 ]]; then
        echo "" >&2
        echo "ERROR: customer tenant ID detected in the content above." >&2
        echo "Replace the customer part with a placeholder, as in 'use-prd-c-<customer>'." >&2
        exit 1
    fi
    exit 0
}

main "$@"
