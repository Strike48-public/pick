#!/usr/bin/env bash
# release-gate.sh - Fail-closed checks that run before any release job can
# reach the Apple signing key (see .github/workflows/release.yml and the
# "Who can release" section of the release docs).
#
# Every subcommand exits 0 when the check passes and non-zero (with a
# ::error:: annotation) when it fails. Nothing here prints a secret value.
#
# Subcommands:
#
#   actor <approvers-file>
#       Passes only if EVENT_NAME is workflow_dispatch and both ACTOR and
#       TRIGGERING_ACTOR are listed in <approvers-file>.
#
#   fetch-approvers <out-file>
#       Writes the approvers file as it is on the default branch (read through
#       the API with GITHUB_REPOSITORY, DEFAULT_BRANCH, GH_TOKEN) to <out-file>.
#       The gate uses this copy, not the checkout, so a branch cannot widen the
#       list for its own run.
#
#   actor-live
#       `fetch-approvers` + `actor` in one call (used by the signing jobs to
#       re-check whoever started a re-run).
#
#   signing-ref
#       Passes unless MACOS_SIGNING is true and REF is not the default branch
#       (refs/heads/$DEFAULT_BRANCH). The apple-signing environment refuses
#       other refs anyway; this fails the run before any build starts.
#
#   version
#       Validates INPUT_VERSION as MAJOR.MINOR.PATCH[-PRERELEASE] and prints it.
#
#   environment <approvers-file> <environment-json> <branch-policies-json> <default-branch>
#       Validates a GET /repos/{repo}/environments/apple-signing response and
#       its deployment-branch-policies response (see check_environment).
#
#   environment-live <approvers-file>
#       Fetches both responses with `gh api` (GITHUB_REPOSITORY,
#       DEFAULT_BRANCH, GH_TOKEN) and runs `environment` on them. A missing
#       environment fails: GitHub would otherwise create it, unprotected, the
#       first time a job names it.
#
#   list-approvers <approvers-file>
#       Prints the parsed, lower-cased logins (used by the setup script).
#
#   secret-names
#       Prints the Apple secret names the gate knows about.
#
#   summary
#       Appends what the reviewer is approving (version, commit, signing,
#       who started it) to GITHUB_STEP_SUMMARY.
#
#   ambient-secrets
#       Run from a job WITHOUT `environment:` with every name in
#       APPLE_SECRET_NAMES mapped into the step env. Fails if any of them is
#       non-empty, i.e. a repository or organization secret of that name is
#       readable by every workflow in the repository.

set -euo pipefail

readonly ENVIRONMENT_NAME="apple-signing"
readonly APPROVERS_PATH=".github/release-approvers"

# Every Apple credential name either release workflow reads. They must exist
# only as secrets of the apple-signing environment.
readonly APPLE_SECRET_NAMES=(
    APPLE_CERTIFICATE_P12
    APPLE_CERTIFICATE_PASSWORD
    APPLE_TEAM_ID
    APPLE_ID
    APPLE_APP_PASSWORD
    APPLE_API_KEY_P8
    APPLE_API_KEY_ID
    APPLE_API_ISSUER_ID
)

# fail <E_CODE> <message>. Named errors follow the release-to-zot v2 gate
# (Strike48/iac-software-delivery PR 13): E_NOT_DISPATCH, E_APPROVERS_UNREADABLE,
# E_APPROVERS_INVALID, E_ACTOR_NOT_LISTED, E_SIGNING_REF, E_BAD_VERSION,
# E_ENV_MISSING, E_ENV_UNREADABLE, E_ENV_UNPROTECTED, E_AMBIENT_SECRET, E_USAGE.
fail() {
    local code="$1"
    shift
    # Messages are built from fixed text and validated values only.
    echo "::error title=${code}::${code}: release gate: $*" >&2
    exit 1
}

need_env() {
    local name
    for name in "$@"; do
        [[ -n "${!name:-}" ]] || fail E_USAGE "$name is not set"
    done
}

# Print the logins in an approvers file, lower-cased, one per line. '#' starts
# a comment; blank lines are ignored. Any other line that is not a valid
# GitHub login fails the whole parse (fail closed), as does an empty list.
parse_approvers() {
    local file="$1" line login count=0
    [[ -f "$file" ]] || fail E_APPROVERS_UNREADABLE "approvers file not found: $file"
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%%#*}"
        # Trim the ends only: a space inside the line (two logins on one line)
        # must fail the parse, not merge into one login.
        login="${line#"${line%%[![:space:]]*}"}"
        login="${login%"${login##*[![:space:]]}"}"
        [[ -z "$login" ]] && continue
        if [[ ! "$login" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?$ ]] || [[ "$login" == *--* ]]; then
            fail E_APPROVERS_INVALID "approvers file has an invalid entry (not a GitHub login)"
        fi
        printf '%s\n' "$login" | tr '[:upper:]' '[:lower:]'
        count=$((count + 1))
    done <"$file"
    [[ "$count" -gt 0 ]] || fail E_APPROVERS_INVALID "approvers file lists nobody"
}

is_approver() {
    local file="$1" who list
    who="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"
    [[ -n "$who" ]] || return 1
    # Not `parse_approvers | grep -q`: grep -q exits on the first match, and
    # under pipefail the writer's SIGPIPE would turn a match into a failure.
    list="$(parse_approvers "$file")" || return 1
    grep -qxF -- "$who" <<<"$list"
}

check_actor() {
    local file="$1" approvers
    need_env EVENT_NAME ACTOR TRIGGERING_ACTOR
    [[ "$EVENT_NAME" == "workflow_dispatch" ]] \
        || fail E_NOT_DISPATCH "releases start only from a manual workflow_dispatch (this run's event is not)"
    # Parse once up front so a malformed list fails with its own message.
    approvers="$(parse_approvers "$file")"
    [[ -n "$approvers" ]] || fail E_APPROVERS_INVALID "approvers file lists nobody"
    is_approver "$file" "$ACTOR" \
        || fail E_ACTOR_NOT_LISTED "actor '$ACTOR' is not in $APPROVERS_PATH on the default branch"
    is_approver "$file" "$TRIGGERING_ACTOR" \
        || fail E_ACTOR_NOT_LISTED "triggering actor '$TRIGGERING_ACTOR' is not in $APPROVERS_PATH on the default branch"
    echo "release gate: '$ACTOR' (triggered by '$TRIGGERING_ACTOR') is a listed release approver"
}

# DEFAULT_BRANCH, GITHUB_REPOSITORY and GH_TOKEN come from the workflow env.
# shellcheck disable=SC2153
fetch_approvers() {
    local out="$1"
    need_env GITHUB_REPOSITORY DEFAULT_BRANCH GH_TOKEN
    gh api -H "Accept: application/vnd.github.raw" \
        "repos/${GITHUB_REPOSITORY}/contents/${APPROVERS_PATH}?ref=${DEFAULT_BRANCH}" >"$out" \
        || fail E_APPROVERS_UNREADABLE "could not read $APPROVERS_PATH from the default branch"
}

check_signing_ref() {
    need_env REF DEFAULT_BRANCH
    if [[ "${MACOS_SIGNING:-false}" == "true" && "$REF" != "refs/heads/${DEFAULT_BRANCH}" ]]; then
        fail E_SIGNING_REF "a signed release must be dispatched from ${DEFAULT_BRANCH}; the ${ENVIRONMENT_NAME} environment refuses other refs"
    fi
    echo "release gate: ref ok (signing=${MACOS_SIGNING:-false})"
}

check_version() {
    need_env INPUT_VERSION
    # The value is untrusted, so it is never echoed on failure.
    [[ "$INPUT_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] \
        || fail E_BAD_VERSION "release version is not semver (MAJOR.MINOR.PATCH[-PRERELEASE], no leading v)"
    printf '%s\n' "$INPUT_VERSION"
}

# The environment must:
#   - be the apple-signing environment;
#   - not let repository admins bypass its rules (can_admins_bypass false);
#   - have a required_reviewers rule with at least one reviewer, every
#     reviewer an individual user listed in the approvers file;
#   - restrict deployments to custom branch policies that name only the
#     default branch (no other branch, no pattern, no tag policy).
check_environment() {
    local file="$1" env_json="$2" policies_json="$3" default_branch="$4"
    local reviewers type login n bad

    jq -e 'type == "object"' "$env_json" >/dev/null 2>&1 \
        || fail E_ENV_UNREADABLE "environment response is not a JSON object"
    jq -e 'type == "object"' "$policies_json" >/dev/null 2>&1 \
        || fail E_ENV_UNREADABLE "deployment branch policy response is not a JSON object"

    [[ "$(jq -r '.name // ""' "$env_json")" == "$ENVIRONMENT_NAME" ]] \
        || fail E_ENV_UNREADABLE "environment response is not for '$ENVIRONMENT_NAME'"

    jq -e '.can_admins_bypass == false' "$env_json" >/dev/null \
        || fail E_ENV_UNPROTECTED "'$ENVIRONMENT_NAME' lets administrators bypass its protection rules (can_admins_bypass must be false)"

    reviewers="$(jq -r '
        [.protection_rules // [] | .[] | select(.type == "required_reviewers") | .reviewers // [] | .[]]
        | .[] | "\(.type // "")\t\(.reviewer.login // .reviewer.slug // "")"' "$env_json")"
    [[ -n "$reviewers" ]] \
        || fail E_ENV_UNPROTECTED "'$ENVIRONMENT_NAME' has no required reviewers, so a run would not pause for approval"
    while IFS=$'\t' read -r type login; do
        [[ "$type" == "User" ]] \
            || fail E_ENV_UNPROTECTED "'$ENVIRONMENT_NAME' has a non-user reviewer ($type); list named people only"
        is_approver "$file" "$login" \
            || fail E_ENV_UNPROTECTED "'$ENVIRONMENT_NAME' reviewer '$login' is not in $APPROVERS_PATH"
    done <<<"$reviewers"

    jq -e '.deployment_branch_policy.custom_branch_policies == true' "$env_json" >/dev/null \
        || fail E_ENV_UNPROTECTED "'$ENVIRONMENT_NAME' has no custom deployment branch policy (any branch could deploy to it)"

    n="$(jq -r '.branch_policies // [] | length' "$policies_json")"
    [[ "$n" -gt 0 ]] || fail E_ENV_UNPROTECTED "'$ENVIRONMENT_NAME' deployment branch policy lists no branch"
    bad="$(jq -r --arg b "$default_branch" '
        .branch_policies[] | select((.type // "branch") != "branch" or .name != $b)
        | "\(.type // "branch"):\(.name)"' "$policies_json")"
    [[ -z "$bad" ]] \
        || fail E_ENV_UNPROTECTED "'$ENVIRONMENT_NAME' may deploy from refs other than '$default_branch': $(echo "$bad" | tr '\n' ' ')"

    if jq -e '[.protection_rules // [] | .[] | select(.type == "required_reviewers") | .prevent_self_review] | any' \
        "$env_json" >/dev/null; then
        echo "release gate: '$ENVIRONMENT_NAME' ok (self-review prevented: a second approver must approve)"
    else
        echo "release gate: '$ENVIRONMENT_NAME' ok (self-review allowed: the dispatcher may approve their own run)"
    fi
}

check_environment_live() {
    local file="$1" tmp
    need_env GITHUB_REPOSITORY DEFAULT_BRANCH GH_TOKEN
    tmp="$(mktemp -d)"
    # shellcheck disable=SC2064 # expand now: tmp is local
    trap "rm -rf '$tmp'" EXIT
    if ! gh api "repos/${GITHUB_REPOSITORY}/environments/${ENVIRONMENT_NAME}" >"$tmp/env.json" 2>"$tmp/err"; then
        if grep -q 'HTTP 404' "$tmp/err"; then
            fail E_ENV_MISSING "environment '$ENVIRONMENT_NAME' does not exist; an admin must run scripts/release/setup-apple-signing-environment.sh --apply first (a job naming a missing environment would create it unprotected, so no such job is queued)"
        fi
        fail E_ENV_UNREADABLE "cannot read environment '$ENVIRONMENT_NAME' (the job needs actions: read)"
    fi
    gh api "repos/${GITHUB_REPOSITORY}/environments/${ENVIRONMENT_NAME}/deployment-branch-policies" \
        >"$tmp/policies.json" 2>/dev/null \
        || fail E_ENV_UNREADABLE "cannot read the deployment branch policies of '$ENVIRONMENT_NAME'"
    check_environment "$file" "$tmp/env.json" "$tmp/policies.json" "$DEFAULT_BRANCH"
}

check_ambient_secrets() {
    local name found=()
    for name in "${APPLE_SECRET_NAMES[@]}"; do
        [[ -n "${!name:-}" ]] && found+=("$name")
    done
    if [[ "${#found[@]}" -gt 0 ]]; then
        fail E_AMBIENT_SECRET "readable outside the '$ENVIRONMENT_NAME' environment (a repository or organization secret, so any workflow can read it): ${found[*]}. Move it into the environment and delete or unshare the repository/organization secret."
    fi
    echo "release gate: no Apple secret is readable outside '$ENVIRONMENT_NAME' (${#APPLE_SECRET_NAMES[@]} names checked)"
}

write_summary() {
    need_env GITHUB_STEP_SUMMARY GITHUB_SHA RELEASE_VERSION ACTOR TRIGGERING_ACTOR
    {
        echo "### Release v${RELEASE_VERSION}"
        echo
        echo "| | |"
        echo "|---|---|"
        echo "| Commit | \`${GITHUB_SHA}\` |"
        echo "| Ref | \`${REF:-}\` |"
        echo "| macOS signing | ${MACOS_SIGNING:-false} |"
        echo "| Started by | ${ACTOR} (this attempt: ${TRIGGERING_ACTOR}) |"
        echo
        if [[ "${MACOS_SIGNING:-false}" == "true" ]]; then
            echo "The macOS jobs wait for an approval on the \`${ENVIRONMENT_NAME}\` environment. Approve only if this is the commit and version you intend to sign."
        else
            echo "Unsigned build: no job uses the \`${ENVIRONMENT_NAME}\` environment or the Apple key."
        fi
    } >>"$GITHUB_STEP_SUMMARY"
}

main() {
    local cmd="${1:-}" tmp
    shift || true
    case "$cmd" in
        actor)
            [[ $# -eq 1 ]] || fail E_USAGE "usage: $0 actor <approvers-file>"
            check_actor "$1"
            ;;
        fetch-approvers)
            [[ $# -eq 1 ]] || fail E_USAGE "usage: $0 fetch-approvers <out-file>"
            fetch_approvers "$1"
            parse_approvers "$1" >/dev/null
            ;;
        actor-live)
            tmp="$(mktemp)"
            # shellcheck disable=SC2064 # expand now: tmp is local
            trap "rm -f '$tmp'" EXIT
            fetch_approvers "$tmp"
            check_actor "$tmp"
            ;;
        signing-ref) check_signing_ref ;;
        version) check_version ;;
        environment)
            [[ $# -eq 4 ]] || fail E_USAGE "usage: $0 environment <approvers-file> <env-json> <policies-json> <default-branch>"
            check_environment "$@"
            ;;
        environment-live)
            [[ $# -eq 1 ]] || fail E_USAGE "usage: $0 environment-live <approvers-file>"
            check_environment_live "$1"
            ;;
        ambient-secrets) check_ambient_secrets ;;
        summary) write_summary ;;
        list-approvers)
            [[ $# -eq 1 ]] || fail E_USAGE "usage: $0 list-approvers <approvers-file>"
            parse_approvers "$1"
            ;;
        secret-names) printf '%s\n' "${APPLE_SECRET_NAMES[@]}" ;;
        *) fail E_USAGE "usage: $0 {actor|fetch-approvers|actor-live|list-approvers|signing-ref|version|environment|environment-live|ambient-secrets|summary|secret-names}" ;;
    esac
}

main "$@"
