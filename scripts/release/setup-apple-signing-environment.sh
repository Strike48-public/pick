#!/usr/bin/env bash
# setup-apple-signing-environment.sh - Create or update the `apple-signing`
# GitHub Environment that holds the Apple signing key, so a release can use
# the key only after a named person approves the run.
#
# Like the settings scripts of the release-to-zot v2 gate
# (Strike48/iac-software-delivery PR 13), it is a dry run unless given
# --apply: it prints the payload and changes nothing. With --apply it must be
# run by a repository ADMIN (it refuses otherwise), once after the
# release-gate change is merged and again whenever .github/release-approvers
# changes. It configures:
#
#   - required reviewers: every login in .github/release-approvers;
#   - prevent_self_review: on by default (the person who started the run
#     cannot approve it, so a release needs two people); --allow-self-review
#     turns it off;
#   - can_admins_bypass: false (admins cannot skip the approval);
#   - deployment branch policy: only the default branch.
#
# It then re-reads the environment and runs the same check the release
# workflow's gate runs, and prints the secret commands to run next (it never
# reads, writes or deletes a secret itself).
#
# Usage:
#   scripts/release/setup-apple-signing-environment.sh [--repo OWNER/NAME]
#       [--approvers-file PATH] [--allow-self-review] [--apply]

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly REPO_ROOT
readonly GATE="$REPO_ROOT/scripts/release/release-gate.sh"
readonly ENVIRONMENT_NAME="apple-signing"

# The Apple secrets this repository's release workflow reads. They must be
# secrets of the apple-signing environment and nothing else.
readonly REQUIRED_ENV_SECRETS=(
    APPLE_CERTIFICATE_P12
    APPLE_CERTIFICATE_PASSWORD
    APPLE_TEAM_ID
    APPLE_API_KEY_P8
    APPLE_API_KEY_ID
    APPLE_API_ISSUER_ID
)

repo=""
approvers_file="$REPO_ROOT/.github/release-approvers"
prevent_self_review=true
apply=false

die() {
    echo "error: $*" >&2
    exit 1
}
info() { echo "==> $*"; }

usage() {
    sed -n '2,/^$/s/^# \{0,1\}//p' "${BASH_SOURCE[0]}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --repo)
            repo="${2:?--repo needs OWNER/NAME}"
            shift 2
            ;;
        --approvers-file)
            approvers_file="${2:?--approvers-file needs a path}"
            shift 2
            ;;
        --allow-self-review)
            prevent_self_review=false
            shift
            ;;
        --apply)
            apply=true
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *) die "unknown argument: $1 (see --help)" ;;
    esac
done

command -v gh >/dev/null 2>&1 || die "gh (GitHub CLI) is required"
command -v jq >/dev/null 2>&1 || die "jq is required"
[[ -x "$GATE" ]] || die "missing $GATE"

if [[ -z "$repo" ]]; then
    repo="$(cd "$REPO_ROOT" && gh repo view --json nameWithOwner --jq .nameWithOwner)" \
        || die "cannot determine the repository; pass --repo OWNER/NAME"
fi
[[ "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "--repo must be OWNER/NAME"
owner="${repo%%/*}"

repo_json="$(gh api "repos/$repo")" || die "cannot read repos/$repo"
is_admin="$(jq -r '.permissions.admin // false' <<<"$repo_json")"
default_branch="$(jq -r '.default_branch' <<<"$repo_json")"
repo_id="$(jq -r '.id' <<<"$repo_json")"
if [[ "$is_admin" != "true" && "$apply" == "true" ]]; then
    die "you are not an admin of $repo; nothing was changed (an admin must run this with --apply)"
fi

# Approvers -> user ids. Only individual users (no teams, no bots).
mapfile -t logins < <("$GATE" list-approvers "$approvers_file")
[[ "${#logins[@]}" -ge 1 ]] || die "no approvers in $approvers_file"
[[ "${#logins[@]}" -le 6 ]] || die "GitHub allows at most 6 environment reviewers; $approvers_file lists ${#logins[@]}"
reviewers='[]'
for login in "${logins[@]}"; do
    user_json="$(gh api "users/$login")" || die "GitHub user '$login' not found"
    [[ "$(jq -r .type <<<"$user_json")" == "User" ]] || die "'$login' is not an individual user account"
    id="$(jq -r .id <<<"$user_json")"
    info "reviewer $login (id $id)"
    reviewers="$(jq -c --argjson id "$id" '. + [{type: "User", id: $id}]' <<<"$reviewers")"
done

payload="$(jq -n \
    --argjson reviewers "$reviewers" \
    --argjson prevent "$prevent_self_review" \
    '{
      wait_timer: 0,
      prevent_self_review: $prevent,
      reviewers: $reviewers,
      can_admins_bypass: false,
      deployment_branch_policy: {protected_branches: false, custom_branch_policies: true}
    }')"

info "repository: $repo (default branch: $default_branch)"
info "environment payload:"
jq . <<<"$payload"

if [[ "$apply" != "true" ]]; then
    info "dry run: nothing changed (re-run with --apply, as a repository admin, to write it)"
    exit 0
fi

info "creating/updating environment '$ENVIRONMENT_NAME'"
gh api -X PUT "repos/$repo/environments/$ENVIRONMENT_NAME" --input - <<<"$payload" >/dev/null

# Deployment branch policy: exactly one entry, the default branch.
policies_url="repos/$repo/environments/$ENVIRONMENT_NAME/deployment-branch-policies"
have_default=false
while IFS=$'\t' read -r pid ptype pname; do
    [[ -z "$pid" ]] && continue
    if [[ "$ptype" == "branch" && "$pname" == "$default_branch" ]]; then
        have_default=true
    else
        info "removing deployment policy $ptype:$pname"
        gh api -X DELETE "$policies_url/$pid" >/dev/null
    fi
done < <(gh api "$policies_url" --jq '.branch_policies[] | "\(.id)\t\(.type // "branch")\t\(.name)"')
if [[ "$have_default" != "true" ]]; then
    info "allowing deployments from $default_branch only"
    gh api -X POST "$policies_url" -f name="$default_branch" -f type=branch >/dev/null
fi

info "verifying with the release gate's own check"
if ! GITHUB_REPOSITORY="$repo" DEFAULT_BRANCH="$default_branch" GH_TOKEN="$(gh auth token)" \
    "$GATE" environment-live "$approvers_file"; then
    cat >&2 <<EOF

The environment does not yet pass the release gate. If the message above is
about administrators bypassing protection rules, the API did not apply
can_admins_bypass=false: open
  https://github.com/$repo/settings/environments
select '$ENVIRONMENT_NAME', untick "Allow administrators to bypass configured
protection rules", save, and re-run this script to verify.
EOF
    exit 1
fi

# Secrets: report state, print the commands (never touch values here).
env_secrets="$(gh api "repos/$repo/environments/$ENVIRONMENT_NAME/secrets" --jq '.secrets[].name' 2>/dev/null || true)"
repo_secrets="$(gh api "repos/$repo/actions/secrets" --jq '.secrets[].name' 2>/dev/null || true)"
org_secrets="$(gh api "repos/$repo/actions/organization-secrets" --jq '.secrets[].name' 2>/dev/null || true)"

echo
info "next: put the Apple credentials into the environment (values from the team password manager)"
for name in "${REQUIRED_ENV_SECRETS[@]}"; do
    if grep -qxF "$name" <<<"$env_secrets"; then
        echo "  # $name: already set in $ENVIRONMENT_NAME"
    else
        case "$name" in
            APPLE_CERTIFICATE_P12) echo "  base64 -i developer-id.p12 | gh secret set $name --env $ENVIRONMENT_NAME -R $repo" ;;
            APPLE_API_KEY_P8) echo "  gh secret set $name --env $ENVIRONMENT_NAME -R $repo < AuthKey_XXXXXXXXXX.p8" ;;
            *) echo "  gh secret set $name --env $ENVIRONMENT_NAME -R $repo   # prompts for the value" ;;
        esac
    fi
done

echo
info "next: remove every Apple secret that lives outside the environment"
mapfile -t all_names < <("$GATE" secret-names)
for name in "${all_names[@]}"; do
    if grep -qxF "$name" <<<"$repo_secrets"; then
        echo "  gh secret delete $name -R $repo   # repository secret, readable by every workflow"
    fi
done
for name in "${all_names[@]}"; do
    if grep -qxF "$name" <<<"$org_secrets"; then
        echo "  # $name is an ORGANIZATION secret shared with $repo. An org admin must stop sharing it with"
        echo "  # this repository (other repositories may still use it). For a 'selected repositories' secret:"
        echo "  gh api -X DELETE orgs/$owner/actions/secrets/$name/repositories/$repo_id"
    fi
done
echo
echo "The release gate fails while any of those remain readable outside '$ENVIRONMENT_NAME'."
