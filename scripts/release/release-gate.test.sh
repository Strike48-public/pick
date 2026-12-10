#!/usr/bin/env bash
# release-gate.test.sh - Self-test for scripts/release/release-gate.sh and the
# structural release-gate invariants of .github/workflows/release.yml.
# Needs bash, jq and yq (mikefarah v4; preinstalled on GitHub's ubuntu runners).
# No network, no secrets.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly REPO_ROOT
readonly GATE="$REPO_ROOT/scripts/release/release-gate.sh"
readonly WORKFLOW="$REPO_ROOT/.github/workflows/release.yml"
readonly APPROVERS="$REPO_ROOT/.github/release-approvers"

TMP="$(mktemp -d)"
readonly TMP
trap 'rm -rf "$TMP"' EXIT

pass=0
failures=0

ok() {
    pass=$((pass + 1))
    echo "ok   - $1"
}
not_ok() {
    failures=$((failures + 1))
    echo "FAIL - $1"
}

# expect <pass|fail|fail:E_CODE> <description> <command...>
# fail:E_CODE also requires the named error in the output.
expect() {
    local want="$1" desc="$2" code=""
    shift 2
    if [[ "$want" == fail:* ]]; then
        code="${want#fail:}"
        want=fail
    fi
    if "$@" >"$TMP/out" 2>&1; then
        if [[ "$want" == pass ]]; then ok "$desc"; else not_ok "$desc (passed, expected failure)"; fi
    else
        if [[ "$want" == pass ]]; then
            not_ok "$desc (failed, expected pass)"
            sed 's/^/       /' "$TMP/out"
        elif [[ -n "$code" ]] && ! grep -q "::error title=${code}::" "$TMP/out"; then
            not_ok "$desc (failed, but not with $code)"
            sed 's/^/       /' "$TMP/out"
        else
            ok "$desc"
        fi
    fi
}

# ---------------------------------------------------------------- approvers
cat >"$TMP/approvers" <<'EOF'
# comment line
Alice-One   # trailing comment

bob2
EOF
printf 'alice-one\n' >"$TMP/approvers-noeol"
printf -- '-bad-\n' >"$TMP/approvers-invalid"
printf 'a--b\n' >"$TMP/approvers-double-dash"
printf '# nobody\n\n' >"$TMP/approvers-empty"
printf 'alice-one bob2\n' >"$TMP/approvers-two-on-a-line"

actor() {
    EVENT_NAME="$1" ACTOR="$2" TRIGGERING_ACTOR="$3" "$GATE" actor "$4"
}

expect pass "listed actor and triggering actor pass" actor workflow_dispatch alice-one bob2 "$TMP/approvers"
expect pass "logins compare case-insensitively" actor workflow_dispatch ALICE-ONE Bob2 "$TMP/approvers"
expect pass "file without a trailing newline is read" actor workflow_dispatch alice-one alice-one "$TMP/approvers-noeol"
expect fail:E_NOT_DISPATCH "push event is refused" actor push alice-one alice-one "$TMP/approvers"
expect fail:E_NOT_DISPATCH "schedule event is refused" actor schedule alice-one alice-one "$TMP/approvers"
expect fail:E_NOT_DISPATCH "workflow_run event is refused" actor workflow_run alice-one alice-one "$TMP/approvers"
expect fail:E_ACTOR_NOT_LISTED "unlisted actor is refused" actor workflow_dispatch mallory alice-one "$TMP/approvers"
expect fail:E_ACTOR_NOT_LISTED "unlisted triggering actor (re-run) is refused" actor workflow_dispatch alice-one mallory "$TMP/approvers"
expect fail:E_ACTOR_NOT_LISTED "a prefix of a listed login is refused" actor workflow_dispatch alice alice "$TMP/approvers"
expect fail:E_ACTOR_NOT_LISTED "a bot actor is refused" actor workflow_dispatch 'github-actions[bot]' 'github-actions[bot]' "$TMP/approvers"
expect fail:E_USAGE "empty actor is refused" actor workflow_dispatch '' alice-one "$TMP/approvers"
expect fail:E_APPROVERS_INVALID "invalid entry fails the whole list" actor workflow_dispatch alice-one alice-one "$TMP/approvers-invalid"
expect fail:E_APPROVERS_INVALID "double dash entry fails the whole list" actor workflow_dispatch a--b a--b "$TMP/approvers-double-dash"
expect fail:E_APPROVERS_INVALID "two logins on one line fail the whole list" actor workflow_dispatch alice-one alice-one "$TMP/approvers-two-on-a-line"
expect fail:E_APPROVERS_INVALID "an empty list refuses everyone" actor workflow_dispatch alice-one alice-one "$TMP/approvers-empty"
expect fail:E_APPROVERS_UNREADABLE "a missing list refuses everyone" actor workflow_dispatch alice-one alice-one "$TMP/does-not-exist"
expect pass "the checked-in approvers file parses" bash -c "EVENT_NAME=workflow_dispatch ACTOR=x TRIGGERING_ACTOR=x '$GATE' actor '$APPROVERS' 2>&1 | grep -q 'is not in'"

# ---------------------------------------------------------------- signing ref
sref() { MACOS_SIGNING="$1" REF="$2" DEFAULT_BRANCH=main "$GATE" signing-ref; }
expect pass "signed run from the default branch passes" sref true refs/heads/main
expect fail:E_SIGNING_REF "signed run from another branch fails" sref true refs/heads/feature
expect fail:E_SIGNING_REF "signed run from a tag fails" sref true refs/tags/v1.2.3
expect pass "unsigned run from another branch passes" sref false refs/heads/feature

# ---------------------------------------------------------------- version
ver() { INPUT_VERSION="$1" "$GATE" version; }
expect pass "plain semver passes" ver 1.2.3
expect pass "prerelease semver passes" ver 1.2.3-rc.1
expect fail:E_BAD_VERSION "leading v fails" ver v1.2.3
expect fail:E_BAD_VERSION "two-part version fails" ver 1.2
expect fail:E_BAD_VERSION "shell metacharacters fail" ver '1.2.3;id'
expect fail:E_BAD_VERSION "embedded newline fails" ver $'1.2.3\n::warning::x'
expect fail:E_USAGE "empty version fails" ver ''

# ---------------------------------------------------------------- environment
good_env() {
    jq -n '{
      name: "apple-signing",
      can_admins_bypass: false,
      protection_rules: [
        {type: "required_reviewers", prevent_self_review: true,
         reviewers: [{type: "User", reviewer: {login: "Alice-One"}},
                     {type: "User", reviewer: {login: "bob2"}}]},
        {type: "branch_policy"}
      ],
      deployment_branch_policy: {protected_branches: false, custom_branch_policies: true}
    }'
}
good_policies() { jq -n '{total_count: 1, branch_policies: [{name: "main", type: "branch"}]}'; }

good_env >"$TMP/env.json"
good_policies >"$TMP/pol.json"
envchk() { "$GATE" environment "$TMP/approvers" "$1" "$2" main; }

expect pass "a correctly protected environment passes" envchk "$TMP/env.json" "$TMP/pol.json"

mutate_env() { # <name> <jq filter>
    jq "$2" "$TMP/env.json" >"$TMP/env-$1.json"
}
mutate_env name '.name = "production"'
mutate_env bypass '.can_admins_bypass = true'
mutate_env bypass-missing 'del(.can_admins_bypass)'
mutate_env no-rule '.protection_rules |= map(select(.type != "required_reviewers"))'
mutate_env no-reviewers '(.protection_rules[] | select(.type == "required_reviewers") | .reviewers) = []'
mutate_env team '(.protection_rules[] | select(.type == "required_reviewers") | .reviewers) += [{type: "Team", reviewer: {slug: "everyone"}}]'
mutate_env outsider '(.protection_rules[] | select(.type == "required_reviewers") | .reviewers) += [{type: "User", reviewer: {login: "mallory"}}]'
mutate_env any-branch '.deployment_branch_policy = null'
mutate_env protected-branches '.deployment_branch_policy = {protected_branches: true, custom_branch_policies: false}'
mutate_env self-review '(.protection_rules[] | select(.type == "required_reviewers") | .prevent_self_review) = false'

expect fail:E_ENV_UNREADABLE "another environment's response fails" envchk "$TMP/env-name.json" "$TMP/pol.json"
expect fail:E_ENV_UNPROTECTED "admin bypass allowed fails" envchk "$TMP/env-bypass.json" "$TMP/pol.json"
expect fail:E_ENV_UNPROTECTED "admin bypass unknown fails" envchk "$TMP/env-bypass-missing.json" "$TMP/pol.json"
expect fail:E_ENV_UNPROTECTED "no required_reviewers rule fails" envchk "$TMP/env-no-rule.json" "$TMP/pol.json"
expect fail:E_ENV_UNPROTECTED "empty reviewer list fails" envchk "$TMP/env-no-reviewers.json" "$TMP/pol.json"
expect fail:E_ENV_UNPROTECTED "a team reviewer fails" envchk "$TMP/env-team.json" "$TMP/pol.json"
expect fail:E_ENV_UNPROTECTED "a reviewer not on the approvers list fails" envchk "$TMP/env-outsider.json" "$TMP/pol.json"
expect fail:E_ENV_UNPROTECTED "no deployment branch policy fails" envchk "$TMP/env-any-branch.json" "$TMP/pol.json"
expect fail:E_ENV_UNPROTECTED "protected-branches policy fails" envchk "$TMP/env-protected-branches.json" "$TMP/pol.json"
expect pass "self-review allowed still passes (it is a flag)" envchk "$TMP/env-self-review.json" "$TMP/pol.json"

jq -n '{total_count: 0, branch_policies: []}' >"$TMP/pol-empty.json"
jq -n '{branch_policies: [{name: "main", type: "branch"}, {name: "release/*", type: "branch"}]}' >"$TMP/pol-extra.json"
jq -n '{branch_policies: [{name: "main", type: "branch"}, {name: "v*", type: "tag"}]}' >"$TMP/pol-tag.json"
jq -n '{branch_policies: [{name: "*"}]}' >"$TMP/pol-wild.json"
printf 'not json' >"$TMP/garbage.json"
expect fail:E_ENV_UNPROTECTED "an empty branch policy list fails" envchk "$TMP/env.json" "$TMP/pol-empty.json"
expect fail:E_ENV_UNPROTECTED "a second branch policy fails" envchk "$TMP/env.json" "$TMP/pol-extra.json"
expect fail:E_ENV_UNPROTECTED "a tag policy fails" envchk "$TMP/env.json" "$TMP/pol-tag.json"
expect fail:E_ENV_UNPROTECTED "a wildcard policy fails" envchk "$TMP/env.json" "$TMP/pol-wild.json"
expect fail:E_ENV_UNREADABLE "a non-JSON environment response fails" envchk "$TMP/garbage.json" "$TMP/pol.json"
expect fail:E_ENV_UNREADABLE "a non-JSON policy response fails" envchk "$TMP/env.json" "$TMP/garbage.json"

# environment-live against a stub `gh`, so the missing/unreadable split is
# tested without the network.
mkdir -p "$TMP/bin"
cat >"$TMP/bin/gh" <<'STUB'
#!/usr/bin/env bash
case "${GH_STUB:-}" in
    404) echo "gh: Not Found (HTTP 404)" >&2 ;;
    403) echo "gh: Resource not accessible by integration (HTTP 403)" >&2 ;;
esac
exit 1
STUB
chmod +x "$TMP/bin/gh"
envlive() {
    GH_STUB="$1" PATH="$TMP/bin:$PATH" GITHUB_REPOSITORY=o/r DEFAULT_BRANCH=main GH_TOKEN=x \
        "$GATE" environment-live "$TMP/approvers"
}
expect fail:E_ENV_MISSING "a missing environment fails closed with E_ENV_MISSING" envlive 404
expect fail:E_ENV_UNREADABLE "an unreadable environment fails closed with E_ENV_UNREADABLE" envlive 403

# ---------------------------------------------------------------- ambient secrets
# Run with a clean env so a developer's shell cannot skew the result.
ambient() { env -i PATH="$PATH" "$@" "$GATE" ambient-secrets; }
expect pass "no Apple secret visible passes" ambient
expect fail:E_AMBIENT_SECRET "a visible APPLE_CERTIFICATE_P12 fails" ambient APPLE_CERTIFICATE_P12=x
expect fail:E_AMBIENT_SECRET "a visible APPLE_APP_PASSWORD fails" ambient APPLE_APP_PASSWORD=x
expect fail:E_AMBIENT_SECRET "a visible APPLE_API_KEY_P8 fails" ambient APPLE_API_KEY_P8=x

# ---------------------------------------------------------------- workflow structure
if ! command -v yq >/dev/null 2>&1; then
    if [[ -n "${CI:-}" ]]; then
        not_ok "yq is required for the workflow structure checks"
    else
        echo "skip - yq not installed: workflow structure checks skipped"
    fi
else
    triggers="$(yq -r '.on | keys | join(",")' "$WORKFLOW")"
    if [[ "$triggers" == "workflow_dispatch" ]]; then ok "release.yml triggers only on workflow_dispatch"; else
        not_ok "release.yml triggers on: $triggers (only workflow_dispatch is allowed)"
    fi

    if [[ "$(yq -r '.concurrency.group' "$WORKFLOW")" == "release" \
        && "$(yq -r '.concurrency["cancel-in-progress"]' "$WORKFLOW")" == "false" ]]; then
        ok "releases are serialized (concurrency group release, no cancel)"
    else
        not_ok "release.yml must set concurrency {group: release, cancel-in-progress: false}"
    fi

    for job in release-gate apple-secret-scope; do
        if [[ "$(yq -r ".jobs[\"$job\"] | has(\"environment\")" "$WORKFLOW")" == "false" ]]; then
            ok "$job runs outside any environment"
        else
            not_ok "$job must not declare an environment"
        fi
    done
    if yq -o=json '.jobs["release-gate"]' "$WORKFLOW" | grep -q 'secrets\.'; then
        not_ok "release-gate must hold no secret (read-only gate)"
    else
        ok "release-gate holds no secret"
    fi
    scope_needs="$(yq -r '.jobs["apple-secret-scope"].needs // [] | [.] | flatten | join(",")' "$WORKFLOW")"
    if [[ "$scope_needs" == "release-gate" ]]; then ok "apple-secret-scope needs exactly release-gate"; else
        not_ok "apple-secret-scope must need exactly release-gate (has: $scope_needs)"
    fi

    while IFS= read -r job; do
        [[ "$job" == "release-gate" || "$job" == "apple-secret-scope" ]] && continue
        needs="$(yq -r ".jobs[\"$job\"].needs // [] | [.] | flatten | join(\",\")" "$WORKFLOW")"
        if [[ ",$needs," == *,release-gate,* && ",$needs," == *,apple-secret-scope,* ]]; then
            ok "job $job needs release-gate and apple-secret-scope"
        else
            not_ok "job $job does not need both release-gate and apple-secret-scope (it could start before the gate)"
        fi
        body="$(yq -o=json ".jobs[\"$job\"]" "$WORKFLOW")"
        if grep -q 'secrets\.APPLE_' <<<"$body"; then
            envname="$(yq -r ".jobs[\"$job\"].environment // \"\"" "$WORKFLOW")"
            if [[ "$envname" == *"'apple-signing'"* || "$envname" == "apple-signing" ]]; then
                ok "job $job reads Apple secrets only inside apple-signing"
            else
                not_ok "job $job reads Apple secrets without environment apple-signing"
            fi
            if grep -q 'release-gate.sh actor-live' <<<"$body"; then
                ok "job $job re-checks the actor (covers re-runs)"
            else
                not_ok "job $job reads Apple secrets but does not re-check the actor"
            fi
        fi
    done < <(yq -r '.jobs | keys | .[]' "$WORKFLOW")

    # Every name the gate checks must be mapped into the ambient-secrets step,
    # or the check would silently not see it.
    ambient_env="$(yq -r '.jobs["apple-secret-scope"].steps[] | select(.run // "" | test("release-gate.sh ambient-secrets")) | .env // {} | keys | .[]' "$WORKFLOW")"
    while IFS= read -r name; do
        if grep -qxF "$name" <<<"$ambient_env"; then ok "ambient check sees $name"; else
            not_ok "ambient-secrets step does not map $name"
        fi
    done < <("$GATE" secret-names)

    # No other workflow may read an Apple secret.
    others="$(grep -l 'secrets\.APPLE_' "$REPO_ROOT"/.github/workflows/*.yml | grep -v '/release\.yml$' || true)"
    if [[ -z "$others" ]]; then ok "no other workflow references an Apple secret"; else
        not_ok "other workflows reference Apple secrets: $others"
    fi
fi

echo
echo "release-gate self-test: $pass passed, $failures failed"
[[ "$failures" -eq 0 ]]
