#!/usr/bin/env bash
# publish-helm-chart.test.sh - Regression tests for scripts/publish-helm-chart.sh.
#
# Uses a fake helm and local git repositories: no network, no registry.
# Exit 0 if all pass, 1 otherwise.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly PUBLISH="${SCRIPT_DIR}/publish-helm-chart.sh"

pass=0
fail=0
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

export PUBLISH_ATTEMPTS=3 PUBLISH_DELAY=0
export GIT_CONFIG_GLOBAL="$work/gitconfig" GIT_CONFIG_NOSYSTEM=1
git config --global user.name test
git config --global user.email test@example.invalid
git config --global init.defaultBranch gh-pages

# check <desc> <command...>: pass if the command succeeds.
check() {
    local desc="$1"
    shift
    if "$@"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL: %s\n' "$desc" >&2
    fi
}

# The fake helm fails the first FAIL_PUSHES pushes. "repo index" lists the
# charts present, and runs RACE_HOOK once to act as a competing run.
mkdir "$work/bin"
cat >"$work/bin/helm" <<'HELM'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == push ]]; then
    echo push >>"$HELM_LOG"
    if (($(wc -l <"$HELM_LOG") <= FAIL_PUSHES)); then
        echo 'Error: failed to perform "Tag" on destination: not found' >&2
        exit 1
    fi
elif [[ "$1 $2" == "repo index" ]]; then
    (cd "$3" && ls ./*.tgz >index.yaml)
    if [[ -n "${RACE_HOOK:-}" && ! -e "$HELM_LOG.raced" ]]; then
        touch "$HELM_LOG.raced"
        "$RACE_HOOK"
    fi
fi
HELM
chmod +x "$work/bin/helm"
export PATH="$work/bin:$PATH" HELM_LOG="$work/helm.log"

echo ours >"$work/pick-ours.tgz"

# oci <failures>: run the OCI push with that many failures first.
oci() {
    : >"$HELM_LOG"
    FAIL_PUSHES="$1" "$PUBLISH" oci "$work/pick-ours.tgz" oci://example.invalid/ns 2>/dev/null
}
pushes_are() { (($(wc -l <"$HELM_LOG") == $1)); }
fails() { ! "$@"; }

check "a push that works succeeds" oci 0
check "a push that works is not repeated" pushes_are 1
check "a push that fails once is retried" oci 1
check "the retry is the second push" pushes_are 2
check "a push that always fails is an error" fails oci 99
check "a push that always fails stops at the limit" pushes_are 3

# setup_pages: a bare origin with one chart, our checkout and a rival checkout.
setup_pages() {
    rm -rf "$work/origin.git" "$work/seed" "$work/ours" "$work/rival" "$HELM_LOG.raced"
    git init --quiet --bare "$work/origin.git"
    git clone --quiet "$work/origin.git" "$work/seed" 2>/dev/null
    echo old >"$work/seed/pick-old.tgz"
    git -C "$work/seed" add pick-old.tgz
    git -C "$work/seed" commit --quiet -m seed
    git -C "$work/seed" push --quiet origin HEAD:gh-pages
    git clone --quiet "$work/origin.git" "$work/ours"
    git clone --quiet "$work/origin.git" "$work/rival"
}
cat >"$work/rival.sh" <<'RIVAL'
#!/usr/bin/env bash
set -euo pipefail
rival="$(dirname "$0")/rival"
echo rival >"$rival/pick-rival.tgz"
git -C "$rival" add pick-rival.tgz
git -C "$rival" commit --quiet -m rival
git -C "$rival" push --quiet origin HEAD:gh-pages
RIVAL
chmod +x "$work/rival.sh"

pages() { "$PUBLISH" pages "$work/pick-ours.tgz" "$work/ours" https://example.invalid 2>/dev/null; }
published() { git -C "$work/origin.git" show "gh-pages:$1" 2>/dev/null; }
is_published() { published "$1" >/dev/null; }
indexed() { [[ "$(published index.yaml)" == *"$1"* ]]; }
commits_are() { (($(git -C "$work/origin.git" rev-list --count gh-pages) == $1)); }

setup_pages
check "a chart is published to gh-pages" pages
check "the chart file is on gh-pages" is_published pick-ours.tgz
check "the new chart is in the index" indexed pick-ours
check "the old chart stays in the index" indexed pick-old
check "publishing the same chart again succeeds" pages
check "an unchanged index adds no commit" commits_are 2

setup_pages
export RACE_HOOK="$work/rival.sh"
check "a push that loses the race is retried" pages
unset RACE_HOOK
check "the race really happened" is_published pick-rival.tgz
check "our chart is indexed after the race" indexed pick-ours
check "the rival chart is indexed after the race" indexed pick-rival

setup_pages
rm -rf "$work/origin.git"
check "a gh-pages push that cannot work is an error" fails pages
rm "$work/pick-ours.tgz"
check "a missing chart is an error" fails oci 0

# setup_chart: a chart directory with the placeholder version from main.
setup_chart() {
    rm -rf "$work/chart"
    mkdir "$work/chart"
    printf 'apiVersion: v2\nname: pick\nversion: 0.2.0\nappVersion: "0.2.0"\n' >"$work/chart/Chart.yaml"
}
stamp() { "$PUBLISH" stamp "$1" "$work/chart" 2>/dev/null; }
chart_is() {
    [[ "$(cat "$work/chart/Chart.yaml")" == $'apiVersion: v2\nname: pick\nversion: '"$1"$'\nappVersion: "'"$1"'"' ]]
}

setup_chart
check "a stable tag is accepted" stamp v0.1.15
check "a stable tag sets both versions and nothing else" chart_is 0.1.15
check "a prerelease tag is accepted" stamp v0.1.16-rc.1
check "a prerelease tag sets both versions" chart_is 0.1.16-rc.1
check "stamping leaves only Chart.yaml" test "$(ls "$work/chart")" = Chart.yaml

setup_chart
for tag in '' main 0.1.15 v0.1 'x v0.1.15' 'v0.1.15/e;s/x' $'v0.1.15\nname: other' 'v0.1.15 '; do
    check "the tag '$tag' is refused" fails stamp "$tag"
done
check "a refused tag leaves the chart alone" chart_is 0.2.0
rm "$work/chart/Chart.yaml"
check "a missing Chart.yaml is an error" fails stamp v0.1.15

printf '%d passed, %d failed\n' "$pass" "$fail"
((fail == 0))
