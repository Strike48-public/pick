#!/usr/bin/env bash
# publish-helm-chart.sh - Set a Helm chart's version and publish the package,
# retrying the two failures seen in CI.
#
# Usage:
#   publish-helm-chart.sh stamp <vX.Y.Z tag> <chart directory>
#   publish-helm-chart.sh oci   <chart.tgz> <oci://registry/namespace>
#   publish-helm-chart.sh pages <chart.tgz> <gh-pages checkout> <repo URL>
#
# stamp: Chart.yaml on main holds a placeholder. Anything but a vX.Y.Z or
#        vX.Y.Z-PRERELEASE tag is refused.
# oci:   GHCR can answer "not found" when Helm tags the manifest it has just
#        uploaded. Pushing the same package again is safe.
# pages: another run can move gh-pages between our checkout and our push. Each
#        attempt starts from the current branch and rebuilds the index, so the
#        other run's chart is kept.
#
# PUBLISH_ATTEMPTS (default 5) and PUBLISH_DELAY (seconds, default 5) tune it.

set -euo pipefail

readonly ATTEMPTS="${PUBLISH_ATTEMPTS:-5}"
readonly DELAY="${PUBLISH_DELAY:-5}"

usage() {
    sed -n '5,8p' "${BASH_SOURCE[0]}" >&2
    exit 2
}

stamp() {
    local tag="$1" file="$2/Chart.yaml" version
    if ! [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
        # Not echoed: a newline in it could put a workflow command in the log.
        echo "The tag is not vX.Y.Z or vX.Y.Z-PRERELEASE." >&2
        return 1
    fi
    version="${tag#v}"
    sed -i.bak -e "s/^version:.*/version: ${version}/" \
        -e "s/^appVersion:.*/appVersion: \"${version}\"/" "$file"
    rm "$file.bak"
}

push_oci() {
    helm push "$1" "$2"
}

# Steps are chained with && because errexit is off inside a condition.
push_pages() {
    local chart="$1" pages="$2" url="$3"
    git -C "$pages" fetch --quiet origin gh-pages &&
        git -C "$pages" reset --quiet --hard FETCH_HEAD &&
        cp "$chart" "$pages/" &&
        helm repo index "$pages" --url "$url" &&
        git -C "$pages" add index.yaml "$(basename "$chart")" &&
        { git -C "$pages" diff --staged --quiet ||
            git -C "$pages" commit --quiet -m "Update Helm chart repository"; } &&
        git -C "$pages" push --quiet origin HEAD:gh-pages
}

retry() {
    local attempt
    for ((attempt = 1; attempt <= ATTEMPTS; attempt++)); do
        if "$@"; then
            return 0
        fi
        echo "Attempt ${attempt} of ${ATTEMPTS} failed." >&2
        if ((attempt < ATTEMPTS)); then
            sleep "$((DELAY * attempt))"
        fi
    done
    return 1
}

if [[ "${1:-}:$#" == stamp:3 ]]; then
    stamp "$2" "$3"
    exit
fi
[[ $# -ge 2 && -f "$2" ]] || usage
case "$1:$#" in
    oci:3) retry push_oci "$2" "$3" ;;
    pages:4) retry push_pages "$2" "$3" "$4" ;;
    *) usage ;;
esac
