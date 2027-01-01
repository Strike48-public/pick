#!/usr/bin/env bash
# verify-ghcr-image.sh - Prove a released image is pullable on both
# architectures before the release advertises it (pick#445).
#
# Usage: scripts/verify-ghcr-image.sh VERSION
#
# Waits (up to VERIFY_ATTEMPTS x VERIFY_SLEEP seconds, default 25 x 60) for
# ghcr.io/strike48-public/pick:VERSION to exist, then checks:
#   1. the tag resolves to a multi-arch index listing linux/amd64 and
#      linux/arm64;
#   2. for EACH of those platforms, the platform manifest (by digest) is
#      fetchable, and its config blob and every layer blob are present in the
#      registry - which is everything `docker pull --platform` downloads, so a
#      platform that passes is pullable;
# and writes `digest=<index digest>` to $GITHUB_OUTPUT when set.
#
# The package is public, so an anonymous pull token is enough.

set -euo pipefail

VERSION="${1:?usage: verify-ghcr-image.sh VERSION}"
readonly PKG="strike48-public/pick"
readonly REGISTRY="https://ghcr.io"
readonly ATTEMPTS="${VERIFY_ATTEMPTS:-25}"
readonly SLEEP="${VERIFY_SLEEP:-60}"
readonly INDEX_ACCEPT="application/vnd.oci.image.index.v1+json,application/vnd.docker.distribution.manifest.list.v2+json"
readonly MANIFEST_ACCEPT="application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json"

if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
  echo "::error::version is not semver (no v prefix: container tags have none)" >&2
  exit 1
fi

token="$(curl -fsS "${REGISTRY}/token?scope=repository:${PKG}:pull" | jq -r .token)"
auth=(-H "Authorization: Bearer ${token}")

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# 0. Wait for the tag. On a dispatched release the image was published by the
# docker-image job before this runs, so the first attempt succeeds; on a tag
# push docker-multiarch.yml publishes in parallel and this waits for it.
found=0
for attempt in $(seq 1 "$ATTEMPTS"); do
  code="$(curl -s -o "$WORK/index.json" -D "$WORK/index.hdr" -w '%{http_code}' \
    "${auth[@]}" -H "Accept: ${INDEX_ACCEPT}" \
    "${REGISTRY}/v2/${PKG}/manifests/${VERSION}")"
  if [[ "$code" == "200" ]]; then
    found=1
    break
  fi
  echo "attempt ${attempt}/${ATTEMPTS}: ghcr.io/${PKG}:${VERSION} not published yet (HTTP ${code})"
  if [[ "$attempt" -lt "$ATTEMPTS" ]]; then sleep "$SLEEP"; fi
done
if [[ "$found" -ne 1 ]]; then
  echo "::error::ghcr.io/${PKG}:${VERSION} was not published; failing the release so it does not advertise a missing image." >&2
  exit 1
fi

digest="$(grep -i '^docker-content-digest:' "$WORK/index.hdr" | awk '{print $2}' | tr -d '\r')"
if [[ "$digest" != sha256:* ]]; then
  echo "::error::no docker-content-digest header for ${VERSION}" >&2
  exit 1
fi

# 1. Multi-arch index covering both released platforms.
for arch in amd64 arm64; do
  if ! jq -e --arg a "$arch" \
    '.manifests[]? | select(.platform.os == "linux" and .platform.architecture == $a)' \
    "$WORK/index.json" >/dev/null; then
    echo "::error::ghcr.io/${PKG}:${VERSION} is not a multi-arch index with linux/${arch}" >&2
    exit 1
  fi
done

# 2. Each platform is pullable: manifest, config and every layer present.
for arch in amd64 arm64; do
  pdigest="$(jq -r --arg a "$arch" \
    'first(.manifests[] | select(.platform.os == "linux" and .platform.architecture == $a)) | .digest' \
    "$WORK/index.json")"
  if ! curl -fsS "${auth[@]}" -H "Accept: ${MANIFEST_ACCEPT}" \
    "${REGISTRY}/v2/${PKG}/manifests/${pdigest}" -o "$WORK/${arch}.json"; then
    echo "::error::linux/${arch} manifest ${pdigest} is not fetchable" >&2
    exit 1
  fi
  blobs=0
  while IFS= read -r blob; do
    if ! curl -fsSL -o /dev/null -I "${auth[@]}" "${REGISTRY}/v2/${PKG}/blobs/${blob}"; then
      echo "::error::linux/${arch} blob ${blob} of ${pdigest} is missing" >&2
      exit 1
    fi
    blobs=$((blobs + 1))
  done < <(jq -r '.config.digest, .layers[].digest' "$WORK/${arch}.json")
  echo "linux/${arch}: manifest ${pdigest} and ${blobs} blobs (config + layers) present"
done

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  echo "digest=${digest}" >>"$GITHUB_OUTPUT"
fi
echo "ghcr.io/${PKG}:${VERSION} verified pullable on linux/amd64 and linux/arm64, index digest ${digest}"
