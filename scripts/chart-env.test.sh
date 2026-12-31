#!/usr/bin/env bash
# chart-env.test.sh - Tests for the env vars chart/pick-connector gives Pick.
#
# Renders the chart with `helm template`: no cluster, no network.
# Exit 0 if all pass, 1 otherwise.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly CHART="${SCRIPT_DIR}/../chart/pick-connector"
readonly GRPC=grpc://studio-grpc.default.svc:50061
readonly HTTP=http://studio-app.default.svc:4000

pass=0
fail=0

# expect <desc> <env name> <value, or "unset"> [helm args...]
expect() {
    local desc="$1" name="$2" want="$3" out got
    shift 3
    if ! out="$(helm template t "$CHART" --show-only templates/deployment.yaml "$@")"; then
        got="render failed"
    else
        got="$(awk -v name="$name" '
            $1 == "-" && $2 == "name:" { hit = ($3 == name) }
            hit && $1 == "value:" { gsub(/"/, "", $2); print $2; found = 1 }
            END { if (!found) print "unset" }' <<<"$out")"
    fi
    if [[ "$got" == "$want" ]]; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL: %s: %s is "%s", want "%s"\n' "$desc" "$name" "$got" "$want" >&2
    fi
}

in_cluster=(--set "connector.strikeUrl=$GRPC" --set "connector.matrixApiUrl=$HTTP"
    --set connector.allowPrivateIps=true)

for name in STRIKE48_HOST STRIKE48_API_URL MATRIX_API_URL PENTEST_ALLOW_PRIVATE_IPS; do
    expect "defaults" "$name" unset
done

expect "in-cluster values" STRIKE48_HOST "$GRPC" "${in_cluster[@]}"
expect "in-cluster values" STRIKE48_API_URL "$HTTP" "${in_cluster[@]}"
expect "in-cluster values" MATRIX_API_URL "$HTTP" "${in_cluster[@]}"
expect "in-cluster values" PENTEST_ALLOW_PRIVATE_IPS true "${in_cluster[@]}"

# Pick falls back to STRIKE48_API_URL for its gRPC host, so it must not be set
# when there is no strikeUrl.
expect "no strikeUrl" STRIKE48_API_URL unset --set "connector.matrixApiUrl=$HTTP"
expect "no strikeUrl" MATRIX_API_URL "$HTTP" --set "connector.matrixApiUrl=$HTTP"

expect "strikeUrl alone" PENTEST_ALLOW_PRIVATE_IPS unset --set "connector.strikeUrl=$GRPC"
expect "the string false" PENTEST_ALLOW_PRIVATE_IPS unset --set-string connector.allowPrivateIps=false
expect "the string true" PENTEST_ALLOW_PRIVATE_IPS true --set-string connector.allowPrivateIps=true
# An upgrade with --reuse-values from an older chart has no such key.
expect "key missing" PENTEST_ALLOW_PRIVATE_IPS unset --set connector.allowPrivateIps=null

printf '%d passed, %d failed\n' "$pass" "$fail"
((fail == 0))
