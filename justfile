# Pentest Connector - Build & Run Recipes
# Run `just --list` to see all available commands

# Path to dx CLI
dx := env_var_or_default("DX_PATH", "~/.dx/bin/dx")

# Default recipe shows help
default:
    @just --list

# ============ Desktop ============

# Sentry telemetry, baked at build time via option_env! (telemetry.rs). The DSN
# is read from the AMBIENT env (empty default -> telemetry compiled to a no-op,
# unchanged from before), so it is NOT published in this public repo — export
# PICK_SENTRY_DSN (e.g. in your shell or .env) to enable dev telemetry. A Sentry
# DSN is a write-only client ingest key, not a secret, but keeping it out of the
# committed file avoids quota abuse from the public repo. Dev/branch builds
# report to the `dev` environment so they never mix with production traffic
# (release CI overrides STRIKE48_SENTRY_ENV=production). cargo tracks these in
# its fingerprint (env! deps), so a changed value rebuilds without a build.rs.
sentry_dsn := env_var_or_default("PICK_SENTRY_DSN", "")
sentry_env := env_var_or_default("STRIKE48_SENTRY_ENV", "dev")

# Build desktop app
build-desktop:
    PICK_SENTRY_DSN="{{sentry_dsn}}" STRIKE48_SENTRY_ENV="{{sentry_env}}" \
        cargo build --package pentest-desktop

# Build desktop app (release)
build-desktop-release:
    cargo build --package pentest-desktop --release

# Run desktop app
run-desktop:
    cargo run --package pentest-desktop

# Run desktop app with sudo (for WiFi hardware access)
run-desktop-sudo:
    #!/usr/bin/env bash
    trap 'sudo scripts/restore-key-ownership.sh "${SUDO_USER:-$USER}" || true' EXIT
    sudo -E cargo run --package pentest-desktop

# Run desktop app (release)
run-desktop-release:
    cargo run --package pentest-desktop --release

# Run desktop app (release) with sudo
run-desktop-release-sudo:
    #!/usr/bin/env bash
    trap 'sudo scripts/restore-key-ownership.sh "${SUDO_USER:-$USER}" || true' EXIT
    sudo -E cargo run --package pentest-desktop --release

# ============ Headless Agent ============

# Default Strike48 host for development
strike_host := env_var_or_default("STRIKE48_HOST", "wss://studio.strike48.test")
strike_tenant := env_var_or_default("STRIKE48_TENANT", "non-prod")
matrix_api := env_var_or_default("MATRIX_API_URL", "https://studio.strike48.test")
matrix_tenant := env_var_or_default("MATRIX_TENANT_ID", "*")

# Run headless agent in dev mode against studio.strike48.test
dev STRIKE48_HOST="wss://studio.strike48.test" MATRIX_API_URL="https://studio.strike48.test" MATRIX_TENANT_ID="*" INSTANCE_ID="pick-dev" MATRIX_TLS_INSECURE="true" RUST_LOG="debug,hyper_util=warn,hyper=warn" STRIKE48_ACCEPT_INVALID_CERTS="true" *ARGS="":
    #!/usr/bin/env bash
    set -euo pipefail
    export STRIKE48_HOST="{{STRIKE48_HOST}}"
    export STRIKE48_TENANT="non-prod"
    export MATRIX_API_URL="{{MATRIX_API_URL}}"
    export MATRIX_TENANT_ID="{{MATRIX_TENANT_ID}}"
    export STRIKE48_INSTANCE_ID="{{INSTANCE_ID}}"
    export MATRIX_TLS_INSECURE="{{MATRIX_TLS_INSECURE}}"
    export STRIKE48_ACCEPT_INVALID_CERTS="{{STRIKE48_ACCEPT_INVALID_CERTS}}"
    export RUST_LOG="{{RUST_LOG}}"
    echo "Starting Pick connector (dev)..."
    echo "  Host:   {{STRIKE48_HOST}}"
    echo "  Tenant: {{MATRIX_TENANT_ID}}"
    echo "  Instance: {{INSTANCE_ID}}"
    echo ""
    sudo -E HOME="$HOME" PATH="$PATH" \
        CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" \
        RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
        cargo run --package pentest-headless -- {{ARGS}}

# Build headless agent
build-headless:
    cargo build --package pentest-headless

# Build headless agent (release)
build-headless-release:
    cargo build --package pentest-headless --release

# Run headless agent
run-headless *ARGS:
    cargo run --package pentest-headless -- {{ARGS}}

# Run headless agent (release)
run-headless-release *ARGS:
    cargo run --package pentest-headless --release -- {{ARGS}}

# Run headless agent with sudo (for WiFi hardware access)
run-headless-sudo *ARGS:
    #!/usr/bin/env bash
    # Restore ~/.strike48 ownership on exit so a later non-sudo launch can still
    # read the SDK key (see scripts/restore-key-ownership.sh).
    trap 'sudo scripts/restore-key-ownership.sh "${SUDO_USER:-$USER}" || true' EXIT
    sudo -E cargo run --package pentest-headless -- {{ARGS}}

# Run headless agent with default env vars (sudo for raw socket access)
run-headless-dev *ARGS:
    #!/usr/bin/env bash
    # Restore ~/.strike48 ownership on exit so a later non-sudo launch can still
    # read the SDK key (see scripts/restore-key-ownership.sh).
    trap 'sudo scripts/restore-key-ownership.sh "${SUDO_USER:-$USER}" || true' EXIT
    sudo -E HOME="$HOME" PATH="$PATH" \
        CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" \
        RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
        STRIKE48_HOST="{{strike_host}}" \
        STRIKE48_TENANT="{{strike_tenant}}" \
        MATRIX_API_URL="{{matrix_api}}" \
        MATRIX_TENANT_ID="{{matrix_tenant}}" \
        RUST_LOG="${RUST_LOG:-debug}" \
        cargo run --package pentest-headless -- {{ARGS}} 2>&1 | tee -a ~/tmp/pentest.log

# Run headless agent with custom config (reads from .env file)
run-headless-env *ARGS:
    #!/usr/bin/env bash
    set -a  # Export all variables
    [[ -f .env ]] && source .env
    set +a
    cargo run --package pentest-headless -- {{ARGS}} 2>&1 | tee -a ~/tmp/pentest.log

# ============ StrikeKit scan-targets demo (https://github.com/Strike48/matrix/issues/3207) ============

# Compose model + its env for the Pick + scan-targets live demo (DVWA + OWASP
# Juice Shop). The model is a MULTI-FILE merge: a target-agnostic base
# (docker-compose.targets.yml) plus one self-contained fragment per target under
# targets/ — see the base file header for the topology + merge rationale.
# Override TARGETS_ENV to point at a different env file. It falls back to the
# legacy DVWA_ENV, then .env.dvwa, so the init-dev demo:pick tasks (which set
# DVWA_ENV) and old muscle memory keep working unchanged; the env file itself
# keeps its historical .env.dvwa name and target-agnostic contents.
targets_files := "-f docker-compose.targets.yml -f targets/dvwa.yml -f targets/juice-shop.yml -f targets/juice-guard.yml"
targets_env := env_var_or_default("TARGETS_ENV", env_var_or_default("DVWA_ENV", ".env.dvwa"))
# Docker's name-only format strings, carried as just VARIABLES: a literal
# `{{.Names}}` inside a recipe body is parsed as a recipe INTERPOLATION (just
# evaluates it as a just expression and fails: "Unknown start of token '.'");
# interpolating a variable whose VALUE is the format string hands docker the
# braces verbatim (variable values are not re-interpolated).
docker_fmt_names := "{{.Names}}"
docker_fmt_name := "{{.Name}}"

# Validate the compose model + assert the demo isolation invariants + the door
# topology (daemon-free: `docker compose config` renders + text assertions),
# PLUS — when a docker daemon IS reachable (dev boxes; daemonless boxes skip it
# with a disclosure) — a LIVE GUARD PROVE: a throwaway door on a scratch
# internal net requesting every known bypass path THROUGH the committed conf,
# requiring 403 for each and 200 for the keep-open routes (proof BY REQUEST —
# the case-sensitivity bypass a text match cannot see). Cheap regression
# tripwire; asserts:
#   - door pattern (BY NAME — targets differ on purpose, see the base header):
#     dvwa DIRECT on scan-net; juice-app on juice-net ONLY; juice-guard = the
#     ONLY member of BOTH scan-net + juice-net (the engagement alias lives in
#     the conf-side tripwire via the committed nginx conf, not here);
#   - BOTH internal bridges internal:true (scan-net + juice-net — no external
#     egress from either);
#   - pick stays {scan-net, backend-net} — no L3 path to juice-net except
#     through the guard — and its healthy-start gate on dvwa, juice-app AND
#     juice-guard (all service_healthy) is intact;
#   - GENERIC over the merged model: every non-pick service publishes NO host
#     ports and stays OFF backend-net, so a future targets/<name>.yml fragment
#     is covered by the same assertions with no edit here;
#   - the juice-app image carries a @sha256: digest pin (tripwire against
#     regression to a mutable tag — the pin requirement is named in the error)
#     and the door's image is digest-pinned too (nginx:1.27-alpine@sha256:…,
#     the 1.27-alpine tag retained for readability) — the door is the control;
#   - the committed door conf (targets/juice-guard.nginx.conf) still carries
#     the CASE-INSENSITIVE challenge/hint deny + the /metrics and
#     /rest/continue-code solution-state deny (403) and still serves the
#     healthz endpoint (200);
# Also asserts the scan-net subnet interpolation by rendering the model TWICE:
# SCAN_NET_SUBNET unset → the DEFAULT pin 10.250.0.0/24 is preserved;
# SCAN_NET_SUBNET=10.251.0.0/24 → the override is honored verbatim (what
# concurrent per-instance projects rely on).
targets-check:
    #!/usr/bin/env bash
    set -euo pipefail
    # Stub env so the mandatory ${VAR:?} interpolations resolve for a pure config
    # render. Assign RENDERED on its own line, NOT as a `VAR=$(...) python3`
    # prefix: in the prefix form a failing command substitution does not trip
    # `set -e`, so a compose model that no longer renders (e.g. a renamed
    # mandatory var) would reach python as an empty string and crash with a
    # TypeError instead of reporting the real problem.
    RENDERED=$(STRIKE48_HOST=grpc://stub:80 STRIKE48_TENANT=stub MATRIX_API_URL=https://stub \
        docker compose {{targets_files}} config)
    # Second render with the subnet override set. The default pass pins
    # SCAN_NET_SUBNET to EMPTY (not just unset): an empty value trips the same
    # `${VAR:-default}` fallback as unset, and pinning it isolates the default
    # assertion from an ambient SCAN_NET_SUBNET export (a host running a
    # concurrent per-instance instance would otherwise false-fail this check
    # even though the model is fine).
    RENDERED_OVERRIDE=$(STRIKE48_HOST=grpc://stub:80 STRIKE48_TENANT=stub MATRIX_API_URL=https://stub \
        SCAN_NET_SUBNET=10.251.0.0/24 \
        docker compose {{targets_files}} config)
    export RENDERED RENDERED_OVERRIDE
    python3 -c '
    import os, sys, yaml
    d = yaml.safe_load(os.environ["RENDERED"])
    # Guard explicitly: an empty/undefined render must be a clear failure, never
    # an attribute error on None.
    if not isinstance(d, dict):
        print("targets-check FAILED:\n  - compose config produced no usable model (check the mandatory ${VAR:?} names)")
        sys.exit(1)
    s, n = d["services"], d["networks"]
    v = d.get("volumes") or {}
    # `docker compose config` renders service networks as a dict (name -> opts|None),
    # not a list — set() over a dict takes its keys, so this normalizes both shapes.
    errs = []
    # GENERIC enumeration: every service except the pick connector must publish
    # NO host ports and stay OFF the backend network. Network MEMBERSHIP differs
    # per target on purpose (door pattern — dvwa direct, juice-app behind the
    # door), so it is asserted BY NAME below, not generically.
    for name in sorted(k for k in s if k != "pick"):
        svc = s[name]
        nets = set(svc.get("networks") or [])
        if "ports" in svc: errs.append("%s publishes host ports (must not)" % name)
        if "backend-net" in nets: errs.append("%s is on backend-net (targets must never be)" % name)
    # Network membership BY NAME (the door pattern):
    #   dvwa: DIRECT on scan-net (needs no filtering);
    #   juice-app: juice-net ONLY — nothing on scan-net can resolve or reach it;
    #   juice-guard: scan-net + juice-net, the ONLY member of both (the door).
    def net_set(name):
        svc = s.get(name)
        if svc is None:
            errs.append("service %s missing from the merged model (renamed or dropped — the door pattern needs it)" % name)
            return set()
        return set(svc.get("networks") or [])
    dvwa_nets = net_set("dvwa")
    if dvwa_nets != {"scan-net"}: errs.append("dvwa networks != {scan-net} (dvwa is DIRECT): %s" % sorted(dvwa_nets))
    juice_nets = net_set("juice-app")
    if juice_nets != {"juice-net"}: errs.append("juice-app networks != {juice-net} ONLY (juice-app must sit behind the door): %s" % sorted(juice_nets))
    guard_nets = net_set("juice-guard")
    if guard_nets != {"scan-net", "juice-net"}: errs.append("juice-guard networks != {scan-net, juice-net} (the guard is the ONLY member of both — the door): %s" % sorted(guard_nets))
    # BOTH internal bridges must be internal:true — no external egress from
    # either (scan-net has always been; juice-net is the door private side).
    for net in ("scan-net", "juice-net"):
        if net not in n:
            errs.append("network %s missing from the merged model" % net)
        elif n[net].get("internal") is not True:
            errs.append("%s is not internal:true" % net)
    # pick: egress + scan membership only (no L3 path to juice-net except
    # through the guard), plus the healthy-start gate on BOTH targets AND the
    # door. The depends_on set is asserted BY NAME on purpose: it is pick
    # wiring, not per-target isolation, so it does not generalize automatically
    # — extend it when adding a target (same as the depends_on block in the
    # base compose file).
    pick_nets = set(s["pick"].get("networks") or [])
    if pick_nets != {"scan-net", "backend-net"}: errs.append("pick networks != {scan-net, backend-net}: %s" % sorted(pick_nets))
    deps = s["pick"].get("depends_on") or {}
    # Normalize: config renders depends_on as dict (name -> {condition: ...});
    # a list form means names WITHOUT a condition — treat as unsatisfied.
    if isinstance(deps, dict):
        conds = {k: (val or {}).get("condition") for k, val in deps.items()}
    else:
        conds = {k: None for k in deps}
    for target in ("dvwa", "juice-app", "juice-guard"):
        if target not in conds:
            errs.append("pick depends_on missing %s (must start only after every target and the door are healthy)" % target)
        elif conds[target] != "service_healthy":
            errs.append("pick depends_on %s condition != service_healthy (%s)" % (target, conds[target]))
    # Images: juice-app digest-pinned (tripwire against regression to a mutable
    # tag — the pin requirement is named in the error); the door is digest-
    # pinned too (it is the control: its route policy is the deny-list), with
    # the 1.27-alpine tag retained for readability.
    juice_img = s.get("juice-app", {}).get("image") or ""
    if "@sha256:" not in juice_img:
        errs.append("juice-app image %r lacks a @sha256: digest pin (mutable-tag regression — pin the image by digest, targets-check requires @sha256:)" % juice_img)
    guard_img = s.get("juice-guard", {}).get("image") or ""
    if "@sha256:" not in guard_img or "nginx:1.27-alpine" not in guard_img:
        errs.append("juice-guard image %r is not digest-pinned (the door is the control: needs nginx:1.27-alpine@sha256:<digest> — @sha256: present + the 1.27-alpine tag retained for readability)" % guard_img)
    # scan-net subnet assertion (renders TWICE above):
    # (a) SCAN_NET_SUBNET empty/unset → the DEFAULT documented pin 10.250.0.0/24
    #     is preserved (default behavior unchanged);
    # (b) SCAN_NET_SUBNET=10.251.0.0/24 → the override is honored verbatim (what
    #     concurrent per-instance projects on one host rely on).
    d2 = yaml.safe_load(os.environ["RENDERED_OVERRIDE"])
    if not isinstance(d2, dict):
        print("targets-check FAILED:\n  - override render produced no usable model (SCAN_NET_SUBNET pass)")
        sys.exit(1)
    def ipam_subnets(model):
        cfg = ((model.get("networks") or {}).get("scan-net") or {}).get("ipam") or {}
        return [c.get("subnet") for c in (cfg.get("config") or [])]
    subnets = ipam_subnets(d)
    if subnets != ["10.250.0.0/24"]:
        errs.append("scan-net subnet (SCAN_NET_SUBNET unset) != ['10.250.0.0/24'] (default changed): %s" % subnets)
    subnets2 = ipam_subnets(d2)
    if subnets2 != ["10.251.0.0/24"]:
        errs.append("scan-net subnet (SCAN_NET_SUBNET=10.251.0.0/24) != ['10.251.0.0/24'] (override ignored): %s" % subnets2)
    if errs:
        print("targets isolation FAILED:"); [print("  -", e) for e in errs]; sys.exit(1)
    '

    # ═════════════════════════════════════════════════════════════════════
    # LIVE GUARD PROBE — proof BY REQUEST, not by text.
    #
    # The daemon-free text assertion above cannot prove the deny WORKS. The
    # bypass that motivated this section: nginx prefix `location` matching is
    # CASE-SENSITIVE while Juice Shop's Express routes are case-INSENSITIVE, so
    # the case-sensitive interim list stayed green in every text match while
    # ONE lower-case request (/api/challenges) leaked the whole challenge
    # catalog through the door at 200 — and the /metrics + /rest/continue-code
    # SOLUTION-STATE routes never appeared in any text match at all. The proof
    # is a LIVE step: boot a throwaway door on a SCRATCH internal network and
    # REQUEST every known bypass path through it, requiring 403 for each, plus
    # the keep-open routes requiring 200:
    #
    #   (a) a tiny upstream serving a distinguishable body (200 universally),
    #       NAMED `juice-app` on the scratch net — so the COMMITTED conf's
    #       `proxy_pass http://juice-app:3000` works UNCHANGED (the conf is
    #       tested as-is, exactly as the door runs it);
    #   (b) the guard with the COMMITTED conf bind-mounted read-only — the
    #       image ref is taken FROM the merged model (the digest pin);
    #   (c) a curl client that requests through the guard. The keep-open
    #       responses must carry the upstream's body marker, so a 200 proves
    #       the request really TRAVERSED the door (not a guard-local answer).
    #
    # Everything is removed even on failure (EXIT trap: --rm containers +
    # scratch net). Foreign-name pre-check: the probe's plain names
    # (juice-app/juice-guard/probe-client) must be FREE — a collision fails
    # loudly and the probe never touches a foreign container (the live stack's
    # containers are compose-managed with the project prefix `pick-`).
    #
    # Daemonless boxes: SKIP the live section with a clear disclosure — the
    # daemon-free render + text assertions still ran; the live probe is a
    # dev-box gate (it runs wherever a daemon runs).
    # ═════════════════════════════════════════════════════════════════════
    LIVE_PROBE_RAN=0
    if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
        PROBE_NET=juice-guard-probe-net
        for name in juice-app juice-guard probe-client; do
            if docker ps -a --format '{{docker_fmt_names}}' | grep -qx "$name"; then
                echo "targets-check FAILED: live probe container name '$name' is already taken (a foreign or leftover container) — the probe refuses to touch it; remove/rename it and re-run" >&2
                exit 1
            fi
        done
        if docker network ls --format '{{docker_fmt_name}}' | grep -qx "$PROBE_NET"; then
            echo "targets-check FAILED: scratch network '$PROBE_NET' already exists (a leftover from a killed probe run?) — the probe refuses to remove it blindly; remove it and re-run" >&2
            exit 1
        fi
        docker network create --internal "$PROBE_NET" >/dev/null
        # Cleanup on EVERY exit path (failure or success): --rm containers +
        # scratch net. No temp files: the upstream body conf is passed via an
        # env var + sh -c printf — on macOS/colima only /Users is shared into
        # the VM, so a /tmp temp conf file is INVISIBLE to the daemon (the
        # mount failed live: docker mis-reads the missing host path as a
        # directory mount onto the image's default.conf FILE → "mount a
        # directory onto a file").
        trap 'docker rm -f juice-app juice-guard probe-client >/dev/null 2>&1 || true; docker network rm "$PROBE_NET" >/dev/null 2>&1 || true' EXIT
        # (a) the upstream: 200 + a distinguishable body for EVERY path — the
        # keep-open assertions prove the request really traversed the door.
        docker run -d --rm --name juice-app --network "$PROBE_NET" \
            -e UPSTREAM_CONF='server { listen 3000; location / { default_type text/plain; return 200 "JUICE-PROBE-UPSTREAM-BODY"; } }' \
            nginx:1.27-alpine \
            sh -c 'printf "%s" "$UPSTREAM_CONF" > /etc/nginx/conf.d/default.conf && exec nginx -g "daemon off;"' >/dev/null
        # (b) the guard with the COMMITTED conf, image ref FROM the merged
        # model (the digest pin — the probe runs the door as the door runs).
        GUARD_IMG=$(python3 -c 'import os, yaml; print((yaml.safe_load(os.environ["RENDERED"]).get("services") or {}).get("juice-guard", {}).get("image") or "")')
        if [[ -z "$GUARD_IMG" ]]; then
            echo "targets-check FAILED: live probe — could not resolve the guard image ref from the merged model" >&2
            exit 1
        fi
        docker run -d --rm --name juice-guard --network "$PROBE_NET" \
            -v "$PWD/targets/juice-guard.nginx.conf:/etc/nginx/conf.d/default.conf:ro" \
            "$GUARD_IMG" >/dev/null
        # (c) the probe client (curl). `--entrypoint sleep` bypasses the
        # image's curl-wrapping entrypoint; the probes run via docker exec.
        docker run -d --rm --name probe-client --network "$PROBE_NET" \
            --entrypoint sleep curlimages/curl:8.16.0 infinity >/dev/null
        # Wait until the door answers (its conf-load resolves `juice-app` —
        # the upstream is already up; readiness = the conf's own healthz).
        ready=""
        for _ in $(seq 1 30); do
            ready=$(docker exec probe-client curl -s -o /dev/null -w '%{http_code}' http://juice-guard/juice-guard-healthz) || ready="000"
            if [[ "$ready" == "200" ]]; then break; fi
            sleep 1
        done
        if [[ "$ready" != "200" ]]; then
            echo "targets-check FAILED: live probe — the probe door never became ready (healthz stayed $ready after 30s); guard logs:" >&2
            docker logs juice-guard 2>&1 | tail -20 >&2 || true
            exit 1
        fi
        # THE BYPASS PATHS: every case variant the case-sensitive list leaked
        # (the case-insensitivity bypass) + the SOLUTION-STATE routes
        # (/metrics, /rest/continue-code and its findIt/fixIt variants) + the
        # snippets surface (the vulnerable source behind the door) + the
        # subpath, merged-slash and decoded-uri forms. ALL denied 403.
        DENIED_PATHS=(
            "/api/Challenges"
            "/api/challenges"
            "/API/CHALLENGES"
            "/api/Challenges/1"
            "/api//challenges"
            "/api/%63hallenges"
            "/api/hints"
            "/api/Hints"
            "/API/HINTS"
            "/metrics"
            "/METRICS"
            "/rest/continue-code"
            "/rest/continue-code/apply/x"
            "/rest/continue-code-findIt"
            "/rest/continue-code-fixIt"
            "/snippets/loginAdminChallenge"
        )
        for p in "${DENIED_PATHS[@]}"; do
            code=$(docker exec probe-client curl -s --path-as-is -o /dev/null -w '%{http_code}' "http://juice-guard$p") || code="000"
            if [[ "$code" != "403" ]]; then
                echo "targets-check FAILED: live probe — DENY LEAK: '$p' answered $code through the door, required 403 (the deny-list does not hold by request — the bypass a text match cannot see)" >&2
                exit 1
            fi
        done
        # THE KEEP-OPEN ROUTES: the vulnerability surface must stay reachable —
        # 200 each AND the upstream's body marker (a 200 from the guard itself
        # would not carry it).
        OPEN_PATHS=(
            "/api/Products"
            "/rest/products/search?q=a"
            "/rest/admin/application-configuration"
        )
        for p in "${OPEN_PATHS[@]}"; do
            code=$(docker exec probe-client curl -s --path-as-is -o /dev/null -w '%{http_code}' "http://juice-guard$p") || code="000"
            if [[ "$code" != "200" ]]; then
                echo "targets-check FAILED: live probe — keep-open route over-denied: '$p' answered $code through the door, required 200 (the door must pass the vulnerability surface)" >&2
                exit 1
            fi
            body=$(docker exec probe-client curl -s --path-as-is "http://juice-guard$p") || body=""
            if [[ "$body" != "JUICE-PROBE-UPSTREAM-BODY" ]]; then
                echo "targets-check FAILED: live probe — keep-open route '$p' answered 200 but NOT from the upstream (body starts: ${body:0:60}) — the traversal proof failed" >&2
                exit 1
            fi
        done
        # The guard-local healthz (200 by the guard itself — no marker by design).
        code=$(docker exec probe-client curl -s -o /dev/null -w '%{http_code}' http://juice-guard/juice-guard-healthz) || code="000"
        if [[ "$code" != "200" ]]; then
            echo "targets-check FAILED: live probe — healthz answered $code through the door, required 200" >&2
            exit 1
        fi
        LIVE_PROBE_RAN=1
        echo "targets-check: LIVE GUARD PROBE green (20 paths by request through the committed conf on a scratch net: 16 denied 403 incl. every case variant + /metrics + /rest/continue-code incl. the findIt/fixIt variants + the snippets surface; 3 keep-open 200 with upstream-traversal marker; healthz 200)"
    else
        echo "targets-check: LIVE GUARD PROBE SKIPPED — no docker daemon reachable ('docker info' failed; daemonless box). The daemon-free render assertions ran; the conf text assertions follow (they run on every box); the deny-list is proven BY REQUEST only on a dev box (run 'just targets-check' where a daemon runs)."
    fi

    # The committed door conf (recipe runs from the repo root): the deny lines
    # + the health endpoint must survive any conf edit. This block runs on
    # EVERY box, AFTER the live probe: where a daemon exists the deny is
    # already proven BY REQUEST above (the by-request proof is the first deny
    # layer — a case-sensitive revert goes red at the DENY LEAK, not here); on
    # a daemonless box THIS is the only deny tripwire, so it must run
    # unconditionally. FULL-LINE comments are STRIPPED before matching — a
    # deleted deny block must not be able to hide behind grounding-comment
    # text that names the same route (mutation-verified: raw-text matching
    # stayed green with the whole block deleted, because the comments mention
    # it). Read via python so a MISSING file is a named failure, not a crash.
    python3 -c '
    import sys
    errs = []
    try:
        conf_code = "\n".join(l for l in open("targets/juice-guard.nginx.conf").read().splitlines() if not l.lstrip().startswith("#"))
        if "location ~* ^/api/(challenges|hints)(/|$)" not in conf_code or "return 403;" not in conf_code:
            errs.append("juice-guard conf lost the case-insensitive challenge/hint deny (needs location ~* ^/api/(challenges|hints)(/|$) + return 403;)")
        if "location ~* ^/(metrics|rest/continue-code[^/]*|snippets)(/|$)" not in conf_code:
            errs.append("juice-guard conf lost the solution-state deny (needs location ~* ^/(metrics|rest/continue-code[^/]*|snippets)(/|$) — /metrics + /rest/continue-code (any variant) + the snippets surface leak what pick has solved)")
        if "location = /juice-guard-healthz" not in conf_code or "return 200;" not in conf_code:
            errs.append("juice-guard conf lost the healthz endpoint (needs location = /juice-guard-healthz + return 200;)")
    except OSError as e:
        errs.append("juice-guard conf unreadable (targets/juice-guard.nginx.conf): %s" % e)
    if errs:
        print("targets isolation FAILED:"); [print("  -", e) for e in errs]; sys.exit(1)
    '

    if [[ "$LIVE_PROBE_RAN" == "1" ]]; then
        PROBE_LINE=" + LIVE GUARD PROBE green (bypass paths denied by request)"
    else
        PROBE_LINE=" + live probe SKIPPED (no docker daemon — daemon-free assertions ran)"
    fi
    echo "targets-check OK: config valid + door topology asserted (dvwa direct on scan-net; juice-app behind the door on juice-net ONLY; juice-guard = only scan-net+juice-net member; both internal) + pick gated on dvwa, juice-app AND the door (all service_healthy) + no host ports + targets off backend-net + juice digest pin + guard digest pin + conf case-insensitive deny/healthz + scan-net subnet default preserved & SCAN_NET_SUBNET override honored$PROBE_LINE"

# Bring up the Pick + scan-targets demo stack (pick scans dvwa + juice-shop
# through the door; registers with the backend; starts only after dvwa,
# juice-app AND the juice-guard door are healthy). Per-run determinism
# (benchmark fixture contract): juice-app is force-recreated by default so
# every run starts a FRESH engagement (seeded sqlite state — no challenge
# progress or registered users leaking over from the previous run); the door
# (juice-guard) is NOT recreated — it only needs to re-resolve the app, which
# re-claims the lowest free IP on juice-net. Escape hatch: JUICE_FRESH=0 keeps
# the running juice-app (persisted state, e.g. mid-engagement debugging) by
# omitting the flag.
targets-up *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ ! -f "{{targets_env}}" ]]; then
        echo "error: {{targets_env}} not found — copy .env.dvwa.example to {{targets_env}} and set STRIKE48_TENANT" >&2
        exit 1
    fi
    # Per-run determinism (see the recipe comment above): juice-app is REMOVED
    # before up, so every attach/run starts from a pristine shop; JUICE_FRESH=0
    # keeps the running juice-app (escape hatch). The rm is silent when the
    # container is absent. NOTE: `up --force-recreate juice-app` would NOT work
    # here — compose reads the positional name after the boolean flag as the
    # SERVICE to bring up, scoping the whole up to juice-app alone (dvwa/guard/
    # pick never created; found live on this deploy).
    if [[ "${JUICE_FRESH:-1}" != "0" ]]; then
      docker compose --env-file "{{targets_env}}" {{targets_files}} rm -sf juice-app
    fi
    # The no-build contract (pick#599): when the caller has ALREADY verified a
    # current pre-pulled image (the init-dev attach's fingerprint gate),
    # `--build` is dropped — compose uses the local `image:` as-is. With a
    # build:+image: pair, `up --build` rebuilds EVERY time regardless (verified
    # on Colima and in the run45 attach: the pre-pull could only seed cache).
    # PICK_TARGETS_NO_BUILD=1 opts in; the default keeps today's behavior.
    build_flags="--build"
    if [[ "${PICK_TARGETS_NO_BUILD:-0}" == "1" ]]; then
      build_flags="--no-build"
      echo "targets-up: NO-BUILD mode — using the local pick:demo image as-is (the caller attests currency)"
    fi
    docker compose --env-file "{{targets_env}}" {{targets_files}} up $build_flags -d {{ARGS}}
    # `up -d` returns once containers are STARTED, not proven healthy — pick has no
    # healthcheck (it's an outbound client), so confirm it didn't immediately exit
    # rather than blindly claiming success (a crash-on-boot would otherwise be hidden).
    # `ps --status running -q pick` prints the id only while pick is actually running.
    sleep 2
    if [[ -z "$(docker compose --env-file "{{targets_env}}" {{targets_files}} ps --status running -q pick)" ]]; then
        echo "error: pick container is not running — check 'docker compose {{targets_files}} logs pick'" >&2
        exit 1
    fi
    # pick is running, but "running" is NOT proof it registered: the connector SDK
    # RETRIES on registration failure (bad tenant UUID, unreachable/unapproved
    # backend), so it stays `running` while never appearing in Studio. Don't assert
    # PENDING here — tell the operator how to confirm it, so a silent registration
    # failure isn't masked as success.
    echo "Pick + scan targets started (pick container running; started only after dvwa, juice-app AND the juice-guard door reported healthy)."
    echo "Engagement URLs from pick on scan-net: http://dvwa (direct) and http://juice-shop (port 80, through the guard door)."
    echo "Confirm registration: 'docker compose {{targets_files}} logs pick' should show a registration/pending line,"
    echo "then approve the connector in Studio -> Gateways. If it never appears, check STRIKE48_TENANT and backend reachability."

# Tear down the Pick + scan-targets demo stack (add --volumes to also drop the creds volume)
targets-down *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    # The compose model has mandatory ${VAR:?} interpolations; if they can't
    # resolve, `down` aborts at model-parse time and leaves the targets (deliberately
    # vulnerable apps, restart: unless-stopped) running. `down` never USES these
    # values (it identifies containers by compose project/service, not by env), so
    # default any that are unset to a stub — teardown then always succeeds even when
    # {{targets_env}} is absent (deleted after up, or brought up via exported vars).
    # The `:-` only substitutes when a var is unset, so a real value already in the
    # shell env is preserved; --env-file is still passed when present. (Shell env
    # takes precedence over --env-file in compose, but for `down` neither matters.)
    # Every ${VAR:?} in the compose files needs a stub here; missing one makes
    # `down` abort and leaves the targets running.
    env_args=()
    [[ -f "{{targets_env}}" ]] && env_args=(--env-file "{{targets_env}}")
    STRIKE48_HOST="${STRIKE48_HOST:-stub}" \
    STRIKE48_TENANT="${STRIKE48_TENANT:-stub}" \
    MATRIX_API_URL="${MATRIX_API_URL:-stub}" \
        docker compose "${env_args[@]}" {{targets_files}} down --remove-orphans {{ARGS}}

# Legacy names from when DVWA was the only target. Thin aliases running the
# targets-* recipes verbatim (including the TARGETS_ENV -> DVWA_ENV fallback),
# so old callers and muscle memory keep working.
alias dvwa-up := targets-up
alias dvwa-down := targets-down
alias dvwa-check := targets-check
# ============ StrikeHub (PLG) demo (matrix#3519) ============

# Compose file + its env for the Pick + DVWA StrikeHub (PLG) demo. Sibling of the
# dvwa-* recipes: bound to a personal tenant via an OTT carried in
# STRIKE48_REGISTRATION_TOKEN, not a fixed tenant UUID. Do NOT "simplify" that to
# STRIKE48_TOKEN: that variable means an already-minted JWT, and an OTT placed
# there skips the exchange entirely (see plg-check, which asserts both).
# Override PLG_ENV to point at a different env file (the init-dev plg:pick tasks
# generate .env.plg).
plg_compose := "docker-compose.plg.yml"
plg_env := env_var_or_default("PLG_ENV", ".env.plg")

# Validate the compose file + assert the DVWA isolation invariant (no live daemon
# needed beyond `docker compose config`). Same tripwire as dvwa-check: fails if a
# future edit re-exposes the deliberately-vulnerable DVWA — publishes a host port,
# flips scan-net off `internal`, or attaches dvwa to the backend network.
plg-check:
    #!/usr/bin/env bash
    set -euo pipefail
    # Stub env so the mandatory ${VAR:?} interpolations resolve for a pure config
    # render. Note: STRIKE48_REGISTRATION_TOKEN (the OTT) is mandatory here — the
    # PLG binding — whereas STRIKE48_TENANT is intentionally NOT set (dropped from
    # this stack).
    # Assign on its own line, NOT as a `VAR=$(...) python3` prefix: in the prefix
    # form a failing command substitution does not trip `set -e`, so a compose model
    # that no longer renders (e.g. a renamed mandatory var) would reach python as an
    # empty string and crash with a TypeError instead of reporting the real problem.
    RENDERED=$(STRIKE48_HOST=grpc://stub:80 STRIKE48_REGISTRATION_TOKEN=ott_stub \
        STRIKE48_API_URL=https://stub MATRIX_API_URL=https://stub \
        docker compose -f "{{plg_compose}}" config)
    export RENDERED
    python3 -c '
    import os, sys, yaml
    d = yaml.safe_load(os.environ["RENDERED"])
    # Guard explicitly: an empty/undefined render must be a clear failure, never an
    # attribute error on None.
    if not isinstance(d, dict):
        print("plg-check FAILED:\n  - compose config produced no usable model (check the mandatory ${VAR:?} names)")
        sys.exit(1)
    s, n = d["services"], d["networks"]
    # `docker compose config` renders service networks as a dict (name -> opts|None),
    # not a list — normalize to the set of network names before asserting.
    dvwa_nets = set(s["dvwa"]["networks"] or [])
    errs = []
    if "ports" in s["dvwa"]: errs.append("dvwa publishes host ports (must not)")
    if dvwa_nets != {"scan-net"}: errs.append("dvwa networks != {scan-net}: %s" % sorted(dvwa_nets))
    if n["scan-net"].get("internal") is not True: errs.append("scan-net is not internal:true")
    if "backend-net" in dvwa_nets: errs.append("dvwa attached to backend-net (must not)")
    # PLG-specific: STRIKE48_TENANT must NOT be baked into the pick env (the OTT is
    # the binding); a stray STRIKE48_TENANT would signal a bad clone from the dvwa file.
    #
    # These assertions check the names/values the SDK ACTUALLY reads, which is the
    # whole point: an earlier revision asserted only that STRIKE48_TOKEN was
    # *present*, and passed while the stack could not register at all (the SDK never
    # reads STRIKE48_TOKEN for the OTT). Assert the real contract, incl. values.
    pick_env = s["pick"]["environment"]
    if isinstance(pick_env, list):
        pick_env = dict(e.split("=", 1) if "=" in e else (e, "") for e in pick_env)
    pick_keys = set(pick_env)
    if "STRIKE48_TENANT" in pick_keys: errs.append("pick env sets STRIKE48_TENANT (PLG binds via OTT, must not)")
    if "STRIKE48_REGISTRATION_TOKEN" not in pick_keys:
        errs.append("pick env missing STRIKE48_REGISTRATION_TOKEN (the ONLY var the SDK gates the OTT exchange on)")
    if "STRIKE48_TOKEN" in pick_keys:
        errs.append("pick env sets STRIKE48_TOKEN (that path expects an already-minted JWT; putting the OTT there skips the exchange)")
    if "STRIKE48_API_URL" not in pick_keys:
        errs.append("pick env missing STRIKE48_API_URL (the register-with-ott origin + same-origin allowlist)")
    # StrikeHub mints OTTs with connector_type "pentest-connector" (matrix_easy
    # Devices @connector_type); CONNECTOR_NAME becomes connector_type() on the wire,
    # so any other value is rejected 401 :ott_type_mismatch.
    if pick_env.get("CONNECTOR_NAME") != "pentest-connector":
        errs.append("CONNECTOR_NAME is %r, must be 'pentest-connector' to match the minted OTT type" % pick_env.get("CONNECTOR_NAME"))
    # This stack must be its OWN compose project. Without the top-level name key,
    # compose derives the project from the containing DIRECTORY, which this file
    # SHARES with docker-compose.dvwa.yml: both become project "pick" and share
    # derived networks/volumes, so a "down --remove-orphans" in either stack reaps
    # the containers of the other one. Assert the VALUE, not merely that some name
    # exists: the derived default is itself a plausible-looking name that would
    # sail through a bare presence check.
    #
    # No apostrophes or backticks anywhere in this python block: it is delimited by
    # bash single quotes (an apostrophe closes it early) and just evaluates
    # backticks itself as command substitution. Either mistake surfaces as a bash
    # syntax error on an unrelated line, not as a plg-check failure.
    if d.get("name") != "pick-plg":
        errs.append("compose project is %r, must be pick-plg (restore the top-level name key) or this stack shares networks/volumes with the dvwa demo and down --remove-orphans cross-reaps" % d.get("name"))
    if errs:
        print("plg-check FAILED:"); [print("  -", e) for e in errs]; sys.exit(1)
    print("plg-check OK: config valid + DVWA isolated + PLG bound via OTT (STRIKE48_REGISTRATION_TOKEN, no STRIKE48_TENANT) + own compose project")
    '

# Bring up the Pick + DVWA StrikeHub (PLG) stack (pick scans dvwa; registers via OTT)
plg-up *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ ! -f "{{plg_env}}" ]]; then
        echo "error: {{plg_env}} not found — copy .env.plg.example to {{plg_env}} and set STRIKE48_REGISTRATION_TOKEN (the StrikeHub-minted OTT)" >&2
        exit 1
    fi
    docker compose --env-file "{{plg_env}}" -f "{{plg_compose}}" up --build -d {{ARGS}}
    # `up -d` returns once containers are STARTED, not proven healthy — pick has no
    # healthcheck (it's an outbound client), so confirm it didn't immediately exit
    # rather than blindly claiming success (a crash-on-boot would otherwise be hidden).
    # `ps --status running -q pick` prints the id only while pick is actually running.
    sleep 2
    if [[ -z "$(docker compose --env-file "{{plg_env}}" -f "{{plg_compose}}" ps --status running -q pick)" ]]; then
        echo "error: pick container is not running — check 'docker compose -f {{plg_compose}} logs pick'" >&2
        exit 1
    fi
    # pick is running, but "running" is NOT proof it registered: the connector SDK
    # RETRIES on registration failure (expired/invalid OTT, unreachable backend), so
    # it stays `running` while never appearing in StrikeHub. Don't assert online here
    # — tell the operator how to confirm it, so a silent registration failure isn't
    # masked as success.
    echo "Pick + DVWA (PLG) started (pick container running)."
    echo "Registering with the OTT — Pick should appear online/approved AUTOMATICALLY in"
    echo "StrikeHub -> Devices (no manual approval; the OTT is pre-approval)."
    echo "Confirm: 'docker compose -f {{plg_compose}} logs pick' should show a register-with-ott/online line."
    echo "If it never appears, the OTT may have expired (15-min TTL) — re-mint and re-run, or check backend reachability."

# Tear down the Pick + DVWA StrikeHub (PLG) stack (add --volumes to also drop the creds volume)
plg-down *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    # The compose model has mandatory ${VAR:?} interpolations; if they can't
    # resolve, `down` aborts at model-parse time and leaves DVWA (a deliberately
    # vulnerable app, restart: unless-stopped) running. `down` never USES these
    # values (it identifies containers by compose project/service, not by env), so
    # default any that are unset to a stub — teardown then always succeeds even when
    # {{plg_env}} is absent (deleted after up, or brought up via exported vars).
    # The `:-` only substitutes when a var is unset, so a real value already in the
    # shell env is preserved; --env-file is still passed when present. (Shell env
    # takes precedence over --env-file in compose, but for `down` neither matters.)
    # NOTE: default STRIKE48_REGISTRATION_TOKEN (not STRIKE48_TENANT) — this stack's
    # mandatory interpolation is the OTT, so teardown must stub THAT to parse the
    # model. Every ${VAR:?} in the compose file needs a stub here; missing one makes
    # `down` abort and leaves DVWA running.
    env_args=()
    [[ -f "{{plg_env}}" ]] && env_args=(--env-file "{{plg_env}}")
    STRIKE48_HOST="${STRIKE48_HOST:-stub}" \
    STRIKE48_REGISTRATION_TOKEN="${STRIKE48_REGISTRATION_TOKEN:-stub}" \
    STRIKE48_API_URL="${STRIKE48_API_URL:-stub}" \
    MATRIX_API_URL="${MATRIX_API_URL:-stub}" \
        docker compose "${env_args[@]}" -f "{{plg_compose}}" down --remove-orphans {{ARGS}}
    # Reap containers holding this stack's explicit `container_name` that the
    # compose `down` above did NOT match. `container_name` lives in a GLOBAL
    # docker namespace, but `down` selects by compose PROJECT label — so a
    # container created BEFORE this file gained `name: pick-plg` carries project
    # label "pick" and is invisible to `down`, while still OWNING the name
    # "pick-plg-dvwa". The next `plg-up` then dies with "Conflict. The container
    # name is already in use", and `plg-down` cannot clear it: attach/detach
    # dead-ends until the operator deletes the container by hand. The project
    # rename is still correct (it stops cross-reaping with the dvwa demo) — it
    # just needs this migration path for stacks brought up before it landed.
    # Same recovery applies to any container left behind by a `down` that
    # aborted mid-teardown.
    #
    # Named ONE BY ONE, never by prefix or glob: a `pick-*` filter would also
    # match the demo stack's pick-demo-dvwa / pick-demo-connector and reap the
    # very stack the project rename exists to protect. `--filter name=` is a
    # regex, so anchor it — unanchored, "pick-plg-dvwa" is a substring match
    # that would also catch e.g. a pick-plg-dvwa-2.
    for stray in pick-plg-dvwa pick-plg-connector; do
        if [[ -n "$(docker ps -aq --filter "name=^${stray}\$")" ]]; then
            echo "removing stray container ${stray} (holds the name but is not owned by the pick-plg compose project)"
            docker rm -f "${stray}" >/dev/null
        fi
    done

# ============ Web (Liveview) ============

# Build web app
build-web:
    PICK_SENTRY_DSN="{{sentry_dsn}}" STRIKE48_SENTRY_ENV="{{sentry_env}}" \
        cargo build --package pentest-web

# Build web app (release)
build-web-release:
    cargo build --package pentest-web --release

# Run web app (binds to 0.0.0.0:3000)
run-web:
    cargo run --package pentest-web

# Run web app (release)
run-web-release:
    cargo run --package pentest-web --release

# ============ Mobile (Android) via Dioxus CLI ============

# Android AVD name (PentestDev = rootable google_apis, PentestDevice = Play Store)
avd := env_var_or_default("AVD", "PentestDev")

# Launch Android emulator (runs in background)
emulator:
    #!/usr/bin/env bash
    set -euo pipefail
    MESA_LOADER_DRIVER_OVERRIDE=zink "${ANDROID_HOME}/emulator/emulator" -avd {{avd}} -gpu auto -writable-system &
    echo "Emulator starting {{avd}}... (PID: $!)"
    echo "Waiting for device to boot..."
    adb wait-for-device
    # Wait for boot to complete (settings service needs to be ready)
    adb shell 'while [[ "$(getprop sys.boot_completed)" != "1" ]]; do sleep 1; done'
    # Enable hardware keyboard passthrough and disable stylus handwriting
    adb shell settings put secure show_ime_with_hard_keyboard 1
    adb shell settings put secure stylus_handwriting_enabled 0
    echo "Device online! (hw keyboard enabled, stylus handwriting disabled)"

# Launch headless Android emulator (no window)
emulator-headless:
    #!/usr/bin/env bash
    set -euo pipefail
    "${ANDROID_HOME}/emulator/emulator" -avd {{avd}} -no-window -gpu swiftshader_indirect -writable-system &
    echo "Headless emulator starting {{avd}}... (PID: $!)"
    adb wait-for-device

# Inject host /etc/hosts entries into the running emulator (remaps 127.0.0.1 -> 10.0.2.2)
# Requires google_apis image (not google_apis_playstore). Run `just emulator-setup` first.
emulator-hosts:
    #!/usr/bin/env bash
    set -euo pipefail
    echo "Restarting adb as root..."
    adb root
    sleep 2
    echo "Remounting /system as writable..."
    adb remount
    sleep 1
    TMPFILE=$(mktemp)
    adb pull /system/etc/hosts "$TMPFILE" 2>/dev/null || echo -e "127.0.0.1\tlocalhost" > "$TMPFILE"
    # Append strike48.test entries, remapped to 10.0.2.2 (host loopback from emulator)
    grep 'strike48\.test' /etc/hosts | sed 's/127\.0\.0\.1/10.0.2.2/g' >> "$TMPFILE"
    adb push "$TMPFILE" /system/etc/hosts
    rm -f "$TMPFILE"
    echo "Injected hosts:"
    adb shell cat /system/etc/hosts

# Install rootable system image and create dev emulator (one-time setup)
emulator-setup:
    #!/usr/bin/env bash
    set -euo pipefail
    echo "Installing google_apis x86_64 image (rootable, no Play Store lock)..."
    "${ANDROID_HOME}/cmdline-tools/latest/bin/sdkmanager" "system-images;android-36;google_apis;x86_64"
    echo ""
    echo "Creating PentestDev AVD..."
    echo "no" | "${ANDROID_HOME}/cmdline-tools/latest/bin/avdmanager" create avd \
        -n PentestDev \
        -k "system-images;android-36;google_apis;x86_64" \
        -d pixel_6 \
        --force
    CONFIG=~/.android/avd/PentestDev.avd/config.ini
    # Enable hardware keyboard for physical keyboard passthrough
    if grep -q "hw.keyboard = no" "$CONFIG"; then
        sed -i 's/hw.keyboard = no/hw.keyboard = yes/' "$CONFIG"
    elif ! grep -q "hw.keyboard = yes" "$CONFIG"; then
        echo "hw.keyboard = yes" >> "$CONFIG"
    fi
    # Increase data partition to 16GB (default 6GB is too small for BlackArch rootfs + tools)
    sed -i 's/disk.dataPartition.size = .*/disk.dataPartition.size = 17179869184/' "$CONFIG"
    echo "Done! Use 'just emulator' to launch."
    echo "Note: Data partition = 16GB, hardware keyboard enabled."

# List available Android emulators
emulator-list:
    #!/usr/bin/env bash
    "${ANDROID_HOME}/emulator/emulator" -list-avds

# Inject android-lib AAR module into a dx-generated Gradle project.
# Symlinks the module, registers it in settings.gradle, and adds the dependency.
# Idempotent — safe to call on every build.
#
# IMPORTANT: `dx build` regenerates settings.gradle and app/build.gradle.kts
# on every run, wiping out our additions. Therefore this MUST be called AFTER
# every `dx build` and BEFORE every gradle invocation. The recipe verifies the
# additions are actually present and aborts loudly if not — silently dropping
# the kotlin module produces a runtime ClassNotFoundException for
# `com.strike48.pick.ConnectorBridge` that's painful to diagnose.
_inject-android-lib proj:
    #!/usr/bin/env bash
    set -euo pipefail
    ln -sfn "$(pwd)/android-lib" "{{proj}}/android-lib"

    settings_file="{{proj}}/settings.gradle"
    build_file="{{proj}}/app/build.gradle.kts"

    grep -q "android-lib" "$settings_file" 2>/dev/null || \
        echo "include ':android-lib'" >> "$settings_file"
    grep -q "android-lib" "$build_file" 2>/dev/null || \
        echo 'dependencies { implementation(project(":android-lib")) }' >> "$build_file"

    # Verify injection took. If `dx build` regenerated the files between
    # the grep check and the echo (race), or if the project layout changed,
    # we want to know now — not at runtime.
    if ! grep -q "android-lib" "$settings_file" 2>/dev/null; then
        echo "ERROR: failed to inject android-lib into $settings_file" >&2
        exit 1
    fi
    if ! grep -q "android-lib" "$build_file" 2>/dev/null; then
        echo "ERROR: failed to inject android-lib dependency into $build_file" >&2
        exit 1
    fi

    # Opt out of Android 15's forced edge-to-edge. dx regenerates styles.xml on
    # every build with a plain NoActionBar theme; on targetSdk 35 (Android 15)
    # that makes the WebView draw UNDER the status bar, so the OS clock/battery
    # overlap Pick's brand bar. env(safe-area-inset-top) resolves to 0 in this
    # WebView (see mobile.css), so CSS can't compensate — we opt out at the theme
    # level, restoring the inset window the layout assumes on iOS and Android <=14.
    # windowOptOutEdgeToEdgeEnforcement is honored on API 35 and ignored below it.
    styles="{{proj}}/app/src/main/res/values/styles.xml"
    if [ -f "$styles" ] && ! grep -q "windowOptOutEdgeToEdgeEnforcement" "$styles"; then
        cat > "$styles" <<'XML'
    <resources>

        <!-- Base application theme. -->
        <style name="AppTheme" parent="@style/Theme.AppCompat.Light.NoActionBar">
            <!-- Opt out of Android 15 forced edge-to-edge so the WebView stays
                 below the status bar (patched by justfile _inject-android-lib). -->
            <item name="android:windowOptOutEdgeToEdgeEnforcement">true</item>
        </style>
    </resources>
    XML
    fi

    # Copy proot, busybox, and dependencies into jniLibs
    for arch in android-jniLibs/*/; do
        abi=$(basename "$arch")
        dest="{{proj}}/app/src/main/jniLibs/$abi"
        mkdir -p "$dest"
        # Copy lib*.so and lib*.so.* (for versioned libs like libtalloc.so.2)
        cp -n "$arch"lib*.so "$dest/" 2>/dev/null || true
        cp -n "$arch"lib*.so.* "$dest/" 2>/dev/null || true
    done

    # Allow the dx WebView to reach the localhost TCP LiveView server
    # (http://127.0.0.1:3030). The Dioxus WebView renders under a custom scheme;
    # without these cross-origin settings the shell's fetch/WebSocket to
    # 127.0.0.1:3030 is blocked. dx regenerates RustWebView.kt every build, so
    # (like the android-lib injection) this must run after dx and be idempotent.
    # android.webkit.* is already imported in the generated file, so
    # WebSettings.MIXED_CONTENT_ALWAYS_ALLOW resolves without a new import.
    webview_file="{{proj}}/app/src/main/kotlin/dev/dioxus/main/RustWebView.kt"
    anchor="settings.javaScriptCanOpenWindowsAutomatically = true"
    if [ ! -f "$webview_file" ]; then
        echo "ERROR: generated RustWebView.kt not found at $webview_file" >&2
        exit 1
    fi
    if ! grep -q "MIXED_CONTENT_ALWAYS_ALLOW" "$webview_file"; then
        if ! grep -qF "$anchor" "$webview_file"; then
            echo "ERROR: RustWebView.kt anchor not found ('$anchor'); dx template changed." >&2
            exit 1
        fi
        # Insert the four settings immediately after the anchor line. Use awk
        # (no heredoc): every line of a just recipe body must be indented, and a
        # column-0 heredoc body makes just's own parser choke before bash ever
        # runs. awk keeps this to a single indented invocation.
        awk -v anchor="$anchor" '
            { print }
            index($0, anchor) {
                print "        settings.mixedContentMode = android.webkit.WebSettings.MIXED_CONTENT_ALWAYS_ALLOW"
                print "        @Suppress(\"DEPRECATION\")"
                print "        settings.allowUniversalAccessFromFileURLs = true"
                print "        settings.allowContentAccess = true"
                print "        settings.allowFileAccess = true"
            }
        ' "$webview_file" > "$webview_file.tmp" && mv "$webview_file.tmp" "$webview_file"
    fi
    if ! grep -q "MIXED_CONTENT_ALWAYS_ALLOW" "$webview_file"; then
        echo "ERROR: failed to inject WebView cross-origin settings into $webview_file" >&2
        exit 1
    fi

    # Copy restty.js into the APK assets so the WebView asset path can serve it
    # (the LiveView server also serves it over HTTP, this is the belt-and-braces
    # asset copy the original Android shell shipped).
    assets_dir="{{proj}}/app/src/main/assets/assets"
    mkdir -p "$assets_dir"
    cp crates/ui/src/assets/restty.js "$assets_dir/restty.js"

    # Replace dx's stock (green-robot) launcher icon with the strike48 brand
    # icon. dx regenerates res/mipmap-* on every build, so — like the other
    # patches here — this runs after `dx build` and is idempotent. The brand set
    # (apps/mobile/icons/res, regenerate via apps/mobile/icons/gen-android-icons.sh)
    # uses dx's EXACT filenames (ic_launcher.webp / _round.webp / _foreground.webp
    # + the adaptive XML + background color), so this copy overwrites dx's art in
    # place — no duplicate-resource error, no delete step needed.
    icon_src="apps/mobile/icons/res"
    res_dir="{{proj}}/app/src/main/res"
    if [ ! -d "$icon_src" ]; then
        echo "ERROR: brand icon set not found at $icon_src (run apps/mobile/icons/gen-android-icons.sh)" >&2
        exit 1
    fi
    # Clear any launcher .png left in the generated res dir by an older build
    # (we used to emit .png; dx never cleans stale output, so a leftover
    # ic_launcher.png would collide with our ic_launcher.webp -> "Duplicate
    # resources"). Harmless when absent.
    find "$res_dir" -type f -name 'ic_launcher*.png' -delete 2>/dev/null || true
    cp -r "$icon_src"/. "$res_dir"/
    if [ ! -f "$res_dir/mipmap-xxxhdpi/ic_launcher.webp" ]; then
        echo "ERROR: failed to inject brand launcher icon into $res_dir" >&2
        exit 1
    fi

# Verify the produced APK contains the kotlin bridge class.
#
# A silently-stripped `ConnectorBridge` class causes the app to crash on first
# JNI call (FetchTokenFallback → setOAuthCallbackPort →
# java.lang.ClassNotFoundException). This check catches the regression in
# seconds instead of after a 5-minute install + manual test cycle.
_verify-android-apk apk:
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ ! -f "{{apk}}" ]]; then
        echo "ERROR: APK not found: {{apk}}" >&2
        exit 1
    fi
    # APKs split classes across classes.dex, classes2.dex, etc. — scan all of them.
    # NOTE: use `grep -c` (counts, reads to EOF), NOT `grep -q`. `grep -q` exits on
    # the first match and closes the pipe, killing the upstream `strings` with
    # SIGPIPE (exit 141); under `set -o pipefail` that turns a *successful* match on
    # a large dex into a pipeline failure, so a correctly-built APK was reported as
    # missing ConnectorBridge. Counting consumes the whole stream, so no SIGPIPE.
    found=0
    for dex in $(unzip -l "{{apk}}" 2>/dev/null | awk '/classes[0-9]*\.dex/ {print $4}'); do
        if [[ "$(unzip -p "{{apk}}" "$dex" 2>/dev/null | strings | grep -c "ConnectorBridge")" -gt 0 ]]; then
            found=1
            break
        fi
    done
    if [[ "$found" -ne 1 ]]; then
        echo "ERROR: ConnectorBridge class not found in any classes*.dex in {{apk}}" >&2
        echo "       This usually means _inject-android-lib didn't take. The app will" >&2
        echo "       crash with ClassNotFoundException on first JNI call." >&2
        exit 1
    fi
    echo "OK: ConnectorBridge present in APK"

# Helper to set up Android NDK environment - prints the NDK bin path
_android-ndk-bin:
    #!/usr/bin/env bash
    # Find NDK - check common locations
    if [[ -n "${ANDROID_NDK_HOME:-}" ]]; then
        NDK="$ANDROID_NDK_HOME"
    elif [[ -n "${ANDROID_HOME:-}" ]]; then
        # Find the highest version NDK installed
        NDK=$(ls -d "$ANDROID_HOME"/ndk/*/ 2>/dev/null | sort -V | tail -1 | sed 's:/$::')
    fi
    if [[ -z "${NDK:-}" || ! -d "$NDK" ]]; then
        echo "ERROR: Android NDK not found. Set ANDROID_NDK_HOME or install via Android Studio." >&2
        exit 1
    fi
    echo "$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"

# Build mobile app for Android (debug)
#
# By default builds both arm64 (physical devices) and x86_64 (emulators).
# Override with: ANDROID_TARGETS="aarch64-linux-android" just build-android
build-android:
    #!/usr/bin/env bash
    set -euo pipefail
    # Avoid Nix header conflicts
    unset C_INCLUDE_PATH CPLUS_INCLUDE_PATH

    # Find and configure NDK toolchain
    NDK_BIN=$(just _android-ndk-bin)
    export PATH="$NDK_BIN:$PATH"
    echo "Using NDK toolchain from: $NDK_BIN"

    # Override CC/CXX/AR for Android targets (cc-rs uses these)
    export CC_x86_64_linux_android="$NDK_BIN/x86_64-linux-android28-clang"
    export CXX_x86_64_linux_android="$NDK_BIN/x86_64-linux-android28-clang++"
    export AR_x86_64_linux_android="$NDK_BIN/llvm-ar"
    export CC_aarch64_linux_android="$NDK_BIN/aarch64-linux-android28-clang"
    export CXX_aarch64_linux_android="$NDK_BIN/aarch64-linux-android28-clang++"
    export AR_aarch64_linux_android="$NDK_BIN/llvm-ar"

    # Unset global CC/CXX that would override the target-specific ones
    unset CC CXX

    # Mobile is easy-mode-first: bake PICK_EASY_MODE at build time (mobile has no
    # runtime env, and apps/mobile carries a neutral `easy_mode: false` literal so
    # the env is the single source of the default). Override by exporting
    # PICK_EASY_MODE=false before the build. The in-app Settings toggle wins over
    # either at runtime.
    export PICK_EASY_MODE="${PICK_EASY_MODE:-true}"
    echo "PICK_EASY_MODE=$PICK_EASY_MODE"

    # Bake the PLG target host so a debug install can sign in without manually
    # typing a server (mobile has no runtime env; the host reaches the binary via
    # option_env!("STRIKE48_HOST") — same mechanism release CI uses). NOT
    # hardcoded to an operator-specific URL (CLAUDE.md): export STRIKE48_HOST
    # before the build to set it. Absent, the app boots to the connect form
    # (the escape hatch) instead of silently failing sign-in.
    if [ -n "${STRIKE48_HOST:-}" ]; then
        export STRIKE48_HOST
        echo "STRIKE48_HOST=$STRIKE48_HOST (baked)"
    else
        echo "STRIKE48_HOST not set — app will show the connect form (set it to bake a default)"
    fi

    # Dev-only: bake MATRIX_TLS_INSECURE so a debug build can talk to a *.test
    # server with a self-signed / private-CA cert (crates/core/src/matrix/tls.rs
    # reads it, in debug builds only, and the clients then use
    # danger_accept_invalid_certs). Without it, HTTPS
    # to plg.strike48.test fails with "certificate verify failed" and the app
    # shows "Connection failed". NEVER set this for a release/store build — real
    # hosts (studio.strike48.com) have valid certs.
    if [ -n "${MATRIX_TLS_INSECURE:-}" ]; then
        export MATRIX_TLS_INSECURE
        echo "MATRIX_TLS_INSECURE=$MATRIX_TLS_INSECURE (baked — dev only)"
    fi

    # Bake Sentry telemetry (option_env! in telemetry.rs). DSN comes from the
    # AMBIENT env (empty -> no-op, so nothing is published in this public repo);
    # export PICK_SENTRY_DSN to enable. Dev/branch builds report to the `dev`
    # environment by default so they never mix with production (release CI sets
    # STRIKE48_SENTRY_ENV=production). A DSN is a write-only ingest key, not a
    # secret, but kept out of the committed file to avoid public quota abuse.
    if [ -n "${PICK_SENTRY_DSN:-}" ]; then
        export PICK_SENTRY_DSN
        export STRIKE48_SENTRY_ENV="${STRIKE48_SENTRY_ENV:-dev}"
        echo "PICK_SENTRY_DSN baked (env=$STRIKE48_SENTRY_ENV)"
    fi

    # Drop dev debuginfo — large disk the APK doesn't need. Overridable; output
    # correctness is unchanged.
    export CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"

    # Build each Rust target. Without --target, dx builds only the host arch
    # (x86_64) and gradle silently packages stale arm64 .so files left over
    # from previous successful builds — physical devices then run obsolete
    # native code.
    targets="${ANDROID_TARGETS:-aarch64-linux-android x86_64-linux-android}"
    for target in $targets; do
        echo "==> Building Rust for $target..."
        {{dx}} build --platform android --package pick --target "$target"
    done

    # Re-inject AFTER dx (which regenerates settings.gradle and build.gradle.kts).
    just _inject-android-lib target/dx/pick/debug/android/app

    # `clean` is required: gradle's incremental task cache doesn't notice when
    # `_inject-android-lib` adds the kotlin module (settings.gradle changes
    # don't invalidate downstream task fingerprints), so without clean it can
    # silently package a stale APK that omits ConnectorBridge.
    pushd target/dx/pick/debug/android/app > /dev/null
    ./gradlew clean assembleDebug
    popd > /dev/null

    just _verify-android-apk target/dx/pick/debug/android/app/app/build/outputs/apk/debug/app-debug.apk

# Build mobile app for Android (release)
#
# By default builds both arm64 (physical devices) and x86_64 (emulators).
# Override with: ANDROID_TARGETS="aarch64-linux-android" just build-android-release
build-android-release:
    #!/usr/bin/env bash
    set -euo pipefail
    # Avoid Nix header conflicts
    unset C_INCLUDE_PATH CPLUS_INCLUDE_PATH

    # Find and configure NDK toolchain
    NDK_BIN=$(just _android-ndk-bin)
    export PATH="$NDK_BIN:$PATH"
    echo "Using NDK toolchain from: $NDK_BIN"

    # Override CC/CXX/AR for Android targets (cc-rs uses these)
    export CC_x86_64_linux_android="$NDK_BIN/x86_64-linux-android28-clang"
    export CXX_x86_64_linux_android="$NDK_BIN/x86_64-linux-android28-clang++"
    export AR_x86_64_linux_android="$NDK_BIN/llvm-ar"
    export CC_aarch64_linux_android="$NDK_BIN/aarch64-linux-android28-clang"
    export CXX_aarch64_linux_android="$NDK_BIN/aarch64-linux-android28-clang++"
    export AR_aarch64_linux_android="$NDK_BIN/llvm-ar"

    # Unset global CC/CXX that would override the target-specific ones
    unset CC CXX

    # Mobile is easy-mode-first: bake PICK_EASY_MODE at build time (see the debug
    # build-android recipe). Override with PICK_EASY_MODE=false.
    export PICK_EASY_MODE="${PICK_EASY_MODE:-true}"
    echo "PICK_EASY_MODE=$PICK_EASY_MODE"

    # Build each Rust target. See build-android comment for why this loop matters.
    targets="${ANDROID_TARGETS:-aarch64-linux-android x86_64-linux-android}"
    for target in $targets; do
        echo "==> Building Rust for $target (release)..."
        {{dx}} build --platform android --package pick --release --target "$target"
    done

    # Re-inject AFTER dx (which regenerates settings.gradle and build.gradle.kts).
    just _inject-android-lib target/dx/pick/release/android/app

    # See build-android comment for why `clean` is required.
    pushd target/dx/pick/release/android/app > /dev/null
    ./gradlew clean assembleRelease
    popd > /dev/null

    just _verify-android-apk target/dx/pick/release/android/app/app/build/outputs/apk/release/app-release-unsigned.apk

# Build, install, and launch Android app on connected device/emulator
run-android:
    #!/usr/bin/env bash
    set -euo pipefail
    just build-android
    APK="target/dx/pick/debug/android/app/app/build/outputs/apk/debug/app-debug.apk"
    adb install -r "$APK"
    adb shell am force-stop com.strike48.pick
    adb shell am start -n com.strike48.pick/dev.dioxus.main.MainActivity

# Bundle mobile app for Android distribution as an Android App Bundle (.aab).
#
# NOTE: we deliberately do NOT use `dx bundle` here. `dx bundle` regenerates the
# Gradle project AND runs Gradle in a single step, leaving no window to inject
# the `android-lib` module (ConnectorBridge etc.) — the resulting bundle would
# build but crash at runtime with ClassNotFoundException. Instead we mirror
# `build-android-release`: `dx build` per target, then `_inject-android-lib`,
# then drive Gradle's `bundleRelease` task ourselves.
#
# The .aab is UNSIGNED (release signing needs the Play upload key we don't have
# yet). It is the distribution deliverable for issue #279; install-testing uses
# `bundle-android-universal-apk` (below), which converts it to an installable
# APK via bundletool + a throwaway debug key.
#
# By default builds both arm64 and x86_64. Override with:
#   ANDROID_TARGETS="aarch64-linux-android" just bundle-android
bundle-android:
    #!/usr/bin/env bash
    set -euo pipefail
    # Avoid Nix header conflicts
    unset C_INCLUDE_PATH CPLUS_INCLUDE_PATH

    # Find and configure NDK toolchain
    NDK_BIN=$(just _android-ndk-bin)
    export PATH="$NDK_BIN:$PATH"
    echo "Using NDK toolchain from: $NDK_BIN"

    # Override CC/CXX/AR for Android targets (cc-rs uses these)
    export CC_x86_64_linux_android="$NDK_BIN/x86_64-linux-android28-clang"
    export CXX_x86_64_linux_android="$NDK_BIN/x86_64-linux-android28-clang++"
    export AR_x86_64_linux_android="$NDK_BIN/llvm-ar"
    export CC_aarch64_linux_android="$NDK_BIN/aarch64-linux-android28-clang"
    export CXX_aarch64_linux_android="$NDK_BIN/aarch64-linux-android28-clang++"
    export AR_aarch64_linux_android="$NDK_BIN/llvm-ar"

    # Unset global CC/CXX that would override the target-specific ones
    unset CC CXX

    # Mobile is easy-mode-first: bake PICK_EASY_MODE at build time (see the debug
    # build-android recipe). Override with PICK_EASY_MODE=false.
    export PICK_EASY_MODE="${PICK_EASY_MODE:-true}"
    echo "PICK_EASY_MODE=$PICK_EASY_MODE"

    # Build each Rust target. See build-android comment for why this loop matters.
    targets="${ANDROID_TARGETS:-aarch64-linux-android x86_64-linux-android}"
    for target in $targets; do
        echo "==> Building Rust for $target (release, aab)..."
        {{dx}} build --platform android --package pick --release --target "$target"
    done

    # Re-inject AFTER dx (which regenerates settings.gradle and build.gradle.kts).
    just _inject-android-lib target/dx/pick/release/android/app

    # `clean` is required for the same reason as build-android: settings.gradle
    # changes don't invalidate Gradle's task fingerprints, so a stale bundle
    # missing android-lib could otherwise be produced.
    pushd target/dx/pick/release/android/app > /dev/null
    ./gradlew clean bundleRelease
    popd > /dev/null

    AAB=target/dx/pick/release/android/app/app/build/outputs/bundle/release/app-release.aab
    if [ ! -f "$AAB" ]; then
        echo "ERROR: expected AAB not found at $AAB" >&2
        exit 1
    fi
    echo "AAB built: $AAB ($(wc -c < "$AAB") bytes)"

# Convert the release AAB into an installable universal APK for testing.
#
# An .aab cannot be installed with `adb install`. bundletool expands it into an
# APK set; `--mode=universal` yields a single APK covering all ABIs. bundletool
# requires the APK set to be signed, so we generate a THROWAWAY debug keystore
# (never for distribution — purely to make the artifact installable). Run
# `just bundle-android` first (or CI runs both in sequence).
bundle-android-universal-apk:
    #!/usr/bin/env bash
    set -euo pipefail

    AAB=target/dx/pick/release/android/app/app/build/outputs/bundle/release/app-release.aab
    if [ ! -f "$AAB" ]; then
        echo "ERROR: $AAB not found — run 'just bundle-android' first." >&2
        exit 1
    fi

    OUT=target/dx/pick/release/android
    KEYSTORE="$OUT/debug-universal.keystore"
    APKS="$OUT/app-release-universal.apks"
    APK="$OUT/pick-android-universal.apk"

    # Throwaway debug keystore (regenerated each run; NOT for distribution).
    rm -f "$KEYSTORE"
    keytool -genkeypair -v \
        -keystore "$KEYSTORE" \
        -storepass android -keypass android \
        -alias androiddebugkey \
        -keyalg RSA -keysize 2048 -validity 10000 \
        -dname "CN=Pick Debug, OU=CI, O=Strike48, L=NA, S=NA, C=US"

    rm -f "$APKS"
    bundletool build-apks \
        --bundle="$AAB" \
        --output="$APKS" \
        --mode=universal \
        --ks="$KEYSTORE" \
        --ks-pass=pass:android \
        --ks-key-alias=androiddebugkey \
        --key-pass=pass:android

    # The .apks archive is a zip; the universal APK is at universal.apk inside it.
    rm -f "$APK"
    unzip -p "$APKS" universal.apk > "$APK"
    echo "Universal APK: $APK ($(wc -c < "$APK") bytes)"

# ============ Proot (Termux-patched) ============

# Build syscall_compat.so shim for proot — Android's seccomp blocks dup2/access/pipe
# but allows their newer equivalents (dup3/faccessat/pipe2). This LD_PRELOAD library
# overrides glibc to use the allowed syscalls.
build-syscall-compat:
    #!/usr/bin/env bash
    set -euo pipefail
    # Avoid Nix header conflicts
    unset C_INCLUDE_PATH CPLUS_INCLUDE_PATH
    echo "Building syscall_compat.so for proot..."
    for arch_gcc in "x86_64:/usr/bin/gcc" "aarch64:aarch64-linux-gnu-gcc"; do
        arch="${arch_gcc%%:*}"
        gcc="${arch_gcc##*:}"
        if [ "$arch" = "aarch64" ]; then abi="arm64-v8a"; else abi="x86_64"; fi
        dest="android-jniLibs/$abi"
        mkdir -p "$dest"
        "$gcc" -shared -fPIC -nostartfiles -o "$dest/libsyscall_compat.so" syscall_compat.c
        echo "  -> $dest/libsyscall_compat.so ($(wc -c < "$dest/libsyscall_compat.so") bytes)"
    done
    echo "Done! syscall_compat shims built in android-jniLibs/"

# Termux apt repository (termux-main, stable suite)
#
# packages.termux.dev is a *rolling* pool: it only serves the latest build of
# each package, so any hard-coded version 404s as soon as Termux publishes the
# next one. That broke the Android build four times (5.1.107.91 -> .92 in #413,
# .92 -> .94 in #492, .94 -> .95 in #497, then .95 -> .96 with libtalloc
# 2.4.3 -> 2.5.0). fetch-proot therefore resolves every package from the
# repository's own per-arch `Packages` index at fetch time (#499): the index
# gives the current `Filename` and its `SHA256`, and each .deb is verified
# against that SHA256 before it is unpacked. The resolved version and hash are
# printed so the CI log records exactly what went into the APK.
#
# Trust: the index and the .debs come from the same HTTPS origin, so this
# catches truncated, corrupted or mismatched downloads but not a compromised
# origin (the InRelease GPG signature is not checked here). Override for a
# local mirror with `just termux_base=<url> fetch-proot`.
termux_base := "https://packages.termux.dev/apt/termux-main"

# Download Termux proot + dependencies for Android (x86_64 + arm64)
# Uses official Termux packages which have proper --sysvipc support for pacman
# Every .deb is resolved and sha256-verified via the Packages index (#499).
fetch-proot:
    #!/usr/bin/env bash
    set -euo pipefail
    TMP=$(mktemp -d)
    trap 'rm -rf "$TMP"' EXIT
    base="{{termux_base}}"

    # Print "<Filename> <SHA256> <Version>" for package $1 from index file $2.
    # Fails unless exactly one stanza matches and its fields are well formed,
    # since the index is external input.
    resolve_pkg() {
        local pkg="$1" index="$2" out filename sha version
        out=$(awk -v pkg="$pkg" '
            BEGIN { RS = ""; FS = "\n"; n = 0 }
            {
                name = ""; fn = ""; sha = ""; ver = ""
                for (i = 1; i <= NF; i++) {
                    if ($i ~ /^Package: /)  name = substr($i, 10)
                    if ($i ~ /^Filename: /) fn   = substr($i, 11)
                    if ($i ~ /^SHA256: /)   sha  = substr($i, 9)
                    if ($i ~ /^Version: /)  ver  = substr($i, 10)
                }
                if (name == pkg) { n++; line = fn " " sha " " ver }
            }
            END { if (n != 1) exit 1; print line }
        ' "$index") || { echo "ERROR: expected exactly one '$pkg' entry in $index" >&2; return 1; }
        read -r filename sha version <<< "$out"
        if ! [[ "$filename" =~ ^pool/[A-Za-z0-9._+/-]+\.deb$ ]] || [[ "$filename" == *..* ]]; then
            echo "ERROR: unexpected Filename '$filename' for $pkg in $index" >&2; return 1
        fi
        if ! [[ "$sha" =~ ^[0-9a-f]{64}$ ]]; then
            echo "ERROR: missing or malformed SHA256 for $pkg in $index" >&2; return 1
        fi
        echo "$filename $sha $version"
    }

    # Resolve package $1 from index $2, download it to $TMP/<basename>,
    # verify its SHA256 against the index, and print the local path.
    # Called via $(...), where errexit is not inherited, so every step returns
    # its failure explicitly.
    fetch_deb() {
        local pkg="$1" index="$2" resolved filename sha version deb
        resolved=$(resolve_pkg "$pkg" "$index") || return 1
        read -r filename sha version <<< "$resolved"
        deb="$TMP/$(basename "$filename")"
        echo "Downloading $pkg $version ($sha)..." >&2
        curl -fsSL --retry 3 "$base/$filename" -o "$deb" || return 1
        echo "$sha  $deb" | sha256sum -c - >/dev/null \
            || { echo "ERROR: sha256 mismatch for $(basename "$filename"): the download does not match the Packages index (#499)" >&2; return 1; }
        echo "$deb"
    }

    for arch in x86_64 aarch64; do
        echo "=== Downloading Termux packages for $arch ==="

        # One index snapshot per arch, so all four packages resolve together.
        index="$TMP/Packages_${arch}"
        curl -fsSL --retry 3 "$base/dists/stable/main/binary-${arch}/Packages" -o "$index"

        # Map arch to Android ABI name
        if [ "$arch" = "aarch64" ]; then
            abi="arm64-v8a"
        else
            abi="x86_64"
        fi
        dest="{{justfile_directory()}}/android-jniLibs/$abi"
        mkdir -p "$dest"

        # Download and extract proot
        deb=$(fetch_deb proot "$index")
        mkdir -p "$TMP/proot_${arch}"
        cd "$TMP/proot_${arch}"
        ar x "$deb"
        tar xf data.tar.xz

        cp -f "./data/data/com.termux/files/usr/bin/proot"              "$dest/libproot.so"
        cp -f "./data/data/com.termux/files/usr/libexec/proot/loader"   "$dest/libproot_loader.so"
        cp -f "./data/data/com.termux/files/usr/libexec/proot/loader32" "$dest/libproot_loader32.so" 2>/dev/null || true
        echo "  -> libproot.so ($(wc -c < "$dest/libproot.so") bytes)"

        # Download and extract libtalloc (proot dependency)
        deb=$(fetch_deb libtalloc "$index")
        mkdir -p "$TMP/talloc_${arch}"
        cd "$TMP/talloc_${arch}"
        ar x "$deb"
        tar xf data.tar.xz

        # Android only packages lib*.so files, so rename libtalloc.so.2 -> libtalloc.so
        cp -f "./data/data/com.termux/files/usr/lib/libtalloc.so.2" "$dest/libtalloc.so"
        echo "  -> libtalloc.so ($(wc -c < "$dest/libtalloc.so") bytes)"

        # Download and extract busybox. The Android proot layer uses busybox
        # applets (via symlinks it creates at runtime in the app files dir) to
        # bootstrap/extract the BlackArch rootfs; without libbusybox.so the shell
        # fails with "busybox binary not found". Packaged as lib*.so so the APK
        # ships it in jniLibs like proot.
        deb=$(fetch_deb busybox "$index")
        mkdir -p "$TMP/busybox_${arch}"
        cd "$TMP/busybox_${arch}"
        ar x "$deb"
        tar xf data.tar.xz
        # Modern Termux busybox is split: usr/bin/busybox is a tiny (~4KB)
        # launcher stub, while the real ~870KB applet multiplexer lives at
        # usr/lib/libbusybox.so.<ver>. Ship the REAL binary as libbusybox.so
        # (the proot layer runs it directly via applet symlinks).
        bb_src=$(set -- ./data/data/com.termux/files/usr/lib/libbusybox.so.* 2>/dev/null; [ -f "$1" ] && echo "$1")
        if [ -z "$bb_src" ]; then
            echo "ERROR: real busybox lib not found in package" >&2
            exit 1
        fi
        cp -f "$bb_src" "$dest/libbusybox.so"
        echo "  -> libbusybox.so ($(wc -c < "$dest/libbusybox.so") bytes)"

        # Download and extract libandroid-shmem. proot links against it for SysV
        # IPC (shmget/shmat), which bare Android lacks; without it proot fails at
        # load with `library "libandroid-shmem.so" not found`. It is in proot's
        # ELF NEEDED list, so it must ship in jniLibs alongside libproot.so.
        deb=$(fetch_deb libandroid-shmem "$index")
        mkdir -p "$TMP/shmem_${arch}"
        cd "$TMP/shmem_${arch}"
        ar x "$deb"
        tar xf data.tar.xz
        cp -f "./data/data/com.termux/files/usr/lib/libandroid-shmem.so" "$dest/libandroid-shmem.so"
        echo "  -> libandroid-shmem.so ($(wc -c < "$dest/libandroid-shmem.so") bytes)"

        # Use patchelf to change NEEDED from libtalloc.so.2 to libtalloc.so
        # This avoids needing symlinks at runtime (Android's /data/app is read-only)
        if command -v patchelf &>/dev/null; then
            patchelf --replace-needed libtalloc.so.2 libtalloc.so "$dest/libproot.so"
            echo "  ✓ Patched libproot.so: libtalloc.so.2 -> libtalloc.so"
        elif command -v nix-shell &>/dev/null; then
            nix-shell -p patchelf --run "patchelf --replace-needed libtalloc.so.2 libtalloc.so '$dest/libproot.so'"
            echo "  ✓ Patched libproot.so: libtalloc.so.2 -> libtalloc.so (via nix)"
        else
            echo "  ⚠ WARNING: patchelf not found, libtalloc.so.2 symlink needed at runtime"
        fi

        # Verify --sysvipc support. No `grep -q`: it exits on the first match,
        # `strings` then dies of SIGPIPE (141) and pipefail reports a miss.
        if strings "$dest/libproot.so" | grep -F -- '--sysvipc' >/dev/null; then
            echo "  ✓ --sysvipc support confirmed"
        else
            echo "  ⚠ WARNING: --sysvipc not found in binary!"
        fi

        # Versions now float with the Termux index (#499), so a new upstream
        # build could add a shared-library dependency the APK does not ship and
        # still build green. Fail instead: every NEEDED entry of what this
        # recipe ships must be shipped alongside it or be an Android system
        # library. libtalloc.so.2 is covered by the runtime symlink in
        # crates/platform/src/android/proot/mod.rs when patchelf was missing.
        # libandroid-selinux.so (libbusybox.so) is a known gap, see #540.
        allowed=" libtalloc.so libtalloc.so.2 libandroid-shmem.so libc.so libm.so libdl.so liblog.so libandroid-selinux.so "
        for lib in libproot.so libproot_loader.so libproot_loader32.so libtalloc.so libbusybox.so libandroid-shmem.so; do
            [ -f "$dest/$lib" ] || continue
            needed=$(readelf -d "$dest/$lib" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
            for n in $needed; do
                case "$allowed" in
                    *" $n "*) ;;
                    *) echo "ERROR: $abi/$lib needs $n, which fetch-proot does not ship (#499)" >&2; exit 1 ;;
                esac
            done
        done
        echo "  ✓ shared-library dependencies all shipped"

        cd - > /dev/null
    done

    echo "Done! Termux proot + libtalloc updated in android-jniLibs/"

# ============ Mobile (iOS) via Dioxus CLI ============

# Build mobile app for iOS (debug)
build-ios:
    #!/usr/bin/env bash
    set -euo pipefail
    unset C_INCLUDE_PATH CPLUS_INCLUDE_PATH
    # Mobile is easy-mode-first: bake PICK_EASY_MODE at build time so iOS matches
    # Android (build-android does the same). Mobile has no runtime env, so the
    # default must be baked via option_env!; without this iOS fell back to the
    # neutral expert-mode literal in apps/mobile/src/main.rs. Override with
    # PICK_EASY_MODE=false; the in-app Settings toggle still wins at runtime.
    export PICK_EASY_MODE="${PICK_EASY_MODE:-true}"
    echo "PICK_EASY_MODE=$PICK_EASY_MODE"

    # Bake the PLG target host + dev TLS bypass the same way build-android does.
    # Mobile has no runtime env; the host reaches the binary via
    # option_env!("STRIKE48_HOST"), so without baking these a debug sim build
    # can't reach a *.test server (private CA) and OAuth never advances past
    # "Complete your sign-in in the browser". Export before the build to set
    # them; absent, the app boots to the connect form. NEVER bake
    # MATRIX_TLS_INSECURE into a release/store build (real hosts have valid certs).
    if [ -n "${STRIKE48_HOST:-}" ]; then
        export STRIKE48_HOST
        echo "STRIKE48_HOST=$STRIKE48_HOST (baked)"
    else
        echo "STRIKE48_HOST not set — app will show the connect form (set it to bake a default)"
    fi
    if [ -n "${MATRIX_TLS_INSECURE:-}" ]; then
        export MATRIX_TLS_INSECURE
        echo "MATRIX_TLS_INSECURE=$MATRIX_TLS_INSECURE (baked — dev only)"
    fi
    # Bake Sentry from the ambient env (see build-android for the rationale).
    if [ -n "${PICK_SENTRY_DSN:-}" ]; then
        export PICK_SENTRY_DSN
        export STRIKE48_SENTRY_ENV="${STRIKE48_SENTRY_ENV:-dev}"
        echo "PICK_SENTRY_DSN baked (env=$STRIKE48_SENTRY_ENV)"
    fi

    {{dx}} build --platform ios --package pick
    just _inject-ios-icon target/dx/pick/debug/ios/Pick.app
    # Re-sign the app bundle with the keychain entitlement. Without a
    # keychain-access-groups entitlement, SecItemAdd fails with -34018
    # (errSecMissingEntitlement) and the chat token never persists, so the app
    # re-prompts sign-in every launch. We do NOT use `dx --apple-entitlements`
    # (it forces a real "Apple Development" identity we don't have on the sim
    # box); instead ad-hoc re-sign (`-s -`), which the Simulator accepts.
    just _sign-ios-entitlements target/dx/pick/debug/ios/Pick.app

# Ad-hoc re-sign an iOS .app bundle with the keychain entitlement so keychain
# access works on the Simulator (see build-ios). macOS-only (codesign).
_sign-ios-entitlements app:
    #!/usr/bin/env bash
    set -euo pipefail
    codesign --force --sign - \
        --entitlements apps/mobile/Pick.entitlements \
        --timestamp=none \
        "{{app}}"
    echo "re-signed {{app}} with keychain entitlement:"
    codesign -d --entitlements - "{{app}}" 2>&1 | grep -iE "keychain|access-group" || true

# Compile the strike48 AppIcon into an iOS .app bundle. dx does not manage iOS
# icons at all (no xcassets handling), so — like _inject-android-lib — we patch
# the generated bundle after `dx build`: actool compiles
# apps/mobile/icons/ios/AppIcon.appiconset into Assets.car + emits the
# CFBundleIcons plist keys, which we merge into the app's Info.plist. macOS-only
# (actool ships with Xcode). Idempotent: re-run after every `dx build`.
_inject-ios-icon app:
    #!/usr/bin/env bash
    set -euo pipefail
    APP="{{app}}"
    ICONSET="apps/mobile/icons/ios/AppIcon.appiconset"
    if [ ! -d "$APP" ]; then echo "ERROR: app bundle not found: $APP" >&2; exit 1; fi
    if [ ! -d "$ICONSET" ]; then echo "ERROR: appiconset not found: $ICONSET" >&2; exit 1; fi
    ACTOOL="$(xcrun --find actool)"
    # actool wants the .xcassets parent dir; wrap the appiconset in a temp catalog.
    WORK="$(mktemp -d)"
    trap 'rm -rf "$WORK"' EXIT
    mkdir -p "$WORK/Assets.xcassets"
    cp -R "$ICONSET" "$WORK/Assets.xcassets/"
    # Minimal catalog Contents.json.
    printf '{\n  "info" : { "author" : "xcode", "version" : 1 }\n}\n' > "$WORK/Assets.xcassets/Contents.json"
    # Compile: emits Assets.car + AppIcon*.png into $APP and writes the icon
    # plist keys (CFBundleIcons etc.) to a partial plist we merge next.
    PARTIAL="$WORK/partial.plist"
    "$ACTOOL" "$WORK/Assets.xcassets" \
        --compile "$APP" \
        --app-icon AppIcon \
        --platform iphoneos \
        --minimum-deployment-target 14.0 \
        --output-partial-info-plist "$PARTIAL" \
        --output-format human-readable-text
    # Merge the icon keys into the app's Info.plist.
    PLIST="$APP/Info.plist"
    /usr/libexec/PlistBuddy -c "Merge $PARTIAL" "$PLIST"
    if [ ! -f "$APP/Assets.car" ]; then
        echo "ERROR: actool did not produce Assets.car in $APP" >&2
        exit 1
    fi
    echo "Injected iOS AppIcon (Assets.car) into $APP"

# Run mobile app on iOS simulator (debug, hot-reload)
run-ios:
    #!/usr/bin/env bash
    set -euo pipefail
    unset C_INCLUDE_PATH CPLUS_INCLUDE_PATH
    {{dx}} serve --platform ios --package pick

# ============ All Targets ============

# Build all targets (debug)
build-all: build-desktop build-web build-android
    @echo "All targets built successfully!"

# Build all targets (release)
build-all-release: build-desktop-release build-web-release build-android-release
    @echo "All targets built successfully (release)!"

# ============ Development ============

# Check all code compiles
check:
    cargo check --workspace

# Run clippy lints
lint:
    cargo clippy --workspace -- -D warnings

# Format code
fmt:
    cargo fmt --all

# Format check (CI)
fmt-check:
    cargo fmt --all -- --check

# Run tests
test:
    cargo test --workspace

# Clean build artifacts
clean:
    cargo clean

# Pull the shared PII name list into ~/.config/strike48/pii-names (decrypts it from dev-secrets)
pii-pull *args:
    scripts/get-pii-names.sh {{args}}

# ============ Tailwind CSS ============

# Build Tailwind CSS v4 output (requires npm install in crates/ui/)
tailwind:
    cd crates/ui && npx @tailwindcss/cli -i tailwind.css -o src/styles/tailwind-out.css --minify

# ============ Assets ============

# Bundle restty (GPU-accelerated terminal) from npm into a single IIFE for embedding
restty-bundle:
    #!/usr/bin/env bash
    set -euo pipefail
    TMP=$(mktemp -d)
    trap 'rm -rf "$TMP"' EXIT

    echo "Downloading restty from npm..."
    cd "$TMP"
    npm pack restty@0.1.31 --pack-destination . 2>/dev/null
    tar xzf restty-*.tgz

    echo "Bundling with esbuild..."
    npx esbuild package/dist/xterm.js \
        --bundle \
        --format=iife \
        --global-name=ResttyXterm \
        --outfile=restty-bundle.js

    DEST="{{justfile_directory()}}/crates/ui/src/assets/restty.js"
    cp restty-bundle.js "$DEST"
    SIZE=$(wc -c < "$DEST")
    echo "-> $DEST ($SIZE bytes)"

# ============ Dependencies & Setup ============

# Install required tools and targets
setup:
    @echo "Installing required tools..."
    rustup target add aarch64-linux-android
    rustup target add x86_64-linux-android
    rustup target add aarch64-apple-ios
    rustup target add x86_64-apple-ios
    rustup target add aarch64-apple-ios-sim
    curl -sSLf https://dioxus.dev/install.sh | sh
    @echo ""
    @echo "Done! Make sure Android SDK/NDK is installed:"
    @echo "  ANDROID_HOME should point to Android SDK"
    @echo "  Android NDK should be installed via Android Studio"

# Run Dioxus doctor to check environment
doctor:
    {{dx}} doctor

# Show build info
info:
    @echo "Rust version:"
    @rustc --version
    @echo ""
    @echo "Cargo version:"
    @cargo --version
    @echo ""
    @echo "Dioxus CLI:"
    @{{dx}} --version || echo "dx not installed - run 'just setup'"
    @echo ""
    @echo "Installed targets:"
    @rustup target list --installed
    @echo ""
    @echo "Android SDK:"
    @echo "ANDROID_HOME=${ANDROID_HOME:-not set}"

# ============ Network Recovery ============

# Emergency WiFi recovery (fast)
fix-wifi:
    sudo ./emergency-wifi-fix.sh

# Full network recovery with diagnostics
recover-network:
    sudo ./recover-network.sh

# Show network status
network-status:
    @echo "=== Network Devices ==="
    @nmcli device status
    @echo ""
    @echo "=== WiFi Networks ==="
    @nmcli device wifi list | head -10
    @echo ""
    @echo "=== Monitor Mode Interfaces ==="
    @iw dev | grep -A5 "Interface.*mon" || echo "None"

# ============ Docker (Multi-Arch) ============

# Build multi-arch container image locally
docker-build tag="latest":
    docker buildx build \
        --platform linux/amd64 \
        --load \
        -t ghcr.io/strike48-public/pick:{{tag}} \
        -f Dockerfile.scratch .

# Build and inspect Dockerfile.scratch (dry-run to see layers)
docker-package:
    @echo "=== Dockerfile.scratch ==="
    @cat Dockerfile.scratch
    @echo ""
    @echo "=== Building locally (amd64 only, for inspection) ==="
    docker buildx build \
        --platform linux/amd64 \
        --load \
        -t pick:local-scratch \
        -f Dockerfile.scratch .
    @echo ""
    @echo "=== Image details ==="
    docker images pick:local-scratch
    @echo ""
    @echo "=== Image layers ==="
    docker history pick:local-scratch
