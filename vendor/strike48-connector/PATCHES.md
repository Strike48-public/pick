# Strike48/pick patches — strike48-connector 0.6.2

Vendored fork of the crates.io release. This fork mirrors an upstream PR branch rather than carrying local markers;
changes are documented here and traced by diff, not marked in-source with
the upstream branch, so the sources carry no in-tree `[STRIKE48-PATCH]` markers. Audit the delta by diffing against the tracked upstream — `git diff` this tree vs. crates.io `strike48-connector` 0.6.2, or vs. Strike48/sdk-rs#65 (`fix/connector-owns-callback-origin`), which this fork mirrors 1:1.

Upstream: https://github.com/Strike48/sdk-rs

## connector-owns-callback-origin

**Files:** `src/auth/ott_provider.rs`, `src/connector.rs`

**Problem.** On post-approval OTT registration the connector POSTed its public
key to whatever host the server named in `CredentialsIssued.matrix_api_url`.
`STRIKE48_API_URL` could only *veto* that value, never replace it, so the two
reachable states were:

- unset → follow the server anywhere, including `http://localhost:4001`;
- set → refuse and strand the connector.

Server-side that value comes from `ApprovalService.matrix_api_url/1`, which
derives the tenant host from the gateway-injected `X-Matrix-Studio-Host` header
and otherwise falls back to the cluster-global `MATRIX_CONNECTOR_API_URL`, then
to `http://localhost:4001`. On the WebSocket transport `realm_info` is always
`nil` (`ConnectorSocket.connect/3` discards `connect_info`), so the header path
never fires and every WS connector gets the global or the localhost marker.

A single global cannot name each tenant's host, so no server-side setting fixes
this for a multi-tenant studio.

**Change.** The connector resolves its own callback base, in order:

1. `STRIKE48_API_URL` — explicit operator override, now authoritative rather
   than validate-only.
2. The host it actually dialed (`config.host` + `config.use_tls`), normalised to
   http(s) with any `connectors-` label and default port stripped. Per-connector
   by construction, so N connectors against N tenants each call back correctly.
3. The server-supplied value, last resort only.

`creds.matrix_api_url` being empty is no longer fatal. The origin allowlist is
retained for the case where nothing but the server value is available.

Derivation mirrors `pentest_core::connector_registration::derive_api_url` so
both ends agree on the same host algebra.

**Tracking:** vendored from Strike48/sdk-rs#65 (branch `fix/connector-owns-callback-origin`, 3 commits: resolve-callback-origin, enforce-on-all-three-paths 5c88578, proto clippy 5f03137). The enforcement now covers the single-connector path AND the multi-connector registration_runner / ws_multiplex paths.

**Drop when:** the equivalent lands upstream in Strike48/sdk-rs and pick moves to
that release.

**Vendoring scope:** only what `[patch.crates-io]` actually compiles - the lib.
`tests/`, `examples/` are not vendored (they are never built through the patch).
Upstream remains the source of truth for them.

## runner-exposes-jwt-presence

**Files:** `src/connector.rs`

**Problem.** The runner writes the connector JWT into its private config after
the startup OTT exchange and after the post-approval `credentials_issued`
round-trip, but exposes nothing about it: `get_stats()` reports transport
health only, and no callback fires toward embedding frontends. The pick
desktop UI therefore cannot tell "transport up, admin approval still pending"
from "registered and usable", and (before pick#292) flipped to a
non-functional Dashboard on a 3-second timer while authorization was still
outstanding.

**Change.** Add `ConnectorRunner::has_auth_token(&self) -> bool`, a read-only
accessor over `config.auth_token`. Poll-only by design — no callback surface,
no state duplication: the runner's config remains the single source of truth
for JWT presence.

**Tracking:** local to this vendored fork (pick#292). Candidate for an
upstream `sdk-rs` PR.

**Drop when:** an equivalent accessor lands upstream and pick moves to that
release.

## runner-reregisters-in-stream

**Files:** `src/connector.rs`

**Problem.** The runner reads `BaseConnector::metadata()` only when it builds a
registration: on connect, and on the post-approval in-stream re-register. A
connector whose advertised state changes later has no way to tell the server
short of dropping the connection. Pick advertises `engagement_isolation` only
while a sandbox confines tool commands; turning the sandbox off after
registration left the Pick still claiming isolation, so Matrix could keep it
Shared.

**Change.** Add `ConnectorRunner::reregister(&self) -> Result<bool>`. It sends
`build_register_request` (fresh `metadata()` and capabilities) on the live
stream with the stored JWT and the session token while still valid, the same
credentials as the post-approval in-stream re-register. The existing message
loop handles the `RegisterResponse`. It returns `Ok(false)` without sending
when there is no JWT yet or no stream (the next registration reads fresh
metadata anyway). A failed send falls back the same way the post-approval path
does: set `reconnect_with_jwt`, drop the stream, reconnect promptly.

Server side, a register on the same stream for the same instance takes the
same-connection path of the duplicate-instance fence (proceed, then session
takeover with the new capabilities), the path the post-approval re-register
already uses.

**Tests.** `register_request_reads_current_metadata_each_time`,
`reregister_is_a_noop_without_jwt_or_stream`.

**Tracking:** local to this vendored fork (strikekit-multi-pick, Pick
isolation capability refresh). Candidate for an upstream `sdk-rs` PR.

**Drop when:** an equivalent lands upstream and pick moves to that release.

## loopback-api-url-is-not-an-allowlist

**Files:** `src/auth/ott_provider.rs`

**Problem.** StrikeHub sets `STRIKE48_API_URL=http://127.0.0.1:<port>` on the
connector process so the workspace chat panel routes API calls through its
local proxy (`sh-ui/src/app.rs` connector-start env). `OttProvider` read the
same variable as the *origin allowlist* for OTT credential registration
(`validate_register_origin`). The register URL — derived from the dialed
transport host / the operator-staged OTT blob (`matrix_url`) — is the real
platform origin (`https://studio.strike48.com`), which never matches the
loopback proxy pin, so every auto-registration under StrikeHub failed with
`OTT register URL origin ... does not match STRIKE48_API_URL origin ...;
refusing to send credentials to an unapproved host`. The connector then never
registered: StrikeHub's health check evicted it, rotated the instance ID and
respawned in an endless loop (Strike48/project-management#373, "Pick never
comes online"). The agent's own stdout/stderr stay empty because it logs to
`%LOCALAPPDATA%\pentest-connector\logs`, which made the failure invisible in
the `connector-*.log` StrikeHub surfaces.

**Change.** `validate_register_origin` treats a loopback `STRIKE48_API_URL`
(`127.0.0.1`, `::1`, `localhost`) like an unset allowlist: warn and skip. A
loopback value can never be the credential destination, so it carries no
allowlist information; enforcing against it only rejected legitimate
locally-orchestrated deployments. Non-loopback pins keep their exact
meaning, and a loopback *target* against a real allowlist is still rejected
(`validate_register_origin_loopback_target_still_guarded_by_resolved_base`).

**Tests:** `validate_register_origin_loopback_allowlist_skips`,
`validate_register_origin_loopback_target_still_guarded_by_resolved_base`.

**Tracking:** local to this vendored fork. Candidate for an upstream
`sdk-rs` PR; `PATCHES.md` diff-audit applies as usual.

**Drop when:** upstream sdk-rs exempts loopback allowlist pins and pick
moves to that release.

## never-blank-failure

**Files:** `src/utils.rs`, `src/connector.rs`, `src/multi/ws_multiplex.rs`,
`src/multi/registration_runner.rs`, `src/client.rs`

**Problem.** A tool result that reports failure with a blank `error` crossed
the wire as `ExecuteResponse { success: true, error: "" }`, leaving the agent
"diagnosing blind" (Strike48/matrix#4715, defect 2).

**Change.** New `utils::sanitize_failure_payload` patches the payload's `error`
with an actionable message (naming the tool) and returns it so the caller can
mirror it into the envelope's `error` field. Wired at ALL THREE `execute` hops:
`ConnectorRunner::handle_request` (`connector.rs`),
`multi::ws_multiplex::handle_execute`, and
`multi::registration_runner::handle_execute`. Successes and failures that
already carry a message pass through untouched.

**Tests.** Unit tests for the sanitizer live inline in `src/utils.rs`
(`#[cfg(test)]`); each wire hop carries a `handle_*_patches_blank_failure`
test that fails if the envelope mirror is reverted to `String::new()` or the
sanitize call is dropped. Run them with `cargo test --lib` from inside
`vendor/strike48-connector`. Two pieces make that possible:

- The vendored `Cargo.toml` gains an empty `[workspace]` table. This is a
  pick-local addition, not an upstream file: it makes the directory its own
  workspace root so cargo will build its tests standalone.
- `test_fixtures/legacy_rsa_key.pem` is vendored. It is an upstream file,
  byte-identical to `crates/connector/test_fixtures/legacy_rsa_key.pem` in
  Strike48/sdk-rs (added in sdk-rs 3f12918) and to the copy in the published
  crates.io package (sha256 `9fdc9d50...0f539369`). It is a test-only RSA
  key read by two `#[cfg(test)]` tests in `src/auth/ott_provider.rs` through
  `include_str!`, so without it the lib tests do not compile. It is not a
  credential for any live system. `.gitleaks.toml` exempts this one path.

No CI job runs these tests: the package is not a workspace member, so the
root `cargo test --workspace` compiles only its lib, through the patch. Run
them by hand after changing anything in this directory.

**Tracking:** Strike48/matrix#4715 (defect 2). No upstream PR yet; file one
against Strike48/sdk-rs when landing this there.

**Drop when:** the equivalent lands upstream in Strike48/sdk-rs and pick moves to
that release.

## duplicate-instance-fence

**Files:** `src/connector.rs`, `src/behaviors/serve.rs`, `src/multi/mod.rs`,
`src/multi/registration_runner.rs`, `src/multi/ws_multiplex.rs`,
`src/transport/proxy.rs`

**Problem.** When a second connector process runs under the same
`instance_id` (two containers sharing one creds volume), the server used to
let the newcomer take over the session; the original connector was left
running but orphaned, with no reconnect. Strike48/matrix#5353 makes the server
refuse the second live connection with a `duplicate_instance` rejection. On
the 0.6.2 kit that rejection lands in the generic "Registration failed (will
retry)" path: harmless, but it retries on the normal backoff forever.

**Change.** The client half of the fence, applied from Strike48/sdk-rs#67
(head `8e51029`): the `duplicate_instance` token is classified first (it never
reaches the credential-wipe path), the rejection is logged as an actionable
"another live connector owns instance_id ..." line, and after 3 consecutive
duplicate rejections the runner drops to one paced attempt every
`duplicate_slow_retry_interval_ms` (default 300000). The next paced attempt
after the owner goes away registers without a restart. Applied on top of this
fork with fuzz (only a test-module context line differs).

**Tests:** the sdk-rs#67 unit tests ride along in `src/connector.rs`
(`cargo test --lib` from inside `vendor/strike48-connector`, which pick CI now
runs as its own step). The paced retry and self-heal are covered by sdk-rs#67's
`tests/duplicate_fence.rs` in sdk-rs CI, which is not vendored.

**Tracking:** Strike48/sdk-rs#67, merged as `78d6c2d` (identical to the
vendored head `8e51029`). Not in a release yet (latest tag v0.6.3).

**Drop when:** sdk-rs#67 ships in a release and pick moves to that release.

## matrix-cancel-and-deadline

**Files:** `src/jobs.rs` (new), `src/connector.rs`, `src/client.rs`,
`src/multi/mod.rs`, `src/multi/registration_runner.rs`,
`src/multi/ws_multiplex.rs`, `src/process.rs`, `src/context.rs`, `src/lib.rs`,
`Cargo.toml` / `Cargo.toml.orig` (Unix-only `libc` dependency for the
process-group kill)

**Problem.** Pressing Stop in Matrix kills the agent's worker, but a tool
already dispatched to pick keeps running against the target, while Matrix
records it as cancelled (Strike48/matrix#4684). The SDK discarded each job's
task handle, so nothing could recall it.

**Change.** Mirrors https://github.com/Strike48/sdk-rs/pull/69 at its final
head **`10ab102`** (branch `fix/sdk-rs/connector-job-cancel-v1`), which is based
on sdk-rs `main` `78d6c2d` and so already contains the duplicate-instance fence
below. Applied as a per-file three-way merge of the sdk-rs diff
`78d6c2d..10ab102` of `crates/connector/src` onto this fork, so the fork's
other patches are untouched: the fork-vs-upstream delta is the same 660 lines
before (sdk-rs `78d6c2d` vs this fork without the change) and after (sdk-rs
`10ab102` vs this fork with it). `jobs.rs`, `process.rs`, `context.rs`,
`lib.rs` and `client.rs` are byte-identical to sdk-rs `10ab102`.

- Every `ExecuteRequest` is tracked in a `JobRegistry` keyed by `request_id`.
- An `ExecuteRequest` with the reserved capability `matrix.cancel` and
  `{"cancel_request_id": "<job>"}` is answered by the SDK before any tool sees
  it: `success: true` = stopped, `success: false` + `unknown request_id` = not
  in flight. Exactly one answer per job reaches Matrix.
- `context["matrix.deadline_ms"]` bounds a job's execution.
- `process::run_command*` set `kill_on_drop(true)`, and on Unix run each child
  in its own process group and SIGKILL the whole group on a
  dropped-before-completion future (grandchildren die too).
- A reused in-flight `request_id` aborts the displaced job.
- The WS multiplex keeps one `JobRegistry` per entry across socket rebuilds.
- Lost cancel-reply sends are logged.
- Tools named `matrix.*` are not advertised in the auto-derived `tool_schemas`.

All three runners are covered. No proto change.

The deadline wrapping in the three `handle_*` functions was re-applied by hand
around the fork's `never-blank-failure` sanitizer; the fork-local tests that
call `handle_request` / `handle_execute` pass the new `ticket` argument as
`None`.

**Pick side.** Aborting a job only stops a child process if it was spawned with
`kill_on_drop(true)`. Pick's own spawn sites set it as part of the same change
(`crates/platform/src/desktop/`).

**Tests.** The registry, ticket, deadline, multi-runner dispatch, WS
reconnect, `complete()`-window and process-group tests run with
`cargo test --manifest-path vendor/strike48-connector/Cargo.toml --lib` here
(434 at the `10ab102` mirror). The gRPC end-to-end tests (including the one
that cancels a job running a real child process) live upstream in
`crates/connector/tests/cancel_e2e.rs`.

**Tracking:** Strike48/matrix#4684. Upstream: Strike48/sdk-rs#69, merged as
`3a72dd6` (identical to the vendored head `10ab102` in `crates/connector/src`).
Not in a release yet (latest tag v0.6.3).

**Drop when:** the equivalent lands upstream in Strike48/sdk-rs and pick moves to
that release.
