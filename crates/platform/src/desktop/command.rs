//! Desktop command execution implementation
//!
//! Commands are executed in a sandboxed BlackArch Linux environment
//! using bubblewrap (Linux namespaces) or proot as the execution backend.
//! The sandbox can be disabled via `set_use_sandbox(false)`.

use super::sandbox;
use super::sandbox::config::{SandboxError, SandboxResult};
use crate::traits::CommandResult;
use pentest_core::error::{Error, Result};
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::process::Command;

/// Global flag to control whether to use sandbox for command execution.
/// When false, commands execute directly on the host system.
/// Can be disabled via DISABLE_SANDBOX=true environment variable.
static USE_SANDBOX: AtomicBool = AtomicBool::new(true);

/// Whether the sandbox was *permanently* disabled by the `DISABLE_SANDBOX`
/// environment variable. When `true`, [`set_use_sandbox`] becomes a no-op so
/// the env setting cannot be overridden by the UI shell-mode toggle.
static DISABLED_BY_ENV: AtomicBool = AtomicBool::new(false);

/// Initialize sandbox state from environment on first access.
///
/// If `DISABLE_SANDBOX=true` (or `=1`) is set, both `USE_SANDBOX` and
/// `DISABLED_BY_ENV` are set so that later [`set_use_sandbox`] calls are
/// silently ignored.
fn init_sandbox_from_env() {
    use std::sync::Once;
    static INIT: Once = Once::new();

    INIT.call_once(|| {
        if let Ok(val) = std::env::var("DISABLE_SANDBOX") {
            if val.to_lowercase() == "true" || val == "1" {
                USE_SANDBOX.store(false, Ordering::SeqCst);
                DISABLED_BY_ENV.store(true, Ordering::SeqCst);
                tracing::info!(
                    "Sandbox disabled via DISABLE_SANDBOX environment variable; UI toggle will be ignored"
                );
            }
        }
    });
}

/// Set whether to use sandbox for command execution.
/// Call this based on the user's ShellMode setting.
///
/// This is a **no-op** (with a warning) when the `DISABLE_SANDBOX` environment
/// variable permanently disabled the sandbox — the env setting always wins.
pub fn set_use_sandbox(use_sandbox: bool) {
    // Ensure the env has been read before we check DISABLED_BY_ENV.
    // `init_sandbox_from_env` is backed by `std::sync::Once`, so after the
    // first call this is a single atomic load — cheap enough for every
    // UI-shell-mode toggle.
    init_sandbox_from_env();

    if DISABLED_BY_ENV.load(Ordering::SeqCst) {
        if use_sandbox {
            tracing::warn!(
                "Ignoring set_use_sandbox(true): sandbox was disabled via DISABLE_SANDBOX env var"
            );
        }
        return;
    }

    USE_SANDBOX.store(use_sandbox, Ordering::SeqCst);
    tracing::info!(
        "Sandbox execution: {}",
        if use_sandbox { "enabled" } else { "disabled" }
    );
}

/// Whether `DISABLE_SANDBOX` forced the sandbox off for this process.
pub fn is_sandbox_disabled_by_env() -> bool {
    init_sandbox_from_env();
    DISABLED_BY_ENV.load(Ordering::SeqCst)
}

/// Check if sandbox is enabled
pub fn is_sandbox_enabled() -> bool {
    init_sandbox_from_env();

    // When the env disabled the sandbox, always return false regardless of
    // what the UI may have subsequently tried to set.
    if DISABLED_BY_ENV.load(Ordering::SeqCst) {
        return false;
    }

    USE_SANDBOX.load(Ordering::SeqCst)
}

/// Execute a command in the sandboxed BlackArch environment
pub async fn execute_command(
    cmd: &str,
    args: &[&str],
    timeout_duration: Duration,
) -> Result<CommandResult> {
    execute_command_in_dir(cmd, args, timeout_duration, None).await
}

/// Execute a command in the sandboxed BlackArch environment with a working directory
pub async fn execute_command_in_dir(
    cmd: &str,
    args: &[&str],
    timeout_duration: Duration,
    working_dir: Option<&Path>,
) -> Result<CommandResult> {
    execute_command_in_dir_redacted(cmd, args, timeout_duration, working_dir, &[]).await
}

/// Execute a command, scrubbing `known_secrets` from every log line.
///
/// A caller that puts a credential into `args` (an injected differential-authz
/// identity, or a password, hash, cookie or token a tool passes to its binary)
/// passes the exact values here so the log sites below redact them BY VALUE
/// (immune to shapes the pattern redactor misses, such as a bare `-p`
/// password, pick#335) while non-secret arguments stay visible.
///
/// Execution itself is identical to [`execute_command_in_dir`] — the secret
/// still reaches the subprocess via argv (see the process-table note at the
/// sandbox-path log site); only the logging is secret-aware.
pub async fn execute_command_in_dir_redacted(
    cmd: &str,
    args: &[&str],
    timeout_duration: Duration,
    working_dir: Option<&Path>,
    known_secrets: &[&str],
) -> Result<CommandResult> {
    // The credentials of the tool run this call belongs to (its `password`,
    // `hashes`, `cookie`, `api_token` parameters), scoped by the tool registry,
    // join the ones the caller passed. A tool that puts `-p <password>` on the
    // command line needs no marking of its own (pick#335).
    let tool_secrets = pentest_core::tool_secrets::current();
    let known_secrets: Vec<&str> = known_secrets
        .iter()
        .copied()
        .chain(tool_secrets.iter().map(String::as_str))
        .collect();
    let known_secrets = known_secrets.as_slice();
    // `cmd` can be a whole shell line (the execute_command tool), so it is
    // redacted like an argument before any log line shows it.
    let loggable_cmd = pentest_core::provenance::redact_arg(cmd, known_secrets);

    // If sandbox is disabled, execute on the host.
    if !is_sandbox_enabled() {
        // Structured per-argument redaction: a differential-authz identity run
        // splices a credential (`-H "Authorization: Bearer <token>"`,
        // `-u user:pass`) into argv, so the raw args can carry a secret. Each
        // argument is redacted individually (known secret by value, then the
        // pattern redactor as defense in depth) so non-secret args stay fully
        // visible — not blanket arg-dropping (#317 review HIGH, pick#335).
        let redacted_args = pentest_core::provenance::redact_args(args, known_secrets);
        tracing::debug!(
            "Sandbox disabled, executing directly: {} {:?}",
            loggable_cmd,
            redacted_args
        );

        return execute_on_host(cmd, args, timeout_duration, working_dir).await;
    }

    // Build the full command string
    let full_cmd = if args.is_empty() {
        cmd.to_string()
    } else {
        // Shell-escape arguments for safety
        let escaped_args: Vec<String> = args.iter().map(|a| shell_escape(a)).collect();
        format!("{} {}", cmd, escaped_args.join(" "))
    };

    // Loggable command: REDACT first, THEN shell-escape (pick#335 review V5).
    // Redacting the already-escaped `full_cmd` by verbatim substring misses
    // secrets containing ', \ or $ — shell_escape rewrites them via `'\''`
    // splicing, so the raw secret no longer appears in the escaped string.
    // Escaping the redacted arguments instead keeps the log faithful to what
    // actually runs while guaranteeing the secret never survives. `full_cmd`
    // itself (with the secret) is still what reaches the subprocess — see the
    // process-table residual note below.
    let redacted_args = pentest_core::provenance::redact_args(args, known_secrets);
    let loggable_full_cmd = if args.is_empty() {
        loggable_cmd.clone()
    } else {
        let escaped_redacted: Vec<String> = redacted_args.iter().map(|a| shell_escape(a)).collect();
        format!("{} {}", loggable_cmd, escaped_redacted.join(" "))
    };

    // Redact args/full_cmd before logging: on a differential-authz identity run
    // these carry the injected credential, and any log sink (journald/Quickwit)
    // would otherwise capture it in plaintext (#317 review HIGH, pick#335).
    // Structured redaction (`redact_args`): each KNOWN secret is scrubbed by
    // value first (immune to shapes like `X-Api-Id: ab12cd` or a bare `-p`
    // password that no regex catches), then the pattern redactor runs as
    // defense in depth.
    // Non-secret arguments stay fully visible for debuggability.
    //
    // PROCESS-TABLE RESIDUAL (pick#335, documented honestly): the secret still
    // reaches the subprocess via ARGV, so it is visible in `ps` /
    // `/proc/<pid>/cmdline` — on the host for the host-direct path above, and
    // (inside the `bash -c <full_cmd>` wrapper) for the sandboxed path below —
    // for the lifetime of the child. Removing it from argv needs per-binary
    // indirection (`curl -H @file` / `--config` from a sandbox-private path);
    // passing it via env/stdin is not possible here because the sandbox
    // executors hand one shell string to `bash -c` and the target binary's
    // header flag is argv-only. Tracked for the differential-authz rollout
    // (gated on matrix#3354).
    tracing::info!(
        "[execute_command] cmd={:?} args={:?} full_cmd={}",
        loggable_cmd,
        redacted_args,
        loggable_full_cmd
    );

    // Try sandboxed execution. The sandbox is enabled, so the operator expects
    // the command to run *inside* it. We fail closed: a sandbox init or execution
    // error is surfaced to the caller rather than silently retried on the host.
    // Dropping to the host here would be a fail-open — a command the operator
    // believed was contained could run against the host with only a `warn!` as
    // signal (GitHub issue #256). The deliberate host path lives above, behind
    // the `!is_sandbox_enabled()` check (Native shell mode / DISABLE_SANDBOX).
    //
    // Note the executors return `Ok(CommandResult)` even for a nonzero exit or a
    // timeout (a command that *ran* but failed); `Err(SandboxError)` is reserved
    // for infrastructure failures (rootfs missing, spawn failure, no backend). So
    // failing closed here only rejects genuine sandbox breakage, never a
    // legitimate tool run that exited nonzero.
    tracing::info!(
        "[execute_command] Sandbox enabled, attempting to get sandbox manager for: {}",
        loggable_cmd
    );
    let sandbox_secrets = sandbox_log_secrets(known_secrets);
    let sandbox_secret_refs: Vec<&str> = sandbox_secrets.iter().map(String::as_str).collect();
    let attempt = match sandbox::get_sandbox_manager().await {
        Ok(manager) => {
            tracing::info!("[execute_command] Sandbox manager obtained, backend={}, is_ready={}, executing: {}",
                manager.backend(), manager.is_ready(), loggable_cmd);
            manager
                .execute(
                    &full_cmd,
                    timeout_duration,
                    working_dir,
                    &sandbox_secret_refs,
                )
                .await
                .into()
        }
        Err(e) => SandboxAttempt::InitFailed(e.to_string()),
    };

    resolve_enabled_attempt(&loggable_cmd, attempt)
}

/// Run `cmd` on the host: directly when it is a program, through a shell when it
/// is a shell line.
async fn execute_on_host(
    cmd: &str,
    args: &[&str],
    timeout_duration: Duration,
    working_dir: Option<&Path>,
) -> Result<CommandResult> {
    // Parity with the sandbox path, which runs `bash -c "<cmd> <args>"`:
    // when `cmd` is a full shell line (pipes, redirects, globs, or just a
    // command with spaces - the shape the execute_command tool passes,
    // e.g. `ps aux | head -n 11`), run it through a shell so those work.
    // Without this, Native/DISABLE_SANDBOX execution does `Command::new`
    // on the whole string and fails instantly with ENOENT ("no such
    // binary"). Bare-binary callers (`which`, the `sh -c ...` probes) have
    // no shell metacharacters in `cmd`, so they keep direct argv exec and
    // their positional-parameter semantics.
    if needs_shell(cmd) && !is_program_path(cmd) {
        let full_cmd = if args.is_empty() {
            cmd.to_string()
        } else {
            let escaped: Vec<String> = args.iter().map(|a| shell_escape(a)).collect();
            format!("{} {}", cmd, escaped.join(" "))
        };
        #[cfg(windows)]
        {
            return execute_command_direct(
                "cmd",
                &["/C", &full_cmd],
                timeout_duration,
                working_dir,
            )
            .await;
        }
        #[cfg(not(windows))]
        {
            return execute_command_direct("sh", &["-c", &full_cmd], timeout_duration, working_dir)
                .await;
        }
    }

    execute_command_direct(cmd, args, timeout_duration, working_dir).await
}

/// The secrets the sandbox layer scrubs from the shell-escaped `full_cmd` it
/// logs: each value as given and as it reads inside quotes. `shell_escape`
/// wraps an argument in quotes and rewrites each `'` in it as `'\''`, so a
/// secret that contains `'` (`pa'ss`, alone or inside a larger argument such as
/// `CORP/admin:pa'ss@dc01`) is no longer a substring of the logged command; the
/// rewritten form is.
fn sandbox_log_secrets(known_secrets: &[&str]) -> Vec<String> {
    let mut secrets = Vec::new();
    for secret in known_secrets.iter().filter(|secret| !secret.is_empty()) {
        secrets.push(secret.to_string());
        if secret.contains('\'') {
            secrets.push(secret.replace('\'', "'\\''"));
        }
    }
    secrets
}

/// Outcome of a sandboxed execution attempt when the sandbox is enabled.
enum SandboxAttempt {
    /// The sandbox ran the command (the `CommandResult` may still carry a
    /// nonzero exit code or a timeout — that is a *successful* sandbox run).
    Executed(CommandResult),
    /// The sandbox manager was obtained but executing the command failed
    /// (rootfs not set up, backend spawn failure, ...).
    ExecFailed(String),
    /// The rootfs setup is still running, so the command did not run. It works
    /// once setup is done.
    SettingUp(String),
    /// The sandbox manager could not be initialized (no backend available, ...).
    InitFailed(String),
}

impl From<SandboxResult<CommandResult>> for SandboxAttempt {
    fn from(result: SandboxResult<CommandResult>) -> Self {
        match result {
            Ok(result) => Self::Executed(result),
            Err(e @ SandboxError::SettingUp { .. }) => Self::SettingUp(e.to_string()),
            Err(e) => Self::ExecFailed(e.to_string()),
        }
    }
}

/// Decide the result of an enabled-sandbox attempt, failing closed.
///
/// A successful sandbox run (even one that exited nonzero) is returned as-is.
/// An init or execution *failure* is surfaced as an [`Error::ToolExecution`]
/// rather than falling back to host execution. This is the fail-closed
/// containment guarantee for issue #256; the corresponding fail-open behavior
/// used to `warn!` and run `execute_command_direct` on the host.
fn resolve_enabled_attempt(cmd: &str, attempt: SandboxAttempt) -> Result<CommandResult> {
    match attempt {
        SandboxAttempt::Executed(result) => {
            tracing::info!("[execute_command] Sandbox execution succeeded for: {}", cmd);
            Ok(result)
        }
        SandboxAttempt::ExecFailed(e) => {
            tracing::error!(
                "[execute_command] Sandbox execution failed for '{}': {} — failing closed (not running on host)",
                cmd, e
            );
            Err(Error::ToolExecution(format!(
                "sandbox execution failed for '{cmd}': {e}. Refusing to run on the host; \
                 switch to Native shell mode (or set DISABLE_SANDBOX=true) to run unsandboxed."
            )))
        }
        SandboxAttempt::SettingUp(e) => {
            tracing::warn!("[execute_command] Did not run '{}': {}", cmd, e);
            Err(Error::ToolExecution(format!("'{cmd}' was not run: {e}")))
        }
        SandboxAttempt::InitFailed(e) => {
            tracing::error!(
                "[execute_command] Sandbox manager initialization failed for '{}': {} — failing closed (not running on host)",
                cmd, e
            );
            Err(Error::ToolExecution(format!(
                "sandbox unavailable for '{cmd}': {e}. Refusing to run on the host; \
                 switch to Native shell mode (or set DISABLE_SANDBOX=true) to run unsandboxed."
            )))
        }
    }
}

/// Direct command execution on the **host**.
///
/// Reached only via the deliberate host path in [`execute_command_in_dir`]:
/// when the sandbox is disabled (Native shell mode / `DISABLE_SANDBOX=true`).
/// A sandbox *failure* no longer falls back here — the enabled path fails closed
/// (see [`resolve_enabled_attempt`] and GitHub issue #256), so this function is
/// never a silent host escape hatch for an enabled sandbox.
///
/// Because it always runs on the host, the Linux-only `which` binary-probe is
/// rewritten to the host-appropriate command (`where` on Windows) via
/// [`crate::common::host_which_command`]. The sandbox *success* path does not
/// come through here — it sends the command into a Linux environment
/// (WSL2/proot/bwrap) where `which` is correct. See GitHub issue #183.
pub(crate) async fn execute_command_direct(
    cmd: &str,
    args: &[&str],
    timeout_duration: Duration,
    working_dir: Option<&Path>,
) -> Result<CommandResult> {
    let start = Instant::now();

    // Host-only: `which` does not exist on Windows; use `where` there instead.
    // We match the bare literal "which" (not "./which" or an absolute path)
    // because every probe caller passes the literal string. Callers check only
    // the exit code (0 = found); `where` shares that contract, though it may
    // print multiple paths — fine, since stdout is not parsed. See #183.
    let host_cmd = if cmd == "which" {
        crate::common::host_which_command()
    } else {
        cmd
    };

    let mut command = Command::new(host_cmd);
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(dir) = working_dir {
        command.current_dir(dir);
    }

    // Put the child in its own process group so the WHOLE pipeline can be
    // killed on cancel/timeout — not just the group leader. A shell line routed
    // through `sh -c "<line>"` (see `needs_shell`) spawns `sh` as the leader and
    // the pipeline members (`nmap`, `tee`, ...) as its children; `kill_on_drop`
    // SIGKILLs only `sh`, leaving the grandchildren running against the target
    // (Strike48/matrix#4684). With a dedicated group, `killpg(-pgid, SIGKILL)`
    // reaches every member. The child becomes the group leader (pgid == pid).
    //
    // NON-UNIX (Windows) FALLBACK: the process-group setup below and the
    // `ProcessGroupKiller` group-kill guard are `#[cfg(unix)]`-only. On Windows
    // there is no `setpgid`/`killpg` equivalent here, so a cancel/deadline/
    // timeout falls back to `kill_on_drop(true)` (set unconditionally just
    // below), which SIGKILLs ONLY the direct child. A grandchild or deeper
    // process tree spawned under a routed `sh -c "a | b | c"` pipeline can
    // therefore survive a cancel on Windows. Full process-tree teardown on
    // Windows (a Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, or a
    // `taskkill /T /F` on the child pid) is a deliberate follow-up: it needs a
    // real Windows host to verify and is NOT implemented blind here. Tracked in
    // https://github.com/Strike48-public/pick/issues/604.
    //
    // Severity note: the headless, Matrix-dispatched connector runs on Linux,
    // so the PRIMARY cancel path is Unix and IS fully covered by the group
    // kill below. Windows is only the desktop app surface; the gap is confined
    // to that surface. See the PR "Known limits".
    //
    // KNOWN LIMIT (Unix): `setpgid` below takes the child out of the
    // terminal's foreground process group. For a Pick launched from an
    // interactive shell, Ctrl-C no longer reaches a running tool, and a tool
    // that reads the tty gets SIGTTIN. Desktop-from-GUI and headless (Docker)
    // runs are unaffected.
    #[cfg(unix)]
    unsafe {
        // `tokio::process::Command::pre_exec` is inherent (Unix-only).
        command.pre_exec(|| {
            // setpgid(0, 0): new process group led by this (pre-exec) child.
            // Async-signal-safe; the only call between fork and exec here.
            if libc::setpgid(0, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    // Kill the process if this future is dropped (job cancel, server
    // deadline or the timeout below); otherwise it outlives the job.
    command.kill_on_drop(true);
    let child = command.spawn().map_err(Error::Io)?;

    // Arm a group-kill guard. While armed, dropping it (future cancelled
    // mid-await) or an explicit `kill_now()` SIGKILLs the child's whole process
    // group. We disarm on observed normal exit so we never signal a pgid that
    // could by then have been reused (the child is the group leader, so its pid
    // doubles as the pgid).
    #[cfg(unix)]
    let mut group_guard = child.id().map(ProcessGroupKiller::new);

    let output = super::wait_for_child_output_within(child, timeout_duration).await?;
    #[cfg(unix)]
    if let Some(g) = group_guard.as_mut() {
        if output.timed_out {
            // Timeout: the pipeline's grandchildren outlive the SIGKILLed
            // leader, so kill the whole group now (not just `sh`). The guard
            // would also fire on drop, but do it explicitly so the timeout
            // path is deterministic.
            g.kill_now();
        } else {
            // Child was reaped: disarm so we don't killpg a possibly-reused pgid.
            g.disarm();
        }
    }
    // A timed-out run keeps what the command printed before the limit
    // (`wait_for_child_output_within`), flagged `timed_out`.
    Ok(output.into_result(start))
}

/// RAII guard that SIGKILLs a child's entire process group on drop.
///
/// The spawned child is made its own process-group leader (`setpgid(0, 0)` in
/// `pre_exec`), so its pid equals the group id. While armed, `kill_now` / `Drop`
/// send `SIGKILL` to `-pgid` (the whole group), killing every member of a
/// routed `sh -c "a | b | c"` pipeline — the grandchildren that `kill_on_drop`
/// (leader-only) leaves behind on job-cancel or timeout (Strike48/matrix#4684).
///
/// Safety against killing an unrelated group: the guard is disarmed the moment
/// the child is observed to exit (reaped by `wait_for_child_output_within`,
/// which returns `timed_out: false` only after reaping it). It only ever
/// signals while the child has NOT been reaped, so the pid/pgid cannot yet
/// have been recycled by the kernel for an unrelated process group.
#[cfg(unix)]
pub(crate) struct ProcessGroupKiller {
    pgid: i32,
    armed: bool,
}

#[cfg(unix)]
impl ProcessGroupKiller {
    pub(crate) fn new(pid: u32) -> Self {
        Self {
            pgid: pid as i32,
            armed: true,
        }
    }

    /// Disarm after observing the child's exit, so we never signal a pgid that
    /// could since have been reused.
    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }

    /// SIGKILL the whole process group once, if still armed.
    pub(crate) fn kill_now(&mut self) {
        if self.armed {
            self.armed = false;
            // Negative pid targets the process group led by `pgid`.
            unsafe {
                libc::kill(-self.pgid, libc::SIGKILL);
            }
        }
    }
}

#[cfg(unix)]
impl Drop for ProcessGroupKiller {
    fn drop(&mut self) {
        self.kill_now();
    }
}

/// Shell-escape a string for safe inclusion in a command.
#[must_use]
/// True when `cmd` is a shell line (not a bare executable name) and therefore
/// must be run through a shell for pipes / redirects / globs / multiple words
/// to work. Mirrors what the sandbox path gets for free by always running
/// `bash -c`. A bare binary name (`nmap`, `which`, `sh`) has none of these and
/// is left to direct argv exec so probe callers keep their positional semantics.
fn needs_shell(cmd: &str) -> bool {
    cmd.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '|' | '&'
                    | ';'
                    | '<'
                    | '>'
                    | '('
                    | ')'
                    | '$'
                    | '`'
                    | '*'
                    | '?'
                    | '{'
                    | '}'
                    | '['
                    | ']'
                    | '~'
                    | '\\'
                    | '"'
                    | '\''
            )
    })
}

/// True when `cmd` is the full path of an existing file. It runs directly even
/// with a space or backslash in it (`C:\Program Files\...\tshark.exe`), which a
/// shell would split.
fn is_program_path(cmd: &str) -> bool {
    let path = Path::new(cmd);
    path.is_absolute() && path.is_file()
}

fn shell_escape(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }

    // If the string contains no special characters, return as-is
    if s.chars()
        .all(|c| c.is_alphanumeric() || c == '_' || c == '-' || c == '.' || c == '/')
    {
        return s.to_string();
    }

    // Otherwise, wrap in single quotes and escape any single quotes
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needs_shell_detects_shell_lines_but_not_bare_binaries() {
        // Bare binaries / probe callers -> direct argv exec (no shell).
        assert!(!needs_shell("nmap"));
        assert!(!needs_shell("which"));
        assert!(!needs_shell("sh"));
        assert!(!needs_shell("execute_command"));
        // Full shell lines the execute_command tool passes -> must shell-wrap.
        assert!(needs_shell("ps aux --sort=-%cpu | head -n 11"));
        assert!(needs_shell("ls -la"));
        assert!(needs_shell("echo hi > out.txt"));
        assert!(needs_shell("cat /etc/hosts | grep localhost"));
        assert!(needs_shell("ls *.rs"));
    }

    /// Wireshark on Windows installs under `C:\Program Files`; a shell would
    /// split that path at the space.
    #[tokio::test]
    async fn a_program_in_a_folder_with_a_space_runs_with_its_arguments() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("Program Files");
        std::fs::create_dir(&folder).unwrap();
        #[cfg(unix)]
        let program = {
            let program = folder.join("echo");
            std::os::unix::fs::symlink("/bin/echo", &program).unwrap();
            program
        };
        #[cfg(windows)]
        let program = {
            let program = folder.join("echo.bat");
            std::fs::write(&program, "@echo %~1\r\n").unwrap();
            program
        };

        let result = execute_on_host(
            program.to_str().unwrap(),
            &["two words"],
            Duration::from_secs(30),
            None,
        )
        .await
        .unwrap();
        assert_eq!(result.exit_code, 0, "{result:?}");
        assert_eq!(result.stdout.trim(), "two words");
    }

    #[tokio::test]
    async fn a_shell_line_still_runs_in_a_shell() {
        let result = execute_on_host("echo one && echo two", &[], Duration::from_secs(30), None)
            .await
            .unwrap();
        let lines: Vec<&str> = result.stdout.lines().map(str::trim).collect();
        assert_eq!(lines, ["one", "two"]);
    }

    #[test]
    fn test_shell_escape() {
        assert_eq!(shell_escape(""), "''");
        assert_eq!(shell_escape("simple"), "simple");
        assert_eq!(shell_escape("with space"), "'with space'");
        assert_eq!(shell_escape("with'quote"), "'with'\\''quote'");
        assert_eq!(shell_escape("-flag"), "-flag");
        assert_eq!(shell_escape("path/to/file.txt"), "path/to/file.txt");
    }

    // ── Fail-closed containment (GitHub issue #256) ──────────────────────
    //
    // These guard the enabled-sandbox decision: an init or execution failure
    // must be surfaced to the caller, never silently retried on the host.
    // Guard check: replacing either error arm below with a host result (the
    // old fail-open behavior) turns `sandbox_exec_failure_fails_closed` and
    // `sandbox_init_failure_fails_closed` red.

    #[test]
    fn sandbox_exec_failure_fails_closed() {
        let result = resolve_enabled_attempt(
            "nmap",
            SandboxAttempt::ExecFailed("rootfs not initialized".to_string()),
        );
        let err = result.expect_err("sandbox exec failure must not run on the host");
        // Fail-closed: surfaced as a tool-execution error, not an Ok result.
        assert!(matches!(err, Error::ToolExecution(_)));
        let msg = err.to_string();
        assert!(
            msg.contains("nmap") && msg.contains("Refusing to run on the host"),
            "error should name the command and state host refusal, got: {msg}"
        );
    }

    #[test]
    fn sandbox_init_failure_fails_closed() {
        let result = resolve_enabled_attempt(
            "masscan",
            SandboxAttempt::InitFailed("No sandbox backend available".to_string()),
        );
        let err = result.expect_err("sandbox init failure must not run on the host");
        assert!(matches!(err, Error::ToolExecution(_)));
        assert!(err.to_string().contains("masscan"));
    }

    /// Waiting is the fix here, so the message must not send the caller to the
    /// host shell the way a broken sandbox does.
    #[test]
    fn a_command_during_setup_is_told_to_try_again() {
        let error = SandboxError::SettingUp {
            last_failure: Some("no network".to_string()),
        };
        let err = resolve_enabled_attempt("nmap", Err(error).into())
            .expect_err("the command did not run");

        assert!(matches!(err, Error::ToolExecution(_)));
        let msg = err.to_string();
        for part in ["nmap", "was not run", "still being set up", "no network"] {
            assert!(msg.contains(part), "missing {part:?} in: {msg}");
        }
        assert!(!msg.contains("Native"), "{msg}");
    }

    #[test]
    fn successful_sandbox_run_passes_through() {
        let cr = CommandResult::success("out".into(), String::new(), 0, 5);
        let result = resolve_enabled_attempt("id", SandboxAttempt::Executed(cr));
        let out = result.expect("a successful sandbox run must pass through");
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, "out");
    }

    #[test]
    fn nonzero_exit_is_a_successful_run_not_a_sandbox_failure() {
        // A command that *ran* in the sandbox but exited nonzero (or timed out)
        // is a successful sandbox run: the executor returns Ok(CommandResult),
        // so it must pass through unchanged and NOT be treated as a fail-closed
        // error. This is why the enabled path keys off Err(SandboxError), not
        // the exit code.
        let cr = CommandResult::success(String::new(), "boom".into(), 2, 5);
        let result = resolve_enabled_attempt("false", SandboxAttempt::Executed(cr));
        let out = result.expect("nonzero-exit run is still a successful sandbox run");
        assert_eq!(out.exit_code, 2);
        assert!(!out.timed_out);

        let timed_out = CommandResult::timeout(String::new(), "slow".into(), 100);
        let result = resolve_enabled_attempt("sleep", SandboxAttempt::Executed(timed_out));
        let out = result.expect("a sandbox timeout is still a successful sandbox run");
        assert!(out.timed_out);
    }

    // ── Log redaction for differential-authz identity runs (#317 review HIGH, #335) ──
    //
    // execute_command / execute_command_in_dir log `args` and `full_cmd` at
    // info/debug. On an identity run those carry an injected credential, so both
    // sites redact through the structured helpers
    // (`pentest_core::provenance::redact_args` / `redact_arg`): the known
    // injected secret is scrubbed by value, then the pattern redactor runs as
    // defense in depth, and non-secret args stay visible. These tests guard
    // that the helpers are effective on the exact string shapes the log
    // statements build (the argv slice and the shell-escaped `full_cmd`) —
    // i.e. the redactor works on this input, not that the call sites invoke it
    // (that wiring is verified by reading the `tracing!` calls above; asserting
    // on emitted log lines would need a tracing-capture harness this crate
    // doesn't set up).
    #[test]
    fn injected_credential_is_redacted_before_logging() {
        let secret = "sk-super-secret-token-abcdef1234567890";
        let args = [
            "-H",
            "Authorization: Bearer sk-super-secret-token-abcdef1234567890",
            "https://target.example",
        ];

        // The per-arg form the log line now builds.
        let logged_args = pentest_core::provenance::redact_args(&args, &[secret]);
        let joined = logged_args.join(" ");
        assert!(
            !joined.contains(secret),
            "credential must be redacted from logged args: {joined}"
        );
        // Structured redaction: non-secret args survive as discrete items.
        assert_eq!(logged_args.len(), args.len());
        assert_eq!(logged_args[0], "-H");
        assert_eq!(logged_args[2], "https://target.example");

        // The `full_cmd` form (shell-escaped join, as built above).
        let escaped: Vec<String> = args.iter().map(|a| shell_escape(a)).collect();
        let full_cmd = format!("curl {}", escaped.join(" "));
        let logged_full = pentest_core::provenance::redact_arg(&full_cmd, &[secret]);
        assert!(
            !logged_full.contains(secret),
            "credential must be redacted from logged full_cmd: {logged_full}"
        );
    }

    #[test]
    fn exotic_shape_credential_is_redacted_when_secret_is_known() {
        // pick#335 residual from the #317 review: a short, non-hex, oddly-named
        // header value slips past every redact() regex. With the secret threaded
        // into the platform layer, redact_arg/redact_args scrub it by value.
        let secret = "X-Api-Id: ab12cd";
        let args = ["-H", secret, "https://target.example"];

        // Precondition: pattern redaction alone misses this shape.
        assert!(
            pentest_core::provenance::redact(&format!("{args:?}")).contains("ab12cd"),
            "precondition: shape is not caught by pattern redaction"
        );

        let logged = pentest_core::provenance::redact_args(&args, &[secret]).join(" ");
        assert!(
            !logged.contains("ab12cd"),
            "exotic-shape credential leaked into logged args: {logged}"
        );

        let escaped: Vec<String> = args.iter().map(|a| shell_escape(a)).collect();
        let full_cmd = format!("curl {}", escaped.join(" "));
        let logged_full = pentest_core::provenance::redact_arg(&full_cmd, &[secret]);
        assert!(
            !logged_full.contains("ab12cd"),
            "exotic-shape credential leaked into logged full_cmd: {logged_full}"
        );
    }

    #[test]
    fn sandbox_log_secrets_cover_a_quote_inside_the_escaped_command() {
        // The sandbox logs the shell-escaped command, where `pa'ss` reads
        // `pa'\''ss`; scrubbing only the raw value would miss it there, alone
        // or inside a larger argument such as an impacket target (#685).
        let secret = "pa'ss";
        let args = ["-p", secret, "CORP/admin:pa'ss@dc01"];
        let escaped: Vec<String> = args.iter().map(|a| shell_escape(a)).collect();
        let full_cmd = format!("tool {}", escaped.join(" "));
        assert!(
            !full_cmd.contains(secret),
            "precondition: raw value is escaped away"
        );

        let secrets = sandbox_log_secrets(&[secret, ""]);
        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
        let logged = pentest_core::provenance::redact_arg(&full_cmd, &refs);
        assert!(!logged.contains("pa"), "secret survived: {logged}");
        assert!(
            logged.contains("CORP/admin:"),
            "rest of the argument kept: {logged}"
        );
        assert!(logged.contains("@dc01"), "host kept: {logged}");
    }

    /// True while a live (non-zombie) `sleep <secs>` process exists.
    #[cfg(unix)]
    fn sleep_alive(secs: &str) -> bool {
        let ps = std::process::Command::new("ps")
            .args(["-axo", "stat,command"])
            .output()
            .expect("ps");
        String::from_utf8_lossy(&ps.stdout).lines().any(|l| {
            l.trim_end().ends_with(&format!("sleep {secs}")) && !l.trim_start().starts_with('Z')
        })
    }

    /// A cancelled job drops its future; the tool process must die with it
    /// (Strike48/matrix#4684), not keep running against the target.
    #[cfg(unix)]
    #[tokio::test]
    async fn dropping_a_running_command_kills_its_process() {
        let secs = format!("{}", 810_000 + std::process::id());
        let args = [secs.as_str()];
        let run = execute_command_direct("sleep", &args, Duration::from_secs(600), None);
        // Drop the future after the process has started, as an abort does.
        let _ = tokio::time::timeout(Duration::from_millis(300), run).await;
        let mut gone = false;
        for _ in 0..30 {
            if !sleep_alive(&secs) {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(gone, "the process must not outlive its cancelled job");
    }

    /// A command that runs past its time limit returns what it printed before
    /// the limit, flagged `timed_out`, and its process is killed: a scanner
    /// that streams findings (nuclei's JSONL) keeps the findings it reported
    /// instead of losing them all to "Command timed out".
    #[cfg(unix)]
    #[tokio::test]
    async fn a_timed_out_command_returns_its_partial_output() {
        let secs = format!("{}", 815_000 + std::process::id());
        let line = format!("echo first-finding; echo working >&2; sleep {secs}");
        let args = ["-c", line.as_str()];
        let result = execute_command_direct("sh", &args, Duration::from_millis(500), None)
            .await
            .expect("a timeout is a result, not an error");
        assert!(result.timed_out);
        assert_eq!(result.exit_code, -1);
        assert_eq!(result.stdout, "first-finding\n");
        assert!(
            result.stderr.starts_with("working\n"),
            "{:?}",
            result.stderr
        );
        assert!(
            result.stderr.ends_with("Command timed out"),
            "{:?}",
            result.stderr
        );
        let mut gone = false;
        for _ in 0..30 {
            if !sleep_alive(&secs) {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(gone, "the timed-out command's process must be killed");
    }

    /// True while a live (non-zombie) process whose command line ends with
    /// `needle` exists. Used to look for pipeline members by a unique argument.
    #[cfg(unix)]
    fn proc_alive(needle: &str) -> bool {
        let ps = std::process::Command::new("ps")
            .args(["-axo", "stat,command"])
            .output()
            .expect("ps");
        String::from_utf8_lossy(&ps.stdout)
            .lines()
            .any(|l| l.trim_end().ends_with(needle) && !l.trim_start().starts_with('Z'))
    }

    /// A cancelled shell-line job must halt the ENTIRE pipeline, not just the
    /// `sh` leader. `kill_on_drop(true)` SIGKILLs only `sh`; its pipeline
    /// children (grandchildren of this process) survive unless we kill the whole
    /// process group (Strike48/matrix#4684). This mirrors the direct/`sh -c`
    /// path the headless connector takes under `DISABLE_SANDBOX=true`.
    ///
    /// Two uniquely-argged `sleep`s joined by a pipe stand in for `nmap | tee`:
    /// both are grandchildren in `sh`'s group and both must die. (A bare `cat`
    /// has no unique arg to grep for reliably on a shared CI box, hence two
    /// distinct sleeps.) This test FAILS before the process-group fix — the two
    /// sleeps outlive the killed `sh` — and PASSES after it.
    #[cfg(unix)]
    #[tokio::test]
    async fn dropping_a_shell_pipeline_kills_every_member() {
        let a = format!("{}", 820_000 + std::process::id());
        let b = format!("{}", 830_000 + std::process::id());
        let line = format!("sleep {a} | sleep {b}");
        let args = ["-c", line.as_str()];
        let run = execute_command_direct("sh", &args, Duration::from_secs(600), None);
        // Drop the future after the pipeline has started, as a job cancel does.
        let _ = tokio::time::timeout(Duration::from_millis(400), run).await;

        let needle_a = format!("sleep {a}");
        let needle_b = format!("sleep {b}");
        let mut both_gone = false;
        for _ in 0..40 {
            if !proc_alive(&needle_a) && !proc_alive(&needle_b) {
                both_gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            both_gone,
            "both pipeline members must die with the cancelled job: \
             sleep {a} alive={}, sleep {b} alive={}",
            proc_alive(&needle_a),
            proc_alive(&needle_b)
        );
    }
}
