//! Runs one rootfs setup step as a child process with a time limit.
//!
//! Setup runs under a process-wide lock, so a step that never ends used to
//! block every later sandbox command (pick#719).

use super::config::{SandboxError, SandboxResult};
use crate::desktop::{keep_capped, ChildOutput};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

#[cfg(unix)]
use crate::desktop::command::ProcessGroupKiller;

/// A setup step: the name shown when it hits its limit, and the limit.
#[derive(Debug, Clone, Copy)]
pub(super) struct SetupStep {
    pub name: &'static str,
    pub limit: Duration,
}

/// How to stop a step that ran past its limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stop {
    /// SIGKILL the step's process group.
    KillGroup,
    /// SIGQUIT the step, then SIGKILL the group if it has not exited within
    /// [`QUIT_GRACE`]. For proot: it kills every process it traces when it
    /// gets SIGQUIT, including a daemon that left the process group. After a
    /// SIGKILL those processes keep running.
    QuitFirst,
}

/// How long a step may take to exit after SIGQUIT.
const QUIT_GRACE: Duration = Duration::from_secs(5);

/// How long to read on after a step has exited. A process it left behind can
/// hold the pipes open forever.
const DRAIN_GRACE: Duration = Duration::from_secs(2);

/// Run `command` and collect its output, for at most `step.limit`.
///
/// The step is over when the command itself exits, with any code, even if a
/// process it started still runs and holds its output open. At the limit the
/// command is stopped as `stop` says and the result is
/// [`SandboxError::SetupStepTimedOut`]. Dropping the future kills the command's
/// process group.
pub(super) async fn run_step(
    command: &mut Command,
    step: SetupStep,
    stop: Stop,
) -> SandboxResult<ChildOutput> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);

    let mut child = command.spawn()?;
    #[cfg(unix)]
    let pid = child.id();
    #[cfg(unix)]
    let mut group = pid.map(ProcessGroupKiller::new);

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let status = {
        let (out, err) = (child.stdout.take(), child.stderr.take());
        let read = async { tokio::join!(read_all(out, &mut stdout), read_all(err, &mut stderr)) };
        tokio::pin!(read);
        let exit = tokio::time::timeout(step.limit, child.wait());
        tokio::pin!(exit);
        // Read while waiting: a full pipe would block the command.
        tokio::select! {
            status = &mut exit => {
                if status.is_ok() {
                    let _ = tokio::time::timeout(DRAIN_GRACE, read).await;
                }
                status
            }
            _ = &mut read => exit.await,
        }
    };

    if let Ok(status) = status {
        let status = status?;
        #[cfg(unix)]
        if let Some(group) = group.as_mut() {
            group.disarm();
        }
        return Ok(ChildOutput {
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
            exit_code: status.code().unwrap_or(-1),
            timed_out: false,
        });
    }

    tracing::error!(
        "Sandbox setup step '{}' did not finish within {}s; stopping it",
        step.name,
        step.limit.as_secs()
    );
    #[cfg(unix)]
    {
        if let (Stop::QuitFirst, Some(pid)) = (stop, pid) {
            // SAFETY: plain kill(2). The child has not been reaped, so its pid
            // cannot belong to another process.
            unsafe {
                libc::kill(pid as i32, libc::SIGQUIT);
            }
            let exited = tokio::time::timeout(QUIT_GRACE, child.wait()).await.is_ok();
            if let (true, Some(group)) = (exited, group.as_mut()) {
                group.disarm();
            }
        }
        if let Some(group) = group.as_mut() {
            group.kill_now();
        }
    }
    #[cfg(not(unix))]
    let _ = stop;

    Err(SandboxError::SetupStepTimedOut {
        step: step.name,
        seconds: step.limit.as_secs(),
    })
}

/// Read `stream` to its end into `buf`, which keeps the usual output cap.
async fn read_all<R: AsyncRead + Unpin>(stream: Option<R>, buf: &mut Vec<u8>) {
    let Some(mut stream) = stream else { return };
    let mut chunk = [0u8; 8192];
    while let Ok(n @ 1..) = stream.read(&mut chunk).await {
        keep_capped(buf, &chunk[..n]);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::Instant;

    fn step(limit: Duration) -> SetupStep {
        SetupStep {
            name: "test step",
            limit,
        }
    }

    fn sh(script: &str) -> Command {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        command
    }

    /// Whether `pid` still runs. A killed process nobody has reaped yet (a
    /// zombie, as in a container without an init) does not count.
    fn is_running(pid: i32) -> bool {
        let state = std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .output()
            .expect("ps runs");
        let state = String::from_utf8_lossy(&state.stdout).trim().to_string();
        !state.is_empty() && !state.starts_with('Z')
    }

    async fn assert_stops(pid_file: &std::path::Path) {
        let pid: i32 = std::fs::read_to_string(pid_file)
            .expect("the step started its background process")
            .trim()
            .parse()
            .unwrap();
        for _ in 0..50 {
            if !is_running(pid) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("process {pid} still runs after the step was stopped");
    }

    #[tokio::test]
    async fn a_step_that_exits_returns_its_output_and_code() {
        let output = run_step(
            &mut sh("echo out; echo err >&2; exit 3"),
            step(Duration::from_secs(20)),
            Stop::KillGroup,
        )
        .await
        .unwrap();

        assert_eq!(output.stdout, "out\n");
        assert_eq!(output.stderr, "err\n");
        assert_eq!(output.exit_code, 3);
    }

    /// The background process keeps the step's own stdout and stderr.
    #[tokio::test]
    async fn a_step_is_over_when_its_script_ends_not_when_its_output_closes() {
        let start = Instant::now();
        let output = run_step(
            &mut sh("sleep 60 & echo out"),
            step(Duration::from_secs(20)),
            Stop::KillGroup,
        )
        .await
        .unwrap();

        assert_eq!(output.stdout, "out\n");
        assert_eq!(output.exit_code, 0);
        assert!(start.elapsed() < Duration::from_secs(30));
    }

    /// More than a pipe holds, so the step only ends if it is read.
    #[tokio::test]
    async fn a_step_with_a_lot_of_output_does_not_block_on_it() {
        let output = run_step(
            &mut sh("head -c 300000 /dev/zero | tr '\\0' x; echo end >&2"),
            step(Duration::from_secs(20)),
            Stop::KillGroup,
        )
        .await
        .unwrap();

        assert!(output.stdout.len() > 64 * 1024, "{}", output.stdout.len());
        assert_eq!(output.stderr, "end\n");
    }

    #[tokio::test]
    async fn a_step_that_never_ends_is_stopped_at_its_limit_and_named() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let start = Instant::now();

        let result = run_step(
            &mut sh(&format!(
                "sleep 120 & echo $! > {}; wait",
                pid_file.display()
            )),
            step(Duration::from_secs(1)),
            Stop::KillGroup,
        )
        .await;

        let error = result.err().expect("the step hit its limit").to_string();
        assert!(error.contains("test step"), "{error}");
        assert!(start.elapsed() < Duration::from_secs(30));
        assert_stops(&pid_file).await;
    }

    /// The stand-in ends its background process on SIGQUIT, as proot does. A
    /// plain SIGKILL would give it no chance to.
    #[tokio::test]
    async fn quit_first_lets_the_step_stop_its_own_processes() {
        let dir = tempfile::tempdir().unwrap();
        let cleaned = dir.path().join("cleaned");

        let result = run_step(
            &mut sh(&format!(
                "trap 'touch {}; kill $child; exit 1' QUIT; sleep 120 & child=$!; wait",
                cleaned.display()
            )),
            step(Duration::from_secs(1)),
            Stop::QuitFirst,
        )
        .await;

        assert!(matches!(
            result,
            Err(SandboxError::SetupStepTimedOut { .. })
        ));
        assert!(cleaned.exists(), "the step was not asked to quit");
    }

    #[tokio::test]
    async fn a_step_that_ignores_the_quit_is_killed() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");

        let result = run_step(
            &mut sh(&format!(
                "trap '' QUIT; echo $$ > {}; while :; do sleep 1; done",
                pid_file.display()
            )),
            step(Duration::from_secs(1)),
            Stop::QuitFirst,
        )
        .await;

        assert!(matches!(
            result,
            Err(SandboxError::SetupStepTimedOut { .. })
        ));
        assert_stops(&pid_file).await;
    }
}
