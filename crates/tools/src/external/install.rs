//! Tool installation helpers
//!
//! Provides utilities for ensuring external tools are available in the sandbox
//! environment, installing them via pacman if necessary.
//!
//! When sandbox is disabled (DISABLE_SANDBOX=true), assumes tools are already
//! installed on the host system and skips pacman installation.

use pentest_core::error::{Error, Result};
use pentest_platform::CommandExec;
use std::path::PathBuf;
use std::time::Duration;
use tracing::{info, warn};

#[cfg(not(target_os = "android"))]
use pentest_platform::is_sandbox_enabled;

/// Check if a tool binary is available in the sandbox, install if not.
///
/// # Arguments
/// * `platform` - Command execution platform (sandbox-aware)
/// * `binary_name` - Name of the binary to check (e.g., "ffuf")
/// * `pacman_package` - Package name in BlackArch repository (e.g., "ffuf")
///
/// # Returns
/// Ok(()) if the tool is available or was successfully installed
///
/// # Example
/// ```no_run
/// # async fn example() -> pentest_core::error::Result<()> {
/// use pentest_platform::get_platform;
/// use pentest_tools::external::install::ensure_tool_installed;
///
/// let platform = get_platform();
/// ensure_tool_installed(&platform, "ffuf", "ffuf").await?;
/// # Ok(())
/// # }
/// ```
pub async fn ensure_tool_installed(
    platform: &impl CommandExec,
    binary_name: &str,
    pacman_package: &str,
) -> Result<()> {
    // Check if binary exists
    let check = platform
        .execute_command("which", &[binary_name], Duration::from_secs(5))
        .await?;

    if check.exit_code == 0 {
        info!("Tool '{}' is already installed", binary_name);
        return Ok(());
    }

    // If sandbox is disabled, tools should be pre-installed on the host
    #[cfg(not(target_os = "android"))]
    {
        if !is_sandbox_enabled() {
            warn!(
                "Tool '{}' not found on host system (sandbox disabled). Please install it manually: sudo apt-get install {}",
                binary_name, binary_name
            );
            return Err(Error::ToolExecution(format!(
                "Tool '{}' not found. When sandbox is disabled, tools must be pre-installed on the host system.",
                binary_name
            )));
        }
    }

    // Install via pacman (only when sandbox is enabled)
    info!(
        "Installing '{}' via pacman package '{}'...",
        binary_name, pacman_package
    );
    // `-Sy` (refresh DB, then install) rather than a bare `-S`: a rootfs whose
    // sync databases are stale or were never synced makes `-S` fail with
    // "database file for 'core' does not exist ... target not found". `--needed`
    // keeps re-runs idempotent. This mirrors the `installers::pacman` helper,
    // which documents the full rationale for the sandbox installers.
    let install = platform
        .execute_command(
            "pacman",
            &["-Sy", "--noconfirm", "--needed", pacman_package],
            Duration::from_secs(300),
        )
        .await?;

    if install.exit_code != 0 {
        warn!(
            "Failed to install '{}': {} (stderr: {})",
            pacman_package, install.stdout, install.stderr
        );
        return Err(Error::ToolExecution(format!(
            "Failed to install {}: {}",
            pacman_package, install.stderr
        )));
    }

    info!("Successfully installed '{}'", binary_name);
    Ok(())
}

/// Find the program to run for a tool, installing it in the sandbox if needed.
///
/// Returns the plain name when it is on the `PATH`. In native mode the search
/// goes on to the places the tool's own installer uses, and returns that path.
pub async fn locate_tool(
    platform: &impl CommandExec,
    binary_name: &str,
    pacman_package: &str,
) -> Result<String> {
    let installed = find_outside_path(binary_name);
    locate_tool_or(platform, binary_name, pacman_package, installed).await
}

async fn locate_tool_or(
    platform: &impl CommandExec,
    binary_name: &str,
    pacman_package: &str,
    installed: Option<PathBuf>,
) -> Result<String> {
    if let Some(path) = installed {
        if !is_tool_installed(platform, binary_name).await? {
            info!("Using '{}' from {}", binary_name, path.display());
            return Ok(path.to_string_lossy().into_owned());
        }
    }
    ensure_tool_installed(platform, binary_name, pacman_package).await?;
    Ok(binary_name.to_string())
}

/// A tool's program in a standard install location on this host. Always `None`
/// with the sandbox on, which cannot run programs of the host.
pub fn find_outside_path(binary_name: &str) -> Option<PathBuf> {
    if pentest_platform::is_sandbox_enabled() {
        return None;
    }
    let program_files = std::env::var("ProgramFiles").ok();
    first_file(install_locations(
        binary_name,
        std::env::consts::OS,
        program_files.as_deref(),
    ))
}

fn first_file(locations: Vec<PathBuf>) -> Option<PathBuf> {
    locations.into_iter().find(|path| path.is_file())
}

/// Where installers put a tool without adding it to the `PATH`, in search order.
/// The Homebrew folders are listed because an app started from the Finder does
/// not get the `PATH` of the user's shell.
fn install_locations(binary_name: &str, os: &str, program_files: Option<&str>) -> Vec<PathBuf> {
    match (binary_name, os) {
        ("tshark", "macos") => vec![
            "/Applications/Wireshark.app/Contents/MacOS/tshark".into(),
            "/opt/homebrew/bin/tshark".into(),
            "/usr/local/bin/tshark".into(),
        ],
        ("tshark", "windows") => {
            let program_files = program_files.unwrap_or(r"C:\Program Files");
            vec![format!(r"{program_files}\Wireshark\tshark.exe").into()]
        }
        _ => Vec::new(),
    }
}

/// Check if a single tool binary is installed
pub async fn is_tool_installed(platform: &impl CommandExec, binary_name: &str) -> Result<bool> {
    let check = platform
        .execute_command("which", &[binary_name], Duration::from_secs(5))
        .await?;
    Ok(check.exit_code == 0)
}

/// Check if multiple tools are installed, returning a list of missing tools
pub async fn check_tools_installed(
    platform: &impl CommandExec,
    tools: &[(&str, &str)], // (binary_name, pacman_package)
) -> Result<Vec<String>> {
    let mut missing = Vec::new();

    for (binary_name, _) in tools {
        if !is_tool_installed(platform, binary_name).await? {
            missing.push(binary_name.to_string());
        }
    }

    Ok(missing)
}

/// Install multiple tools in parallel (batch install)
pub async fn install_tools_batch(platform: &impl CommandExec, packages: &[&str]) -> Result<()> {
    if packages.is_empty() {
        return Ok(());
    }

    // If sandbox is disabled, skip batch installation
    #[cfg(not(target_os = "android"))]
    {
        if !is_sandbox_enabled() {
            warn!(
                "Sandbox disabled - skipping batch install of {} packages (tools should be pre-installed on host)",
                packages.len()
            );
            return Ok(());
        }
    }

    info!("Batch installing {} packages...", packages.len());

    // `-Sy` (refresh DB then install) so a stale/unsynced rootfs DB doesn't make
    // the whole batch fail with "target not found" (see ensure_tool_installed).
    let mut args = vec!["-Sy", "--noconfirm", "--needed"];
    args.extend_from_slice(packages);

    let install = platform
        .execute_command("pacman", &args, Duration::from_secs(600))
        .await?;

    if install.exit_code != 0 {
        return Err(Error::ToolExecution(format!(
            "Failed to batch install packages: {}",
            install.stderr
        )));
    }

    info!("Successfully installed {} packages", packages.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pentest_platform::CommandResult;

    /// A host where `which` finds every tool, or none.
    struct Host {
        on_path: bool,
    }

    #[async_trait::async_trait]
    impl CommandExec for Host {
        async fn execute_command(
            &self,
            cmd: &str,
            _args: &[&str],
            _timeout: Duration,
        ) -> Result<CommandResult> {
            assert_eq!(cmd, "which", "nothing else may run");
            let exit_code = i32::from(!self.on_path);
            Ok(CommandResult::success(
                String::new(),
                String::new(),
                exit_code,
                0,
            ))
        }
    }

    #[tokio::test]
    async fn the_path_wins_over_an_install_location() {
        let installed = || Some(PathBuf::from("/apps/tshark"));
        for (on_path, expected) in [(true, "tshark"), (false, "/apps/tshark")] {
            let program = locate_tool_or(&Host { on_path }, "tshark", "wireshark-cli", installed())
                .await
                .unwrap();
            assert_eq!(program, expected);
        }
    }

    #[test]
    fn wireshark_locations_follow_the_operating_system() {
        let locations = |os, program_files| install_locations("tshark", os, program_files);
        assert_eq!(
            locations("macos", None),
            [
                "/Applications/Wireshark.app/Contents/MacOS/tshark",
                "/opt/homebrew/bin/tshark",
                "/usr/local/bin/tshark",
            ]
            .map(PathBuf::from)
        );
        for (program_files, expected) in [
            (None, r"C:\Program Files\Wireshark\tshark.exe"),
            (Some(r"D:\Apps"), r"D:\Apps\Wireshark\tshark.exe"),
        ] {
            assert_eq!(
                locations("windows", program_files),
                [PathBuf::from(expected)]
            );
        }
        assert!(locations("linux", None).is_empty());
        assert!(install_locations("nmap", "macos", None).is_empty());
    }

    #[test]
    fn the_first_location_that_holds_a_file_is_used() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        std::fs::create_dir(path("folder")).unwrap();
        std::fs::write(path("first"), "").unwrap();
        std::fs::write(path("second"), "").unwrap();

        let all = ["missing", "folder", "first", "second"].map(path);
        assert_eq!(first_file(all.to_vec()), Some(path("first")));
        assert_eq!(first_file(vec![path("missing")]), None);
    }

    // Note: These tests require a functional sandbox environment
    // and should be run with integration test flag

    #[tokio::test]
    #[ignore] // Requires sandbox environment
    async fn test_ensure_tool_installed() {
        let platform = pentest_platform::get_platform();
        let result = ensure_tool_installed(&platform, "ls", "coreutils").await;
        assert!(result.is_ok());
    }
}
