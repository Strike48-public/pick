//! Tool installation helpers
//!
//! Provides utilities for ensuring external tools are available in the sandbox
//! environment, installing them via pacman if necessary.
//!
//! When sandbox is disabled (DISABLE_SANDBOX=true), assumes tools are already
//! installed on the host system and skips pacman installation.

use pentest_core::error::{Error, Result};
use pentest_platform::{CommandExec, CommandResult};
use std::path::{Path, PathBuf};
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
    pacman_install(platform, pacman_package).await?;

    info!("Successfully installed '{}'", binary_name);
    Ok(())
}

/// Install one package in the sandbox.
async fn pacman_install(platform: &impl CommandExec, pacman_package: &str) -> Result<()> {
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
    Ok(())
}

/// Libraries that a sandbox package is linked to but does not pull in, with
/// the package that provides each.
///
/// pick#698: `wireshark-cli` 5.0.0-1 of Arch Linux ARM is linked to Lua 5.5 and
/// lists `lua54` as its dependency, so `tshark` installs and then cannot start.
/// Remove the entry once the package depends on `lua`.
const MISSING_LIBRARY_PACKAGES: [(&str, &str); 1] = [("liblua.so.5.5", "lua")];

/// The exit code of a program that the dynamic loader could not start.
const LOADER_FAILED: i32 = 127;

/// The package to install when `stderr` is the dynamic loader failing to find
/// a library listed in [`MISSING_LIBRARY_PACKAGES`].
fn package_for_missing_library(stderr: &str) -> Option<&'static str> {
    let line = stderr
        .lines()
        .find(|line| line.contains("error while loading shared libraries"))?;
    MISSING_LIBRARY_PACKAGES
        .iter()
        .find(|(library, _)| line.contains(library))
        .map(|(_, package)| *package)
}

/// Run a tool that [`locate_tool`] or [`ensure_tool_installed`] found.
///
/// A tool that is installed can still fail to start, because its package
/// leaves out a library it is linked to. In the sandbox this installs the
/// package that provides the library and runs the tool once more. A check for
/// the program on the `PATH` cannot see this, so the repair is done here, and
/// it also fixes a sandbox that got the tool before this repair existed.
///
/// A tool that the loader could not start has done nothing, so the second run
/// is the first real one. It gets the whole `timeout` again.
pub async fn run_tool(
    platform: &impl CommandExec,
    program: &str,
    args: &[&str],
    timeout: Duration,
    working_dir: Option<&Path>,
) -> Result<CommandResult> {
    let sandbox = pentest_platform::is_sandbox_enabled();
    run_tool_or(platform, program, args, timeout, working_dir, sandbox).await
}

async fn run_tool_or(
    platform: &impl CommandExec,
    program: &str,
    args: &[&str],
    timeout: Duration,
    working_dir: Option<&Path>,
    sandbox: bool,
) -> Result<CommandResult> {
    let result = platform
        .execute_command_in_dir(program, args, timeout, working_dir)
        .await?;
    if !sandbox || result.exit_code != LOADER_FAILED {
        return Ok(result);
    }
    let Some(package) = package_for_missing_library(&result.stderr) else {
        return Ok(result);
    };
    info!(
        "'{}' cannot load a library, installing pacman package '{}'...",
        program, package
    );
    pacman_install(platform, package).await?;
    platform
        .execute_command_in_dir(program, args, timeout, working_dir)
        .await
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
    use std::sync::Mutex;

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

    const LUA_MISSING: &str = "tshark: error while loading shared libraries: liblua.so.5.5: \
                               cannot open shared object file: No such file or directory";

    /// A sandbox where `tshark` fails with `LUA_MISSING` until `lua` is
    /// installed. It keeps every command it was given.
    struct Sandbox {
        lua_installs: bool,
        /// Whether `tshark` starts once `lua` is installed.
        lua_is_enough: bool,
        /// The exit code of `tshark` while it fails.
        failure: i32,
        commands: Mutex<Vec<String>>,
    }

    impl Sandbox {
        fn new(lua_installs: bool) -> Self {
            Self {
                lua_installs,
                lua_is_enough: true,
                failure: LOADER_FAILED,
                commands: Mutex::new(Vec::new()),
            }
        }

        fn commands(&self) -> Vec<String> {
            self.commands.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl CommandExec for Sandbox {
        async fn execute_command(
            &self,
            cmd: &str,
            args: &[&str],
            _timeout: Duration,
        ) -> Result<CommandResult> {
            let mut commands = self.commands.lock().unwrap();
            let line = format!("{cmd} {}", args.join(" "));
            let has_lua = commands.iter().any(|ran| ran.ends_with(" lua"));
            let (stdout, stderr, exit_code) = match cmd {
                "pacman" if self.lua_installs => ("", "", 0),
                "pacman" => ("", "error: failed retrieving file", 1),
                _ if has_lua && self.lua_is_enough => ("1 packet", "", 0),
                _ => ("", LUA_MISSING, self.failure),
            };
            commands.push(line);
            Ok(CommandResult::success(
                stdout.into(),
                stderr.into(),
                exit_code,
                0,
            ))
        }
    }

    const RUN: &str = "tshark -r capture.pcap";
    const INSTALL_LUA: &str = "pacman -Sy --noconfirm --needed lua";

    async fn run(sandbox: &Sandbox, enabled: bool) -> Result<CommandResult> {
        let timeout = Duration::from_secs(60);
        run_tool_or(
            sandbox,
            "tshark",
            &["-r", "capture.pcap"],
            timeout,
            None,
            enabled,
        )
        .await
    }

    /// pick#698
    #[tokio::test]
    async fn a_tool_that_cannot_load_a_known_library_is_repaired_and_run_again() {
        let sandbox = Sandbox::new(true);
        let result = run(&sandbox, true).await.unwrap();
        assert_eq!((result.exit_code, result.stdout.as_str()), (0, "1 packet"));
        assert_eq!(sandbox.commands(), [RUN, INSTALL_LUA, RUN]);

        let again = run(&sandbox, true).await.unwrap();
        assert_eq!(again.exit_code, 0);
        assert_eq!(sandbox.commands(), [RUN, INSTALL_LUA, RUN, RUN]);
    }

    #[tokio::test]
    async fn a_tool_that_still_fails_after_the_repair_is_not_run_a_third_time() {
        let sandbox = Sandbox {
            lua_is_enough: false,
            ..Sandbox::new(true)
        };
        let result = run(&sandbox, true).await.unwrap();
        assert_eq!(
            (result.exit_code, result.stderr.as_str()),
            (127, LUA_MISSING)
        );
        assert_eq!(sandbox.commands(), [RUN, INSTALL_LUA, RUN]);
    }

    /// Only the loader exits with 127 here. A tool that ran must not run twice
    /// because its own output holds the text of a loader error.
    #[tokio::test]
    async fn a_tool_that_ran_is_never_run_again() {
        for failure in [0, 1] {
            let sandbox = Sandbox {
                failure,
                ..Sandbox::new(true)
            };
            let result = run(&sandbox, true).await.unwrap();
            assert_eq!(
                (result.exit_code, result.stderr.as_str()),
                (failure, LUA_MISSING)
            );
            assert_eq!(sandbox.commands(), [RUN]);
        }
    }

    #[tokio::test]
    async fn nothing_is_installed_on_the_host() {
        let sandbox = Sandbox::new(true);
        let result = run(&sandbox, false).await.unwrap();
        assert_eq!(
            (result.exit_code, result.stderr.as_str()),
            (127, LUA_MISSING)
        );
        assert_eq!(sandbox.commands(), [RUN]);
    }

    #[tokio::test]
    async fn a_repair_that_fails_is_reported_as_the_failed_install() {
        let sandbox = Sandbox::new(false);
        let error = run(&sandbox, true).await.unwrap_err().to_string();
        assert!(
            error.contains("Failed to install lua: error: failed retrieving file"),
            "{error}"
        );
        assert_eq!(sandbox.commands(), [RUN, INSTALL_LUA]);
    }

    #[test]
    fn only_a_loader_error_for_a_known_library_names_a_package() {
        assert_eq!(package_for_missing_library(LUA_MISSING), Some("lua"));
        let with_noise = format!("Running as user \"root\"\n{LUA_MISSING}\n");
        assert_eq!(package_for_missing_library(&with_noise), Some("lua"));
        for other in [
            "",
            "tshark: The file \"liblua.so.5.5\" doesn't exist.",
            "tshark: error while loading shared libraries: libpcap.so.1: cannot open shared \
             object file",
            "error while loading shared libraries\nliblua.so.5.5",
        ] {
            assert_eq!(package_for_missing_library(other), None, "{other}");
        }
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
