//! BlackArch rootfs management
//!
//! Handles downloading, extracting, and managing the BlackArch minimal rootfs.

use super::arch;
use super::config::{SandboxConfig, SandboxError, SandboxResult};
use super::setup_step::{run_step, SetupStep, Stop};
use crate::desktop::ChildOutput;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::{Mutex, MutexGuard};

/// Global lock to prevent concurrent rootfs setup
static SETUP_LOCK: Mutex<()> = Mutex::const_new(());

// The time limits are for a step that hangs, not a slow one, so they are
// generous. Setup fails when one is hit: the rootfs is not marked complete, and
// the next attempt unpacks it again. Only SET_CAPABILITIES may fail, because
// commands work without it.
const EXTRACT: SetupStep = SetupStep {
    name: "extract the root filesystem",
    limit: Duration::from_secs(30 * 60),
};
const INIT_KEYRING: SetupStep = SetupStep {
    name: "initialize the pacman keyring",
    limit: Duration::from_secs(15 * 60),
};
const ADD_BLACKARCH: SetupStep = SetupStep {
    name: "add the BlackArch repository",
    limit: Duration::from_secs(15 * 60),
};
const REFRESH_KEYRING: SetupStep = SetupStep {
    name: "refresh archlinux-keyring",
    limit: Duration::from_secs(15 * 60),
};
const SYSTEM_UPDATE: SetupStep = SetupStep {
    name: "update the system packages",
    limit: Duration::from_secs(90 * 60),
};
const SYNC_DATABASES: SetupStep = SetupStep {
    name: "sync the package databases",
    limit: Duration::from_secs(15 * 60),
};
const SET_CAPABILITIES: SetupStep = SetupStep {
    name: "set tool capabilities",
    limit: Duration::from_secs(5 * 60),
};

/// Replace a symlink at `<rootfs>/etc/resolv.conf` with an empty regular file.
///
/// bwrap mounts the host's resolv.conf on top of that path, and it cannot
/// create the mount point through a link whose target is missing: every
/// command then fails with "Can't create file at /etc/resolv.conf". The Arch
/// Linux ARM rootfs ships the path as a link into `/run/systemd/resolve/`,
/// which does not exist in the sandbox (pick#699). The file's own content is
/// never read, because the host file is always mounted over it.
///
/// Call this before every bwrap spawn that mounts resolv.conf, not once at
/// setup: a rootfs set up by an older build still has the link. Any link is
/// replaced, with or without a target: the target of an absolute link cannot
/// be checked from the host, where the same path may exist. The link itself
/// is removed and the file is created without following a link, so the target
/// is not written to. A failure is logged and left for bwrap to report.
pub(crate) fn replace_resolv_conf_link(rootfs: &Path) {
    let path = rootfs.join("etc").join("resolv.conf");
    let is_link = std::fs::symlink_metadata(&path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false);
    if !is_link {
        return;
    }
    // `create_new` fails on a link instead of following it, so a link that
    // comes back between the two steps is never written through.
    let replaced = std::fs::remove_file(&path).and_then(|()| {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map(drop)
    });
    match replaced {
        Ok(()) => tracing::info!(
            "Replaced the resolv.conf link in the rootfs with a regular file ({})",
            path.display()
        ),
        // Another sandbox command replaced the link at the same moment.
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::AlreadyExists
            ) =>
        {
            tracing::debug!(
                "The resolv.conf link at {} changed while it was replaced: {}",
                path.display(),
                e
            )
        }
        Err(e) => tracing::warn!(
            "Could not replace the resolv.conf link at {}: {}",
            path.display(),
            e
        ),
    }
}

/// Which host paths the proot guest sees. gpg's key generation hangs
/// when /proc or /dev are bound (reproduced on the 2025.12.01 cut: init
/// completes in seconds unbound, hangs forever bound), while pacman's
/// commit needs /proc (its /etc/mtab points there) and every mirror
/// fetch needs DNS (the bootstrap ships a comment-only resolv.conf) —
/// so the callers choose.
enum Binds {
    /// Nothing bound. gpg/keygen steps.
    None,
    /// Host resolv.conf only. Steps that need DNS but touch no gpg
    /// agent sockets (strap.sh).
    Resolv,
    /// /proc + /dev + resolv.conf. pacman steps (sync/upgrade/commit).
    Full,
}

/// URL for the Arch Linux bootstrap tarball (used as base).
///
/// Dated archive copy, NOT the mirror's rolling `/iso/latest/`: a pin is only
/// meaningful against an immutable URL. (Recent cuts ship `.tar.zst`; GNU tar
/// `-a` auto-selects the decompressor from the filename, and `zstd` is
/// ubiquitous on the Linux hosts this backend runs on — pacman itself links
/// against it.) Vetted one-time against the archive's published GPG `.sig`
/// (Pierre Schmitz, `3E80CA1A 8B89F69C BA57D98A 76A5EF90 54449A5C`). Bumping
/// the cut is a deliberate act: vet the new `.sig`, then update URL + pin
/// together — and note the cut must be RECENT enough that its shipped
/// `archlinux-keyring` can verify today's repo signatures for the first
/// `pacman -Syu` (a too-old cut fails with "unknown trust" before it can
/// upgrade the keyring itself; the 2024.01.01 cut did exactly that).
const ARCH_BOOTSTRAP_URL: &str =
    "https://archive.archlinux.org/iso/2025.12.01/archlinux-bootstrap-2025.12.01-x86_64.tar.zst";
const ARCH_BOOTSTRAP_SHA256: &str =
    "48277d938a439976564f9e5b795e8668b7f1920c9bbbc30eb28a4a65f8832bdf";

/// BlackArch repository strap script. Rolling upstream URL, frozen by the
/// pin below (verified one-time against the blackarch/blackarch git source).
/// strap.sh is EXECUTED inside the rootfs, so a mismatch is a hard failure —
/// the caller's manual-repo fallback still applies.
const BLACKARCH_STRAP_URL: &str = "https://blackarch.org/strap.sh";
const BLACKARCH_STRAP_SHA256: &str =
    "dc0737cc75d64d03e9ec2212f989f17cdcf0162c2db5980e256093e293abfb8b";

/// Name of the wrapper directory the base archive extracts into, if any. The
/// x86_64 Arch bootstrap archive nests everything under `root.x86_64/`; the
/// ALARM aarch64 tarball extracts flat, so there is no wrapper to move.
fn extracted_subdir_for(aarch64: bool) -> Option<&'static str> {
    if aarch64 {
        None
    } else {
        Some("root.x86_64")
    }
}

/// Files that every sandbox command or package install needs.
const ESSENTIAL_FILES: [&str; 3] = ["bin/bash", "usr/bin/pacman", "usr/lib/libc.so.6"];

/// The first of [`ESSENTIAL_FILES`] that is missing or cut off, if any. An
/// error means that a file could not be read, which says nothing about it.
fn broken_file(rootfs: &Path) -> std::io::Result<Option<&'static str>> {
    for file in ESSENTIAL_FILES {
        if !is_whole_elf(&rootfs.join(file))? {
            return Ok(Some(file));
        }
    }
    Ok(None)
}

fn check_usable(rootfs: &Path) -> SandboxResult<()> {
    match broken_file(rootfs)? {
        None => Ok(()),
        Some(file) => Err(SandboxError::RootfsSetupFailed(format!(
            "/{file} in the root filesystem is missing or incomplete"
        ))),
    }
}

/// Write the marker that [`RootfsManager::is_ready`] looks for, if the rootfs
/// is usable.
async fn mark_complete(rootfs: &Path) -> SandboxResult<()> {
    check_usable(rootfs)?;
    tokio::fs::write(rootfs.join(".rootfs_version"), "1\n").await?;
    Ok(())
}

/// Whether `path` is a 64-bit ELF file that reaches the end of its section
/// header table. Linkers write that table last, so a file that was cut off when
/// the disk filled up does not reach it.
fn is_whole_elf(path: &Path) -> std::io::Result<bool> {
    use std::io::{ErrorKind, Read};

    let mut header = [0u8; 64];
    let read = std::fs::File::open(path).and_then(|mut file| {
        file.read_exact(&mut header)?;
        file.metadata()
    });
    let len = match read {
        Ok(meta) => meta.len(),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::UnexpectedEof) => {
            return Ok(false)
        }
        Err(e) => return Err(e),
    };
    if !header.starts_with(b"\x7fELF\x02\x01") {
        return Ok(false);
    }
    let u16_at = |at: usize| u64::from(u16::from_le_bytes([header[at], header[at + 1]]));
    let mut offset = [0u8; 8];
    offset.copy_from_slice(&header[0x28..0x30]);
    let table_end = u64::from_le_bytes(offset).saturating_add(u16_at(0x3a) * u16_at(0x3c));
    Ok(len >= table_end)
}

/// Rootfs manager for BlackArch environment
pub struct RootfsManager {
    config: SandboxConfig,
    /// Set once [`ESSENTIAL_FILES`] were found whole. Their content is not
    /// checked again after that: pacman rewrites them when it upgrades them, and
    /// a half-written file would send a working rootfs through setup, which
    /// deletes it.
    found_whole: Arc<AtomicBool>,
    /// Why the last setup attempt failed; `None` before one and after a success.
    last_failure: Arc<std::sync::Mutex<Option<String>>>,
}

/// Run `work` in its own task and wait for it, holding `lock` until the work
/// ends. Dropping the returned future (a cancelled tool call) stops the wait,
/// not the work.
async fn run_detached<F>(lock: MutexGuard<'static, ()>, work: F) -> SandboxResult<()>
where
    F: std::future::Future<Output = SandboxResult<()>> + Send + 'static,
{
    tokio::spawn(async move {
        let _lock = lock;
        work.await
    })
    .await
    .unwrap_or_else(|e| {
        Err(SandboxError::RootfsSetupFailed(format!(
            "the setup task stopped: {e}"
        )))
    })
}

/// The stdout of a backend attempt that worked, or `None` to try the next
/// backend. A time limit is an error instead: the step hung, and it would hang
/// on the next backend too.
fn succeeded(attempt: SandboxResult<ChildOutput>) -> SandboxResult<Option<String>> {
    match attempt {
        Ok(output) if output.exit_code == 0 => Ok(Some(output.stdout)),
        Err(e @ SandboxError::SetupStepTimedOut { .. }) => Err(e),
        _ => Ok(None),
    }
}

impl RootfsManager {
    /// Create a new rootfs manager
    pub fn new(config: SandboxConfig) -> Self {
        Self {
            config,
            found_whole: Arc::default(),
            last_failure: Arc::default(),
        }
    }

    /// Why the last setup attempt failed, if it did.
    pub(super) fn last_failure(&self) -> Option<String> {
        self.last_failure
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Hold the setup lock, as a running setup does.
    #[cfg(test)]
    pub(super) async fn hold_setup_lock_for_test() -> MutexGuard<'static, ()> {
        SETUP_LOCK.lock().await
    }

    /// Check if the rootfs is ready
    pub fn is_ready(&self) -> bool {
        let rootfs = self.config.rootfs_dir();
        let has_basics = rootfs.join("bin").join("bash").exists()
            && rootfs.join("usr").join("bin").join("pacman").exists();

        if !has_basics {
            return false;
        }

        // Check if rootfs has been through the initial system update
        // (version marker to detect old rootfs that need upgrading)
        let version_marker = rootfs.join(".rootfs_version");
        let marked = std::fs::read_to_string(&version_marker)
            .is_ok_and(|version| !version.trim().is_empty());
        if !marked {
            tracing::info!("Rootfs exists but lacks version marker - needs initial update");
            return false;
        }

        // Older builds wrote the marker even when the disk filled up while the
        // rootfs was unpacked, so the marker alone does not prove much.
        if !self.found_whole.load(Ordering::Relaxed) {
            match broken_file(&rootfs) {
                Ok(None) => self.found_whole.store(true, Ordering::Relaxed),
                Ok(Some(file)) => {
                    tracing::warn!(
                        "/{file} in the rootfs at {} is missing or incomplete - it will be set up again",
                        rootfs.display()
                    );
                    return false;
                }
                // Not a reason to delete the rootfs. The next call checks again.
                Err(e) => tracing::warn!("Could not check the rootfs at {}: {e}", rootfs.display()),
            }
        }

        true
    }

    /// Ensure the rootfs is set up and ready.
    ///
    /// Setup runs in its own task, so it goes on when this future is dropped.
    /// Waiting for a setup that another caller started has no such effect: a
    /// dropped waiter leaves nothing behind.
    pub async fn ensure_rootfs(&self) -> SandboxResult<PathBuf> {
        let rootfs = self.config.rootfs_dir();

        // Fast path: check without lock
        if self.is_ready() {
            tracing::debug!("Rootfs already initialized at {}", rootfs.display());
            return Ok(rootfs);
        }

        // Acquire global lock to prevent concurrent setup
        let lock = SETUP_LOCK.lock().await;

        // Double-check after acquiring lock (another caller may have finished setup)
        if self.is_ready() {
            tracing::debug!("Rootfs initialized by another caller");
            return Ok(rootfs);
        }

        let setup = Self {
            config: self.config.clone(),
            found_whole: self.found_whole.clone(),
            last_failure: self.last_failure.clone(),
        };
        run_detached(lock, async move {
            let result = setup.set_up().await;
            // Logged here because the caller may have stopped waiting.
            if let Err(e) = &result {
                tracing::error!("Sandbox rootfs setup failed: {e}");
            }
            *setup
                .last_failure
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                result.as_ref().err().map(ToString::to_string);
            result
        })
        .await?;
        Ok(rootfs)
    }

    /// Download, unpack and update the rootfs, then mark it complete. The
    /// caller holds [`SETUP_LOCK`].
    async fn set_up(&self) -> SandboxResult<()> {
        let rootfs = self.config.rootfs_dir();
        tracing::info!("Setting up BlackArch rootfs at {}", rootfs.display());

        // Create data directory
        tokio::fs::create_dir_all(&self.config.data_dir).await?;

        // Download and extract base Arch rootfs
        self.download_and_extract_rootfs(&rootfs).await?;

        // Initialize pacman keyring
        self.init_pacman_keyring(&rootfs).await?;

        // Add BlackArch repository
        self.add_blackarch_repo(&rootfs).await?;

        // Configure mirrors
        self.sync_packages(&rootfs).await?;

        // Fix pacman.conf for sandbox usage
        self.fix_pacman_config(&rootfs).await?;

        // Perform initial system update to resolve package conflicts
        // (e.g., gcc-libs split into libgcc + libstdc++)
        //
        // But refresh the keyring package FIRST: a bootstrap cut is only as
        // new as its shipped `archlinux-keyring`, and packager keys expire.
        // A stale keyring makes the first full `-Syu` abort on an
        // expired-key signature BEFORE the transaction could upgrade the
        // keyring itself (the classic Arch deadlock; hit with the 2025.12.01
        // cut whose 20251116 keyring predated a packager-key expiry). A
        // dedicated keyring-only sync breaks it: the keyring package is
        // signed by the current release keys, and every later package
        // verifies against the fresh keyring. Failure here is tolerated —
        // the -Syu below warns-and-continues like always.
        self.refresh_pacman_keyring(&rootfs).await?;

        self.initial_system_update(&rootfs).await?;

        // Initialize pacman database (sync repos)
        self.initial_pacman_sync(&rootfs).await?;

        // Set file capabilities on pentest tools that need raw sockets
        self.set_tool_capabilities(&rootfs).await?;

        // pacman's provisioning (installing the `filesystem` package via
        // arch-chroot/bwrap) can reset the rootfs ROOT dir back to its packaged
        // mode 0555. Restore owner-write before writing the completion marker —
        // otherwise the marker write itself fails on the read-only root, the
        // marker never appears, is_ready() stays false, and every launch
        // re-provisions from scratch (and later bwrap spawns fail EPERM too).
        Self::make_owner_writable(&rootfs);

        // The steps above tolerate a failed package update. Do not mark the
        // rootfs complete if one left a file it needs incomplete.
        mark_complete(&rootfs).await?;
        self.found_whole.store(true, Ordering::Relaxed);

        tracing::info!("BlackArch rootfs setup complete");

        Ok(())
    }

    /// Recursively delete `path`, first making the whole tree writable.
    ///
    /// The Arch bootstrap archive packs some directories read-only (e.g.
    /// `etc/ca-certificates/extracted/cadir` is mode 0555). A plain
    /// `remove_dir_all` cannot delete files inside a read-only dir, and — worse —
    /// re-extracting the tarball ON TOP of a leftover read-only `cadir` from an
    /// interrupted run fails with `tar: Cannot create symlink ... Permission
    /// denied`, permanently wedging every later provision. So before deleting we
    /// walk the tree and restore write permission on every directory.
    fn force_remove_dir_all(path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::symlink_metadata(path) {
                // Only chmod real directories (not symlinks) so we can descend.
                if meta.file_type().is_dir() {
                    let mut perms = meta.permissions();
                    perms.set_mode(perms.mode() | 0o700);
                    let _ = std::fs::set_permissions(path, perms);
                    if let Ok(entries) = std::fs::read_dir(path) {
                        for entry in entries.flatten() {
                            Self::force_remove_dir_all(&entry.path());
                        }
                    }
                }
            }
        }
        let _ = std::fs::remove_dir_all(path);
        // remove_dir_all leaves nothing on success; a file (non-dir) path or a
        // symlink needs remove_file.
        let _ = std::fs::remove_file(path);
    }

    /// Recursively add the owner-write bit to every directory under `path`
    /// (and `path` itself). The Arch/ALARM archives pack some directories
    /// read-only (0555), including the rootfs root; proot/bwrap need to create
    /// mount points and pacman needs to write databases inside the tree, so a
    /// read-only dir makes the sandbox fail at spawn/first-write with
    /// "Permission denied". Only directories are touched (files keep their
    /// modes); symlinks are skipped so we don't chase them out of the tree.
    fn make_owner_writable(path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let Ok(meta) = std::fs::symlink_metadata(path) else {
                return;
            };
            if !meta.file_type().is_dir() {
                return;
            }
            let mut perms = meta.permissions();
            perms.set_mode(perms.mode() | 0o700);
            let _ = std::fs::set_permissions(path, perms);
            if let Ok(entries) = std::fs::read_dir(path) {
                for entry in entries.flatten() {
                    Self::make_owner_writable(&entry.path());
                }
            }
        }
    }

    /// Download and extract the base Arch rootfs
    async fn download_and_extract_rootfs(&self, rootfs: &Path) -> SandboxResult<()> {
        tokio::fs::create_dir_all(rootfs).await?;

        // aarch64: ArchLinuxARM ships a flat .tar.gz that untars directly into
        // the rootfs dir (no `root.<arch>` wrapper like the x86_64 bootstrap).
        if arch::is_aarch64() {
            let tarball_path = self.config.data_dir.join("alarm-rootfs.tar.gz");
            // A cached tarball is trusted only if it verifies against the
            // baked pin: an interrupted download — or a leftover of the old
            // plaintext-HTTP fetch this PR exists to stop trusting — must not
            // reach extraction (#624).
            if !usable_cache(&tarball_path, arch::ALARM_AARCH64_ROOTFS_SHA256).await {
                tracing::info!("Downloading ArchLinuxARM aarch64 rootfs...");
                self.download_file(
                    arch::ALARM_AARCH64_ROOTFS,
                    &tarball_path,
                    arch::ALARM_AARCH64_ROOTFS_SHA256,
                )
                .await?;
            }
            // Unpack into an empty dir. A setup that was stopped can leave a
            // pacman lock (var/lib/pacman/db.lck) that the archive does not
            // replace; every pacman step would then fail and only warn, and the
            // half-updated rootfs would be marked complete.
            Self::force_remove_dir_all(rootfs);
            tokio::fs::create_dir_all(rootfs).await?;
            tracing::info!("Extracting ALARM rootfs...");
            unpack_archive(&tarball_path, rootfs, rootfs).await?;
            tokio::fs::remove_file(&tarball_path).await.ok();

            // Ensure the extracted tree is owner-writable (the archive root is
            // packed 0555; proot/bwrap and pacman need to write inside it).
            Self::make_owner_writable(rootfs);

            check_usable(rootfs)?;
            tracing::info!("ALARM rootfs extraction completed successfully");
            return Ok(());
        }

        let tarball_path = self.config.data_dir.join("arch-bootstrap.tar.zst");

        // Same refuse-unverified contract as the ALARM branch: a cached
        // tarball is extracted only if it verifies against the baked pin —
        // a truncated or tampered leftover must be re-downloaded, not
        // extracted (#624, jtomek's review on #625).
        if !usable_cache(&tarball_path, ARCH_BOOTSTRAP_SHA256).await {
            tracing::info!("Downloading Arch bootstrap...");
            self.download_file(ARCH_BOOTSTRAP_URL, &tarball_path, ARCH_BOOTSTRAP_SHA256)
                .await?;
        }

        tracing::info!("Extracting rootfs...");

        // Remove any leftover staging dir from a previous interrupted extract.
        // The archive nests everything under `root.x86_64/`, and re-extracting
        // over a leftover read-only `cadir` there fails (tar can't recreate the
        // symlinks), so start from a clean staging dir every time. Remove an
        // unusable rootfs too, so that the disk never has to hold both.
        let staging = match extracted_subdir_for(false) {
            Some(subdir) => self.config.data_dir.join(subdir),
            None => rootfs.to_path_buf(),
        };
        for leftover in [staging.as_path(), rootfs] {
            Self::force_remove_dir_all(leftover);
        }

        unpack_archive(&tarball_path, &self.config.data_dir, &staging).await?;

        // The archive packs its dirs (including the `root.x86_64` root itself)
        // as mode 0555 (read-only). This bites in THREE places, so restore
        // owner-write on every directory in the extracted tree BEFORE anything
        // else touches it:
        //   1. renaming the staging dir into place needs write on that dir
        //      (`rename` updates its `..`), else the move fails Permission denied
        //      and the whole provision aborts — leaving a broken 0555 rootfs that
        //      is never repaired;
        //   2. bwrap/proot must create mount points inside the rootfs at spawn;
        //   3. pacman must write /var/lib/pacman.
        // Do it on the staging dir first (fixes the rename), then again on the
        // final rootfs after the move (belt and suspenders / no-move case).
        if let Some(subdir) = extracted_subdir_for(false) {
            let extracted_dir = self.config.data_dir.join(subdir);
            if extracted_dir.exists() {
                Self::make_owner_writable(&extracted_dir);
                if extracted_dir != *rootfs {
                    if rootfs.exists() {
                        // force-remove: a prior rootfs also contains read-only dirs.
                        Self::force_remove_dir_all(rootfs);
                    }
                    tokio::fs::rename(&extracted_dir, rootfs).await?;
                }
            }
        }

        Self::make_owner_writable(rootfs);

        tokio::fs::remove_file(&tarball_path).await.ok();

        check_usable(rootfs)?;

        tracing::info!("Rootfs extraction completed successfully");
        Ok(())
    }

    /// Initialize the pacman keyring
    async fn init_pacman_keyring(&self, rootfs: &Path) -> SandboxResult<()> {
        tracing::info!("Initializing pacman keyring...");

        let pacman_gnupg = rootfs.join("etc/pacman.d/gnupg");
        tokio::fs::create_dir_all(&pacman_gnupg).await?;

        // Initialize keyring and populate with Arch Linux keys
        let init_script = format!(
            "set -e\npacman-key --init\npacman-key --populate {}\n",
            arch::pacman_keyring()
        );

        match self
            .run_in_rootfs(rootfs, INIT_KEYRING, &init_script, Binds::None)
            .await
        {
            Ok(output) => {
                tracing::info!("Pacman keyring initialized successfully: {}", output.trim());
            }
            Err(e @ SandboxError::SetupStepTimedOut { .. }) => return Err(e),
            Err(e) => {
                tracing::warn!("Pacman keyring initialization had errors: {}", e);
                // Try to continue anyway - some errors might be non-fatal
            }
        }

        Ok(())
    }

    /// Add BlackArch repository to the rootfs
    ///
    /// On aarch64 this still runs strap.sh (unlike WSL/Docker which append
    /// `[blackarch]` directly). strap.sh may assume an x86_64 bootstrap; if it
    /// misbehaves on arm64 the `Err` fallback appends the repo manually. This
    /// arm64-Linux path is unverified (no arm64 Linux test hardware yet) — verify
    /// when a box exists.
    async fn add_blackarch_repo(&self, rootfs: &Path) -> SandboxResult<()> {
        tracing::info!("Adding BlackArch repository...");

        let strap_path = rootfs.join("tmp/strap.sh");
        tokio::fs::create_dir_all(rootfs.join("tmp")).await?;
        self.download_file(BLACKARCH_STRAP_URL, &strap_path, BLACKARCH_STRAP_SHA256)
            .await?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = tokio::fs::metadata(&strap_path).await?.permissions();
            perms.set_mode(0o755);
            tokio::fs::set_permissions(&strap_path, perms).await?;
        }

        // Run strap.sh inside the rootfs to properly import the BlackArch keyring
        let strap_script = r#"
set -e
/tmp/strap.sh
"#;

        match self
            .run_in_rootfs(rootfs, ADD_BLACKARCH, strap_script, Binds::Resolv)
            .await
        {
            Ok(output) => {
                tracing::info!("BlackArch strap.sh completed: {}", output.trim());
            }
            Err(e @ SandboxError::SetupStepTimedOut { .. }) => return Err(e),
            Err(e) => {
                tracing::warn!(
                    "BlackArch strap.sh failed: {}, falling back to manual config",
                    e
                );
                // Fall back to manual repo config if strap.sh fails
                let pacman_conf = rootfs.join("etc/pacman.conf");
                if pacman_conf.exists() {
                    let mut content = tokio::fs::read_to_string(&pacman_conf).await?;
                    if !content.contains("[blackarch]") {
                        content.push_str(
                            "\n\n[blackarch]\nServer = https://blackarch.org/blackarch/$repo/os/$arch\nSigLevel = Optional TrustAll\n",
                        );
                        tokio::fs::write(&pacman_conf, content).await?;
                    }
                }
            }
        }

        // Clean up
        tokio::fs::remove_file(&strap_path).await.ok();

        Ok(())
    }

    /// Configure mirrors
    async fn sync_packages(&self, rootfs: &Path) -> SandboxResult<()> {
        tracing::info!("Configuring mirrors...");

        let mirrorlist = rootfs.join("etc/pacman.d/mirrorlist");
        tokio::fs::write(&mirrorlist, arch::pacman_mirrorlist()).await?;

        Ok(())
    }

    /// Fix pacman.conf for sandbox usage
    async fn fix_pacman_config(&self, rootfs: &Path) -> SandboxResult<()> {
        tracing::info!("Fixing pacman.conf for sandbox usage...");

        let pacman_conf = rootfs.join("etc/pacman.conf");
        if !pacman_conf.exists() {
            return Ok(());
        }

        let mut content = tokio::fs::read_to_string(&pacman_conf).await?;
        let mut changed = false;

        // Comment out DownloadUser (not needed with multi-uid mapping, but cleaner)
        if content.contains("\nDownloadUser") && !content.contains("\n#DownloadUser") {
            content = content.replace("\nDownloadUser", "\n#DownloadUser");
            changed = true;
        }

        // Force an external downloader (#248/#252). pacman 7's internal parallel
        // downloader is a silent no-op under proot — it reports success but the
        // synced DBs are never usable — so DB/package fetches must go through
        // curl to be deterministic. Only add it once, under [options].
        if !content.contains("XferCommand") {
            let xfer = "XferCommand = /usr/bin/curl -L -f -o %o %u";
            if let Some(idx) = content.find("[options]") {
                // Insert right after the [options] header line.
                let insert_at = content[idx..]
                    .find('\n')
                    .map(|nl| idx + nl + 1)
                    .unwrap_or(content.len());
                content.insert_str(insert_at, &format!("{xfer}\n"));
            } else {
                // No [options] section (unexpected) — append a minimal one.
                content.push_str(&format!("\n[options]\n{xfer}\n"));
            }
            changed = true;
        }

        if changed {
            tokio::fs::write(&pacman_conf, content).await?;
            tracing::info!("pacman.conf updated (DownloadUser + curl XferCommand)");
        }

        Ok(())
    }

    /// Perform initial system update to resolve package conflicts
    /// Refresh the `archlinux-keyring` package before the first full upgrade.
    ///
    /// See the call site for why: a bootstrap cut's baked-in keyring ages,
    /// and an expired packager key deadlocks the first `pacman -Syu`.
    async fn refresh_pacman_keyring(&self, rootfs: &Path) -> SandboxResult<()> {
        tracing::info!("Refreshing archlinux-keyring before the initial upgrade...");

        let script = "pacman -Sy archlinux-keyring --noconfirm";
        let result = self
            .run_in_rootfs(rootfs, REFRESH_KEYRING, script, Binds::Full)
            .await;

        match result {
            Ok(output) => {
                tracing::info!("Keyring refresh completed: {}", output.trim());
            }
            Err(e @ SandboxError::SetupStepTimedOut { .. }) => return Err(e),
            Err(e) => {
                tracing::warn!("Keyring refresh failed (continuing): {e}");
            }
        }

        Ok(())
    }

    async fn initial_system_update(&self, rootfs: &Path) -> SandboxResult<()> {
        tracing::info!("Performing initial system update to resolve package conflicts...");

        // We need to run pacman -Syu with --overwrite to handle package splits
        // (e.g., gcc-libs → libgcc + libstdc++)
        // Use proot or arch-chroot instead of bwrap because bwrap's user namespace
        // doesn't support chown operations that pacman needs

        let update_script = "pacman -Syu --noconfirm --overwrite '*'";

        tracing::info!("Running system update inside rootfs (this may take several minutes)...");

        let result = self
            .run_in_rootfs(rootfs, SYSTEM_UPDATE, update_script, Binds::Full)
            .await;

        match result {
            Ok(output) => {
                tracing::info!("System update completed: {}", output.trim());
            }
            Err(e @ SandboxError::SetupStepTimedOut { .. }) => return Err(e),
            Err(e) => {
                tracing::warn!("System update had errors: {}, but continuing", e);
                // Don't fail here - the update might have partially succeeded
            }
        }

        Ok(())
    }

    /// Sync pacman databases to initialize /var/lib/pacman directories
    async fn initial_pacman_sync(&self, rootfs: &Path) -> SandboxResult<()> {
        tracing::info!("Initializing pacman databases...");

        // Use proot or arch-chroot instead of bwrap because bwrap's user namespace
        // doesn't support chown operations that pacman needs
        let sync_script = "pacman -Sy --noconfirm";

        tracing::info!("Syncing package databases...");

        let result = self
            .run_in_rootfs(rootfs, SYNC_DATABASES, sync_script, Binds::Full)
            .await;

        match result {
            Ok(output) => {
                tracing::info!("Pacman database sync completed: {}", output.trim());
            }
            Err(e @ SandboxError::SetupStepTimedOut { .. }) => return Err(e),
            Err(e) => {
                tracing::warn!("Pacman sync had errors: {}, but continuing", e);
                // Don't fail here - the directories might have been created
            }
        }

        Ok(())
    }

    /// Set file capabilities on pentest tools that need raw sockets
    async fn set_tool_capabilities(&self, rootfs: &Path) -> SandboxResult<()> {
        tracing::info!("Setting capabilities on pentest tools...");

        // Run setcap INSIDE the sandbox where we're root
        let script = r#"
# List of tools that need cap_net_raw for raw socket access
TOOLS="/usr/bin/nmap /usr/bin/masscan /usr/bin/hping3"

for tool in $TOOLS; do
    if [ -f "$tool" ]; then
        setcap cap_net_raw+eip "$tool" 2>/dev/null && echo "Set cap_net_raw on $tool" || echo "Failed to set cap on $tool"
    fi
done
        "#;

        match self
            .run_in_rootfs(rootfs, SET_CAPABILITIES, script, Binds::None)
            .await
        {
            Ok(output) => {
                tracing::info!("Capability setup output: {}", output.trim());
            }
            Err(e) => {
                tracing::warn!("Failed to set tool capabilities: {}", e);
                // Don't fail - capabilities are nice to have but not critical for basic operation
            }
        }

        Ok(())
    }

    /// Run a setup step's script inside the rootfs, on the first of
    /// arch-chroot, chroot, proot and bwrap where it exits 0. A step that hits
    /// its time limit is an error, not a reason to try the next one.
    async fn run_in_rootfs(
        &self,
        rootfs: &Path,
        step: SetupStep,
        script: &str,
        binds: Binds,
    ) -> SandboxResult<String> {
        let root = rootfs.to_string_lossy();

        // Try arch-chroot first (requires root or arch-install-scripts). It
        // mounts /proc, /sys and the host's /dev inside the rootfs and unmounts
        // them when it exits, which it cannot do when it is killed at the time
        // limit. In its own mount namespace the mounts go away with it, so the
        // next attempt never deletes a rootfs that has the host's /dev in it.
        let mut arch_chroot = Command::new("unshare");
        arch_chroot.args(["--mount", "arch-chroot", &root, "/bin/bash", "-c", script]);
        if let Some(stdout) = succeeded(run_step(&mut arch_chroot, step, Stop::KillGroup).await)? {
            return Ok(stdout);
        }

        // Try chroot (requires root)
        let mut chroot = Command::new("chroot");
        chroot.args([&root, "/bin/bash", "-c", script]);
        if let Some(stdout) = succeeded(run_step(&mut chroot, step, Stop::KillGroup).await)? {
            return Ok(stdout);
        }

        // Try proot (works without root, good for pacman operations)
        if let Ok((proot, kill_on_exit)) =
            super::proot::ProotExecutor::proot_for_setup(&self.config).await
        {
            tracing::info!("Using proot for rootfs command execution");
            let mut command = proot_command(&proot, kill_on_exit, rootfs, script, binds);
            let attempt = run_step(&mut command, step, Stop::QuitFirst).await;
            if let Ok(output) = &attempt {
                if output.exit_code != 0 {
                    tracing::warn!(
                        "proot command failed: stdout={}, stderr={}",
                        output.stdout,
                        output.stderr
                    );
                }
            }
            if let Some(stdout) = succeeded(attempt)? {
                return Ok(stdout);
            }
        }

        // Fall back to simple bwrap (single-uid mapping, no unshare)
        tracing::info!("Using simple bwrap for rootfs command execution");
        replace_resolv_conf_link(rootfs);

        let rootfs_str = rootfs.to_string_lossy().to_string();
        let wrapped_script = format!(
            "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin && {}",
            script
        );

        let mut bwrap = Command::new("bwrap");
        bwrap.args([
            "--bind",
            &rootfs_str,
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
            "--ro-bind",
            "/etc/resolv.conf",
            "/etc/resolv.conf",
            "--unshare-user",
            "--uid",
            "0",
            "--gid",
            "0",
            "--share-net",
            "--die-with-parent",
            "/usr/bin/bash",
            "-c",
            &wrapped_script,
        ]);
        let output = run_step(&mut bwrap, step, Stop::KillGroup)
            .await
            .map_err(|e| match e {
                SandboxError::Io(e) => {
                    SandboxError::RootfsSetupFailed(format!("Failed to run bwrap: {e}"))
                }
                e => e,
            })?;

        if output.exit_code == 0 {
            Ok(output.stdout)
        } else {
            Err(SandboxError::RootfsSetupFailed(format!(
                "bwrap command failed: stdout={}, stderr={}",
                output.stdout, output.stderr
            )))
        }
    }

    /// Download a file from URL to destination, streaming the body to disk.
    ///
    /// `expected_sha256` is REQUIRED: the body must match the pinned
    /// lowercase-hex SHA-256 (an empty pin is refused up front — unverifiable
    /// artifacts are refused, proot.rs contract). Making the pin a required
    /// argument means a caller cannot accidentally drop verification by
    /// passing `None` — the compile fails instead (jtomek's review on #625:
    /// every call-site pin could be set to `None` with all tests still
    /// green). The body streams into a sibling `.part` file in bounded
    /// memory (the ALARM rootfs is ~800 MB) while being hashed
    /// incrementally; the hash is checked after the stream and only then is
    /// the file renamed to `dest` (verify-then-publish, the `proot.rs`
    /// ordering). An interrupted or refused run leaves no unverified and no
    /// half-written file at `dest`.
    pub(super) async fn download_file(
        &self,
        url: &str,
        dest: &Path,
        expected_sha256: &str,
    ) -> SandboxResult<()> {
        tracing::debug!("Downloading {} to {}", url, dest.display());

        if expected_sha256.is_empty() {
            return Err(SandboxError::Download(
                "no pinned SHA-256; refusing to use an unverified artifact (see #624)".into(),
            ));
        }

        // reqwest::get has no timeout: a stalled mirror would hang first-run
        // forever (the proot.rs #294 hang). Bound the CONNECT here and the
        // IDLE time between chunks below — a fixed whole-request cap is
        // deliberately NOT used, it would kill a slow-but-healthy 800 MB
        // download on a weak link.
        const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
        const CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
        let client = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .map_err(|e| SandboxError::Download(e.to_string()))?;
        let response = tokio::time::timeout(CHUNK_IDLE_TIMEOUT, client.get(url).send())
            .await
            .map_err(|_| {
                SandboxError::Download(format!(
                    "no response within {}s: {}",
                    CHUNK_IDLE_TIMEOUT.as_secs(),
                    url
                ))
            })?
            .map_err(|e| SandboxError::Download(format!("Failed to download {}: {}", url, e)))?;

        if !response.status().is_success() {
            return Err(SandboxError::Download(format!(
                "HTTP error downloading {}: {}",
                url,
                response.status()
            )));
        }

        if let Some(parent) = dest.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }

        // Stream into a sibling `.part` file: bounded memory, and `dest`
        // only ever appears via the final rename.
        let part = dest.with_file_name(format!(
            "{}.part",
            dest.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        ));
        let mut file = tokio::fs::File::create(&part).await?;
        let mut hasher = Sha256::new();

        let mut stream = response;
        loop {
            let next = match tokio::time::timeout(CHUNK_IDLE_TIMEOUT, stream.chunk()).await {
                Ok(Ok(next)) => next,
                Ok(Err(e)) => return Err(SandboxError::Download(e.to_string())),
                Err(_) => {
                    return Err(SandboxError::Download(format!(
                        "download stalled (no data for {}s): {}",
                        CHUNK_IDLE_TIMEOUT.as_secs(),
                        url
                    )))
                }
            };
            let chunk = match next {
                Some(chunk) => chunk,
                None => break,
            };
            hasher.update(&chunk);
            file.write_all(&chunk).await?;
        }
        // Make the `.part` durable before it can be promoted to `dest`.
        file.flush().await?;
        file.sync_all().await?;
        drop(file);

        // Pinned artifacts are checked before publish: a mismatch removes
        // the `.part` and never creates `dest` (refuse unverified).
        {
            let actual = format!("{:x}", hasher.finalize());
            if !actual.eq_ignore_ascii_case(expected_sha256) {
                let _ = tokio::fs::remove_file(&part).await;
                return Err(SandboxError::Download(format!(
                    "SHA-256 mismatch: expected {expected_sha256}, got {actual}"
                )));
            }
            tracing::debug!("SHA-256 verified for {}", url);
        }

        tokio::fs::rename(&part, dest).await?;

        Ok(())
    }
}

/// Run the `tar` command that unpacks the root filesystem.
async fn extract(tar: &mut Command) -> SandboxResult<ChildOutput> {
    run_step(tar, EXTRACT, Stop::KillGroup)
        .await
        .map_err(|e| match e {
            SandboxError::Io(e) => {
                SandboxError::RootfsSetupFailed(format!("Failed to extract rootfs: {e}"))
            }
            e => e,
        })
}

/// Unpack the root filesystem with `tar`, which writes it to `into`.
///
/// Any error from tar is a failure. Both pinned archives unpack with exit code 0
/// through [`unpack_archive`], and when a write fails tar leaves that file
/// incomplete and goes on with the next one (pick#721). A partial tree is
/// removed, so that it does not keep the disk full.
async fn unpack(tar: &mut Command, into: &Path) -> SandboxResult<()> {
    let result = extract(tar).await.and_then(|output| {
        if output.exit_code == 0 {
            return Ok(());
        }
        Err(SandboxError::RootfsSetupFailed(format!(
            "could not unpack the root filesystem (tar exit code {}): {}",
            output.exit_code,
            first_tar_error(&output.stderr)
        )))
    });
    if result.is_err() {
        RootfsManager::force_remove_dir_all(into);
    }
    result
}

/// A folder that both pinned archives pack read-only (0555) with files inside
/// it. Creating it also creates the folders above it, up to the root of the
/// tree, so those stay writable as well.
const READ_ONLY_DIR: &str = "etc/ca-certificates/extracted/cadir";

/// Unpack `tarball` in `parent`. Its root filesystem ends up at `tree`.
///
/// tar must be able to write into [`READ_ONLY_DIR`]. For an ordinary user, GNU
/// tar adds the write permission by itself and `--delay-directory-restore` takes
/// it away last. For root it does not, because root can usually write anywhere.
/// Root in a container without `CAP_DAC_OVERRIDE` cannot, which is how the Helm
/// chart's `full` profile runs. So create the folder first, and have tar keep
/// its mode.
async fn unpack_archive(tarball: &Path, parent: &Path, tree: &Path) -> SandboxResult<()> {
    tokio::fs::create_dir_all(tree.join(READ_ONLY_DIR)).await?;
    let mut tar = Command::new("tar");
    tar.args(["--delay-directory-restore", "--no-overwrite-dir", "-xaf"])
        .arg(tarball)
        .arg("-C")
        .arg(parent)
        .arg("--no-same-owner");
    unpack(&mut tar, tree).await
}

/// The first error in tar's stderr. A full disk gives one line per file, and
/// both archives make GNU tar print a harmless note about a header keyword.
fn first_tar_error(stderr: &str) -> &str {
    stderr
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.contains("Ignoring unknown extended header"))
        .unwrap_or("tar printed no error")
}

/// The proot command line for a setup step.
fn proot_command(
    proot: &Path,
    kill_on_exit: bool,
    rootfs: &Path,
    script: &str,
    binds: Binds,
) -> Command {
    let mut command = Command::new(proot);
    // End the step when its script ends. proot otherwise waits for every
    // process the script left behind, such as the gpg-agent that pacman-key
    // starts, and that one never exits (pick#719).
    if kill_on_exit {
        command.arg("--kill-on-exit");
    }
    command.arg("-0"); // Fake root privileges
    command.arg("-r").arg(rootfs);
    // Bind the pieces the step needs from the host: pacman's commit reads
    // /etc/mtab -> /proc, and every mirror fetch needs DNS (the bootstrap ships
    // a comment-only resolv.conf). See Binds for why gpg/keygen steps get
    // nothing.
    command.args(match binds {
        Binds::None => &[][..],
        Binds::Resolv => &["-b", "/etc/resolv.conf"][..],
        Binds::Full => &["-b", "/proc", "-b", "/dev", "-b", "/etc/resolv.conf"][..],
    });
    command.args([
        "-w",
        "/root",
        // Fixed guest PATH: without this the guest inherits the host's PATH,
        // which on hosts like NixOS points at store paths that do not exist
        // inside the rootfs - every pacman invocation then fails "command not
        // found" and the (tolerated-failure) first-boot steps silently skip.
        "/usr/bin/env",
        // -i: a clean environment. Inheriting host vars like LD_LIBRARY_PATH
        // into a foreign rootfs makes the guest's own binaries load the host's
        // libraries (gpg-agent hung forever on a NixOS host until this was
        // cleared).
        "-i",
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME=/root",
        "/bin/bash",
        "-c",
        script,
    ]);
    command
}

/// Lowercase hex SHA-256 of `bytes`.
#[cfg(test)]
fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Verify `bytes` against a pinned lowercase-hex SHA-256. An empty pin or a
/// mismatch is an error: unverified artifacts are refused (proot.rs contract).
#[cfg(test)]
fn check_sha256(bytes: &[u8], expected: &str) -> SandboxResult<()> {
    if expected.is_empty() {
        return Err(SandboxError::Download(
            "no pinned SHA-256; refusing to use an unverified artifact (see #624)".into(),
        ));
    }
    let actual = sha256_hex(bytes);
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(SandboxError::Download(format!(
            "SHA-256 mismatch: expected {expected}, got {actual}"
        )));
    }
    Ok(())
}

/// Decide whether a cached download at `path` may be reused.
///
/// The cached file must verify against the (required) pin; a missing,
/// corrupt, or unverified file (a truncated download, or a leftover of the
/// old plaintext-HTTP fetch) is removed so the caller re-downloads. The pin
/// is a required argument so dropping verification fails to compile rather
/// than silently trusting a file (jtomek's review on #625).
///
/// The file is streamed through the hasher in bounded memory — the ALARM
/// rootfs is ~800 MB and `tokio::fs::read` would buffer all of it.
pub(super) async fn usable_cache(path: &Path, pin: &str) -> bool {
    use tokio::io::AsyncReadExt;

    let mut file = match tokio::fs::File::open(path).await {
        Ok(file) => file,
        Err(_) => return false,
    };

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        match file.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => {
                tracing::warn!(
                    "Cached rootfs at {} could not be read for the pin check — re-downloading",
                    path.display()
                );
                let _ = tokio::fs::remove_file(path).await;
                return false;
            }
        }
    }

    if format!("{:x}", hasher.finalize()).eq_ignore_ascii_case(pin) {
        true
    } else {
        tracing::warn!(
            "Cached rootfs at {} failed the pinned SHA-256 check — re-downloading",
            path.display()
        );
        let _ = tokio::fs::remove_file(path).await;
        false
    }
}

/// Write a file at `path` that passes for a whole program.
#[cfg(test)]
pub(super) fn write_whole_elf(path: &Path) {
    let mut elf = vec![0u8; 128];
    elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
    elf[0x28] = 64; // section header table offset
    elf[0x3a] = 64; // size of one entry
    elf[0x3c] = 1; // number of entries
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, elf).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A manager whose rootfs is complete as far as Pick can tell.
    fn ready_rootfs() -> (tempfile::TempDir, RootfsManager) {
        let dir = tempfile::tempdir().unwrap();
        let config = SandboxConfig {
            data_dir: dir.path().to_path_buf(),
            ..SandboxConfig::default()
        };
        for file in ["bin/bash", "usr/bin/pacman", "usr/lib/libc.so.6"] {
            write_whole_elf(&config.rootfs_dir().join(file));
        }
        std::fs::write(config.rootfs_dir().join(".rootfs_version"), "1\n").unwrap();
        (dir, RootfsManager::new(config))
    }

    /// Cut the file at `path` to `len` bytes, as a write to a full disk does.
    fn cut(path: &Path, len: u64) {
        let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_len(len).unwrap();
    }

    /// The state from pick#721: an older build marked a rootfs complete after
    /// the disk filled up while it was unpacked.
    #[test]
    fn a_marked_rootfs_with_a_broken_program_is_not_ready() {
        for file in ["bin/bash", "usr/bin/pacman", "usr/lib/libc.so.6"] {
            for len in [0, 32, 127] {
                let (_dir, manager) = ready_rootfs();
                cut(&manager.config.rootfs_dir().join(file), len);
                assert!(!manager.is_ready(), "{file} cut to {len} bytes");
            }
        }
        let (_dir, manager) = ready_rootfs();
        assert!(manager.is_ready());
    }

    /// tar goes on after a failed write and exits 2 at the end.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_unpack_is_an_error_and_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let into = dir.path().join("rootfs");
        let run = |code: i32| {
            let mut tar = Command::new("sh");
            tar.arg("-c").arg(format!(
                "mkdir -p '{0}/usr/bin' && : > '{0}/usr/bin/bash'
                 echo \"tar: Ignoring unknown extended header keyword 'x'\" >&2
                 echo 'tar: usr/bin/bash: Cannot write: No space left on device' >&2
                 echo 'tar: usr/bin/env: Cannot write: No space left on device' >&2
                 exit {code}",
                into.display()
            ));
            tar
        };

        let error = unpack(&mut run(2), &into).await.unwrap_err().to_string();
        assert!(
            error.ends_with("tar: usr/bin/bash: Cannot write: No space left on device"),
            "{error}"
        );
        assert!(!into.exists());

        unpack(&mut run(0), &into).await.unwrap();
        assert!(into.exists());
    }

    /// Root without `CAP_DAC_OVERRIDE` cannot write into a 0555 folder. The mode
    /// is checked too, because any other user can unpack the archive either way.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_read_only_folder_is_writable_while_it_is_unpacked() {
        use std::os::unix::fs::PermissionsExt;

        for wrapper in ["root.x86_64", "."] {
            let dir = tempfile::tempdir().unwrap();
            let packed = dir.path().join("packed");
            let cadir = packed.join(wrapper).join(READ_ONLY_DIR);
            std::fs::create_dir_all(&cadir).unwrap();
            std::fs::write(cadir.join("ca.pem"), "ca").unwrap();
            std::os::unix::fs::symlink("ca.pem", cadir.join("99e1b953.0")).unwrap();
            std::fs::set_permissions(&cadir, PermissionsExt::from_mode(0o555)).unwrap();

            let tarball = dir.path().join("archive.tar.gz");
            let packed_ok = std::process::Command::new("tar")
                .arg("-czf")
                .arg(&tarball)
                .arg("-C")
                .arg(&packed)
                .arg(wrapper)
                .status()
                .unwrap();
            assert!(packed_ok.success());
            // So that the temp folder can be removed.
            std::fs::set_permissions(&cadir, PermissionsExt::from_mode(0o755)).unwrap();

            let parent = dir.path().join("out");
            std::fs::create_dir(&parent).unwrap();
            let tree = parent.join(wrapper);
            unpack_archive(&tarball, &parent, &tree).await.unwrap();

            let unpacked = tree.join(READ_ONLY_DIR);
            assert_eq!(std::fs::read(unpacked.join("99e1b953.0")).unwrap(), b"ca");
            let mode = std::fs::metadata(&unpacked).unwrap().permissions().mode();
            assert_eq!(mode & 0o200, 0o200, "{wrapper}: {mode:o}");
        }
    }

    /// The disk can also be full when the marker itself is written.
    #[test]
    fn an_empty_marker_does_not_count() {
        let (_dir, manager) = ready_rootfs();
        cut(&manager.config.rootfs_dir().join(".rootfs_version"), 0);
        assert!(!manager.is_ready());
    }

    /// pacman rewrites these files when it upgrades them. A check at that
    /// moment must not send a working rootfs through setup, which deletes it.
    #[test]
    fn a_rootfs_that_was_ready_stays_ready_while_a_file_is_rewritten() {
        let (_dir, manager) = ready_rootfs();
        assert!(manager.is_ready());
        cut(&manager.config.rootfs_dir().join("bin/bash"), 0);
        assert!(manager.is_ready());
    }

    /// A directory in place of the program cannot be read.
    #[test]
    fn a_read_error_does_not_condemn_a_working_rootfs() {
        let (_dir, manager) = ready_rootfs();
        let bash = manager.config.rootfs_dir().join("bin/bash");
        std::fs::remove_file(&bash).unwrap();
        std::fs::create_dir(&bash).unwrap();
        assert!(manager.is_ready());

        // The check was not settled by that, so real damage is still found.
        std::fs::remove_dir(&bash).unwrap();
        std::fs::write(&bash, "").unwrap();
        assert!(!manager.is_ready());
    }

    #[tokio::test]
    async fn only_a_usable_rootfs_is_marked_complete() {
        let (_dir, manager) = ready_rootfs();
        let rootfs = manager.config.rootfs_dir();
        let marker = rootfs.join(".rootfs_version");
        std::fs::remove_file(&marker).unwrap();

        cut(&rootfs.join("usr/lib/libc.so.6"), 32);
        assert!(mark_complete(&rootfs).await.is_err());
        assert!(!marker.exists());

        write_whole_elf(&rootfs.join("usr/lib/libc.so.6"));
        mark_complete(&rootfs).await.unwrap();
        assert!(manager.is_ready());
    }

    fn args(command: &Command) -> Vec<String> {
        command
            .as_std()
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    /// proot treats what follows the first non-option as the guest command, so
    /// the flag has to come first.
    #[test]
    fn setup_steps_end_proot_with_their_script() {
        let build = |kill_on_exit| {
            args(&proot_command(
                Path::new("proot"),
                kill_on_exit,
                Path::new("/rootfs"),
                "true",
                Binds::Resolv,
            ))
        };

        assert_eq!(build(true)[0], "--kill-on-exit");
        assert_eq!(build(true)[1..], build(false));
        assert!(!build(false).contains(&"--kill-on-exit".to_string()));
    }

    #[test]
    fn only_a_time_limit_stops_the_search_for_a_working_backend() {
        let exited = |exit_code| {
            Ok(ChildOutput {
                stdout: "out".to_string(),
                stderr: String::new(),
                exit_code,
                timed_out: false,
            })
        };
        let not_installed = SandboxError::Io(std::io::ErrorKind::NotFound.into());
        let timed_out = SandboxError::SetupStepTimedOut {
            step: "a step",
            seconds: 1,
        };

        assert_eq!(succeeded(exited(0)).unwrap().as_deref(), Some("out"));
        assert_eq!(succeeded(exited(1)).unwrap(), None);
        assert_eq!(succeeded(Err(not_installed)).unwrap(), None);
        assert!(matches!(
            succeeded(Err(timed_out)),
            Err(SandboxError::SetupStepTimedOut { .. })
        ));
    }

    /// A tool call that gives up must not abort the setup it started, and no
    /// second setup may start while the first one runs.
    #[tokio::test]
    async fn setup_goes_on_under_its_lock_when_the_caller_gives_up() {
        static LOCK: Mutex<()> = Mutex::const_new(());
        let (finish, finished) = tokio::sync::oneshot::channel::<()>();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let work = {
            let done = done.clone();
            async move {
                finished.await.expect("the setup was not aborted");
                done.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            }
        };

        let caller = run_detached(LOCK.lock().await, work);
        assert!(tokio::time::timeout(Duration::from_millis(50), caller)
            .await
            .is_err());
        assert!(LOCK.try_lock().is_err(), "the lock was released early");

        finish.send(()).expect("the setup still runs");
        let _lock = tokio::time::timeout(Duration::from_secs(20), LOCK.lock())
            .await
            .expect("the lock is released when the setup ends");
        assert!(done.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_failed_setup_is_remembered() {
        // A data dir under a regular file fails at once, before any download.
        let file = tempfile::NamedTempFile::new().unwrap();
        let manager = RootfsManager::new(SandboxConfig {
            data_dir: file.path().join("sandbox"),
            ..SandboxConfig::default()
        });
        assert_eq!(manager.last_failure(), None);

        let error = manager.ensure_rootfs().await.unwrap_err();

        assert_eq!(manager.last_failure(), Some(error.to_string()));
    }

    /// Needs the network: downloads the pinned proot, and runs steps on this
    /// machine's own root filesystem.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "downloads the pinned proot release"]
    async fn a_daemon_left_by_a_step_does_not_hold_up_the_real_proot() {
        let dir = tempfile::tempdir().unwrap();
        let config = SandboxConfig {
            data_dir: dir.path().to_path_buf(),
            ..SandboxConfig::default()
        };
        let (proot, kill_on_exit) = super::super::proot::ProotExecutor::proot_for_setup(&config)
            .await
            .unwrap();
        assert!(kill_on_exit, "{} lacks the flag", proot.display());
        let step = |seconds| SetupStep {
            name: "a step",
            limit: Duration::from_secs(seconds),
        };
        let run = |script: String, seconds| {
            let mut command =
                proot_command(&proot, kill_on_exit, Path::new("/"), &script, Binds::None);
            async move { run_step(&mut command, step(seconds), Stop::QuitFirst).await }
        };
        // The daemon has its own session, as gpg-agent does.
        let daemon = "setsid sleep 4242 >/dev/null 2>&1 &";

        let output = run(format!("{daemon} exit 3"), 30).await.unwrap();
        assert_eq!(output.exit_code, 3);

        let stuck = run(format!("{daemon} sleep 4242"), 2).await;
        assert!(matches!(stuck, Err(SandboxError::SetupStepTimedOut { .. })));

        let left = std::process::Command::new("sh")
            .args([
                "-c",
                "ps -eo stat=,args= | grep '[s]leep 4242' | grep -v '^Z'",
            ])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&left.stdout), "");
    }

    /// Needs the network and about 5 GB: the whole first setup.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "downloads and updates the whole root filesystem"]
    async fn a_fresh_setup_finishes() {
        let dir = tempfile::tempdir().unwrap();
        let config = SandboxConfig {
            data_dir: dir.path().to_path_buf(),
            ..SandboxConfig::default()
        };

        RootfsManager::new(config.clone())
            .ensure_rootfs()
            .await
            .unwrap();

        assert!(RootfsManager::new(config).is_ready());
    }

    #[cfg(unix)]
    fn rootfs_with_etc() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path().join("rootfs");
        std::fs::create_dir_all(rootfs.join("etc")).unwrap();
        (tmp, rootfs)
    }

    #[cfg(unix)]
    #[test]
    fn a_resolv_conf_link_with_no_target_becomes_an_empty_file() {
        let (_tmp, rootfs) = rootfs_with_etc();
        let path = rootfs.join("etc/resolv.conf");
        std::os::unix::fs::symlink("/run/systemd/resolve/resolv.conf", &path).unwrap();

        replace_resolv_conf_link(&rootfs);

        let meta = std::fs::symlink_metadata(&path).unwrap();
        assert!(meta.file_type().is_file(), "still not a regular file");
        assert_eq!(meta.len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn replacing_a_resolv_conf_link_leaves_its_target_alone() {
        let (tmp, rootfs) = rootfs_with_etc();
        let target = tmp.path().join("target.conf");
        std::fs::write(&target, "nameserver 192.0.2.1\n").unwrap();
        let path = rootfs.join("etc/resolv.conf");
        std::os::unix::fs::symlink(&target, &path).unwrap();

        replace_resolv_conf_link(&rootfs);

        assert!(std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_file());
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "nameserver 192.0.2.1\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_regular_resolv_conf_is_kept_as_it_is() {
        let (_tmp, rootfs) = rootfs_with_etc();
        let path = rootfs.join("etc/resolv.conf");
        std::fs::write(&path, "# kept\n").unwrap();

        replace_resolv_conf_link(&rootfs);

        assert_eq!(std::fs::read_to_string(&path).unwrap(), "# kept\n");
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_resolv_conf_is_not_created() {
        let (_tmp, rootfs) = rootfs_with_etc();

        replace_resolv_conf_link(&rootfs);

        assert!(std::fs::symlink_metadata(rootfs.join("etc/resolv.conf")).is_err());
    }

    #[test]
    fn x86_64_bootstrap_archive_has_wrapper_dir_aarch64_is_flat() {
        // The x86_64 Arch bootstrap tarball extracts into a `root.x86_64/`
        // wrapper dir that must then be moved up. The ALARM aarch64 tarball
        // extracts flat (no wrapper), so no move is needed.
        assert_eq!(extracted_subdir_for(false), Some("root.x86_64"));
        assert_eq!(extracted_subdir_for(true), None);
    }

    #[test]
    fn rootfs_download_urls_are_https() {
        // #624: every URL handed to download_file must be HTTPS. The ALARM
        // rootfs moved from plaintext http://os.archlinuxarm.org to a pinned
        // release asset; this keeps it (and any future URL) honest.
        for url in [
            ARCH_BOOTSTRAP_URL,
            BLACKARCH_STRAP_URL,
            arch::ALARM_AARCH64_ROOTFS,
            super::super::wsl::ARCHWSL_ROOTFS_URL,
        ] {
            assert!(url.starts_with("https://"), "not HTTPS: {url}");
        }
    }

    #[tokio::test]
    async fn download_file_mismatched_pin_leaves_no_file() {
        // Review (625): skipping the verify step, or leaving a half-written
        // or unverified file at `dest`, must be caught. Serve a fixed body
        // from a local listener; a wrong pin is refused with NOTHING left
        // on disk (`dest` is only ever created by the post-verify rename),
        // the right pin lands the file byte-exact.
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let body: Arc<Vec<u8>> = Arc::new(b"definitely-not-the-pinned-rootfs".to_vec());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let served = Arc::clone(&body);
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = sock.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&buf[..n]);
                    if req.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    served.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
                sock.write_all(&served).await.unwrap();
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("alarm-rootfs.tar.gz");
        let manager = RootfsManager::new(SandboxConfig {
            data_dir: tmp.path().to_path_buf(),
            ..Default::default()
        });

        // Wrong pin: refused, and nothing is left at dest (nor a .part).
        let err = manager
            .download_file(&format!("http://{addr}/rootfs"), &dest, &"0".repeat(64))
            .await
            .unwrap_err();
        assert!(matches!(err, SandboxError::Download(_)), "got: {err:?}");
        assert!(
            !dest.exists(),
            "a mismatched pinned download must leave no file"
        );
        assert!(
            !dest.with_file_name("alarm-rootfs.tar.gz.part").exists(),
            "no stray .part file either"
        );

        // Correct pin: the file lands with exactly the served bytes.
        let good_pin = sha256_hex(&body);
        manager
            .download_file(&format!("http://{addr}/rootfs"), &dest, &good_pin)
            .await
            .unwrap();
        assert_eq!(tokio::fs::read(&dest).await.unwrap(), body.as_slice());
        let _ = server.await;
    }

    #[tokio::test]
    async fn usable_cache_refuses_unverified_file_and_reuses_verified() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("alarm-rootfs.tar.gz");
        let pin = sha256_hex(b"the-pinned-bytes");

        // Missing file: not usable.
        assert!(!usable_cache(&path, &pin).await);

        // Planted (unverified) file: refused AND removed — the attack/tamper
        // case from the review (a planted tarball must not be extracted).
        tokio::fs::write(&path, b"planted").await.unwrap();
        assert!(!usable_cache(&path, &pin).await);
        assert!(!path.exists(), "an unverified cached file must be removed");

        // Verified file: reusable.
        tokio::fs::write(&path, b"the-pinned-bytes").await.unwrap();
        assert!(usable_cache(&path, &pin).await);
    }

    #[test]
    fn alarm_rootfs_pin_is_baked() {
        // Fail in CI rather than ship an unverifiable 829 MB rootfs (proot.rs
        // contract: empty/unbaked pin = refuse).
        let pin = arch::ALARM_AARCH64_ROOTFS_SHA256;
        assert_eq!(pin.len(), 64, "pin must be 64 hex chars: {pin:?}");
        assert!(
            pin.bytes().all(|b| b.is_ascii_hexdigit()) && pin == pin.to_lowercase(),
            "pin must be lowercase hex: {pin:?}"
        );
    }

    #[test]
    fn sandbox_pins_are_baked() {
        // #626: every sandbox download is pinned — fail in CI rather than
        // ship an unverifiable artifact (proot.rs contract).
        for (name, pin) in [
            ("arch bootstrap", ARCH_BOOTSTRAP_SHA256),
            ("blackarch strap.sh", BLACKARCH_STRAP_SHA256),
            (
                "archwsl-fs rootfs",
                super::super::wsl::ARCHWSL_ROOTFS_SHA256,
            ),
            ("alarm aarch64 rootfs", arch::ALARM_AARCH64_ROOTFS_SHA256),
        ] {
            assert_eq!(pin.len(), 64, "{name} pin must be 64 hex chars: {pin:?}");
            assert!(
                pin.bytes().all(|b| b.is_ascii_hexdigit()) && pin == pin.to_lowercase(),
                "{name} pin must be lowercase hex: {pin:?}"
            );
        }
    }

    #[test]
    fn bootstrap_url_is_a_dated_archive_copy() {
        // A pin is only meaningful against an immutable URL — the bootstrap
        // must stay on a dated archive copy, never a rolling mirror path.
        assert!(
            ARCH_BOOTSTRAP_URL.contains("/iso/")
                && !ARCH_BOOTSTRAP_URL.contains("/latest/")
                && ARCH_BOOTSTRAP_URL.contains("archlinux.org/iso/2"),
            "bootstrap URL must be a dated archive copy: {ARCH_BOOTSTRAP_URL}"
        );
        assert!(
            !ARCH_BOOTSTRAP_URL.contains("/latest/"),
            "rolling URL: {ARCH_BOOTSTRAP_URL}"
        );
    }

    #[test]
    fn sha256_hex_known_vector() {
        // NIST: SHA-256("abc")
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn check_sha256_accepts_match_rejects_mismatch_and_empty_pin() {
        let data = b"rootfs-bytes";
        let pin = sha256_hex(data);
        assert!(check_sha256(data, &pin).is_ok());
        assert!(check_sha256(data, &"0".repeat(64)).is_err());
        assert!(check_sha256(data, "").is_err());
    }
}
