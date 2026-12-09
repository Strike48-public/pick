//! The shell mode the user saved, and the one this process actually uses.
//!
//! They differ when the saved mode is `Proot` but the host has no usable
//! sandbox backend (macOS without Docker, Windows without WSL). The UI then
//! runs in `Native` so commands do not all fail, but only for this session:
//! settings keep `Proot`, so the sandbox comes back once a backend does.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::config::{resolve_shell_mode, AppSettings, ShellMode};

/// Set while a saved `Proot` runs as `Native` for lack of a backend.
///
/// Separate from the platform sandbox flag, which is always off on Android,
/// where proot shells work anyway.
static NATIVE_FALLBACK: AtomicBool = AtomicBool::new(false);

/// Resolve the mode to run in when a UI opens, and return it.
///
/// Writes the first-run `Proot` preference into `settings`, but never a
/// fallback to `Native`.
pub fn apply_startup_shell_mode(
    settings: &mut AppSettings,
    default_proot: bool,
    sandbox_available: bool,
) -> ShellMode {
    let saved = settings.shell_mode;
    let first_run = settings.last_config.is_none();
    let effective = resolve_shell_mode(saved, default_proot, first_run, sandbox_available);
    if effective == ShellMode::Proot {
        settings.shell_mode = ShellMode::Proot;
    }
    NATIVE_FALLBACK.store(
        settings.shell_mode == ShellMode::Proot && effective == ShellMode::Native,
        Ordering::SeqCst,
    );
    if effective != saved {
        tracing::info!(
            "startup shell mode: {saved:?} -> {effective:?} (default_proot={default_proot}, sandbox_available={sandbox_available})"
        );
    }
    effective
}

/// The mode this process uses for a given saved mode.
pub fn effective_shell_mode(saved: ShellMode) -> ShellMode {
    if NATIVE_FALLBACK.load(Ordering::SeqCst) {
        ShellMode::Native
    } else {
        saved
    }
}

/// Record a mode the user picked. It replaces any fallback in force.
pub fn choose_shell_mode(settings: &mut AppSettings, mode: ShellMode) {
    settings.shell_mode = mode;
    NATIVE_FALLBACK.store(false, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    static LOCK: Mutex<()> = Mutex::new(());

    /// Serialize the tests that touch the process-wide flag, and reset it.
    fn lock() -> MutexGuard<'static, ()> {
        let guard = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        NATIVE_FALLBACK.store(false, Ordering::SeqCst);
        guard
    }

    fn saved(mode: ShellMode) -> AppSettings {
        AppSettings {
            shell_mode: mode,
            ..AppSettings::default()
        }
    }

    #[test]
    fn no_backend_runs_native_but_keeps_proot_saved() {
        let _guard = lock();
        let mut s = saved(ShellMode::Proot);
        assert_eq!(
            apply_startup_shell_mode(&mut s, false, false),
            ShellMode::Native
        );
        assert_eq!(s.shell_mode, ShellMode::Proot);
        assert_eq!(effective_shell_mode(s.shell_mode), ShellMode::Native);

        // The next open, with a backend, is sandboxed again.
        assert_eq!(
            apply_startup_shell_mode(&mut s, false, true),
            ShellMode::Proot
        );
        assert_eq!(effective_shell_mode(s.shell_mode), ShellMode::Proot);
        NATIVE_FALLBACK.store(false, Ordering::SeqCst);
    }

    #[test]
    fn native_picked_by_the_user_survives_an_available_backend() {
        let _guard = lock();
        let mut s = saved(ShellMode::Proot);
        apply_startup_shell_mode(&mut s, false, false);
        choose_shell_mode(&mut s, ShellMode::Native);
        assert_eq!(
            apply_startup_shell_mode(&mut s, false, true),
            ShellMode::Native
        );
        assert_eq!(s.shell_mode, ShellMode::Native);
    }

    #[test]
    fn proot_picked_by_the_user_ends_the_fallback() {
        let _guard = lock();
        let mut s = saved(ShellMode::Proot);
        apply_startup_shell_mode(&mut s, false, false);
        choose_shell_mode(&mut s, ShellMode::Proot);
        assert_eq!(effective_shell_mode(s.shell_mode), ShellMode::Proot);
    }

    #[test]
    fn first_run_proot_preference_is_saved_only_with_a_backend() {
        let _guard = lock();
        let mut s = saved(ShellMode::Native);
        apply_startup_shell_mode(&mut s, true, false);
        assert_eq!(s.shell_mode, ShellMode::Native);
        apply_startup_shell_mode(&mut s, true, true);
        assert_eq!(s.shell_mode, ShellMode::Proot);
    }
}
