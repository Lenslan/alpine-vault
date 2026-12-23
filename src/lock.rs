use anyhow::{anyhow, bail, Context, Result};
use fs2::FileExt;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

/// Exclusive RAII advisory file lock preventing concurrent `alpine-vault` runs.
#[derive(Debug)]
pub struct FileLock {
    file: File,
    path: PathBuf,
}

enum LockAttemptError {
    Contended(PathBuf),
    Io(io::Error),
}

fn is_lock_contended(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::WouldBlock {
        return true;
    }
    let contended = fs2::lock_contended_error();
    err.raw_os_error().is_some() && err.raw_os_error() == contended.raw_os_error()
}

fn ensure_safe_fallback_lock_dir(dir: &Path) -> io::Result<()> {
    if let Ok(sym_meta) = fs::symlink_metadata(dir) {
        if sym_meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to use fallback lock directory '{}' because it is a symbolic link",
                    dir.display()
                ),
            ));
        }
        if !sym_meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "fallback lock directory '{}' exists and is not a directory",
                    dir.display()
                ),
            ));
        }
    } else {
        fs::create_dir_all(dir)?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to use fallback lock directory '{}' because it is a symbolic link",
                    dir.display()
                ),
            ));
        }
        if let Some(my_uid) = crate::platform::current_effective_uid() {
            if meta.uid() != my_uid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to use fallback lock directory '{}' owned by UID {} (expected UID {})",
                        dir.display(),
                        meta.uid(),
                        my_uid
                    ),
                ));
            }
        }
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn try_acquire_at(path: &Path) -> std::result::Result<FileLock, LockAttemptError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(LockAttemptError::Io)?;
        }
    }

    if let Ok(sym_meta) = fs::symlink_metadata(path) {
        if sym_meta.file_type().is_symlink() {
            return Err(LockAttemptError::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to open lock file '{}' because it is a symbolic link",
                    path.display()
                ),
            )));
        }
    }

    let mut opts = OpenOptions::new();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path).map_err(LockAttemptError::Io)?;

    match file.try_lock_exclusive() {
        Ok(()) => Ok(FileLock {
            file,
            path: path.to_path_buf(),
        }),
        Err(err) if is_lock_contended(&err) => {
            Err(LockAttemptError::Contended(path.to_path_buf()))
        }
        Err(err) => Err(LockAttemptError::Io(err)),
    }
}

fn acquire_with<F>(primary: &Path, fallback: &Path, mut try_acquire: F) -> Result<FileLock>
where
    F: FnMut(&Path) -> std::result::Result<FileLock, LockAttemptError>,
{
    match try_acquire(primary) {
        Ok(lock) => Ok(lock),
        Err(LockAttemptError::Contended(p)) => {
            bail!(
                "another alpine-vault instance is already running (lock held: {})",
                p.display()
            );
        }
        Err(LockAttemptError::Io(primary_err)) => {
            // L2: Use `symlink_metadata` (not `Path::exists`) so a dangling symlink planted at the
            // primary lock path still triggers a hard refusal instead of silently falling back.
            if primary_err.kind() == io::ErrorKind::PermissionDenied
                && fs::symlink_metadata(primary).is_ok()
            {
                bail!(
                    "cannot open primary lock '{}' (permission denied — lock path already exists or is a symbolic link, likely owned by another user such as root; run as the same user or remove the symlink)",
                    primary.display()
                );
            }
            if primary == fallback {
                return Err(anyhow!(
                    "failed to acquire lock at '{}': {primary_err}",
                    primary.display()
                ));
            }
            tracing::debug!(
                primary = %primary.display(),
                fallback = %fallback.display(),
                error = %primary_err,
                "failed to open primary lock path, falling back"
            );
            if let Some(fb_parent) = fallback.parent().filter(|p| !p.as_os_str().is_empty()) {
                if let Err(dir_err) = ensure_safe_fallback_lock_dir(fb_parent) {
                    return Err(anyhow!(
                        "failed to acquire lock at primary '{}' ({primary_err}) and fallback '{}' ({dir_err})",
                        primary.display(),
                        fallback.display()
                    ));
                }
            }
            match try_acquire(fallback) {
                Ok(lock) => Ok(lock),
                Err(LockAttemptError::Contended(p)) => {
                    bail!(
                        "another alpine-vault instance is already running (lock held: {})",
                        p.display()
                    );
                }
                Err(LockAttemptError::Io(fallback_err)) => Err(anyhow!(
                    "failed to acquire lock at primary '{}' ({primary_err}) and fallback '{}' ({fallback_err})",
                    primary.display(),
                    fallback.display()
                )),
            }
        }
    }
}

impl FileLock {
    /// Acquires an exclusive lock at `primary`, falling back to `fallback` when `primary`
    /// cannot be created (e.g. missing or unwritable parent directory such as `/run` for a
    /// non-root user, or read-only filesystem) and `primary != fallback`.
    ///
    /// If the lock is already held by another process, or if `primary` already exists and
    /// opening it fails with `PermissionDenied` (indicating another user such as root owns
    /// the existing lock file), returns an error immediately without falling back to avoid
    /// split-brain concurrency.
    pub fn acquire(primary: &Path, fallback: &Path) -> Result<Self> {
        acquire_with(primary, fallback, try_acquire_at)
    }

    /// Returns the filesystem path of the acquired lock file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

static GLOBAL_FLAG: OnceLock<ShutdownFlag> = OnceLock::new();

/// Returns `true` if a process-wide termination signal (SIGINT/SIGTERM) has been requested.
pub fn is_shutdown_requested() -> bool {
    GLOBAL_FLAG.get().is_some_and(ShutdownFlag::is_requested)
}

/// Returns `true` if an immediate emergency abort (e.g. FUSE mount loss in `direct-cloud` mode)
/// has been requested, signaling child runners to skip graceful SIGTERM wait and SIGKILL immediately.
pub fn is_immediate_shutdown_requested() -> bool {
    GLOBAL_FLAG
        .get()
        .is_some_and(ShutdownFlag::is_immediate_requested)
}

/// Thread-safe cooperative cancellation flag driven by OS signals (SIGINT/SIGTERM)
/// and emergency mount-loss abort triggers.
#[derive(Debug, Clone, Default)]
pub struct ShutdownFlag(Arc<AtomicBool>, Arc<AtomicBool>);

impl ShutdownFlag {
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)))
    }

    pub fn request(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn request_immediate(&self) {
        self.1.store(true, Ordering::SeqCst);
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_requested(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    pub fn is_immediate_requested(&self) -> bool {
        self.1.load(Ordering::SeqCst)
    }

    /// Installs a process-wide Ctrl-C / termination signal handler wired to a shared
    /// `ShutdownFlag`. Safe to call more than once (subsequent calls reuse the same flag).
    pub fn install_signal_handler() -> Result<ShutdownFlag> {
        static INSTALLED: Mutex<bool> = Mutex::new(false);

        let flag = GLOBAL_FLAG.get_or_init(ShutdownFlag::new).clone();
        let mut installed = INSTALLED.lock().unwrap_or_else(|e| e.into_inner());
        if *installed {
            return Ok(flag);
        }

        let flag_for_handler = flag.clone();
        match ctrlc::set_handler(move || {
            flag_for_handler.request();
        }) {
            Ok(()) => {
                *installed = true;
                Ok(flag)
            }
            Err(ctrlc::Error::MultipleHandlers) => {
                tracing::debug!("signal handler was already installed; reusing ShutdownFlag");
                *installed = true;
                Ok(flag)
            }
            Err(err) => Err(err).context("failed to install termination signal handler"),
        }
    }
}

/// Returns available disk space in GiB for the filesystem containing `path`.
///
/// If `path` does not yet exist, walks up to the nearest existing ancestor directory.
pub fn available_space_gib(path: &Path) -> Result<u64> {
    let mut current: Option<&Path> = Some(path);
    let existing = loop {
        match current {
            Some(p) if p.exists() => break p,
            Some(p) => current = p.parent().filter(|parent| !parent.as_os_str().is_empty()),
            None => {
                bail!(
                    "could not find an existing ancestor directory for '{}'",
                    path.display()
                );
            }
        }
    };

    let bytes = fs2::available_space(existing).with_context(|| {
        format!(
            "failed to query available disk space for '{}'",
            existing.display()
        )
    })?;

    Ok(bytes / (1024 * 1024 * 1024))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_file_lock_prevents_concurrent_acquisition_and_releases_on_drop() {
        let dir = tempdir().expect("create tempdir");
        let primary = dir.path().join("alpine-vault.lock");
        let fallback = dir.path().join("fallback.lock");

        let lock = FileLock::acquire(&primary, &fallback).expect("first lock should succeed");
        assert_eq!(lock.path(), primary.as_path());

        // Second acquisition must fail with contention error and MUST NOT fall back.
        let err = FileLock::acquire(&primary, &fallback)
            .expect_err("second concurrent lock should fail");
        let msg = err.to_string();
        assert!(
            msg.contains("another alpine-vault instance is already running"),
            "unexpected error message: {msg}"
        );
        assert!(
            !fallback.exists(),
            "fallback lock must not be created when primary lock is contended"
        );

        // Dropping releases the lock so a subsequent acquisition succeeds.
        drop(lock);
        let reacquired =
            FileLock::acquire(&primary, &fallback).expect("lock should succeed after drop");
        assert_eq!(reacquired.path(), primary.as_path());
    }

    #[test]
    fn test_available_space_gib_succeeds_on_tempdir() {
        let dir = tempdir().expect("create tempdir");
        let existing_gib =
            available_space_gib(dir.path()).expect("available space on existing dir");

        // Non-existent nested path walks up to tempdir.
        let nested = dir.path().join("does").join("not").join("exist").join("repo");
        let nested_gib =
            available_space_gib(&nested).expect("available space via existing ancestor");

        // Both are on the same filesystem so values should match (or be within 1 GiB).
        assert!(existing_gib.abs_diff(nested_gib) <= 1);
    }

    #[test]
    fn test_shutdown_flag_toggle_and_clone() {
        let flag = ShutdownFlag::new();
        let cloned = flag.clone();
        assert!(!flag.is_requested());
        assert!(!cloned.is_requested());

        flag.request();
        assert!(flag.is_requested());
        assert!(cloned.is_requested());
    }

    #[test]
    fn test_file_lock_falls_back_when_primary_cannot_be_opened_and_rejects_contention() {
        let dir = tempdir().expect("create tempdir");
        // Create a regular file at `blocker`, so `blocker/alpine-vault.lock` cannot be opened.
        let blocker = dir.path().join("blocker");
        fs::write(&blocker, b"not a directory").expect("write blocker file");
        let primary = blocker.join("alpine-vault.lock");
        let fallback = dir.path().join("fallback.lock");

        let lock = FileLock::acquire(&primary, &fallback).expect("fallback lock should succeed");
        assert_eq!(lock.path(), fallback.as_path());
        assert!(fallback.exists());

        // Contention on the fallback lock must fail cleanly.
        let err = FileLock::acquire(&primary, &fallback)
            .expect_err("contended fallback lock should fail");
        assert!(
            err.to_string()
                .contains("another alpine-vault instance is already running"),
            "unexpected contention error: {err}"
        );
    }

    #[test]
    fn test_file_lock_refuses_fallback_on_existing_primary_permission_denied() {
        let dir = tempdir().expect("create tempdir");
        let primary = dir.path().join("root-owned.lock");
        let fallback = dir.path().join("fallback.lock");
        fs::write(&primary, b"").expect("create lock file");

        // Deterministic check via acquire_with: existing primary + PermissionDenied refuses fallback.
        let det_err = acquire_with(&primary, &fallback, |p| {
            if p == primary {
                Err(LockAttemptError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "simulated root-owned lock file",
                )))
            } else {
                try_acquire_at(p)
            }
        })
        .expect_err("PermissionDenied on existing primary must refuse fallback");
        assert!(
            det_err.to_string().contains("permission denied"),
            "unexpected error: {det_err}"
        );
        assert!(
            !fallback.exists(),
            "fallback lock must NOT be created when existing primary returns PermissionDenied"
        );

        let mut perms = fs::metadata(&primary).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&primary, perms).expect("set readonly");

        // Confirm the OS enforces PermissionDenied for this user (e.g. non-root Unix or Windows).
        let probe_denied = matches!(
            OpenOptions::new().read(true).write(true).open(&primary),
            Err(ref e) if e.kind() == io::ErrorKind::PermissionDenied
        );
        if probe_denied {
            let err = FileLock::acquire(&primary, &fallback)
                .expect_err("PermissionDenied on existing primary must not silently fall back");
            let msg = err.to_string();
            assert!(
                msg.contains("permission denied"),
                "expected permission denied error, got: {msg}"
            );
            assert!(
                !fallback.exists(),
                "fallback lock must NOT be created on existing primary PermissionDenied"
            );
        }

        // Restore writability so TempDir cleanup succeeds on Windows.
        let mut restore_perms = fs::metadata(&primary).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        restore_perms.set_readonly(false);
        let _ = fs::set_permissions(&primary, restore_perms);
    }

    #[test]
    fn test_file_lock_falls_back_when_nonexistent_primary_under_unwritable_dir() {
        let dir = tempdir().expect("create tempdir");
        let unwritable_dir = dir.path().join("unwritable_run");
        fs::create_dir_all(&unwritable_dir).expect("create unwritable_run");
        let primary = unwritable_dir.join("alpine-vault.lock");
        let fallback = dir.path().join("fallback.lock");
        assert!(!primary.exists());

        // Deterministic check via acquire_with: non-existent primary + PermissionDenied falls back.
        let lock = acquire_with(&primary, &fallback, |p| {
            if p == primary {
                Err(LockAttemptError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "simulated unwritable /run directory",
                )))
            } else {
                try_acquire_at(p)
            }
        })
        .expect("non-existent primary under unwritable parent dir should fall back");
        assert_eq!(lock.path(), fallback.as_path());
        assert!(fallback.exists());
        drop(lock);
        let _ = fs::remove_file(&fallback);

        // When primary == fallback, PermissionDenied still errors cleanly.
        let same_err = acquire_with(&primary, &primary, |_| {
            Err(LockAttemptError::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "simulated unwritable /run directory",
            )))
        })
        .expect_err("PermissionDenied must error when primary == fallback");
        assert!(
            same_err.to_string().contains("failed to acquire lock"),
            "unexpected error: {same_err}"
        );

        // Real filesystem test on Unix when running as non-root.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&unwritable_dir, fs::Permissions::from_mode(0o555))
                .expect("chmod 555");
            let probe_denied = matches!(
                OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .write(true)
                    .open(&primary),
                Err(ref e) if e.kind() == io::ErrorKind::PermissionDenied
            );
            if probe_denied {
                let real_lock = FileLock::acquire(&primary, &fallback)
                    .expect("non-root user should fall back when /run-like dir is unwritable");
                assert_eq!(real_lock.path(), fallback.as_path());
                assert!(fallback.exists());
            }
            let _ = fs::set_permissions(&unwritable_dir, fs::Permissions::from_mode(0o755));
        }
    }

    #[test]
    fn test_install_signal_handler_is_idempotent_and_shares_flag() {
        let f1 = ShutdownFlag::install_signal_handler().expect("first install");
        let f2 = ShutdownFlag::install_signal_handler().expect("second install");
        assert!(Arc::ptr_eq(&f1.0, &f2.0));
        assert!(!is_shutdown_requested());
    }

    #[test]
    fn test_shutdown_flag_immediate_sets_both_requested_and_immediate() {
        let flag = ShutdownFlag::new();
        let cloned = flag.clone();
        assert!(!flag.is_requested());
        assert!(!flag.is_immediate_requested());

        flag.request();
        assert!(flag.is_requested());
        assert!(!flag.is_immediate_requested());

        flag.request_immediate();
        assert!(cloned.is_requested());
        assert!(cloned.is_immediate_requested());
    }

    #[test]
    #[cfg(unix)]
    fn test_round6_dangling_symlink_primary_lock_refuses_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let primary = dir.path().join("primary.lock");
        let fallback = dir.path().join("fallback.lock");
        let nonexistent_target = dir.path().join("does-not-exist-target");
        std::os::unix::fs::symlink(&nonexistent_target, &primary).unwrap();
        assert!(!primary.exists(), "dangling symlink must have exists() == false");
        assert!(fs::symlink_metadata(&primary).is_ok());

        let err = FileLock::acquire(&primary, &fallback)
            .expect_err("dangling symlink at primary lock must refuse fallback");
        assert!(err.to_string().contains("permission denied"));
        assert!(!fallback.exists(), "fallback lock must NOT be created");
    }
}
