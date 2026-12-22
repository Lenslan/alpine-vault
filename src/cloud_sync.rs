use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tracing::{debug, info, warn};
use walkdir::WalkDir;

use crate::config::{CloudConfig, VerifyMode};
use crate::platform::{normalize_posix_path, unescape_proc_mount_field, TargetOs};
use crate::runner::{CommandRunner, CommandSpec};

const STREAM_BUF_SIZE: usize = 256 * 1024;
const PROBE_PREFIX: &str = ".alpine-vault-probe";
const MIRROR_OWNER_FILE: &str = ".alpine-vault-mirror-owner";
const PROTECTED_TMP_SUFFIX: &str = ".alpine-vault-tmp";
const MOUNT_CHECK_THROTTLE_INTERVAL: Duration = Duration::from_secs(2);
const MAX_FLUSH_TIMEOUT_SECS: u64 = 3600;
/// Bit 63 of the packed upload watchdog `AtomicU64` marks `flush/sync/close` phase;
/// bits `0..63` hold elapsed milliseconds since upload start. Packing both into one
/// atomic word eliminates torn `(old_ms, new_phase)` reads across weak-memory CPUs.
const PHASE_FLUSH_CLOSE_BIT: u64 = 1u64 << 63;
const PROGRESS_MS_MASK: u64 = !PHASE_FLUSH_CLOSE_BIT;

#[inline]
fn pack_progress(elapsed_ms: u64, flush_close: bool) -> u64 {
    (elapsed_ms & PROGRESS_MS_MASK) | if flush_close { PHASE_FLUSH_CLOSE_BIT } else { 0 }
}

#[inline]
fn unpack_progress(packed: u64) -> (u64, bool) {
    (packed & PROGRESS_MS_MASK, (packed & PHASE_FLUSH_CLOSE_BIT) != 0)
}

thread_local! {
    static FORCE_NEXT_MOUNT_CHECK: Cell<bool> = const { Cell::new(false) };
}

struct ForceMountCheckGuard;

impl ForceMountCheckGuard {
    fn enter() -> Self {
        FORCE_NEXT_MOUNT_CHECK.with(|flag| flag.set(true));
        Self
    }
}

impl Drop for ForceMountCheckGuard {
    fn drop(&mut self) {
        FORCE_NEXT_MOUNT_CHECK.with(|flag| flag.set(false));
    }
}

#[derive(Debug, Clone)]
pub struct MountToken {
    pub mount_root: PathBuf,
    /// Exact mountpoint path matched in `/proc/mounts` or `mount` output (resolving symlinks
    /// once at pre-flight so `DirectCloudMountMonitor` and `assert_mount_still_alive` never
    /// false-positive on symlinked `cloud.mount_root` paths).
    pub matched_mount_root: PathBuf,
    pub target_repo: PathBuf,
    #[cfg(unix)]
    pub dev_id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataSample {
    All,
    Percent(u8),
    Bucket { index: usize, total: usize },
}

/// Parses a Restic `--read-data-subset` expression into a [`DataSample`] policy:
/// - `""` -> [`DataSample::All`]
/// - `"10%"` -> [`DataSample::Percent(10)`] (`"100%"` -> [`DataSample::All`])
/// - `"3/20"` -> [`DataSample::Bucket { index: 3, total: 20 }`]
/// - Size expressions (e.g. `"2G"`) or unrecognized values fall back to [`DataSample::Percent(5)`].
pub fn parse_data_sample(subset: &str) -> DataSample {
    let trimmed = subset.trim();
    if trimmed.is_empty() {
        return DataSample::All;
    }
    if let Some(pct_str) = trimmed.strip_suffix('%') {
        if let Ok(pct) = pct_str.parse::<u8>() {
            if pct >= 100 {
                return DataSample::All;
            }
            if pct >= 1 {
                return DataSample::Percent(pct);
            }
        }
        return DataSample::Percent(5);
    }
    if let Some((n_str, m_str)) = trimmed.split_once('/') {
        if let (Ok(index), Ok(total)) = (n_str.parse::<usize>(), m_str.parse::<usize>()) {
            if total >= 1 && index >= 1 && index <= total {
                return DataSample::Bucket { index, total };
            }
        }
    }
    DataSample::Percent(5)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SyncPlan {
    pub batch1_upload: Vec<String>,
    pub batch2_upload: Vec<String>,
    pub batch3_delete: Vec<String>,
    pub batch4_delete: Vec<String>,
    pub skipped_unchanged: usize,
    pub bytes_to_upload: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SyncStats {
    pub uploaded_files: usize,
    pub uploaded_bytes: u64,
    pub deleted_files: usize,
    pub skipped_files: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct VerifyDiff {
    pub missing_on_remote: Vec<String>,
    pub size_mismatched: Vec<String>,
    pub hash_mismatched: Vec<String>,
    pub extra_on_remote: Vec<String>,
    pub checked_files: usize,
    pub hashed_files: usize,
}

impl VerifyDiff {
    pub fn is_clean(&self) -> bool {
        self.is_clean_with_defer_delete(false)
    }

    pub fn is_clean_with_defer_delete(&self, defer_delete: bool) -> bool {
        self.missing_on_remote.is_empty()
            && self.size_mismatched.is_empty()
            && self.hash_mismatched.is_empty()
            && (defer_delete || self.extra_on_remote.is_empty())
    }
}

/// Sleeps for `duration` in 250ms slices, returning immediately if a termination signal
/// (`SIGINT`/`SIGTERM`) is received so retry backoff and `post_upload_settle_secs` never stall shutdown.
pub fn interruptible_sleep(duration: Duration) {
    let mut remaining = duration;
    while !remaining.is_zero() {
        if crate::lock::is_shutdown_requested() {
            return;
        }
        let step = remaining.min(Duration::from_millis(250));
        std::thread::sleep(step);
        remaining = remaining.saturating_sub(step);
    }
}

/// Runs a potentially blocking FUSE I/O closure on a worker thread guarded by a hard timeout.
pub(crate) fn run_with_timeout<T, F>(timeout_secs: u64, label: &str, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let timeout_secs = timeout_secs.max(1);
    let (tx, rx) = mpsc::channel::<Result<T>>();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    match rx.recv_timeout(Duration::from_secs(timeout_secs)) {
        Ok(res) => res,
        Err(RecvTimeoutError::Timeout) => {
            bail!("{label} timed out after {timeout_secs}s (FUSE mount may be hung)");
        }
        Err(RecvTimeoutError::Disconnected) => {
            bail!("{label} worker thread terminated unexpectedly");
        }
    }
}

/// Parses Linux `/proc/mounts` content and returns `true` iff `mount_root` itself
/// is an exact active non-root mountpoint (ancestor mounts never satisfy this check).
pub fn is_mounted_in_proc_mounts(proc_mounts_content: &str, mount_root: &str) -> bool {
    let norm_root = normalize_posix_path(mount_root);
    if norm_root.is_empty() || norm_root == "/" {
        return false;
    }

    for line in proc_mounts_content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split_whitespace();
        let _device = fields.next();
        let Some(raw_mp) = fields.next() else {
            continue;
        };
        let unescaped = unescape_proc_mount_field(raw_mp);
        let mp = normalize_posix_path(&unescaped);
        if mp.is_empty() || mp == "/" {
            continue;
        }
        if mp == norm_root {
            return true;
        }
    }

    false
}

/// Parses macOS `mount` output (`<src> on <mountpoint> (<opts>)`) and returns `true`
/// iff `mount_root` itself is an exact active non-root mountpoint (ancestor mounts
/// such as `/Volumes/ExtDisk` or `/System/Volumes/Data` never satisfy this check).
pub fn is_mounted_in_macos_mount_output(mount_output: &str, mount_root: &str) -> bool {
    let norm_root = normalize_posix_path(mount_root);
    if norm_root.is_empty() || norm_root == "/" {
        return false;
    }

    for line in mount_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Prefer ` on /` because macOS mountpoints are always absolute paths starting with `/`,
        // avoiding misparses when a FUSE volume source name contains ` on `.
        let after_on = if let Some(idx) = trimmed.find(" on /") {
            &trimmed[idx + 4..]
        } else if let Some(idx) = trimmed.find(" on ") {
            &trimmed[idx + 4..]
        } else {
            continue;
        };
        let Some(opts_idx) = after_on.rfind(" (") else {
            continue;
        };
        let raw_mp = &after_on[..opts_idx];
        let mp = normalize_posix_path(raw_mp);
        if mp.is_empty() || mp == "/" {
            continue;
        }
        if mp == norm_root {
            return true;
        }
    }

    false
}

/// Returns a deterministic per-host fixed probe filename `.alpine-vault-probe-<host_hash8>`
/// so multiple hosts sharing a cloud drive do not collide on the same filename, while each host
/// still overwrites one fixed file (zero recycle-bin churn).
///
/// Prioritizes stable machine-level identifiers ONLY (`/etc/machine-id` ->
/// `/proc/sys/kernel/hostname` -> `/etc/hostname` -> macOS `scutil --get LocalHostName` with a
/// 5s watchdog), falling back to `COMPUTERNAME`/`HOSTNAME` env vars only when no OS-level
/// identifier is available. User env vars (`USER`/`USERNAME`) are intentionally excluded so
/// `sudo`, `crond`, `launchd`, and interactive shells on the same machine always produce the
/// exact same probe filename.
fn host_probe_filename() -> String {
    static CACHED: OnceLock<String> = OnceLock::new();
    CACHED.get_or_init(compute_host_probe_filename).clone()
}

fn compute_host_probe_filename() -> String {
    let mut hasher = Sha256::new();
    let mut found_os_ident = false;

    for path in [
        "/etc/machine-id",
        "/proc/sys/kernel/hostname",
        "/etc/hostname",
    ] {
        if let Ok(content) = fs::read_to_string(path) {
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                hasher.update(path.as_bytes());
                hasher.update(b"=");
                hasher.update(trimmed.as_bytes());
                hasher.update(b"\n");
                found_os_ident = true;
                break;
            }
        }
    }

    #[cfg(target_os = "macos")]
    if !found_os_ident {
        if let Ok(trimmed) = run_with_timeout(5, "macOS scutil LocalHostName probe", || {
            let out = std::process::Command::new("scutil")
                .args(["--get", "LocalHostName"])
                .output()
                .context("failed to execute `scutil --get LocalHostName`")?;
            if !out.status.success() {
                bail!("`scutil --get LocalHostName` exited non-zero");
            }
            let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if name.is_empty() {
                bail!("`scutil --get LocalHostName` returned empty output");
            }
            Ok(name)
        }) {
            hasher.update(b"macos_local_hostname=");
            hasher.update(trimmed.as_bytes());
            hasher.update(b"\n");
            found_os_ident = true;
        } else if let Ok(trimmed) = run_with_timeout(5, "macOS hostname probe", || {
            let out = std::process::Command::new("hostname")
                .output()
                .context("failed to execute `hostname`")?;
            if !out.status.success() {
                bail!("`hostname` exited non-zero");
            }
            let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if name.is_empty() {
                bail!("`hostname` returned empty output");
            }
            Ok(name)
        }) {
            hasher.update(b"macos_hostname=");
            hasher.update(trimmed.as_bytes());
            hasher.update(b"\n");
            found_os_ident = true;
        }
    }

    if !found_os_ident {
        for key in ["COMPUTERNAME", "HOSTNAME"] {
            if let Ok(val) = std::env::var(key) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    hasher.update(key.as_bytes());
                    hasher.update(b"=");
                    hasher.update(trimmed.as_bytes());
                    hasher.update(b"\n");
                    break;
                }
            }
        }
    }

    hasher.update(b"alpine-vault-host-probe-v2");
    let digest = hasher.finalize();
    let mut hash8 = String::with_capacity(8);
    for b in &digest[..4] {
        let _ = write!(&mut hash8, "{b:02x}");
    }
    format!("{PROBE_PREFIX}-{hash8}")
}

/// Computes a deterministic SHA-256 hex owner identifier from `host_id` and normalized `local_repo`
/// for guarding `local-mirror` cloud targets against accidental cross-host sharing.
pub fn compute_mirror_owner_id(host_id: &str, local_repo: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"alpine-vault-mirror-owner-v1\n");
    hasher.update(host_id.trim().as_bytes());
    hasher.update(b"\n");
    hasher.update(normalize_posix_path(local_repo).as_bytes());
    finalize_sha256_hex(hasher)
}

/// Verifies that `remote_repo` is eligible to receive a brand-new `.alpine-vault-mirror-owner`
/// marker for `local_repo`:
/// - If `remote_repo/config` exists, its SHA-256 MUST match `local_repo/config` (preventing a
///   misconfigured alien host from planting its owner marker on another host's pre-existing repo
///   and locking the legitimate owner out).
/// - If `remote_repo/config` does not exist, `remote_repo` MUST not contain unrelated non-ignored
///   files/directories.
fn verify_remote_eligible_for_new_owner_marker(local_repo: &Path, remote_repo: &Path) -> Result<()> {
    let remote_cfg = remote_repo.join("config");
    match fs::metadata(&remote_cfg) {
        Ok(meta) if meta.is_file() => {
            let local_cfg = local_repo.join("config");
            let local_hash = sha256_file(&local_cfg).with_context(|| {
                format!(
                    "failed to read local Restic config '{}' before initializing remote mirror owner marker",
                    local_cfg.display()
                )
            })?;
            let remote_hash = sha256_file(&remote_cfg).with_context(|| {
                format!(
                    "failed to read remote Restic config '{}' before initializing remote mirror owner marker",
                    remote_cfg.display()
                )
            })?;
            if local_hash != remote_hash {
                bail!(
                    "remote repository '{}' has a different Restic 'config' than local repository '{}' (different repo ID / keys); refusing to claim mirror ownership or sync",
                    remote_repo.display(),
                    local_repo.display()
                );
            }
            Ok(())
        }
        Ok(_) => {
            bail!(
                "remote path '{}' exists but is not a regular file; refusing to claim mirror ownership",
                remote_cfg.display()
            );
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            // Fresh remote directory without `config`: ensure it has no unrelated non-ignored entries.
            for entry_res in fs::read_dir(remote_repo).with_context(|| {
                format!(
                    "failed to inspect remote directory '{}' before writing mirror owner marker",
                    remote_repo.display()
                )
            })? {
                let entry = entry_res?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if !is_ignored_rel_path(&name) {
                    bail!(
                        "refusing to write mirror owner marker into non-empty non-Restic remote directory '{}' (found '{}' without Restic 'config')",
                        remote_repo.display(),
                        name
                    );
                }
            }
            Ok(())
        }
        Err(err) => Err(anyhow::Error::new(err).context(format!(
            "failed to stat remote Restic config '{}' before writing mirror owner marker",
            remote_cfg.display()
        ))),
    }
}

fn check_or_write_mirror_owner_inner(
    local_repo: Option<&Path>,
    remote_repo: &Path,
    expected_owner: &str,
    io_timeout_secs: u64,
    dry_run: bool,
) -> Result<()> {
    let expected = expected_owner.trim().to_string();
    if expected.is_empty() {
        bail!("mirror owner identifier must not be empty");
    }
    let local_owned = local_repo.map(Path::to_path_buf);
    let remote_owned = remote_repo.to_path_buf();
    let marker_owned = remote_repo.join(MIRROR_OWNER_FILE);

    run_with_timeout(
        io_timeout_secs.max(1),
        "CloudDrive2 mirror owner marker check",
        move || {
            match fs::read_to_string(&marker_owned) {
                Ok(existing_raw) => {
                    let existing = existing_raw.trim();
                    if !existing.is_empty() && existing != expected {
                        bail!(
                            "remote cloud mirror '{}' is owned by a different host/local_repo (owner mismatch); refusing to sync to prevent two local-mirror hosts from deleting each other's snapshots (if you intentionally migrated local_repo or changed host_id, remove '{}' after verifying no other host writes to this cloud directory)",
                            remote_owned.display(),
                            marker_owned.display()
                        );
                    }
                    if existing.is_empty() && !dry_run {
                        if let Some(ref local_dir) = local_owned {
                            verify_remote_eligible_for_new_owner_marker(local_dir, &remote_owned)?;
                        }
                        fs::write(&marker_owned, format!("{expected}\n")).with_context(|| {
                            format!(
                                "failed to write mirror owner marker '{}'",
                                marker_owned.display()
                            )
                        })?;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    if !dry_run {
                        match fs::metadata(&remote_owned) {
                            Ok(meta) if meta.is_dir() => {
                                if let Some(ref local_dir) = local_owned {
                                    verify_remote_eligible_for_new_owner_marker(
                                        local_dir,
                                        &remote_owned,
                                    )?;
                                }
                                fs::write(&marker_owned, format!("{expected}\n")).with_context(
                                    || {
                                        format!(
                                            "failed to write mirror owner marker '{}'",
                                            marker_owned.display()
                                        )
                                    },
                                )?;
                            }
                            Ok(_) => {
                                bail!(
                                    "remote repository path '{}' exists but is not a directory",
                                    remote_owned.display()
                                );
                            }
                            Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound => {}
                            Err(meta_err) => {
                                return Err(anyhow::Error::new(meta_err).context(format!(
                                    "failed to stat remote repository '{}' before writing mirror owner marker",
                                    remote_owned.display()
                                )));
                            }
                        }
                    }
                }
                Err(err) => {
                    return Err(anyhow::Error::new(err).context(format!(
                        "failed to read mirror owner marker '{}'",
                        marker_owned.display()
                    )));
                }
            }
            Ok(())
        },
    )
}

/// Verifies (or initializes when absent) `.alpine-vault-mirror-owner` inside `remote_repo`
/// under a FUSE watchdog timeout so two different `local-mirror` hosts/repos can never sync onto
/// the same cloud directory and delete each other's snapshots.
pub fn check_or_write_mirror_owner(
    remote_repo: &Path,
    expected_owner: &str,
    io_timeout_secs: u64,
    dry_run: bool,
) -> Result<()> {
    check_or_write_mirror_owner_inner(None, remote_repo, expected_owner, io_timeout_secs, dry_run)
}

/// Same as [`check_or_write_mirror_owner`], additionally verifying `local_repo/config` vs
/// `remote_repo/config` identity (or confirming an empty fresh remote directory) BEFORE writing
/// a new owner marker so a misconfigured host can never lock out the legitimate repo owner.
pub fn check_or_write_mirror_owner_for_repo(
    local_repo: &Path,
    remote_repo: &Path,
    expected_owner: &str,
    io_timeout_secs: u64,
    dry_run: bool,
) -> Result<()> {
    check_or_write_mirror_owner_inner(
        Some(local_repo),
        remote_repo,
        expected_owner,
        io_timeout_secs,
        dry_run,
    )
}

/// Checks whether a mount-table matcher accepts either the raw `mount_root` path OR its
/// canonicalized target (computed inside a watchdog timeout so symlinked mountpoints such as
/// macOS `/tmp/...` -> `/private/tmp/...` or Linux `/data/cd` -> `/mnt/clouddrive` match
/// without risking an unbounded FUSE hang). Returns `Some(matched_path)` when matched.
fn mount_table_matches_path<F>(
    mount_root: &Path,
    timeout_secs: u64,
    mut matcher: F,
) -> Option<PathBuf>
where
    F: FnMut(&str) -> bool,
{
    let raw_str = mount_root.to_string_lossy();
    if matcher(&raw_str) {
        return Some(mount_root.to_path_buf());
    }
    let owned = mount_root.to_path_buf();
    if let Ok(canon) = run_with_timeout(
        timeout_secs,
        "CloudDrive2 mount_root canonicalization",
        move || fs::canonicalize(&owned).map_err(anyhow::Error::new),
    ) {
        let canon_str = canon.to_string_lossy();
        if canon_str != raw_str && matcher(&canon_str) {
            return Some(canon);
        }
    }
    None
}

fn probe_cloud_mount_io(
    mount_root: &Path,
    matched_mount_root: &Path,
    target_repo: &Path,
    require_writable: bool,
    write_probe: bool,
) -> Result<MountToken> {
    let mount_meta = fs::metadata(mount_root).with_context(|| {
        format!(
            "failed to stat cloud mount root '{}'",
            mount_root.display()
        )
    })?;
    if !mount_meta.is_dir() {
        bail!(
            "cloud mount root '{}' is not a directory",
            mount_root.display()
        );
    }

    #[cfg(unix)]
    let dev_id = {
        use std::os::unix::fs::MetadataExt;
        mount_meta.dev()
    };

    // Verify readability on target_repo (falling back to parent / mount_root ONLY on NotFound;
    // any EIO/ENOTCONN/EACCES on target_repo or its parent MUST fail immediately instead of
    // being masked as "missing" by Path::exists()).
    let dir_to_read = match fs::metadata(target_repo) {
        Ok(meta) if meta.is_dir() => target_repo,
        Ok(_) => {
            bail!(
                "cloud target repository '{}' exists but is not a directory",
                target_repo.display()
            );
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = target_repo.parent() {
                match fs::metadata(parent) {
                    Ok(meta) if meta.is_dir() => parent,
                    Ok(_) => {
                        bail!(
                            "cloud target repository parent '{}' exists but is not a directory",
                            parent.display()
                        );
                    }
                    Err(parent_err) if parent_err.kind() == io::ErrorKind::NotFound => mount_root,
                    Err(parent_err) => {
                        return Err(anyhow::Error::new(parent_err).context(format!(
                            "cloud directory '{}' is inaccessible (FUSE mount or cloud backend error)",
                            parent.display()
                        )));
                    }
                }
            } else {
                mount_root
            }
        }
        Err(err) => {
            return Err(anyhow::Error::new(err).context(format!(
                "cloud target repository '{}' is inaccessible (FUSE mount or cloud backend error)",
                target_repo.display()
            )));
        }
    };
    fs::read_dir(dir_to_read).with_context(|| {
        format!(
            "cloud directory '{}' is not readable (FUSE mount may be stale or disconnected)",
            dir_to_read.display()
        )
    })?;

    let token = MountToken {
        mount_root: mount_root.to_path_buf(),
        matched_mount_root: matched_mount_root.to_path_buf(),
        target_repo: target_repo.to_path_buf(),
        #[cfg(unix)]
        dev_id,
    };

    if !require_writable {
        info!(
            mount_root = %mount_root.display(),
            target_repo = %target_repo.display(),
            "cloud mount health probe passed (read-only)"
        );
        return Ok(token);
    }

    fs::create_dir_all(target_repo).with_context(|| {
        format!(
            "failed to create cloud target repository directory '{}'",
            target_repo.display()
        )
    })?;

    if !write_probe {
        info!(
            mount_root = %mount_root.display(),
            target_repo = %target_repo.display(),
            "cloud mount health probe passed (write_probe disabled)"
        );
        return Ok(token);
    }

    // P1-1b / P2-2: Overwrite a single per-host fixed probe file `.alpine-vault-probe-<hash8>`
    // (without deleting it every run) so multiple hosts do not collide, CloudDrive2/BaiduNetdisk
    // recycle bins are never spammed, and transient FUSE unlink EBUSY errors are avoided.
    // `.alpine-vault-probe*` is ignored during scans.
    let probe_path = target_repo.join(host_probe_filename());
    let pid = std::process::id();
    let payload = format!("alpine-vault-probe-pid-{pid}\n");

    if let Err(first_err) = fs::write(&probe_path, payload.as_bytes()) {
        // Some FUSE mounts disallow O_TRUNC on existing files; retry once after unlink.
        if probe_path.exists() {
            for attempt in 1..=3u32 {
                match fs::remove_file(&probe_path) {
                    Ok(()) => break,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => break,
                    Err(_) if attempt < 3 => {
                        std::thread::sleep(Duration::from_millis(200 * u64::from(attempt)));
                    }
                    Err(err) => {
                        return Err(anyhow::Error::new(err).context(format!(
                            "failed to replace existing cloud mount health probe '{}' after write error ({first_err})",
                            probe_path.display()
                        )));
                    }
                }
            }
            fs::write(&probe_path, payload.as_bytes()).with_context(|| {
                format!(
                    "failed to write cloud mount health probe '{}'",
                    probe_path.display()
                )
            })?;
        } else {
            return Err(anyhow::Error::new(first_err).context(format!(
                "failed to write cloud mount health probe '{}'",
                probe_path.display()
            )));
        }
    }

    let read_back = fs::read_to_string(&probe_path).with_context(|| {
        format!(
            "failed to read back cloud mount health probe '{}'",
            probe_path.display()
        )
    })?;

    if read_back != payload {
        bail!(
            "cloud mount health probe '{}' content mismatch (expected {} bytes, read {} bytes)",
            probe_path.display(),
            payload.len(),
            read_back.len()
        );
    }

    info!(
        mount_root = %mount_root.display(),
        target_repo = %target_repo.display(),
        "cloud mount health probe passed"
    );
    Ok(token)
}

/// Verifies that the CloudDrive2 mountpoint is genuinely mounted (exact mount-table match),
/// readable, and — when `require_writable && write_probe` — writable (by overwriting a single
/// fixed `.alpine-vault-probe` file inside `target_repo` and reading it back). FUSE filesystem
/// I/O is guarded by a watchdog timeout of `io_timeout_secs` seconds so a hung FUSE mount
/// cannot block indefinitely.
///
/// Returns a [`MountToken`] capturing the mount's filesystem device ID (`st_dev` on Unix)
/// so callers can verify via [`assert_mount_still_alive`] that the mount did not disconnect
/// mid-sync.
#[allow(clippy::too_many_arguments)]
pub fn verify_cloud_mount_health(
    runner: &dyn CommandRunner,
    os: TargetOs,
    mount_root: &Path,
    target_repo: &Path,
    require_writable: bool,
    write_probe: bool,
    io_timeout_secs: u64,
) -> Result<MountToken> {
    let timeout_secs = io_timeout_secs.max(1);
    let matched_mount_root = if os.is_linux() {
        let content = fs::read_to_string("/proc/mounts")
            .context("failed to read /proc/mounts while verifying CloudDrive2 mount")?;
        let Some(matched) = mount_table_matches_path(mount_root, timeout_secs, |p| {
            is_mounted_in_proc_mounts(&content, p)
        }) else {
            bail!(
                "CloudDrive2 is not mounted at '{}' (no active exact mount in /proc/mounts); refusing to access local root disk",
                mount_root.display()
            );
        };
        matched
    } else if os == TargetOs::MacOs {
        let out = runner
            .run(&CommandSpec::new("mount").timeout_secs(timeout_secs))
            .context("failed to run `mount` to verify macOS CloudDrive2 mount")?;
        if !out.success() {
            bail!(
                "`mount` exited with status {} while checking CloudDrive2 mount: {}",
                out.status_code,
                out.stderr.trim()
            );
        }
        let Some(matched) = mount_table_matches_path(mount_root, timeout_secs, |p| {
            is_mounted_in_macos_mount_output(&out.stdout, p)
        }) else {
            bail!(
                "CloudDrive2 is not mounted at '{}' (no active exact mount in `mount` output); refusing to access local root disk",
                mount_root.display()
            );
        };
        matched
    } else {
        mount_root.to_path_buf()
    };

    let mount_root_owned = mount_root.to_path_buf();
    let target_repo_owned = target_repo.to_path_buf();
    run_with_timeout(timeout_secs, "CloudDrive2 mount health probe", move || {
        probe_cloud_mount_io(
            &mount_root_owned,
            &matched_mount_root,
            &target_repo_owned,
            require_writable,
            write_probe,
        )
    })
}

/// Retries [`verify_cloud_mount_health`] every 3 seconds up to `wait_for_mount_secs` when
/// `wait_for_mount_secs > 0`, checking `is_shutdown_requested()` between attempts so wake-from-sleep
/// CloudDrive2 reconnect delays do not immediately fail scheduled backups.
#[allow(clippy::too_many_arguments)]
pub fn verify_cloud_mount_health_with_wait(
    runner: &dyn CommandRunner,
    os: TargetOs,
    mount_root: &Path,
    target_repo: &Path,
    require_writable: bool,
    write_probe: bool,
    io_timeout_secs: u64,
    wait_for_mount_secs: u64,
) -> Result<MountToken> {
    if wait_for_mount_secs == 0 {
        return verify_cloud_mount_health(
            runner,
            os,
            mount_root,
            target_repo,
            require_writable,
            write_probe,
            io_timeout_secs,
        );
    }

    let deadline = Instant::now() + Duration::from_secs(wait_for_mount_secs);
    let mut attempt = 0u32;
    loop {
        if crate::lock::is_shutdown_requested() {
            bail!("cloud mount wait interrupted by termination signal");
        }
        attempt += 1;
        match verify_cloud_mount_health(
            runner,
            os,
            mount_root,
            target_repo,
            require_writable,
            write_probe,
            io_timeout_secs,
        ) {
            Ok(token) => return Ok(token),
            Err(err) => {
                if format!("{err:#}").contains("timed out") {
                    return Err(err.context(format!(
                        "CloudDrive2 mount '{}' timed out (FUSE mount appears hung); aborting wait immediately instead of leaking blocked threads",
                        mount_root.display()
                    )));
                }
                let now = Instant::now();
                if now >= deadline {
                    return Err(err.context(format!(
                        "CloudDrive2 mount '{}' did not become healthy within {wait_for_mount_secs}s ({attempt} attempt(s))",
                        mount_root.display()
                    )));
                }
                let remaining = deadline.saturating_duration_since(now);
                let mut wait = remaining.min(Duration::from_secs(3));
                warn!(
                    mount_root = %mount_root.display(),
                    attempt,
                    remaining_secs = remaining.as_secs(),
                    error = %err,
                    "CloudDrive2 mount not ready yet; waiting to retry"
                );
                while !wait.is_zero() {
                    if crate::lock::is_shutdown_requested() {
                        bail!("cloud mount wait interrupted by termination signal");
                    }
                    let step = wait.min(Duration::from_millis(250));
                    std::thread::sleep(step);
                    wait = wait.saturating_sub(step);
                }
            }
        }
    }
}

/// Fast mid-sync check confirming the CloudDrive2 mount represented by `token` is still
/// mounted on the exact same filesystem device (`st_dev` on Unix) and, on Linux, still
/// appears in `/proc/mounts`. Guards `fs::metadata` with `run_with_timeout(io_timeout_secs, ...)`
/// so a zombie FUSE mount cannot hang indefinitely.
pub fn assert_mount_still_alive(
    token: &MountToken,
    os: TargetOs,
    io_timeout_secs: u64,
) -> Result<()> {
    let mount_root_owned = token.mount_root.clone();
    #[cfg(unix)]
    let expected_dev = token.dev_id;

    run_with_timeout(
        io_timeout_secs.max(1),
        "FUSE mount liveness metadata check",
        move || {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let meta = fs::metadata(&mount_root_owned).with_context(|| {
                    format!(
                        "cloud mount root '{}' is no longer accessible (FUSE mount disconnected)",
                        mount_root_owned.display()
                    )
                })?;
                if !meta.is_dir() {
                    bail!(
                        "cloud mount root '{}' is no longer a directory",
                        mount_root_owned.display()
                    );
                }
                if meta.dev() != expected_dev {
                    bail!(
                        "cloud mount root '{}' changed filesystem device id (was {}, now {}); CloudDrive2 unmounted mid-sync — aborting immediately to protect local disk",
                        mount_root_owned.display(),
                        expected_dev,
                        meta.dev()
                    );
                }
            }
            #[cfg(not(unix))]
            {
                if !mount_root_owned.exists() || !mount_root_owned.is_dir() {
                    bail!(
                        "cloud mount root '{}' is no longer accessible or not a directory",
                        mount_root_owned.display()
                    );
                }
            }
            Ok(())
        },
    )?;

    if os.is_linux() {
        let content = fs::read_to_string("/proc/mounts").context(
            "failed to read /proc/mounts while verifying CloudDrive2 mount is still alive",
        )?;
        let matched_str = token.matched_mount_root.to_string_lossy();
        let still_mounted = is_mounted_in_proc_mounts(&content, &matched_str)
            || mount_table_matches_path(&token.mount_root, io_timeout_secs.max(1), |p| {
                is_mounted_in_proc_mounts(&content, p)
            })
            .is_some();
        if !still_mounted {
            bail!(
                "CloudDrive2 mount at '{}' disappeared from /proc/mounts mid-sync; aborting immediately to protect local disk",
                token.mount_root.display()
            );
        }
    }

    Ok(())
}

/// Throttles per-file [`assert_mount_still_alive`] checks to at most once every 2 seconds
/// (`MOUNT_CHECK_THROTTLE_INTERVAL`) so large syncs do not spawn thousands of watchdog threads
/// or re-read `/proc/mounts` thousands of times, while still allowing retries to force an
/// immediate unthrottled liveness check.
pub struct ThrottledMountCheck {
    check_fn: Box<dyn Fn() -> Result<()> + Send + Sync>,
    min_interval: Duration,
    last_ok: Mutex<Option<Instant>>,
}

impl ThrottledMountCheck {
    pub fn new(token: MountToken, os: TargetOs, io_timeout_secs: u64) -> Self {
        Self::from_fn(
            move || assert_mount_still_alive(&token, os, io_timeout_secs),
            MOUNT_CHECK_THROTTLE_INTERVAL,
        )
    }

    fn from_fn<F>(f: F, min_interval: Duration) -> Self
    where
        F: Fn() -> Result<()> + Send + Sync + 'static,
    {
        Self {
            check_fn: Box::new(f),
            min_interval,
            last_ok: Mutex::new(None),
        }
    }

    /// Runs the mount check, skipping it when `force == false` (and no thread-local retry force
    /// flag is active) if the previous successful check occurred within `min_interval`.
    pub fn check(&self, force: bool) -> Result<()> {
        let effective_force = force || FORCE_NEXT_MOUNT_CHECK.with(Cell::get);
        if !effective_force {
            if let Ok(guard) = self.last_ok.lock() {
                if let Some(prev) = *guard {
                    if prev.elapsed() < self.min_interval {
                        return Ok(());
                    }
                }
            }
        }
        let res = (self.check_fn)();
        if let Ok(mut guard) = self.last_ok.lock() {
            if res.is_ok() {
                *guard = Some(Instant::now());
            } else {
                *guard = None;
            }
        }
        res
    }
}

/// Returns a throttled mount-liveness closure that runs [`assert_mount_still_alive`] at most
/// once every 2 seconds during normal per-file sync checks, while automatically running an
/// unthrottled check on retry attempts inside [`execute_sync_with_options`].
pub fn make_throttled_mount_check(
    token: MountToken,
    os: TargetOs,
    io_timeout_secs: u64,
) -> impl Fn() -> Result<()> {
    let checker = ThrottledMountCheck::new(token, os, io_timeout_secs);
    move || checker.check(false)
}

fn relative_posix_path(root: &Path, path: &Path) -> Result<String> {
    let rel = path.strip_prefix(root).with_context(|| {
        format!(
            "failed to compute relative path of '{}' under '{}'",
            path.display(),
            root.display()
        )
    })?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Ok(parts.join("/"))
}

fn join_rel_posix(base: &Path, rel: &str) -> PathBuf {
    let mut path = base.to_path_buf();
    for seg in rel.split('/') {
        if !seg.is_empty() {
            path.push(seg);
        }
    }
    path
}

fn is_os_junk_name(name: &str) -> bool {
    name == ".DS_Store"
        || name.eq_ignore_ascii_case("thumbs.db")
        || name.eq_ignore_ascii_case("desktop.ini")
        || name.starts_with("._")
}

fn is_ignored_rel_path(rel: &str) -> bool {
    if rel == "locks" || rel.starts_with("locks/") {
        return true;
    }
    let file_name = rel.rsplit('/').next().unwrap_or(rel);
    file_name.starts_with(PROBE_PREFIX)
        || file_name == MIRROR_OWNER_FILE
        || file_name.ends_with(PROTECTED_TMP_SUFFIX)
        || is_os_junk_name(file_name)
}

fn is_protected_repo_file(rel: &str) -> bool {
    rel == "config" || rel.starts_with("keys/")
}

fn read_dir_with_retry(
    dir: &Path,
    progress: &AtomicU64,
    started: Instant,
) -> Result<Vec<fs::DirEntry>> {
    // 5 retries with exponential backoff (1s, 2s, 4s, 8s, 16s = 31s total cooldown)
    // to absorb BaiduNetdisk / CloudDrive2 HTTP 429 rate-limit windows.
    const RETRY_DELAYS_MS: [u64; 5] = [1_000, 2_000, 4_000, 8_000, 16_000];
    const MAX_ATTEMPTS: usize = RETRY_DELAYS_MS.len() + 1;
    let mut last_err = None;
    for attempt in 1..=MAX_ATTEMPTS {
        if crate::lock::is_shutdown_requested() {
            bail!("repository scan interrupted by termination signal");
        }
        progress.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
        match fs::read_dir(dir) {
            Ok(iter) => {
                let mut entries = Vec::new();
                let mut iter_err = None;
                for item in iter {
                    match item {
                        Ok(entry) => {
                            // Refresh heartbeat per entry so paginated FUSE READDIR loops
                            // across thousands of entries never falsely stall out.
                            progress.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                            entries.push(entry);
                        }
                        Err(err) => {
                            iter_err = Some(err);
                            break;
                        }
                    }
                }
                match iter_err {
                    None => return Ok(entries),
                    Some(err) => {
                        warn!(
                            dir = %dir.display(),
                            attempt,
                            max_attempts = MAX_ATTEMPTS,
                            error = %err,
                            "transient error iterating remote directory; retrying"
                        );
                        last_err = Some(err);
                    }
                }
            }
            Err(err) => {
                warn!(
                    dir = %dir.display(),
                    attempt,
                    max_attempts = MAX_ATTEMPTS,
                    error = %err,
                    "transient error reading remote directory; retrying"
                );
                last_err = Some(err);
            }
        }
        if attempt < MAX_ATTEMPTS {
            let mut wait = Duration::from_millis(RETRY_DELAYS_MS[attempt - 1]);
            progress.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
            while !wait.is_zero() {
                if crate::lock::is_shutdown_requested() {
                    bail!("repository scan interrupted by termination signal");
                }
                let step = wait.min(Duration::from_millis(250));
                progress.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                std::thread::sleep(step);
                progress.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                wait = wait.saturating_sub(step);
            }
        }
    }
    let err = last_err.unwrap_or_else(|| io::Error::other("unknown read_dir failure"));
    Err(anyhow::Error::new(err)
        .context(format!("failed to read directory '{}' after {MAX_ATTEMPTS} attempts", dir.display())))
}

fn retry_fuse_entry_op<T, F>(
    path: &Path,
    op_name: &str,
    progress: &AtomicU64,
    started: Instant,
    mut op: F,
) -> Result<T>
where
    F: FnMut() -> io::Result<T>,
{
    const RETRY_DELAYS_MS: [u64; 4] = [500, 1_000, 2_000, 4_000];
    const MAX_ATTEMPTS: usize = RETRY_DELAYS_MS.len() + 1;
    let mut last_err = None;
    for attempt in 1..=MAX_ATTEMPTS {
        if crate::lock::is_shutdown_requested() {
            bail!("repository scan interrupted by termination signal");
        }
        progress.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
        match op() {
            Ok(val) => return Ok(val),
            Err(err) => {
                if attempt < MAX_ATTEMPTS {
                    warn!(
                        path = %path.display(),
                        op = op_name,
                        attempt,
                        max_attempts = MAX_ATTEMPTS,
                        error = %err,
                        "transient FUSE metadata error while scanning remote repository; retrying"
                    );
                    let mut wait = Duration::from_millis(RETRY_DELAYS_MS[attempt - 1]);
                    while !wait.is_zero() {
                        if crate::lock::is_shutdown_requested() {
                            bail!("repository scan interrupted by termination signal");
                        }
                        let step = wait.min(Duration::from_millis(250));
                        progress.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                        std::thread::sleep(step);
                        progress.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                        wait = wait.saturating_sub(step);
                    }
                }
                last_err = Some(err);
            }
        }
    }
    let err = last_err.unwrap_or_else(|| io::Error::other("unknown FUSE entry error"));
    Err(anyhow::Error::new(err).context(format!(
        "failed to {op_name} for '{}' after {MAX_ATTEMPTS} attempts",
        path.display()
    )))
}

fn scan_repo_files_recursive_with_progress(
    root: &Path,
    progress: &AtomicU64,
    started: Instant,
) -> Result<BTreeMap<String, u64>> {
    let mut files = BTreeMap::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        if crate::lock::is_shutdown_requested() {
            bail!("repository scan interrupted by termination signal");
        }
        let entries = read_dir_with_retry(&dir, progress, started)?;
        progress.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);

        for entry in entries {
            progress.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
            let name = entry.file_name().to_string_lossy().into_owned();
            if depth == 0 && name == "locks" {
                continue;
            }
            if name.starts_with(PROBE_PREFIX)
                || name == MIRROR_OWNER_FILE
                || name.ends_with(PROTECTED_TMP_SUFFIX)
                || is_os_junk_name(&name)
            {
                continue;
            }
            let path = entry.path();
            let ft = retry_fuse_entry_op(
                &path,
                "inspect file type",
                progress,
                started,
                || entry.file_type(),
            )?;
            if ft.is_dir() {
                stack.push((path, depth + 1));
            } else if ft.is_file() {
                let rel = relative_posix_path(root, &path)?;
                if is_ignored_rel_path(&rel) {
                    continue;
                }
                let meta = retry_fuse_entry_op(
                    &path,
                    "read metadata",
                    progress,
                    started,
                    || entry.metadata(),
                )?;
                files.insert(rel, meta.len());
            }
        }
    }

    Ok(files)
}

/// Scans a remote FUSE repository using an activity-heartbeat watchdog instead of a fixed total
/// duration: cold-cache CloudDrive2 scans traversing all 256 `data/00..ff` shards continue as long
/// as directories/entries keep making progress, while a truly hung FUSE mount stalls out after
/// `io_timeout_secs` without progress. Transient per-directory `read_dir` errors are retried up to
/// 5 times with exponential backoff (1s..16s, 31s total cooldown).
fn scan_repo_files_with_heartbeat(root: &Path, io_timeout_secs: u64) -> Result<BTreeMap<String, u64>> {
    let timeout_secs = io_timeout_secs.max(1);
    let timeout_ms = timeout_secs.saturating_mul(1000);
    let start = Instant::now();
    let last_progress_ms = Arc::new(AtomicU64::new(0));
    let progress_worker = Arc::clone(&last_progress_ms);
    let root_owned = root.to_path_buf();
    let (tx, rx) = mpsc::channel::<Result<BTreeMap<String, u64>>>();

    std::thread::spawn(move || {
        let res = (|| {
            // Distinguish genuine NotFound (brand-new remote repo -> empty map) from transient
            // FUSE EIO/ENOTCONN/EACCES (must retry and error out, NEVER silently return empty map
            // and bypass config SHA-256 identity / snapshot-wipe guards).
            let maybe_meta = retry_fuse_entry_op(
                &root_owned,
                "stat remote repository root",
                &progress_worker,
                start,
                || match fs::metadata(&root_owned) {
                    Ok(m) => Ok(Some(m)),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(e),
                },
            )?;
            let Some(meta) = maybe_meta else {
                return Ok(BTreeMap::new());
            };
            if !meta.is_dir() {
                bail!(
                    "remote repository path '{}' exists but is not a directory",
                    root_owned.display()
                );
            }
            scan_repo_files_recursive_with_progress(&root_owned, &progress_worker, start)
        })();
        let _ = tx.send(res);
    });

    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(res) => return res,
            Err(RecvTimeoutError::Timeout) => {
                if crate::lock::is_shutdown_requested() {
                    bail!("FUSE remote repository scan interrupted by termination signal");
                }
                let now_ms = start.elapsed().as_millis() as u64;
                let last_ms = last_progress_ms.load(Ordering::Relaxed);
                if now_ms.saturating_sub(last_ms) >= timeout_ms {
                    bail!(
                        "FUSE remote repository scan stalled with no progress for {timeout_secs}s while scanning '{}'",
                        root.display()
                    );
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                bail!(
                    "FUSE remote repository scan worker thread terminated unexpectedly while scanning '{}'",
                    root.display()
                );
            }
        }
    }
}

fn scan_repo_files(root: &Path) -> Result<BTreeMap<String, u64>> {
    let mut files = BTreeMap::new();

    let walker = WalkDir::new(root).into_iter().filter_entry(|entry| {
        if entry.depth() == 0 {
            return true;
        }
        let name = entry.file_name().to_string_lossy();
        if entry.depth() == 1 && name == "locks" {
            return false;
        }
        if name.starts_with(PROBE_PREFIX)
            || name == MIRROR_OWNER_FILE
            || name.ends_with(PROTECTED_TMP_SUFFIX)
            || is_os_junk_name(&name)
        {
            return false;
        }
        true
    });

    for entry_res in walker {
        let entry = entry_res.with_context(|| {
            format!("failed while scanning repository '{}'", root.display())
        })?;
        if entry.depth() == 0 {
            continue;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = relative_posix_path(root, entry.path())?;
        if is_ignored_rel_path(&rel) {
            continue;
        }
        let meta = entry.metadata().with_context(|| {
            format!("failed to read metadata for '{}'", entry.path().display())
        })?;
        files.insert(rel, meta.len());
    }

    Ok(files)
}

#[allow(clippy::too_many_arguments)]
fn plan_sync_internal<F>(
    local_repo: &Path,
    remote_repo: &Path,
    verify_existing: bool,
    io_timeout_secs: Option<u64>,
    mount_check: Option<&dyn Fn() -> Result<()>>,
    max_retries: u32,
    retry_base_delay_secs: u64,
    sleep_fn: &mut F,
) -> Result<SyncPlan>
where
    F: FnMut(Duration),
{
    if !local_repo.exists() || !local_repo.is_dir() {
        bail!(
            "local repository '{}' does not exist or is not a directory",
            local_repo.display()
        );
    }

    let local_files = scan_repo_files(local_repo)?;
    let remote_files = if let Some(timeout_secs) = io_timeout_secs {
        scan_repo_files_with_heartbeat(remote_repo, timeout_secs)?
    } else {
        match fs::metadata(remote_repo) {
            Ok(meta) if meta.is_dir() => scan_repo_files(remote_repo)?,
            Ok(_) => {
                bail!(
                    "remote repository path '{}' exists but is not a directory",
                    remote_repo.display()
                );
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(err) => {
                return Err(anyhow::Error::new(err).context(format!(
                    "failed to stat remote repository '{}'",
                    remote_repo.display()
                )));
            }
        }
    };

    if !local_files.contains_key("config") && !remote_files.is_empty() {
        bail!(
            "refusing to sync uninitialized or empty local repository '{}' (missing 'config') onto non-empty remote repository '{}'",
            local_repo.display(),
            remote_repo.display()
        );
    }

    // Refuse syncing onto a non-empty remote directory that lacks Restic `config` (e.g. a
    // misconfigured `cloud.target_repo` pointing at an unrelated user folder containing `data/`
    // or `keys/`, or a damaged remote repository whose `config` disappeared).
    if !remote_files.is_empty() && !remote_files.contains_key("config") {
        bail!(
            "refusing to sync onto non-empty remote directory '{}' that is missing Restic 'config' \
             (may be an unrelated cloud folder or a damaged Restic repository); \
             point cloud.target_repo to a dedicated empty directory or restore remote 'config' first",
            remote_repo.display()
        );
    }

    // P0-2: Always verify Restic `config` SHA-256 whenever both local and remote have a `config`
    // file (only ~155 bytes), even in size-only mode. Two distinct Restic repos almost always have
    // identical `config` file sizes; refusing on mismatch prevents wiping an unrelated repo.
    if local_files.contains_key("config") && remote_files.contains_key("config") {
        let local_cfg = join_rel_posix(local_repo, "config");
        let remote_cfg = join_rel_posix(remote_repo, "config");
        let local_hash = sha256_file(&local_cfg)?;
        let remote_hash = if let Some(timeout_secs) = io_timeout_secs {
            let remote_cfg_owned = remote_cfg.clone();
            run_with_timeout(timeout_secs, "FUSE remote config SHA-256 check", move || {
                sha256_file(&remote_cfg_owned)
            })?
        } else {
            sha256_file(&remote_cfg)?
        };
        if local_hash != remote_hash {
            bail!(
                "remote repository '{}' has a different Restic 'config' than local repository '{}' (different repo ID / keys); refusing to sync to prevent wiping unrelated historical backups",
                remote_repo.display(),
                local_repo.display()
            );
        }
    }

    // P1-1a: Guard against accidentally wiping all cloud snapshots when `local_repo/snapshots/`
    // is empty (e.g. accidental deletion of local snapshots while `config` remained intact).
    let local_has_snapshots = local_files.keys().any(|k| k.starts_with("snapshots/"));
    let remote_snapshot_count = remote_files
        .keys()
        .filter(|k| k.starts_with("snapshots/"))
        .count();
    if !local_has_snapshots && remote_snapshot_count > 0 {
        bail!(
            "refusing to sync local repository '{}' (0 snapshots) onto remote repository '{}' ({remote_snapshot_count} snapshot(s)): refusing to delete all cloud snapshots",
            local_repo.display(),
            remote_repo.display()
        );
    }

    let mut plan = SyncPlan::default();

    for (rel, &local_size) in &local_files {
        let needs_upload = match remote_files.get(rel) {
            Some(&remote_size) if remote_size == local_size => {
                if verify_existing {
                    if crate::lock::is_shutdown_requested() {
                        bail!("cloud sync interrupted by termination signal");
                    }
                    let local_path = join_rel_posix(local_repo, rel);
                    let remote_path = join_rel_posix(remote_repo, rel);
                    let local_digest = sha256_file(&local_path)?;
                    // P0-5: Use progress-heartbeat watchdog + mount_check + retry on transient
                    // FUSE read errors so slow 64–128 MiB packs on throttled BaiduNetdisk neither
                    // falsely time out nor abort a multi-hour `--verify-existing` run on one 429/EIO.
                    let remote_digest = sha256_remote_with_retry(
                        &remote_path,
                        rel,
                        "FUSE remote SHA-256 verification",
                        io_timeout_secs,
                        mount_check,
                        max_retries,
                        retry_base_delay_secs,
                        sleep_fn,
                    )?;
                    let matches = local_digest == remote_digest;
                    if !matches {
                        warn!(
                            file = %rel,
                            "same-size remote file failed SHA-256 verification; scheduling for repair upload"
                        );
                    }
                    !matches
                } else {
                    false
                }
            }
            _ => true,
        };

        if !needs_upload {
            plan.skipped_unchanged += 1;
        } else {
            plan.bytes_to_upload = plan.bytes_to_upload.saturating_add(local_size);
            if rel == "config" || rel.starts_with("keys/") || rel.starts_with("data/") {
                plan.batch1_upload.push(rel.clone());
            } else {
                plan.batch2_upload.push(rel.clone());
            }
        }
    }

    for rel in remote_files.keys() {
        if !local_files.contains_key(rel) {
            if rel.starts_with("snapshots/") || rel.starts_with("index/") {
                plan.batch3_delete.push(rel.clone());
            } else if rel.starts_with("data/") || rel.starts_with("keys/") {
                plan.batch4_delete.push(rel.clone());
            }
        }
    }

    plan.batch1_upload.sort();
    plan.batch2_upload.sort();
    plan.batch3_delete.sort();
    plan.batch4_delete.sort();

    Ok(plan)
}

/// Scans `local_repo` and `remote_repo` and builds a deterministic 4-batch sync plan:
/// - Batch 1 (upload): `config`, `keys/*`, `data/*`
/// - Batch 2 (upload): `index/*`, `snapshots/*`, and any other files
/// - Batch 3 (delete): stale remote `snapshots/*`, `index/*`
/// - Batch 4 (delete): stale remote `data/*`, `keys/*` (never `config`)
///
/// Strictly ignores `locks/`, `.alpine-vault-probe*`, and OS junk files on both sides,
/// always verifies `config` SHA-256 when present on both sides to prevent wiping alien repos,
/// and refuses to sync an uninitialized/empty local repository (missing `config`) onto
/// a non-empty remote repository. Uses fast size-based change detection for remaining files.
pub fn plan_sync(local_repo: &Path, remote_repo: &Path) -> Result<SyncPlan> {
    plan_sync_internal(
        local_repo,
        remote_repo,
        false,
        None,
        None,
        1,
        0,
        &mut |_| {},
    )
}

/// Same as [`plan_sync`], but also compares SHA-256 digests for same-size existing
/// remote files so silently corrupted remote files are re-queued for upload and healed.
pub fn plan_sync_with_hash_repair(local_repo: &Path, remote_repo: &Path) -> Result<SyncPlan> {
    plan_sync_internal(
        local_repo,
        remote_repo,
        true,
        None,
        None,
        1,
        0,
        &mut |_| {},
    )
}

fn finalize_sha256_hex(hasher: Sha256) -> String {
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Computes the streaming SHA-256 hex digest (lowercase) of a file using a 256 KiB buffer.
pub fn sha256_file(path: &Path) -> Result<String> {
    sha256_file_with_progress(path, None)
}

fn sha256_file_with_progress(
    path: &Path,
    progress: Option<(&AtomicU64, Instant)>,
) -> Result<String> {
    let mut file = File::open(path)
        .with_context(|| format!("failed to open '{}' for SHA-256 hashing", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STREAM_BUF_SIZE];

    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("failed to read '{}' for SHA-256 hashing", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        if let Some((hb, started)) = progress {
            hb.store(
                pack_progress(started.elapsed().as_millis() as u64, false),
                Ordering::Relaxed,
            );
        }
    }

    Ok(finalize_sha256_hex(hasher))
}

fn retry_backoff(base_delay_secs: u64, attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(6);
    Duration::from_secs(base_delay_secs.saturating_mul(1u64 << shift))
}

#[allow(clippy::too_many_arguments)]
fn stream_copy_with_hash<F>(
    src_file: &mut File,
    src: &Path,
    mut dst_file: File,
    dst: &Path,
    compute_hash: bool,
    bandwidth_bytes_per_sec: Option<f64>,
    progress: Option<(&AtomicU64, Instant)>,
    sleep_fn: &mut F,
) -> Result<(u64, Option<String>)>
where
    F: FnMut(Duration),
{
    let mut buf = vec![0u8; STREAM_BUF_SIZE];
    let mut hasher = compute_hash.then(Sha256::new);
    let bytes_per_sec = bandwidth_bytes_per_sec.filter(|&rate| rate > 0.0);

    let start = Instant::now();
    let mut total_written: u64 = 0;

    loop {
        if crate::lock::is_shutdown_requested() {
            bail!("cloud sync interrupted by termination signal");
        }
        let n = src_file
            .read(&mut buf)
            .with_context(|| format!("failed to read local file '{}'", src.display()))?;
        if n == 0 {
            break;
        }
        if let Some(ref mut h) = hasher {
            h.update(&buf[..n]);
        }
        dst_file
            .write_all(&buf[..n])
            .with_context(|| format!("failed to write remote file '{}'", dst.display()))?;
        total_written = total_written.saturating_add(n as u64);
        if let Some((hb, started)) = progress {
            hb.store(
                pack_progress(started.elapsed().as_millis() as u64, false),
                Ordering::Relaxed,
            );
        }

        if let Some(rate) = bytes_per_sec {
            if let Ok(expected_elapsed) =
                Duration::try_from_secs_f64((total_written as f64) / rate)
            {
                let actual_elapsed = start.elapsed();
                if expected_elapsed > actual_elapsed {
                    sleep_fn(expected_elapsed - actual_elapsed);
                }
            }
        }
    }

    // Enter flush/sync/close phase atomically with fresh timestamp: slow FUSE backends may block
    // during sync_all() / close(2) while draining buffered bytes over residential uplinks.
    if let Some((hb, started)) = progress {
        hb.store(
            pack_progress(started.elapsed().as_millis() as u64, true),
            Ordering::SeqCst,
        );
    }

    dst_file
        .flush()
        .with_context(|| format!("failed to flush remote file '{}'", dst.display()))?;
    if let Some((hb, started)) = progress {
        hb.store(
            pack_progress(started.elapsed().as_millis() as u64, true),
            Ordering::SeqCst,
        );
    }

    match dst_file.sync_all() {
        Ok(()) => {}
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
            ) =>
        {
            debug!(
                path = %dst.display(),
                error = %err,
                "remote filesystem does not support fsync; continuing after flush"
            );
        }
        Err(err) => {
            return Err(anyhow::Error::new(err)
                .context(format!("failed to sync remote file '{}'", dst.display())));
        }
    }
    if let Some((hb, started)) = progress {
        hb.store(
            pack_progress(started.elapsed().as_millis() as u64, true),
            Ordering::SeqCst,
        );
    }

    drop(dst_file);

    // Atomically leave flush/sync/close phase AND advance timestamp in a single word store.
    if let Some((hb, started)) = progress {
        hb.store(
            pack_progress(started.elapsed().as_millis() as u64, false),
            Ordering::SeqCst,
        );
    }

    Ok((total_written, hasher.map(finalize_sha256_hex)))
}

enum UploadErr {
    /// FUSE worker stalled past the watchdog timeout and may still be stuck in a kernel FUSE
    /// syscall; retrying the same `dst` would risk concurrent overwrites, so abort immediately.
    FatalStall(anyhow::Error),
    Retryable(anyhow::Error),
}

#[allow(clippy::too_many_arguments)]
fn copy_and_verify_file_with<F, H>(
    src: &Path,
    dst: &Path,
    verify_mode: VerifyMode,
    bandwidth_bytes_per_sec: Option<f64>,
    is_protected: bool,
    progress: Option<(&AtomicU64, Instant)>,
    cancelled: Option<&AtomicBool>,
    sleep_fn: &mut F,
    remote_hash_fn: H,
) -> Result<u64>
where
    F: FnMut(Duration),
    H: FnOnce(&Path) -> Result<String>,
{
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create remote parent directory '{}'",
                parent.display()
            )
        })?;
    }

    let existed_before = match fs::metadata(dst) {
        Ok(_) => true,
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => {
            return Err(anyhow::Error::new(err).context(format!(
                "failed to stat remote destination '{}' before upload",
                dst.display()
            )));
        }
    };
    let safe_replace_protected = is_protected && existed_before;
    let write_target = if safe_replace_protected {
        let mut os_str = dst.as_os_str().to_os_string();
        os_str.push(PROTECTED_TMP_SUFFIX);
        PathBuf::from(os_str)
    } else {
        dst.to_path_buf()
    };

    let mut src_file = File::open(src)
        .with_context(|| format!("failed to open local file '{}'", src.display()))?;
    let expected_len = src_file
        .metadata()
        .with_context(|| format!("failed to stat local file '{}'", src.display()))?
        .len();

    // P0-2: For non-protected content-addressed files (`data/*`, `index/*`, `snapshots/*`),
    // unlink any stale/truncated destination first so FUSE backends that disallow `O_TRUNC`
    // in-place overwrite succeed cleanly. For existing protected files (`config`, `keys/*`),
    // stage into `<dst>.alpine-vault-tmp` so the existing valid `dst` is NEVER truncated.
    if !is_protected && existed_before {
        let _ = fs::remove_file(dst);
    } else if safe_replace_protected {
        match fs::metadata(&write_target) {
            Ok(_) => {
                let _ = fs::remove_file(&write_target);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(anyhow::Error::new(err).context(format!(
                    "failed to stat staging file '{}' before upload",
                    write_target.display()
                )));
            }
        }
    }

    let dst_file = File::create(&write_target).with_context(|| {
        format!(
            "failed to create remote file '{}'",
            write_target.display()
        )
    })?;

    let result = (|| -> Result<u64> {
        let (total_written, local_hash) = stream_copy_with_hash(
            &mut src_file,
            src,
            dst_file,
            &write_target,
            verify_mode == VerifyMode::Sha256,
            bandwidth_bytes_per_sec,
            progress,
            sleep_fn,
        )?;

        let remote_len = fs::metadata(&write_target)
            .with_context(|| {
                format!(
                    "failed to stat remote file '{}' after upload",
                    write_target.display()
                )
            })?
            .len();
        if remote_len != expected_len {
            bail!(
                "remote file size mismatch for '{}': expected {} bytes, got {} bytes",
                write_target.display(),
                expected_len,
                remote_len
            );
        }

        if let Some(expected_hash) = local_hash {
            let remote_hash = remote_hash_fn(&write_target)?;
            if remote_hash != expected_hash {
                bail!(
                    "remote SHA-256 mismatch for '{}': local={} remote={}",
                    write_target.display(),
                    expected_hash,
                    remote_hash
                );
            }
        }

        if safe_replace_protected {
            if cancelled.is_some_and(|c| c.load(Ordering::SeqCst)) {
                bail!(
                    "aborted atomic rename of protected file '{}' because upload worker was cancelled",
                    dst.display()
                );
            }
            if let Err(err) = fs::rename(&write_target, dst) {
                if matches!(
                    err.kind(),
                    io::ErrorKind::Unsupported | io::ErrorKind::AlreadyExists
                ) {
                    warn!(
                        tmp = %write_target.display(),
                        dst = %dst.display(),
                        error = %err,
                        "FUSE backend refused atomic rename over existing protected file; preserving original file intact"
                    );
                }
                return Err(anyhow::Error::new(err).context(format!(
                    "failed to atomically replace protected file '{}' from verified staging file '{}'; original '{}' was preserved intact",
                    dst.display(),
                    write_target.display(),
                    dst.display()
                )));
            }
        }

        Ok(total_written)
    })();

    // P0-2: Never delete an already-existing protected file (`config` or `keys/*`) on error
    // (only clean up its sibling `.alpine-vault-tmp` staging file), and never delete `dst` if
    // the watchdog has already cancelled this worker thread (prevents an orphaned timed-out
    // thread from unlinking a later upload).
    let was_cancelled = cancelled.is_some_and(|c| c.load(Ordering::SeqCst));
    if result.is_err() && !was_cancelled {
        if safe_replace_protected {
            let _ = fs::remove_file(&write_target);
        } else if !(is_protected && existed_before) {
            let _ = fs::remove_file(dst);
        }
    }

    result
}

/// Computes the effective flush/sync/close watchdog timeout for a file of `expected_len` bytes,
/// using a baseline rate of `min(bandwidth_bytes_per_sec, 256 KiB/s)` when throttled or
/// `128 KiB/s` when unthrottled (so slow 100–200 KiB/s uplinks don't trigger false `FatalStall`
/// aborts), bounded below by `io_timeout_secs` and capped above at `max(io_timeout_secs, 3600)`
/// seconds (1 hour) so very low `bandwidth_limit_kbps` settings never hang for tens of hours.
fn effective_flush_timeout_secs(
    io_timeout_secs: u64,
    expected_len: u64,
    bandwidth_bytes_per_sec: Option<f64>,
) -> u64 {
    let base = io_timeout_secs.max(1);
    let max_timeout = base.max(MAX_FLUSH_TIMEOUT_SECS);
    let worst_case_rate = bandwidth_bytes_per_sec
        .filter(|&r| r > 0.0)
        .map(|r| r.min(256.0 * 1024.0))
        .unwrap_or(128.0 * 1024.0);
    let size_secs = ((expected_len as f64) / worst_case_rate).ceil() as u64;
    base.max(size_secs).min(max_timeout)
}

/// Runs a single file upload + verification on a worker thread with a progress-heartbeat
/// watchdog: if no chunk/flush/hash progress occurs for the active phase timeout, marks the
/// worker cancelled and returns [`UploadErr::FatalStall`] so the caller aborts immediately
/// without concurrently overwriting the same `dst`.
fn copy_and_verify_file_with_watchdog(
    src: &Path,
    dst: &Path,
    verify_mode: VerifyMode,
    bandwidth_bytes_per_sec: Option<f64>,
    is_protected: bool,
    io_timeout_secs: u64,
) -> std::result::Result<u64, UploadErr> {
    let expected_len = fs::metadata(src).map(|m| m.len()).unwrap_or(0);
    let stream_timeout_secs = io_timeout_secs.max(1);
    let flush_timeout_secs =
        effective_flush_timeout_secs(stream_timeout_secs, expected_len, bandwidth_bytes_per_sec);
    let start = Instant::now();
    let packed_progress = Arc::new(AtomicU64::new(pack_progress(0, false)));
    let progress_worker = Arc::clone(&packed_progress);
    let cancelled = Arc::new(AtomicBool::new(false));
    let cancelled_worker = Arc::clone(&cancelled);

    let src_owned = src.to_path_buf();
    let dst_owned = dst.to_path_buf();
    let (tx, rx) = mpsc::channel::<Result<u64>>();

    std::thread::spawn(move || {
        let mut throttle_sleep = |d: Duration| {
            let mut rem = d;
            while !rem.is_zero() {
                if crate::lock::is_shutdown_requested() || cancelled_worker.load(Ordering::SeqCst) {
                    return;
                }
                let step = rem.min(Duration::from_millis(250));
                std::thread::sleep(step);
                progress_worker.store(
                    pack_progress(start.elapsed().as_millis() as u64, false),
                    Ordering::Relaxed,
                );
                rem = rem.saturating_sub(step);
            }
        };
        let progress_for_hash = Arc::clone(&progress_worker);
        let res = copy_and_verify_file_with(
            &src_owned,
            &dst_owned,
            verify_mode,
            bandwidth_bytes_per_sec,
            is_protected,
            Some((&progress_worker, start)),
            Some(&cancelled_worker),
            &mut throttle_sleep,
            move |remote_dst| sha256_file_with_progress(remote_dst, Some((&progress_for_hash, start))),
        );
        let _ = tx.send(res);
    });

    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(Ok(written)) => return Ok(written),
            Ok(Err(err)) => return Err(UploadErr::Retryable(err)),
            Err(RecvTimeoutError::Timeout) => {
                if crate::lock::is_shutdown_requested() {
                    cancelled.store(true, Ordering::SeqCst);
                    return Err(UploadErr::FatalStall(anyhow::anyhow!(
                        "cloud sync interrupted by termination signal"
                    )));
                }
                let now_ms = start.elapsed().as_millis() as u64;
                let (last_ms, is_flush_close) =
                    unpack_progress(packed_progress.load(Ordering::SeqCst));
                let active_timeout_secs = if is_flush_close {
                    flush_timeout_secs
                } else {
                    stream_timeout_secs
                };
                let active_timeout_ms = active_timeout_secs.saturating_mul(1000);
                if now_ms.saturating_sub(last_ms) >= active_timeout_ms {
                    cancelled.store(true, Ordering::SeqCst);
                    let stage_label = if is_flush_close {
                        "flush/sync/close"
                    } else {
                        "upload"
                    };
                    return Err(UploadErr::FatalStall(anyhow::anyhow!(
                        "FUSE {stage_label} stalled with no progress for {active_timeout_secs}s while copying '{}' (aborting immediately to avoid concurrent FUSE rewrite)",
                        dst.display()
                    )));
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                cancelled.store(true, Ordering::SeqCst);
                return Err(UploadErr::FatalStall(anyhow::anyhow!(
                    "FUSE upload worker thread terminated unexpectedly while copying '{}'",
                    dst.display()
                )));
            }
        }
    }
}

/// Executes the 4-batch resumable, throttled, verified, and retried cloud sync.
///
/// Safety invariant: if any upload in Batch 1 or Batch 2 fails after exhausting
/// retries, this function returns an error immediately and NEVER executes
/// Batch 3 or Batch 4 remote deletions.
pub fn execute_sync(
    local_repo: &Path,
    remote_repo: &Path,
    cfg: &CloudConfig,
    dry_run: bool,
) -> Result<SyncStats> {
    execute_sync_with_options(
        local_repo,
        remote_repo,
        cfg,
        dry_run,
        false,
        false,
        None,
        interruptible_sleep,
    )
}

/// Same as [`execute_sync`], accepting a custom sleep callback for deterministic testing.
pub fn execute_sync_with_sleep<F>(
    local_repo: &Path,
    remote_repo: &Path,
    cfg: &CloudConfig,
    dry_run: bool,
    sleep_fn: F,
) -> Result<SyncStats>
where
    F: FnMut(Duration),
{
    execute_sync_with_options(
        local_repo,
        remote_repo,
        cfg,
        dry_run,
        false,
        false,
        None,
        sleep_fn,
    )
}

/// Same as [`execute_sync`], with full control over:
/// - `verify_existing`: re-hash same-size remote files to detect and heal silent corruption
/// - `prune_remote`: execute Batch 3/4 deletions even when `cfg.defer_delete == true`
/// - `mount_check`: mid-sync mount liveness guard checked before every upload, delete, and retry
/// - `sleep_fn`: custom sleep callback for retry backoff and `post_upload_settle_secs`
#[allow(clippy::too_many_arguments)]
pub fn execute_sync_with_options<F>(
    local_repo: &Path,
    remote_repo: &Path,
    cfg: &CloudConfig,
    dry_run: bool,
    verify_existing: bool,
    prune_remote: bool,
    mount_check: Option<&dyn Fn() -> Result<()>>,
    mut sleep_fn: F,
) -> Result<SyncStats>
where
    F: FnMut(Duration),
{
    if let Some(check) = mount_check {
        check().context("cloud mount check failed before sync planning")?;
    }

    let plan = plan_sync_internal(
        local_repo,
        remote_repo,
        verify_existing,
        Some(cfg.io_timeout_secs),
        mount_check,
        cfg.max_retries,
        cfg.retry_base_delay_secs,
        &mut sleep_fn,
    )?;
    let should_delete = !cfg.defer_delete || prune_remote;

    if dry_run {
        return Ok(SyncStats {
            uploaded_files: plan.batch1_upload.len() + plan.batch2_upload.len(),
            uploaded_bytes: plan.bytes_to_upload,
            deleted_files: if should_delete {
                plan.batch3_delete.len() + plan.batch4_delete.len()
            } else {
                0
            },
            skipped_files: plan.skipped_unchanged,
        });
    }

    let remote_root_owned = remote_repo.to_path_buf();
    run_with_timeout(
        cfg.io_timeout_secs,
        "FUSE remote repository mkdir",
        move || {
            fs::create_dir_all(&remote_root_owned).with_context(|| {
                format!(
                    "failed to create remote repository directory '{}'",
                    remote_root_owned.display()
                )
            })
        },
    )?;

    let max_attempts = cfg.max_retries.max(1);
    let bandwidth_bytes_per_sec = cfg.effective_bandwidth_bytes_per_sec();
    let mut stats = SyncStats {
        skipped_files: plan.skipped_unchanged,
        ..Default::default()
    };

    // Execute Batch 1 uploads, then Batch 2 uploads.
    for rel in plan.batch1_upload.iter().chain(plan.batch2_upload.iter()) {
        if crate::lock::is_shutdown_requested() {
            bail!("cloud sync interrupted by termination signal");
        }
        let src = join_rel_posix(local_repo, rel);
        let dst = join_rel_posix(remote_repo, rel);
        let is_protected = is_protected_repo_file(rel);

        let mut succeeded = false;
        let mut last_err = None;

        for attempt in 1..=max_attempts {
            if crate::lock::is_shutdown_requested() {
                bail!("cloud sync interrupted by termination signal");
            }
            if let Some(check) = mount_check {
                let _force = (attempt > 1).then(ForceMountCheckGuard::enter);
                check().with_context(|| {
                    format!("mid-sync cloud mount check failed before uploading '{rel}' (attempt {attempt})")
                })?;
            }
            match copy_and_verify_file_with_watchdog(
                &src,
                &dst,
                cfg.verify_mode,
                bandwidth_bytes_per_sec,
                is_protected,
                cfg.io_timeout_secs,
            ) {
                Ok(written) => {
                    stats.uploaded_files += 1;
                    stats.uploaded_bytes = stats.uploaded_bytes.saturating_add(written);
                    debug!(file = %rel, bytes = written, attempt, "uploaded and verified file");
                    succeeded = true;
                    break;
                }
                Err(UploadErr::FatalStall(err)) => {
                    // P0-2: Do NOT retry the same `dst` after a watchdog stall because the stuck
                    // worker thread may still be inside a kernel FUSE syscall. Abort immediately
                    // before remote deletions so the next run resumes cleanly.
                    return Err(err.context(format!(
                        "fatal FUSE stall while uploading '{rel}'; aborting sync immediately before remote deletions"
                    )));
                }
                Err(UploadErr::Retryable(err)) => {
                    if crate::lock::is_shutdown_requested() {
                        return Err(err);
                    }
                    warn!(
                        file = %rel,
                        attempt,
                        max_attempts,
                        error = %err,
                        "cloud upload attempt failed"
                    );
                    last_err = Some(err);
                    if attempt < max_attempts {
                        sleep_fn(retry_backoff(cfg.retry_base_delay_secs, attempt));
                        if crate::lock::is_shutdown_requested() {
                            bail!("cloud sync interrupted by termination signal");
                        }
                    }
                }
            }
        }

        if !succeeded {
            let err = last_err.unwrap_or_else(|| anyhow::anyhow!("unknown upload error"));
            return Err(err.context(format!(
                "failed to upload '{rel}' after {max_attempts} attempt(s); aborting before remote deletions"
            )));
        }
    }

    // Only after ALL Batch 1 & Batch 2 uploads succeed, consider Batch 3 & Batch 4 deletions.
    let has_uploads = !plan.batch1_upload.is_empty() || !plan.batch2_upload.is_empty();
    let pending_deletes = plan.batch3_delete.len() + plan.batch4_delete.len();

    if !should_delete {
        if pending_deletes > 0 {
            info!(
                deferred_deletes = pending_deletes,
                "cloud.defer_delete is enabled; skipping Batch 3/4 remote deletions (run 'alpine-vault sync --prune-remote' to prune)"
            );
        }
    } else {
        if has_uploads && pending_deletes > 0 {
            if cfg.post_upload_settle_secs > 0 {
                info!(
                    settle_secs = cfg.post_upload_settle_secs,
                    pending_deletes,
                    "waiting post_upload_settle_secs before deleting stale remote files"
                );
                sleep_fn(Duration::from_secs(cfg.post_upload_settle_secs));
                if crate::lock::is_shutdown_requested() {
                    bail!("cloud sync interrupted by termination signal");
                }
            } else if cfg.defer_delete && prune_remote {
                warn!(
                    pending_deletes,
                    "running --prune-remote in the same sync pass as new uploads with post_upload_settle_secs = 0; \
                     prefer running `alpine-vault sync` first, confirming CloudDrive2's upload queue is empty, \
                     and then running `alpine-vault sync --prune-remote`"
                );
            }
        }

        for rel in plan.batch3_delete.iter().chain(plan.batch4_delete.iter()) {
            if crate::lock::is_shutdown_requested() {
                bail!("cloud sync interrupted by termination signal");
            }
            let dst = join_rel_posix(remote_repo, rel);

            let mut deleted = false;
            let mut last_err = None;

            for attempt in 1..=max_attempts {
                if crate::lock::is_shutdown_requested() {
                    bail!("cloud sync interrupted by termination signal");
                }
                if let Some(check) = mount_check {
                    let _force = (attempt > 1).then(ForceMountCheckGuard::enter);
                    check().with_context(|| {
                        format!("mid-sync cloud mount check failed before deleting '{rel}' (attempt {attempt})")
                    })?;
                }
                let dst_owned = dst.clone();
                let del_label = format!("FUSE delete '{rel}'");
                let remove_res = run_with_timeout(cfg.io_timeout_secs, &del_label, move || {
                    match fs::remove_file(&dst_owned) {
                        Ok(()) => Ok(()),
                        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                        Err(err) => Err(anyhow::Error::new(err).context(format!(
                            "failed to remove stale remote file '{}'",
                            dst_owned.display()
                        ))),
                    }
                });
                match remove_res {
                    Ok(()) => {
                        stats.deleted_files += 1;
                        debug!(file = %rel, attempt, "deleted stale remote file");
                        deleted = true;
                        break;
                    }
                    Err(err) if err.to_string().contains("timed out") => {
                        // P2-2c: Treat FUSE delete timeout as a FatalStall — abort immediately
                        // instead of spawning `max_retries` hung kernel threads.
                        return Err(err.context(format!(
                            "fatal FUSE stall while deleting stale remote file '{rel}'; aborting sync immediately to avoid stacking hung FUSE delete threads"
                        )));
                    }
                    Err(err) => {
                        if crate::lock::is_shutdown_requested() {
                            return Err(err);
                        }
                        warn!(
                            file = %rel,
                            attempt,
                            max_attempts,
                            error = %err,
                            "remote delete attempt failed"
                        );
                        last_err = Some(err);
                        if attempt < max_attempts {
                            sleep_fn(retry_backoff(cfg.retry_base_delay_secs, attempt));
                        }
                    }
                }
            }

            if !deleted {
                let err = last_err.unwrap_or_else(|| anyhow::anyhow!("unknown delete error"));
                return Err(err.context(format!(
                    "failed to delete stale remote file '{rel}' after {max_attempts} attempt(s)"
                )));
            }
        }
    }

    info!(
        uploaded_files = stats.uploaded_files,
        uploaded_bytes = stats.uploaded_bytes,
        deleted_files = stats.deleted_files,
        skipped_files = stats.skipped_files,
        "cloud sync completed"
    );
    Ok(stats)
}

/// Computes deterministic evenly-spaced indices into a slice of length `total`
/// corresponding to `pct` percent (`1..=99`), always returning at least 1 index
/// when `total > 0` and `pct > 0`.
fn sampled_data_indices(total: usize, pct: u8) -> HashSet<usize> {
    if total == 0 || pct == 0 {
        return HashSet::new();
    }
    if pct >= 100 {
        return (0..total).collect();
    }
    let sample_count = ((total as u128 * u128::from(pct)).div_ceil(100) as usize).clamp(1, total);
    (0..sample_count)
        .map(|k| (k * total) / sample_count)
        .collect()
}

fn sha256_file_with_watchdog(path: &Path, io_timeout_secs: u64, label: &str) -> Result<String> {
    let timeout_secs = io_timeout_secs.max(1);
    let timeout_ms = timeout_secs.saturating_mul(1000);
    let start = Instant::now();
    let last_progress_ms = Arc::new(AtomicU64::new(0));
    let progress_worker = Arc::clone(&last_progress_ms);
    let path_owned = path.to_path_buf();
    let (tx, rx) = mpsc::channel::<Result<String>>();

    std::thread::spawn(move || {
        let res = sha256_file_with_progress(&path_owned, Some((&progress_worker, start)));
        let _ = tx.send(res);
    });

    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(res) => return res,
            Err(RecvTimeoutError::Timeout) => {
                if crate::lock::is_shutdown_requested() {
                    bail!("{label} interrupted by termination signal");
                }
                let now_ms = start.elapsed().as_millis() as u64;
                let last_ms = last_progress_ms.load(Ordering::Relaxed);
                if now_ms.saturating_sub(last_ms) >= timeout_ms {
                    bail!(
                        "{label} stalled with no progress for {timeout_secs}s while reading '{}'",
                        path.display()
                    );
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                bail!(
                    "{label} worker thread terminated unexpectedly while reading '{}'",
                    path.display()
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn sha256_remote_with_retry<F>(
    remote_path: &Path,
    rel: &str,
    label_prefix: &str,
    io_timeout_secs: Option<u64>,
    mount_check: Option<&dyn Fn() -> Result<()>>,
    max_retries: u32,
    retry_base_delay_secs: u64,
    sleep_fn: &mut F,
) -> Result<String>
where
    F: FnMut(Duration),
{
    let attempts = max_retries.max(1);
    let mut last_err = None;
    for attempt in 1..=attempts {
        if crate::lock::is_shutdown_requested() {
            bail!("{label_prefix} interrupted by termination signal");
        }
        if let Some(check) = mount_check {
            let _force = (attempt > 1).then(ForceMountCheckGuard::enter);
            check().with_context(|| {
                format!("cloud mount check failed before verifying '{rel}' (attempt {attempt})")
            })?;
        }
        let hash_res = if let Some(timeout_secs) = io_timeout_secs {
            sha256_file_with_watchdog(
                remote_path,
                timeout_secs,
                &format!("{label_prefix} '{rel}'"),
            )
        } else {
            sha256_file(remote_path)
        };
        match hash_res {
            Ok(digest) => return Ok(digest),
            Err(err) => {
                let msg = format!("{err:#}");
                if crate::lock::is_shutdown_requested()
                    || msg.contains("stalled with no progress")
                    || msg.contains("timed out")
                {
                    return Err(err);
                }
                warn!(
                    file = %rel,
                    attempt,
                    max_attempts = attempts,
                    error = %err,
                    "transient remote SHA-256 verification error; retrying"
                );
                last_err = Some(err);
                if attempt < attempts {
                    sleep_fn(retry_backoff(retry_base_delay_secs, attempt));
                    if crate::lock::is_shutdown_requested() {
                        bail!("{label_prefix} interrupted by termination signal");
                    }
                }
            }
        }
    }
    let err = last_err.unwrap_or_else(|| anyhow::anyhow!("unknown SHA-256 read error"));
    Err(err.context(format!(
        "failed to verify remote SHA-256 for '{rel}' after {attempts} attempt(s)"
    )))
}

/// Compares `local_repo` against `remote_repo` (ignoring `locks/`, probe files, and OS junk),
/// always verifying existence and size of 100% of files (metadata-only `stat`).
///
/// Remote FUSE scanning uses [`scan_repo_files_with_heartbeat`] and remote SHA-256 reads use
/// an activity-heartbeat watchdog bounded by `io_timeout_secs`.
///
/// When `verify_mode == VerifyMode::Sha256`:
/// - Always hashes 100% of metadata files (`config`, `keys/*`, `index/*`, `snapshots/*`, etc.).
/// - For `data/*` pack files, selects files according to [`DataSample`]:
///   - [`DataSample::All`]: hashes 100% of `data/*`.
///   - [`DataSample::Percent(pct)`]: deterministically hashes `pct%` of `data/*`.
///   - [`DataSample::Bucket { index, total }`]: 1-based rotating partition (`i % total == index - 1`),
///     so iterating `1/M .. M/M` covers 100% of `data/*` with zero overlap.
pub fn verify_remote_mirror(
    local_repo: &Path,
    remote_repo: &Path,
    verify_mode: VerifyMode,
    data_sample: DataSample,
    io_timeout_secs: u64,
) -> Result<VerifyDiff> {
    verify_remote_mirror_with_options(
        local_repo,
        remote_repo,
        verify_mode,
        data_sample,
        io_timeout_secs,
        None,
        1,
        0,
        interruptible_sleep,
    )
}

/// Same as [`verify_remote_mirror`], adding optional mid-verify `mount_check` and bounded
/// retry backoff for transient CloudDrive2/BaiduNetdisk FUSE read errors during SHA-256 reads.
#[allow(clippy::too_many_arguments)]
pub fn verify_remote_mirror_with_options<F>(
    local_repo: &Path,
    remote_repo: &Path,
    verify_mode: VerifyMode,
    data_sample: DataSample,
    io_timeout_secs: u64,
    mount_check: Option<&dyn Fn() -> Result<()>>,
    max_retries: u32,
    retry_base_delay_secs: u64,
    mut sleep_fn: F,
) -> Result<VerifyDiff>
where
    F: FnMut(Duration),
{
    if !local_repo.exists() || !local_repo.is_dir() {
        bail!(
            "local repository '{}' does not exist or is not a directory",
            local_repo.display()
        );
    }

    if let Some(check) = mount_check {
        check().context("cloud mount check failed before mirror verification")?;
    }

    let local_files = scan_repo_files(local_repo)?;
    let remote_files = scan_repo_files_with_heartbeat(remote_repo, io_timeout_secs)?;

    let mut diff = VerifyDiff::default();
    let mut size_matched_meta: Vec<&String> = Vec::new();
    let mut size_matched_data: Vec<&String> = Vec::new();

    for (rel, &local_size) in &local_files {
        diff.checked_files += 1;
        match remote_files.get(rel) {
            None => diff.missing_on_remote.push(rel.clone()),
            Some(&remote_size) if remote_size != local_size => {
                diff.size_mismatched.push(rel.clone());
            }
            Some(_) => {
                if rel.starts_with("data/") {
                    size_matched_data.push(rel);
                } else {
                    size_matched_meta.push(rel);
                }
            }
        }
    }

    if verify_mode == VerifyMode::Sha256 {
        // Always hash 100% of small metadata files.
        for rel in size_matched_meta {
            if crate::lock::is_shutdown_requested() {
                bail!("remote mirror verification interrupted by termination signal");
            }
            let local_path = join_rel_posix(local_repo, rel);
            let remote_path = join_rel_posix(remote_repo, rel);
            diff.hashed_files += 1;
            let local_digest = sha256_file(&local_path)?;
            let remote_digest = sha256_remote_with_retry(
                &remote_path,
                rel,
                "FUSE mirror SHA-256 verification",
                Some(io_timeout_secs),
                mount_check,
                max_retries,
                retry_base_delay_secs,
                &mut sleep_fn,
            )?;
            if local_digest != remote_digest {
                diff.hash_mismatched.push(rel.clone());
            }
        }

        // Hash either 100%, a percentage sample, or an N/M rotating bucket of `data/*` pack files.
        let selected_data: HashSet<usize> = match data_sample {
            DataSample::All => (0..size_matched_data.len()).collect(),
            DataSample::Percent(pct) if pct >= 100 => (0..size_matched_data.len()).collect(),
            DataSample::Percent(pct) => sampled_data_indices(size_matched_data.len(), pct),
            DataSample::Bucket { index, total } => {
                if total == 0 || index == 0 || index > total {
                    HashSet::new()
                } else {
                    let target_rem = index - 1;
                    (0..size_matched_data.len())
                        .filter(|i| i % total == target_rem)
                        .collect()
                }
            }
        };
        for (idx, rel) in size_matched_data.into_iter().enumerate() {
            if !selected_data.contains(&idx) {
                continue;
            }
            if crate::lock::is_shutdown_requested() {
                bail!("remote mirror verification interrupted by termination signal");
            }
            let local_path = join_rel_posix(local_repo, rel);
            let remote_path = join_rel_posix(remote_repo, rel);
            diff.hashed_files += 1;
            let local_digest = sha256_file(&local_path)?;
            let remote_digest = sha256_remote_with_retry(
                &remote_path,
                rel,
                "FUSE mirror SHA-256 verification",
                Some(io_timeout_secs),
                mount_check,
                max_retries,
                retry_base_delay_secs,
                &mut sleep_fn,
            )?;
            if local_digest != remote_digest {
                diff.hash_mismatched.push(rel.clone());
            }
        }
    }

    for rel in remote_files.keys() {
        if !local_files.contains_key(rel) {
            diff.extra_on_remote.push(rel.clone());
        }
    }

    diff.missing_on_remote.sort();
    diff.size_mismatched.sort();
    diff.hash_mismatched.sort();
    diff.extra_on_remote.sort();

    Ok(diff)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{CommandOutput, MockRunner};
    use tempfile::TempDir;

    fn write_file(base: &Path, rel: &str, content: &[u8]) {
        let p = join_rel_posix(base, rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }

    #[test]
    fn test_plan_sync_skips_locks_orders_batches_and_detects_size_mismatch() {
        let local = TempDir::new().unwrap();
        let remote = TempDir::new().unwrap();

        // Local repo files
        write_file(local.path(), "config", b"repo-config-v2");
        write_file(local.path(), "keys/key-1", b"secret-key-json");
        write_file(local.path(), "data/00/pack-partial", b"0123456789abcdef");
        write_file(local.path(), "data/01/pack-new", b"new-pack-data");
        write_file(local.path(), "index/idx-1", b"index-bytes");
        write_file(local.path(), "snapshots/snap-1", b"snap-bytes");
        write_file(local.path(), "locks/local-lock", b"lock-data");
        write_file(local.path(), ".alpine-vault-probe-100", b"probe");

        // Remote repo files
        write_file(remote.path(), "config", b"repo-config-v2"); // unchanged size
        write_file(remote.path(), "data/00/pack-partial", b"01234"); // size mismatch -> re-upload in Batch 1
        write_file(remote.path(), "snapshots/snap-old", b"old-snap"); // Batch 3 delete
        write_file(remote.path(), "index/idx-old", b"old-idx"); // Batch 3 delete
        write_file(remote.path(), "data/ff/pack-old", b"old-pack"); // Batch 4 delete
        write_file(remote.path(), "keys/key-old", b"old-key"); // Batch 4 delete
        write_file(remote.path(), "locks/remote-lock", b"remote-lock"); // ignored
        write_file(remote.path(), ".alpine-vault-probe-200", b"probe"); // ignored

        let plan = plan_sync(local.path(), remote.path()).unwrap();

        assert_eq!(
            plan.batch1_upload,
            vec![
                "data/00/pack-partial".to_string(),
                "data/01/pack-new".to_string(),
                "keys/key-1".to_string(),
            ]
        );
        assert_eq!(
            plan.batch2_upload,
            vec!["index/idx-1".to_string(), "snapshots/snap-1".to_string()]
        );
        assert_eq!(
            plan.batch3_delete,
            vec!["index/idx-old".to_string(), "snapshots/snap-old".to_string()]
        );
        assert_eq!(
            plan.batch4_delete,
            vec!["data/ff/pack-old".to_string(), "keys/key-old".to_string()]
        );
        assert_eq!(plan.skipped_unchanged, 1);
        let expected_bytes = (b"secret-key-json".len()
            + b"0123456789abcdef".len()
            + b"new-pack-data".len()
            + b"index-bytes".len()
            + b"snap-bytes".len()) as u64;
        assert_eq!(plan.bytes_to_upload, expected_bytes);
    }

    #[test]
    fn test_execute_sync_copies_verifies_sha256_and_prunes_stale_remote_files() {
        let local = TempDir::new().unwrap();
        let remote = TempDir::new().unwrap();

        write_file(local.path(), "config", b"config-unchanged");
        write_file(local.path(), "keys/k1", b"key-payload-1");
        write_file(local.path(), "data/ab/pack1", b"full-pack-payload-1234567890");
        write_file(local.path(), "index/i1", b"index-payload");
        write_file(local.path(), "snapshots/s1", b"snapshot-payload");
        write_file(local.path(), "locks/local-lock", b"must-not-upload");

        // Pre-populate remote with one unchanged file, one truncated file, stale files, and a lock
        write_file(remote.path(), "config", b"config-unchanged");
        write_file(remote.path(), "data/ab/pack1", b"full-");
        write_file(remote.path(), "snapshots/old-s", b"stale-snap");
        write_file(remote.path(), "index/old-i", b"stale-index");
        write_file(remote.path(), "data/ab/old-pack", b"stale-pack");
        write_file(remote.path(), "locks/remote-lock", b"must-not-delete");

        let cfg = CloudConfig {
            verify_mode: VerifyMode::Sha256,
            bandwidth_limit_mbps: 0,
            max_retries: 3,
            retry_base_delay_secs: 1,
            defer_delete: false,
            ..Default::default()
        };

        let stats = execute_sync(local.path(), remote.path(), &cfg, false).unwrap();
        assert_eq!(stats.uploaded_files, 4);
        assert_eq!(stats.deleted_files, 3);
        assert_eq!(stats.skipped_files, 1);
        assert_eq!(
            stats.uploaded_bytes,
            (b"key-payload-1".len()
                + b"full-pack-payload-1234567890".len()
                + b"index-payload".len()
                + b"snapshot-payload".len()) as u64
        );

        // Remote mirror should now match local cleanly under SHA-256
        let diff = verify_remote_mirror(
            local.path(),
            remote.path(),
            VerifyMode::Sha256,
            DataSample::All,
            10,
        )
        .unwrap();
        assert!(diff.is_clean(), "expected clean mirror, got: {diff:?}");
        assert_eq!(diff.checked_files, 5);
        assert_eq!(diff.hashed_files, 5);

        // Locks were strictly ignored on both sides
        assert!(!join_rel_posix(remote.path(), "locks/local-lock").exists());
        assert!(join_rel_posix(remote.path(), "locks/remote-lock").exists());

        // Second sync should be a complete no-op
        let stats2 = execute_sync(local.path(), remote.path(), &cfg, false).unwrap();
        assert_eq!(stats2.uploaded_files, 0);
        assert_eq!(stats2.uploaded_bytes, 0);
        assert_eq!(stats2.deleted_files, 0);
        assert_eq!(stats2.skipped_files, 5);
    }

    #[test]
    fn test_execute_sync_dry_run_makes_no_changes() {
        let local = TempDir::new().unwrap();
        let remote = TempDir::new().unwrap();

        write_file(local.path(), "config", b"same");
        write_file(local.path(), "data/00/p1", b"new-pack-bytes");
        write_file(local.path(), "snapshots/s1", b"snap-1");

        write_file(remote.path(), "config", b"same");
        write_file(remote.path(), "snapshots/stale", b"old");

        let cfg = CloudConfig {
            defer_delete: false,
            ..Default::default()
        };
        let stats = execute_sync(local.path(), remote.path(), &cfg, true).unwrap();

        assert_eq!(stats.uploaded_files, 2);
        assert_eq!(
            stats.uploaded_bytes,
            (b"new-pack-bytes".len() + b"snap-1".len()) as u64
        );
        assert_eq!(stats.deleted_files, 1);
        assert_eq!(stats.skipped_files, 1);

        // Verify remote was untouched
        assert!(!join_rel_posix(remote.path(), "data/00/p1").exists());
        assert!(!join_rel_posix(remote.path(), "snapshots/s1").exists());
        assert!(join_rel_posix(remote.path(), "snapshots/stale").exists());
    }

    #[test]
    fn test_execute_sync_aborts_before_deletes_when_upload_fails() {
        let local = TempDir::new().unwrap();
        let remote = TempDir::new().unwrap();

        write_file(local.path(), "config", b"repo-config");
        write_file(local.path(), "data/aa/blocked-pack", b"cannot-write-here");
        write_file(local.path(), "snapshots/new-snap", b"new-snap");

        // Existing remote repo config + stale remote files that MUST NOT be deleted if upload fails
        write_file(remote.path(), "config", b"repo-config");
        write_file(remote.path(), "snapshots/stale-snap", b"keep-me-batch3");
        write_file(remote.path(), "data/bb/stale-pack", b"keep-me-batch4");

        // Simulate upload failure by turning the destination file path into a non-empty directory
        write_file(
            remote.path(),
            "data/aa/blocked-pack/blocker",
            b"directory-blocks-file-create",
        );

        let cfg = CloudConfig {
            verify_mode: VerifyMode::Sha256,
            bandwidth_limit_mbps: 0,
            max_retries: 3,
            retry_base_delay_secs: 5,
            defer_delete: false,
            ..Default::default()
        };

        let mut recorded_sleeps = Vec::new();
        let res = execute_sync_with_sleep(local.path(), remote.path(), &cfg, false, |d| {
            recorded_sleeps.push(d);
        });

        assert!(res.is_err(), "expected sync to fail on blocked upload");
        assert_eq!(
            recorded_sleeps,
            vec![Duration::from_secs(5), Duration::from_secs(10)]
        );

        // Critical safety invariant: Batch 3 and Batch 4 stale files MUST remain intact
        assert!(
            join_rel_posix(remote.path(), "snapshots/stale-snap").exists(),
            "Batch 3 stale snapshot must not be deleted when an upload fails"
        );
        assert!(
            join_rel_posix(remote.path(), "data/bb/stale-pack").exists(),
            "Batch 4 stale pack must not be deleted when an upload fails"
        );
    }

    #[test]
    fn test_verify_remote_mirror_detects_corrupted_file_under_sha256() {
        let local = TempDir::new().unwrap();
        let remote = TempDir::new().unwrap();

        write_file(local.path(), "config", b"config-data");
        write_file(local.path(), "data/ab/pack1", b"hello world 1234");
        write_file(local.path(), "snapshots/s1", b"snapshot-one");

        // Mirror cleanly first
        let cfg = CloudConfig::default();
        execute_sync(local.path(), remote.path(), &cfg, false).unwrap();

        // Corrupt 1 byte in-place (preserving identical file size)
        write_file(remote.path(), "data/ab/pack1", b"hello Xorld 1234");

        // Size-only mode does not catch same-size corruption
        let size_diff = verify_remote_mirror(
            local.path(),
            remote.path(),
            VerifyMode::Size,
            DataSample::All,
            10,
        )
        .unwrap();
        assert!(size_diff.is_clean());
        assert_eq!(size_diff.checked_files, 3);
        assert_eq!(size_diff.hashed_files, 0);

        // SHA-256 mode catches the corrupted file
        let hash_diff = verify_remote_mirror(
            local.path(),
            remote.path(),
            VerifyMode::Sha256,
            DataSample::All,
            10,
        )
        .unwrap();
        assert!(!hash_diff.is_clean());
        assert_eq!(hash_diff.hash_mismatched, vec!["data/ab/pack1".to_string()]);
        assert!(hash_diff.missing_on_remote.is_empty());
        assert!(hash_diff.size_mismatched.is_empty());
        assert!(hash_diff.extra_on_remote.is_empty());

        // Also verify missing, size mismatch, and extra detection
        fs::remove_file(join_rel_posix(remote.path(), "snapshots/s1")).unwrap();
        write_file(remote.path(), "config", b"short");
        write_file(remote.path(), "data/ff/orphan", b"extra");

        let full_diff = verify_remote_mirror(
            local.path(),
            remote.path(),
            VerifyMode::Sha256,
            DataSample::All,
            10,
        )
        .unwrap();
        assert!(!full_diff.is_clean());
        assert_eq!(full_diff.missing_on_remote, vec!["snapshots/s1".to_string()]);
        assert_eq!(full_diff.size_mismatched, vec!["config".to_string()]);
        assert_eq!(full_diff.hash_mismatched, vec!["data/ab/pack1".to_string()]);
        assert_eq!(full_diff.extra_on_remote, vec!["data/ff/orphan".to_string()]);
    }

    #[test]
    fn test_proc_mounts_and_macos_mount_parsers() {
        let proc_mounts = "\
/dev/sda1 / ext4 rw,relatime 0 0
/dev/sdb1 /mnt ext4 rw,relatime 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
CloudFS /mnt/clouddrive fuse.cloudfs rw,nosuid,nodev,relatime 0 0
CloudFS /mnt/My\\040Cloud\\011Drive fuse.cloudfs rw,relatime 0 0
CloudFS /mnt/slash\\134dir fuse.cloudfs rw,relatime 0 0
";

        // Exact matches return true
        assert!(is_mounted_in_proc_mounts(proc_mounts, "/mnt/clouddrive"));
        assert!(is_mounted_in_proc_mounts(proc_mounts, "/mnt/clouddrive/"));
        assert!(is_mounted_in_proc_mounts(
            proc_mounts,
            "/mnt/My Cloud\tDrive"
        ));
        // Ancestor mounts (/mnt) or subdirectories MUST return false (exact match only)
        assert!(!is_mounted_in_proc_mounts(
            proc_mounts,
            "/mnt/unmounted_clouddrive"
        ));
        assert!(!is_mounted_in_proc_mounts(
            proc_mounts,
            "/mnt/clouddrive/BaiduNetdisk/repo"
        ));
        assert!(!is_mounted_in_proc_mounts(
            proc_mounts,
            "/mnt/My Cloud\tDrive/backups/repo"
        ));
        assert!(!is_mounted_in_proc_mounts(proc_mounts, "/mnt/clouddrive2"));
        assert!(!is_mounted_in_proc_mounts(proc_mounts, "/var/backups"));
        assert!(!is_mounted_in_proc_mounts(proc_mounts, "/"));

        let macos_mount = "\
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse)
/dev/disk4s1 on /Volumes/ExtDisk (apfs, local, nodev, nosuid, journaled)
devfs on /dev (devfs, local, nobrowse)
clouddrive@macfuse0 on /Volumes/CloudDrive (macfuse, nodev, nosuid, synchronous)
clouddrive@macfuse1 on /Volumes/My CloudDrive (macfuse, nodev, nosuid, synchronous)
";

        // Exact matches return true
        assert!(is_mounted_in_macos_mount_output(
            macos_mount,
            "/Volumes/CloudDrive"
        ));
        assert!(is_mounted_in_macos_mount_output(
            macos_mount,
            "/Volumes/My CloudDrive"
        ));
        // Ancestor mounts (/System/Volumes/Data, /Volumes/ExtDisk) & subdirectories MUST return false
        assert!(!is_mounted_in_macos_mount_output(
            macos_mount,
            "/System/Volumes/Data/CloudDrive"
        ));
        assert!(!is_mounted_in_macos_mount_output(
            macos_mount,
            "/Volumes/ExtDisk/CloudDrive"
        ));
        assert!(!is_mounted_in_macos_mount_output(
            macos_mount,
            "/Volumes/My CloudDrive/BaiduNetdisk/repo"
        ));
        assert!(!is_mounted_in_macos_mount_output(
            macos_mount,
            "/Volumes/My CloudDrive2"
        ));
        assert!(!is_mounted_in_macos_mount_output(
            macos_mount,
            "/Users/admin/Backups"
        ));
        assert!(!is_mounted_in_macos_mount_output(macos_mount, "/"));
    }

    #[test]
    fn test_verify_cloud_mount_health_macos_and_probe_cleanup() {
        let tmp = TempDir::new().unwrap();
        let mount_root = tmp.path().join("My CloudDrive");
        let target_repo = mount_root.join("BaiduNetdisk").join("repo");
        fs::create_dir_all(&mount_root).unwrap();

        let mount_root_posix = normalize_posix_path(&mount_root.to_string_lossy());
        let mock = MockRunner::new();

        // Read-only probe (require_writable = false) succeeds without creating target_repo or probes
        mock.push_response(
            "mount",
            CommandOutput::ok(format!(
                "/dev/disk3s1s1 on / (apfs, sealed)\nclouddrive@macfuse0 on {mount_root_posix} (macfuse, nodev)\n"
            )),
        );
        verify_cloud_mount_health(
            &mock,
            TargetOs::MacOs,
            &mount_root,
            &target_repo,
            false,
            true,
            10,
        )
        .unwrap();
        assert!(
            !target_repo.exists(),
            "read-only health probe must not create target_repo"
        );

        // Writable probe creates target_repo and writes single fixed `.alpine-vault-probe`
        mock.push_response(
            "mount",
            CommandOutput::ok(format!(
                "/dev/disk3s1s1 on / (apfs, sealed)\nclouddrive@macfuse0 on {mount_root_posix} (macfuse, nodev)\n"
            )),
        );
        verify_cloud_mount_health(
            &mock,
            TargetOs::MacOs,
            &mount_root,
            &target_repo,
            true,
            true,
            10,
        )
        .unwrap();
        assert!(target_repo.is_dir());

        // Single per-host fixed probe file exists (not PID-suffixed churn) and is ignored by repo scans
        let expected_probe = host_probe_filename();
        assert!(expected_probe.starts_with(".alpine-vault-probe-"));
        let remaining: Vec<_> = fs::read_dir(&target_repo)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(remaining, vec![expected_probe]);
        assert!(scan_repo_files(&target_repo).unwrap().is_empty());

        // Unmounted mount_root must fail
        mock.push_response(
            "mount",
            CommandOutput::ok("/dev/disk3s1s1 on / (apfs, sealed)\n"),
        );
        let err = verify_cloud_mount_health(
            &mock,
            TargetOs::MacOs,
            &mount_root,
            &target_repo,
            true,
            true,
            10,
        )
        .unwrap_err();
        assert!(err.to_string().contains("not mounted"));
    }

    #[test]
    fn test_plan_sync_refuses_to_wipe_non_empty_remote_when_local_config_missing() {
        let local = TempDir::new().unwrap();
        let remote = TempDir::new().unwrap();

        // Remote has an existing Restic repository; local is empty / missing `config`
        write_file(remote.path(), "config", b"remote-config");
        write_file(remote.path(), "snapshots/snap-1", b"snap-data");
        write_file(remote.path(), "data/00/pack-1", b"pack-data");

        let err = plan_sync(local.path(), remote.path()).unwrap_err();
        assert!(
            err.to_string().contains("missing 'config'"),
            "unexpected error: {err}"
        );

        let cfg = CloudConfig::default();
        let sync_err = execute_sync(local.path(), remote.path(), &cfg, false).unwrap_err();
        assert!(sync_err.to_string().contains("missing 'config'"));

        // Remote repository files must remain completely intact
        assert!(join_rel_posix(remote.path(), "config").exists());
        assert!(join_rel_posix(remote.path(), "snapshots/snap-1").exists());
        assert!(join_rel_posix(remote.path(), "data/00/pack-1").exists());

        // Also verify non-restic files at remote root are never scheduled in Batch 4
        write_file(local.path(), "config", b"remote-config");
        write_file(local.path(), "snapshots/snap-2", b"new-snap-data");
        write_file(remote.path(), "README.txt", b"do-not-delete");
        let plan = plan_sync(local.path(), remote.path()).unwrap();
        assert!(!plan.batch4_delete.contains(&"README.txt".to_string()));
        assert!(!plan.batch4_delete.contains(&"config".to_string()));
        assert_eq!(plan.batch3_delete, vec!["snapshots/snap-1".to_string()]);
        assert_eq!(plan.batch4_delete, vec!["data/00/pack-1".to_string()]);
    }

    #[test]
    fn test_execute_sync_size_mode_and_config_in_batch1() {
        let local = TempDir::new().unwrap();
        let remote_parent = TempDir::new().unwrap();
        let remote = remote_parent.path().join("fresh-remote-repo");

        write_file(local.path(), "config", b"repo-config-v2");
        write_file(local.path(), "keys/k1", b"key-json");
        write_file(local.path(), "data/00/p1", b"pack-payload-bytes");
        write_file(local.path(), "index/i1", b"index-bytes");
        write_file(local.path(), "snapshots/s1", b"snap-bytes");

        let plan = plan_sync(local.path(), &remote).unwrap();
        assert_eq!(
            plan.batch1_upload,
            vec![
                "config".to_string(),
                "data/00/p1".to_string(),
                "keys/k1".to_string(),
            ]
        );
        assert_eq!(
            plan.batch2_upload,
            vec!["index/i1".to_string(), "snapshots/s1".to_string()]
        );

        let cfg = CloudConfig {
            verify_mode: VerifyMode::Size,
            bandwidth_limit_mbps: 1,
            max_retries: 2,
            retry_base_delay_secs: 1,
            ..Default::default()
        };

        let mut throttle_sleeps = Vec::new();
        let stats = execute_sync_with_sleep(local.path(), &remote, &cfg, false, |d| {
            throttle_sleeps.push(d);
        })
        .unwrap();

        assert_eq!(stats.uploaded_files, 5);
        assert_eq!(stats.deleted_files, 0);
        assert_eq!(stats.skipped_files, 0);

        let diff = verify_remote_mirror(
            local.path(),
            &remote,
            VerifyMode::Sha256,
            DataSample::All,
            10,
        )
        .unwrap();
        assert!(diff.is_clean(), "expected clean mirror, got: {diff:?}");
    }

    #[test]
    fn test_corrupted_upload_removes_remote_file_on_hash_mismatch() {
        let local = TempDir::new().unwrap();
        let remote = TempDir::new().unwrap();

        write_file(local.path(), "config", b"repo-config");
        write_file(local.path(), "data/aa/pack1", b"original-pack-bytes");

        let src = join_rel_posix(local.path(), "data/aa/pack1");
        let dst = join_rel_posix(remote.path(), "data/aa/pack1");

        let err = copy_and_verify_file_with(
            &src,
            &dst,
            VerifyMode::Sha256,
            None,
            false,
            None,
            None,
            &mut |_| {},
            |remote_dst| {
                // Simulate silent same-size corruption on remote storage before verification reads it
                fs::write(remote_dst, b"originaX-pack-bytes").unwrap();
                sha256_file(remote_dst)
            },
        )
        .unwrap_err();

        assert!(
            err.to_string().contains("SHA-256 mismatch"),
            "unexpected error: {err}"
        );
        assert!(
            !dst.exists(),
            "corrupted same-size remote file must be removed so resumable sync retries it"
        );

        // Subsequent plan_sync still schedules the file for upload
        let plan = plan_sync(local.path(), remote.path()).unwrap();
        assert!(plan.batch1_upload.contains(&"data/aa/pack1".to_string()));

        // Protected file (`config` or `keys/*`) that already existed before overwrite MUST NOT be deleted on error
        write_file(local.path(), "keys/k1", b"original-key-bytes");
        write_file(remote.path(), "keys/k1", b"existing-key-bytes");
        let key_src = join_rel_posix(local.path(), "keys/k1");
        let key_dst = join_rel_posix(remote.path(), "keys/k1");
        let key_err = copy_and_verify_file_with(
            &key_src,
            &key_dst,
            VerifyMode::Sha256,
            None,
            true,
            None,
            None,
            &mut |_| {},
            |remote_dst| {
                fs::write(remote_dst, b"corruptX-key-bytes").unwrap();
                sha256_file(remote_dst)
            },
        )
        .unwrap_err();
        assert!(key_err.to_string().contains("SHA-256 mismatch"));
        assert!(
            key_dst.exists(),
            "existing protected file (config/keys/*) must NOT be deleted on overwrite failure"
        );

        // Cancelled worker MUST NOT unlink dst on error (protects against orphaned watchdog threads)
        let cancel_flag = AtomicBool::new(true);
        let cancel_err = copy_and_verify_file_with(
            &src,
            &dst,
            VerifyMode::Sha256,
            None,
            false,
            None,
            Some(&cancel_flag),
            &mut |_| {},
            |remote_dst| {
                fs::write(remote_dst, b"originaX-pack-bytes").unwrap();
                sha256_file(remote_dst)
            },
        )
        .unwrap_err();
        assert!(cancel_err.to_string().contains("SHA-256 mismatch"));
        assert!(
            dst.exists(),
            "cancelled worker must NOT remove dst on error"
        );
    }

    #[test]
    fn test_plan_and_execute_sync_with_hash_repair_heals_same_size_corruption() {
        let local = TempDir::new().unwrap();
        let remote = TempDir::new().unwrap();

        write_file(local.path(), "config", b"repo-config-v2");
        write_file(local.path(), "data/aa/pack1", b"good-pack-payload-1234");
        write_file(local.path(), "snapshots/s1", b"snapshot-json-bytes");

        let cfg = CloudConfig {
            verify_mode: VerifyMode::Sha256,
            retry_base_delay_secs: 0,
            ..Default::default()
        };
        execute_sync(local.path(), remote.path(), &cfg, false).unwrap();

        // Corrupt remote pack in-place keeping identical length
        write_file(remote.path(), "data/aa/pack1", b"good-pack-payloXd-1234");

        // Fast size-only plan_sync skips the same-size corrupted file
        let fast_plan = plan_sync(local.path(), remote.path()).unwrap();
        assert!(fast_plan.batch1_upload.is_empty());
        assert!(fast_plan.batch2_upload.is_empty());
        assert_eq!(fast_plan.skipped_unchanged, 3);

        // Hash-repair planner detects and schedules the corrupted file for re-upload
        let repair_plan = plan_sync_with_hash_repair(local.path(), remote.path()).unwrap();
        assert_eq!(repair_plan.batch1_upload, vec!["data/aa/pack1".to_string()]);
        assert!(repair_plan.batch2_upload.is_empty());
        assert_eq!(repair_plan.skipped_unchanged, 2);

        // Executing sync with verify_existing = true repairs the corrupted file
        let stats = execute_sync_with_options(
            local.path(),
            remote.path(),
            &cfg,
            false,
            true,
            false,
            None,
            |_| {},
        )
        .unwrap();
        assert_eq!(stats.uploaded_files, 1);
        assert_eq!(stats.skipped_files, 2);

        let diff = verify_remote_mirror(
            local.path(),
            remote.path(),
            VerifyMode::Sha256,
            DataSample::All,
            10,
        )
        .unwrap();
        assert!(diff.is_clean(), "mirror should be healed: {diff:?}");
    }

    #[test]
    fn test_verify_remote_mirror_subset_sampling_hashes_all_metadata_and_subset_of_data() {
        let local = TempDir::new().unwrap();
        let remote = TempDir::new().unwrap();

        // 4 metadata files
        write_file(local.path(), "config", b"repo-config-v2");
        write_file(local.path(), "keys/k1", b"key-json-data");
        write_file(local.path(), "index/i1", b"index-payload");
        write_file(local.path(), "snapshots/s1", b"snapshot-json");

        // 20 data/* pack files
        for i in 0..20u32 {
            let rel = format!("data/{:02x}/pack-{i:02}", i % 16);
            let payload = format!("pack-data-content-{i:04}");
            write_file(local.path(), &rel, payload.as_bytes());
        }

        let cfg = CloudConfig::default();
        execute_sync(local.path(), remote.path(), &cfg, false).unwrap();

        // With 10% data sampling: all 24 files checked by stat, 4 metadata + 2 data = 6 files hashed (not 24)
        let sampled = verify_remote_mirror(
            local.path(),
            remote.path(),
            VerifyMode::Sha256,
            DataSample::Percent(10),
            10,
        )
        .unwrap();
        assert!(sampled.is_clean());
        assert_eq!(sampled.checked_files, 24);
        assert_eq!(sampled.hashed_files, 6);

        // Corrupting any metadata file (e.g. snapshots/s1) is ALWAYS caught even under 10% sampling
        write_file(remote.path(), "snapshots/s1", b"snapshot-jXon");
        let meta_corrupt = verify_remote_mirror(
            local.path(),
            remote.path(),
            VerifyMode::Sha256,
            DataSample::Percent(10),
            10,
        )
        .unwrap();
        assert!(!meta_corrupt.is_clean());
        assert_eq!(meta_corrupt.hash_mismatched, vec!["snapshots/s1".to_string()]);
        assert_eq!(meta_corrupt.hashed_files, 6);

        // Full verification (All or Percent(100)) hashes all 24 files
        let full = verify_remote_mirror(
            local.path(),
            remote.path(),
            VerifyMode::Sha256,
            DataSample::Percent(100),
            10,
        )
        .unwrap();
        assert_eq!(full.hashed_files, 24);
    }

    #[test]
    fn test_plan_sync_rejects_mismatched_remote_config_same_size() {
        let local = TempDir::new().unwrap();
        let remote = TempDir::new().unwrap();

        // Two distinct Restic v2 `config` files with identical 155-byte length
        let local_config = [b'A'; 155];
        let remote_config = [b'B'; 155];
        write_file(local.path(), "config", &local_config);
        write_file(local.path(), "snapshots/new-snap", b"new-snapshot");

        write_file(remote.path(), "config", &remote_config);
        write_file(remote.path(), "snapshots/old-history", b"historical-backup");
        write_file(remote.path(), "data/00/old-pack", b"historical-pack");

        // Even default size-only plan_sync MUST reject mismatched `config`
        let err = plan_sync(local.path(), remote.path()).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("different Restic 'config'"),
            "expected alien-repo config mismatch error, got: {msg}"
        );

        let cfg = CloudConfig {
            verify_mode: VerifyMode::Size,
            ..Default::default()
        };
        let sync_err = execute_sync(local.path(), remote.path(), &cfg, false).unwrap_err();
        assert!(sync_err.to_string().contains("different Restic 'config'"));

        // Historical remote files MUST remain untouched
        assert!(join_rel_posix(remote.path(), "snapshots/old-history").exists());
        assert!(join_rel_posix(remote.path(), "data/00/old-pack").exists());
        assert_eq!(fs::read(join_rel_posix(remote.path(), "config")).unwrap(), remote_config);
    }

    #[test]
    fn test_execute_sync_aborts_when_mount_check_fails_mid_sync() {
        use std::sync::atomic::AtomicUsize;

        let local = TempDir::new().unwrap();
        let remote = TempDir::new().unwrap();

        write_file(local.path(), "config", b"same-config");
        write_file(local.path(), "data/00/pack1", b"pack-1-bytes");
        write_file(local.path(), "data/01/pack2", b"pack-2-bytes");
        write_file(local.path(), "snapshots/s1", b"snap-1-bytes");

        write_file(remote.path(), "config", b"same-config");
        write_file(remote.path(), "snapshots/stale", b"keep-me-on-abort");

        let cfg = CloudConfig {
            verify_mode: VerifyMode::Size,
            max_retries: 3,
            retry_base_delay_secs: 0,
            defer_delete: false,
            ..Default::default()
        };

        // Call 1 (before plan) succeeds, Call 2 (before pack1) succeeds, Call 3 (before pack2) fails!
        let checks = AtomicUsize::new(0);
        let mount_check = || -> Result<()> {
            let n = checks.fetch_add(1, Ordering::SeqCst) + 1;
            if n >= 3 {
                bail!("simulated FUSE unmount mid-sync");
            }
            Ok(())
        };

        let err = execute_sync_with_options(
            local.path(),
            remote.path(),
            &cfg,
            false,
            false,
            false,
            Some(&mount_check),
            |_| {},
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("simulated FUSE unmount mid-sync"),
            "unexpected error: {msg}"
        );

        // pack1 uploaded before failure, pack2 & s1 never written, stale snapshot untouched
        assert!(join_rel_posix(remote.path(), "data/00/pack1").exists());
        assert!(!join_rel_posix(remote.path(), "data/01/pack2").exists());
        assert!(!join_rel_posix(remote.path(), "snapshots/s1").exists());
        assert!(join_rel_posix(remote.path(), "snapshots/stale").exists());
    }

    #[test]
    fn test_execute_sync_defer_delete_skips_batch3_and_batch4_until_prune_remote() {
        let local = TempDir::new().unwrap();
        let remote = TempDir::new().unwrap();

        write_file(local.path(), "config", b"same-config");
        write_file(local.path(), "data/00/new-pack", b"new-pack-bytes");
        write_file(local.path(), "snapshots/new-snap", b"new-snap-bytes");

        write_file(remote.path(), "config", b"same-config");
        write_file(remote.path(), "snapshots/old-snap", b"stale-batch3");
        write_file(remote.path(), "data/ff/old-pack", b"stale-batch4");

        let cfg = CloudConfig {
            verify_mode: VerifyMode::Size,
            defer_delete: true,
            post_upload_settle_secs: 7,
            ..Default::default()
        };

        // 1. Default sync (prune_remote = false) uploads new files, skips Batch 3/4 deletes, no settle sleep
        let mut sleeps_deferred = Vec::new();
        let stats1 = execute_sync_with_options(
            local.path(),
            remote.path(),
            &cfg,
            false,
            false,
            false,
            None,
            |d| sleeps_deferred.push(d),
        )
        .unwrap();
        assert_eq!(stats1.uploaded_files, 2);
        assert_eq!(stats1.deleted_files, 0);
        assert!(sleeps_deferred.is_empty());
        assert!(join_rel_posix(remote.path(), "data/00/new-pack").exists());
        assert!(join_rel_posix(remote.path(), "snapshots/new-snap").exists());
        assert!(join_rel_posix(remote.path(), "snapshots/old-snap").exists());
        assert!(join_rel_posix(remote.path(), "data/ff/old-pack").exists());

        // 2. Add one more upload and run with prune_remote = true: sleeps post_upload_settle_secs then deletes Batch 3/4
        write_file(local.path(), "data/01/extra-pack", b"extra-pack");
        let mut sleeps_pruned = Vec::new();
        let stats2 = execute_sync_with_options(
            local.path(),
            remote.path(),
            &cfg,
            false,
            false,
            true,
            None,
            |d| sleeps_pruned.push(d),
        )
        .unwrap();
        assert_eq!(stats2.uploaded_files, 1);
        assert_eq!(stats2.deleted_files, 2);
        assert_eq!(sleeps_pruned, vec![Duration::from_secs(7)]);
        assert!(!join_rel_posix(remote.path(), "snapshots/old-snap").exists());
        assert!(!join_rel_posix(remote.path(), "data/ff/old-pack").exists());
    }

    #[test]
    fn test_verify_remote_mirror_ignores_ds_store_and_rotates_buckets_n_of_m() {
        assert_eq!(parse_data_sample(""), DataSample::All);
        assert_eq!(parse_data_sample("10%"), DataSample::Percent(10));
        assert_eq!(parse_data_sample("100%"), DataSample::All);
        assert_eq!(
            parse_data_sample("3/20"),
            DataSample::Bucket {
                index: 3,
                total: 20
            }
        );

        let local = TempDir::new().unwrap();
        let remote = TempDir::new().unwrap();

        // 2 metadata files + 12 data/* files
        write_file(local.path(), "config", b"repo-config-v2");
        write_file(local.path(), "snapshots/s1", b"snapshot-json");
        let mut data_rels = Vec::new();
        for i in 0..12u32 {
            let rel = format!("data/00/pack-{i:02}");
            let payload = format!("pack-payload-{i:04}");
            write_file(local.path(), &rel, payload.as_bytes());
            data_rels.push(rel);
        }

        let cfg = CloudConfig::default();
        execute_sync(local.path(), remote.path(), &cfg, false).unwrap();

        // Drop OS junk files on BOTH sides — must be completely ignored!
        write_file(local.path(), ".DS_Store", b"finder-junk");
        write_file(local.path(), "data/._pack-00", b"appledouble");
        write_file(remote.path(), ".DS_Store", b"remote-finder-junk");
        write_file(remote.path(), "Thumbs.db", b"windows-thumbs");
        write_file(remote.path(), "data/00/desktop.ini", b"windows-ini");
        write_file(remote.path(), "data/00/._pack-01", b"appledouble-remote");

        let clean = verify_remote_mirror(
            local.path(),
            remote.path(),
            VerifyMode::Sha256,
            DataSample::All,
            10,
        )
        .unwrap();
        assert!(clean.is_clean(), "OS junk files should be ignored: {clean:?}");
        assert_eq!(clean.checked_files, 14); // 2 meta + 12 data

        // Corrupt ALL 12 data files with same-size bytes and verify rotating buckets 1/4..4/4
        // cover 100% of data/* with ZERO overlap!
        for (i, rel) in data_rels.iter().enumerate() {
            let corrupt = format!("XXXX-payload-{i:04}");
            write_file(remote.path(), rel, corrupt.as_bytes());
        }

        let mut seen = HashSet::new();
        for bucket_idx in 1..=4 {
            let spec = format!("{bucket_idx}/4");
            let diff = verify_remote_mirror(
                local.path(),
                remote.path(),
                VerifyMode::Sha256,
                parse_data_sample(&spec),
                10,
            )
            .unwrap();
            // 2 metadata + 3 data files in each 1/4 bucket = 5 hashed files
            assert_eq!(diff.hashed_files, 5);
            assert_eq!(diff.hash_mismatched.len(), 3);
            for path in diff.hash_mismatched {
                assert!(
                    seen.insert(path.clone()),
                    "bucket {spec} overlapped on already-verified file '{path}'"
                );
            }
        }
        assert_eq!(seen.len(), 12, "buckets 1/4..4/4 must cover 100% of data/*");
    }

    #[test]
    fn test_bandwidth_limit_kbps_takes_precedence_over_mbps() {
        let unlimited = CloudConfig {
            bandwidth_limit_mbps: 0,
            bandwidth_limit_kbps: 0,
            ..Default::default()
        };
        assert_eq!(unlimited.effective_bandwidth_bytes_per_sec(), None);

        let mbps_only = CloudConfig {
            bandwidth_limit_mbps: 5,
            bandwidth_limit_kbps: 0,
            ..Default::default()
        };
        assert_eq!(
            mbps_only.effective_bandwidth_bytes_per_sec(),
            Some((5 * 1024 * 1024) as f64)
        );

        // When both are set, sub-MB/s bandwidth_limit_kbps takes precedence
        let both = CloudConfig {
            bandwidth_limit_mbps: 10,
            bandwidth_limit_kbps: 500,
            ..Default::default()
        };
        assert_eq!(
            both.effective_bandwidth_bytes_per_sec(),
            Some((500 * 1024) as f64)
        );

        // Verify flush timeout scales up dynamically for large packs (e.g. 64 MiB at 128 KiB/s fallback -> 512s > 60s)
        assert_eq!(effective_flush_timeout_secs(60, 1024, None), 60);
        assert_eq!(effective_flush_timeout_secs(60, 64 * 1024 * 1024, None), 512);
    }

    #[test]
    fn test_scan_repo_files_with_heartbeat_scans_nested_dirs() {
        let repo = TempDir::new().unwrap();
        write_file(repo.path(), "config", b"repo-config-v2");
        write_file(repo.path(), "keys/k1", b"key-1");
        write_file(repo.path(), "data/00/pack-a", b"pack-aaa");
        write_file(repo.path(), "data/ff/pack-b", b"pack-bbbbb");
        write_file(repo.path(), "index/idx-1", b"index");
        write_file(repo.path(), "snapshots/snap-1", b"snap");
        // Ignored entries: locks/, fixed & legacy probe files, OS junk
        write_file(repo.path(), "locks/lock-1", b"ignored-lock");
        write_file(repo.path(), ".alpine-vault-probe", b"ignored-fixed-probe");
        write_file(repo.path(), ".alpine-vault-probe-1234", b"ignored-legacy-probe");
        write_file(repo.path(), ".DS_Store", b"ignored-ds-store");
        write_file(repo.path(), "data/00/._pack-a", b"ignored-appledouble");

        let scanned = scan_repo_files_with_heartbeat(repo.path(), 10).unwrap();
        assert_eq!(scanned.len(), 6);
        assert_eq!(scanned.get("config"), Some(&(b"repo-config-v2".len() as u64)));
        assert_eq!(scanned.get("keys/k1"), Some(&(b"key-1".len() as u64)));
        assert_eq!(scanned.get("data/00/pack-a"), Some(&(b"pack-aaa".len() as u64)));
        assert_eq!(scanned.get("data/ff/pack-b"), Some(&(b"pack-bbbbb".len() as u64)));
        assert_eq!(scanned.get("index/idx-1"), Some(&(b"index".len() as u64)));
        assert_eq!(scanned.get("snapshots/snap-1"), Some(&(b"snap".len() as u64)));
        assert!(!scanned.contains_key("locks/lock-1"));
        assert!(!scanned.contains_key(".alpine-vault-probe"));
        assert!(!scanned.contains_key(".alpine-vault-probe-1234"));

        // Non-existent remote directory returns empty map without error
        let missing = repo.path().join("does-not-exist-yet");
        assert!(scan_repo_files_with_heartbeat(&missing, 10).unwrap().is_empty());
    }

    #[test]
    fn test_write_probe_uses_fixed_file_without_recycle_bin_churn() {
        let tmp = TempDir::new().unwrap();
        let mount_root = tmp.path().join("cloud_mount");
        let target_repo = mount_root.join("repo");
        fs::create_dir_all(&mount_root).unwrap();
        let mock = MockRunner::new();

        // 1. Repeated writable probes with write_probe = true reuse ONE fixed `.alpine-vault-probe`
        //    file (no PID-suffixed files created or unlinked -> no recycle bin spam).
        let token1 = verify_cloud_mount_health(
            &mock,
            TargetOs::Other,
            &mount_root,
            &target_repo,
            true,
            true,
            10,
        )
        .unwrap();
        assert_mount_still_alive(&token1, TargetOs::Other, 10).unwrap();

        let _token2 = verify_cloud_mount_health_with_wait(
            &mock,
            TargetOs::Other,
            &mount_root,
            &target_repo,
            true,
            true,
            10,
            0,
        )
        .unwrap();

        let entries: Vec<String> = fs::read_dir(&target_repo)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        let expected_probe = host_probe_filename();
        assert!(expected_probe.starts_with(".alpine-vault-probe-"));
        assert_eq!(expected_probe.len(), PROBE_PREFIX.len() + 1 + 8);
        assert_eq!(
            entries,
            vec![expected_probe.clone()],
            "write probe must overwrite single per-host fixed file '{expected_probe}'"
        );
        // Probe file is ignored by repo scanning and sync planning
        assert!(scan_repo_files(&target_repo).unwrap().is_empty());

        // 2. With write_probe = false, target_repo is created without writing any probe file
        let target_repo_no_probe = mount_root.join("repo_no_probe");
        verify_cloud_mount_health(
            &mock,
            TargetOs::Other,
            &mount_root,
            &target_repo_no_probe,
            true,
            false,
            10,
        )
        .unwrap();
        assert!(target_repo_no_probe.is_dir());
        assert_eq!(fs::read_dir(&target_repo_no_probe).unwrap().count(), 0);
    }

    #[test]
    fn test_plan_sync_refuses_to_wipe_cloud_snapshots_when_local_snapshots_empty() {
        let local = TempDir::new().unwrap();
        let remote = TempDir::new().unwrap();

        // Local repo still has matching `config` & `keys/` but ZERO snapshots (e.g. accidental local wipe)
        write_file(local.path(), "config", b"same-repo-config-v2");
        write_file(local.path(), "keys/k1", b"key-json");

        // Remote repo has the same `config` plus historical snapshots
        write_file(remote.path(), "config", b"same-repo-config-v2");
        write_file(remote.path(), "keys/k1", b"key-json");
        write_file(remote.path(), "snapshots/snap-historical-1", b"snap-1");
        write_file(remote.path(), "snapshots/snap-historical-2", b"snap-2");
        write_file(remote.path(), "data/00/pack-1", b"pack-1");

        let err = plan_sync(local.path(), remote.path()).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("0 snapshots") && msg.contains("2 snapshot(s)"),
            "expected snapshot-wipe guard error, got: {msg}"
        );

        let cfg = CloudConfig {
            defer_delete: false,
            ..Default::default()
        };
        let sync_err = execute_sync(local.path(), remote.path(), &cfg, false).unwrap_err();
        assert!(sync_err.to_string().contains("0 snapshots"));

        // Historical remote snapshots must remain untouched
        assert!(join_rel_posix(remote.path(), "snapshots/snap-historical-1").exists());
        assert!(join_rel_posix(remote.path(), "snapshots/snap-historical-2").exists());
        assert!(join_rel_posix(remote.path(), "data/00/pack-1").exists());
    }

    #[test]
    fn test_verify_diff_is_clean_with_defer_delete() {
        let clean = VerifyDiff::default();
        assert!(clean.is_clean());
        assert!(clean.is_clean_with_defer_delete(false));
        assert!(clean.is_clean_with_defer_delete(true));

        // Only extra_on_remote present -> dirty when defer_delete=false, clean when defer_delete=true
        let deferred_only = VerifyDiff {
            extra_on_remote: vec!["snapshots/old-snap".to_string(), "data/ff/old-pack".to_string()],
            ..VerifyDiff::default()
        };
        assert!(!deferred_only.is_clean());
        assert!(!deferred_only.is_clean_with_defer_delete(false));
        assert!(deferred_only.is_clean_with_defer_delete(true));

        // Any missing, size mismatch, or hash mismatch MUST be dirty even when defer_delete=true
        let missing = VerifyDiff {
            missing_on_remote: vec!["snapshots/s1".to_string()],
            ..VerifyDiff::default()
        };
        assert!(!missing.is_clean_with_defer_delete(true));

        let size_bad = VerifyDiff {
            size_mismatched: vec!["data/00/pack1".to_string()],
            ..VerifyDiff::default()
        };
        assert!(!size_bad.is_clean_with_defer_delete(true));

        let hash_bad = VerifyDiff {
            hash_mismatched: vec!["data/00/pack1".to_string()],
            ..VerifyDiff::default()
        };
        assert!(!hash_bad.is_clean_with_defer_delete(true));
    }

    #[test]
    fn test_effective_flush_timeout_scales_with_low_bandwidth_limit() {
        let pack_64_mib = 64 * 1024 * 1024;
        // Unthrottled uses 128 KiB/s conservative fallback -> 512s
        assert_eq!(effective_flush_timeout_secs(60, pack_64_mib, None), 512);
        // Fast throttle (> 256 KiB/s, e.g. 10 MiB/s) uses 256 KiB/s floor -> 256s
        assert_eq!(
            effective_flush_timeout_secs(60, pack_64_mib, Some(10.0 * 1024.0 * 1024.0)),
            256
        );
        // Low throttle (e.g. bandwidth_limit_kbps = 100 -> 100 KiB/s) scales proportionally -> ceil(65536 / 100) = 656s
        assert_eq!(
            effective_flush_timeout_secs(60, pack_64_mib, Some(100.0 * 1024.0)),
            656
        );
        // Very low throttle (bandwidth_limit_kbps = 1 -> 1 KiB/s) is capped at 3600s (1 hour), never 18-36h
        assert_eq!(
            effective_flush_timeout_secs(60, pack_64_mib, Some(1024.0)),
            3600
        );
        assert_eq!(
            effective_flush_timeout_secs(60, 128 * 1024 * 1024, Some(1024.0)),
            3600
        );
        // If io_timeout_secs itself exceeds 3600s, never drop below io_timeout_secs
        assert_eq!(
            effective_flush_timeout_secs(4000, 128 * 1024 * 1024, Some(1024.0)),
            4000
        );
        // Very small file never drops below io_timeout_secs
        assert_eq!(
            effective_flush_timeout_secs(60, 4096, Some(100.0 * 1024.0)),
            60
        );
    }

    #[test]
    fn test_check_or_write_mirror_owner_blocks_different_host_and_allows_same_owner() {
        let local = TempDir::new().unwrap();
        let remote = TempDir::new().unwrap();

        let owner_a = compute_mirror_owner_id("alpine-nas-01", "/var/backups/alpine-vault/repo/");
        let owner_a_same =
            compute_mirror_owner_id("alpine-nas-01", "/var/backups/alpine-vault/repo");
        let owner_b = compute_mirror_owner_id("macbook-pro", "/var/backups/alpine-vault/repo");
        let owner_a_other_repo =
            compute_mirror_owner_id("alpine-nas-01", "/var/backups/media-vault/repo");

        assert_eq!(owner_a, owner_a_same);
        assert_ne!(owner_a, owner_b);
        assert_ne!(owner_a, owner_a_other_repo);

        // dry_run does not write the owner marker when absent
        check_or_write_mirror_owner(remote.path(), &owner_a, 10, true).unwrap();
        assert!(!remote.path().join(MIRROR_OWNER_FILE).exists());

        // Real run writes the marker and succeeds on repeat calls with the same owner
        check_or_write_mirror_owner(remote.path(), &owner_a, 10, false).unwrap();
        assert!(remote.path().join(MIRROR_OWNER_FILE).is_file());
        check_or_write_mirror_owner(remote.path(), &owner_a_same, 10, false).unwrap();

        // Different host or different local_repo is blocked (both real and dry_run) with remediation guidance
        let err_b = check_or_write_mirror_owner(remote.path(), &owner_b, 10, false).unwrap_err();
        let err_b_msg = err_b.to_string();
        assert!(
            err_b_msg.contains("owner mismatch")
                && err_b_msg.contains("deleting each other's snapshots")
                && err_b_msg.contains("intentionally migrated local_repo or changed host_id")
                && err_b_msg.contains(MIRROR_OWNER_FILE),
            "unexpected error: {err_b_msg}"
        );
        assert!(check_or_write_mirror_owner(remote.path(), &owner_b, 10, true).is_err());
        assert!(check_or_write_mirror_owner(remote.path(), &owner_a_other_repo, 10, false).is_err());

        // Marker file is ignored by repo scanning and verify_remote_mirror
        write_file(local.path(), "config", b"same-cfg");
        write_file(remote.path(), "config", b"same-cfg");
        assert!(scan_repo_files(remote.path())
            .unwrap()
            .keys()
            .all(|k| k != MIRROR_OWNER_FILE));
        assert!(scan_repo_files_with_heartbeat(remote.path(), 10)
            .unwrap()
            .keys()
            .all(|k| k != MIRROR_OWNER_FILE));
        let diff = verify_remote_mirror(
            local.path(),
            remote.path(),
            VerifyMode::Size,
            DataSample::All,
            10,
        )
        .unwrap();
        assert!(diff.is_clean(), "owner marker must not show up as extra_on_remote: {diff:?}");
    }

    #[test]
    fn test_protected_config_overwrite_failure_preserves_original_intact() {
        let local = TempDir::new().unwrap();
        let remote = TempDir::new().unwrap();

        let original_remote_bytes = b"valid-existing-restic-config-v2-bytes";
        let replacement_local_bytes = b"new-restic-config-v2-payload-to-write";
        write_file(local.path(), "config", replacement_local_bytes);
        write_file(remote.path(), "config", original_remote_bytes);

        let src = join_rel_posix(local.path(), "config");
        let dst = join_rel_posix(remote.path(), "config");
        let mut tmp_os = dst.as_os_str().to_os_string();
        tmp_os.push(PROTECTED_TMP_SUFFIX);
        let tmp_dst = PathBuf::from(tmp_os);

        // Simulated hash failure during overwrite of existing protected `config`
        let err = copy_and_verify_file_with(
            &src,
            &dst,
            VerifyMode::Sha256,
            None,
            true,
            None,
            None,
            &mut |_| {},
            |staged_path| {
                assert_eq!(
                    staged_path, tmp_dst,
                    "existing protected file must be verified via sibling temp file before rename"
                );
                // Existing dst must still hold untouched original bytes during staging
                assert_eq!(fs::read(&dst).unwrap(), original_remote_bytes);
                Ok("0000000000000000000000000000000000000000000000000000000000000000".to_string())
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("SHA-256 mismatch"));

        // Original `dst` MUST be completely intact (non-zero, exact original content) and temp cleaned up
        assert_eq!(fs::read(&dst).unwrap(), original_remote_bytes);
        assert!(
            !tmp_dst.exists(),
            "staging temp file '{}' must be cleaned up on error",
            tmp_dst.display()
        );

        // Successful overwrite atomically replaces `dst` and leaves no staging temp file behind
        let written = copy_and_verify_file_with(
            &src,
            &dst,
            VerifyMode::Sha256,
            None,
            true,
            None,
            None,
            &mut |_| {},
            sha256_file,
        )
        .unwrap();
        assert_eq!(written, replacement_local_bytes.len() as u64);
        assert_eq!(fs::read(&dst).unwrap(), replacement_local_bytes);
        assert!(!tmp_dst.exists());
    }

    #[test]
    fn test_throttled_mount_check_and_wait_bails_immediately_on_timeout() {
        use std::sync::atomic::AtomicUsize;

        // 1. ThrottledMountCheck throttles rapid calls within min_interval, but always runs on force=true or retry guard
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let checker = ThrottledMountCheck::from_fn(
            move || {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            Duration::from_secs(60),
        );

        for _ in 0..50 {
            checker.check(false).unwrap();
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "50 rapid unforced checks within throttle window must invoke underlying check only once"
        );

        // Explicit force=true bypasses throttle
        checker.check(true).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Retry ForceMountCheckGuard bypasses throttle even when check(false) is called via closure
        {
            let _guard = ForceMountCheckGuard::enter();
            checker.check(false).unwrap();
        }
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // After guard drops, rapid calls are throttled again
        checker.check(false).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // Public make_throttled_mount_check works against a real MountToken
        let tmp = TempDir::new().unwrap();
        let mount_root = tmp.path().join("mount");
        let target_repo = mount_root.join("repo");
        fs::create_dir_all(&mount_root).unwrap();
        let mock = MockRunner::new();
        let token = verify_cloud_mount_health(
            &mock,
            TargetOs::Other,
            &mount_root,
            &target_repo,
            false,
            false,
            5,
        )
        .unwrap();
        let throttled = make_throttled_mount_check(token, TargetOs::Other, 5);
        throttled().unwrap();
        throttled().unwrap();

        // 2. verify_cloud_mount_health_with_wait bails immediately when probe returns a timeout error
        struct TimeoutRunner {
            attempts: AtomicUsize,
        }
        impl CommandRunner for TimeoutRunner {
            fn run(&self, _spec: &CommandSpec) -> Result<CommandOutput> {
                self.attempts.fetch_add(1, Ordering::SeqCst);
                bail!("command 'mount' timed out after 1s");
            }
        }
        let timeout_runner = TimeoutRunner {
            attempts: AtomicUsize::new(0),
        };
        let started = Instant::now();
        let err = verify_cloud_mount_health_with_wait(
            &timeout_runner,
            TargetOs::MacOs,
            &mount_root,
            &target_repo,
            false,
            false,
            1,
            30,
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("timed out") && msg.contains("aborting wait immediately"),
            "unexpected timeout wait error: {msg}"
        );
        assert_eq!(
            timeout_runner.attempts.load(Ordering::SeqCst),
            1,
            "watchdog timeout must bail immediately without retrying"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "watchdog timeout must not sleep for wait_for_mount_secs"
        );
    }

    #[test]
    fn test_macos_mount_handles_source_containing_on_and_verify_existing_checks_mount() {
        let mount_out = "\
CloudDrive on Mac@macfuse0 on /Volumes/CloudDrive (macfuse, nodev, nosuid)
";
        assert!(is_mounted_in_macos_mount_output(
            mount_out,
            "/Volumes/CloudDrive"
        ));

        // Verify `verify_existing = true` invokes `mount_check` during planning and aborts if mount drops
        let local = TempDir::new().unwrap();
        let remote = TempDir::new().unwrap();
        write_file(local.path(), "config", b"same-cfg");
        write_file(local.path(), "snapshots/s1", b"snap-data");
        write_file(remote.path(), "config", b"same-cfg");
        write_file(remote.path(), "snapshots/s1", b"snap-data");

        let cfg = CloudConfig {
            max_retries: 2,
            retry_base_delay_secs: 0,
            ..Default::default()
        };
        let call_count = std::sync::atomic::AtomicUsize::new(0);
        let check = || -> Result<()> {
            let n = call_count.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(())
            } else {
                bail!("simulated mid-verify-existing FUSE unmount")
            }
        };
        let err = execute_sync_with_options(
            local.path(),
            remote.path(),
            &cfg,
            false,
            true,
            false,
            Some(&check),
            |_| {},
        )
        .expect_err("verify_existing must abort when mount_check fails mid-hash");
        assert!(
            format!("{err:#}").contains("simulated mid-verify-existing FUSE unmount"),
            "unexpected error: {err:#}"
        );

        // Also verify `verify_remote_mirror_with_options` invokes `mount_check` and aborts cleanly
        let verify_check_calls = std::sync::atomic::AtomicUsize::new(0);
        let verify_check = || -> Result<()> {
            let n = verify_check_calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(())
            } else {
                bail!("simulated mid-verify-mirror FUSE unmount")
            }
        };
        let v_err = verify_remote_mirror_with_options(
            local.path(),
            remote.path(),
            VerifyMode::Sha256,
            DataSample::All,
            10,
            Some(&verify_check),
            2,
            0,
            |_| {},
        )
        .expect_err("verify_remote_mirror_with_options must abort when mount_check fails");
        assert!(
            format!("{v_err:#}").contains("simulated mid-verify-mirror FUSE unmount"),
            "unexpected verify error: {v_err:#}"
        );

        // Verify atomic packed (phase, elapsed_ms) round-trip
        assert_eq!(unpack_progress(pack_progress(0, false)), (0, false));
        assert_eq!(unpack_progress(pack_progress(90_000, true)), (90_000, true));
        assert_eq!(unpack_progress(pack_progress(90_001, false)), (90_001, false));

        // Verify plan_sync refuses a non-empty non-Restic remote directory missing `config`
        let non_restic_remote = TempDir::new().unwrap();
        write_file(non_restic_remote.path(), "data/important.docx", b"user-doc");
        let non_restic_err = plan_sync(local.path(), non_restic_remote.path())
            .expect_err("non-empty remote directory missing Restic config must be refused")
            .to_string();
        assert!(
            non_restic_err.contains("missing Restic 'config'"),
            "unexpected error: {non_restic_err}"
        );

        // Verify check_or_write_mirror_owner_for_repo refuses to plant Host B's owner marker
        // onto Host A's pre-existing repo (different `config` SHA-256) so Host A is never locked out
        let host_a_remote = TempDir::new().unwrap();
        write_file(host_a_remote.path(), "config", b"host-a-repo-config");
        let host_b_local = TempDir::new().unwrap();
        write_file(host_b_local.path(), "config", b"host-b-DIFFERENT-config");
        let host_b_owner = compute_mirror_owner_id("host-b", "/var/backups/b");
        let owner_err = check_or_write_mirror_owner_for_repo(
            host_b_local.path(),
            host_a_remote.path(),
            &host_b_owner,
            5,
            false,
        )
        .expect_err("alien Host B must not claim ownership of Host A's remote repo")
        .to_string();
        assert!(
            owner_err.contains("different Restic 'config'"),
            "unexpected error: {owner_err}"
        );
        assert!(
            !host_a_remote.path().join(MIRROR_OWNER_FILE).exists(),
            "Host B must NOT have written .alpine-vault-mirror-owner onto Host A's repo"
        );
    }
}
