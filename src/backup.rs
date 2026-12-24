use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{error, info, warn};

use crate::cloud_sync::{
    check_or_write_mirror_owner_for_repo_with_retry, compute_mirror_owner_id,
    execute_sync_with_mount_dev, execute_sync_with_sample, interruptible_sleep,
    is_mounted_in_proc_mounts, make_throttled_mount_check, parse_data_sample, run_with_timeout,
    verify_cloud_mount_health, verify_cloud_mount_health_with_wait,
    verify_remote_mirror_with_mount_dev, DataSample, MountToken, SyncStats, VerifyDiff,
};
use crate::config::{
    canonicalize_best_effort, exclude_matches_target, paths_overlap_for_os, validate_config,
    BackupMode, CommandNotifyPolicy, Config, DumpTiming, ExportVolumesMode, StorageMode,
    VerifyMode,
};
use crate::inventory::{
    collect_inventory, export_named_volumes, export_named_volumes_with_live_tolerance,
    validate_volume_archive_names,
};
use crate::lock::{available_space_gib, FileLock, ShutdownFlag};
use crate::notify::{
    self, HttpTransport, NotificationEvent, NotifyCheckItem, NotifyCommand, NotifySeverity,
};
use crate::platform::{
    discover_local_linux_mounts, discover_local_linux_mounts_from_mountinfo_with_docker_root,
    is_current_user_root, normalize_posix_path, path_is_same_or_under, TargetOs,
};
use crate::quiesce::{recover_orphaned_quiesced_services, run_db_dumps, ServiceGuard};
use crate::repo::{escape_restic_pattern, BackupRequest, ResticRepo, SnapshotInfo};
use crate::runner::{CommandRunner, CommandSpec};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LastRunReport {
    pub started_at: String,
    pub finished_at: String,
    pub source_os: TargetOs,
    pub storage_mode: StorageMode,
    pub status: String,
    #[serde(default)]
    pub host_id: Option<String>,
    #[serde(default)]
    pub failed_stage: Option<String>,
    #[serde(default)]
    pub services_resumed: Option<bool>,
    #[serde(default)]
    pub service_resume_error: Option<String>,
    #[serde(default)]
    pub partial_backup: bool,
    pub snapshot_id: Option<String>,
    #[serde(default)]
    pub cloud_sync_status: Option<String>,
    #[serde(default)]
    pub synced_at: Option<String>,
    pub uploaded_files: usize,
    pub uploaded_bytes: u64,
    pub deleted_files: usize,
    pub error: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub stages_ms: BTreeMap<String, u128>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub restic_check_output: String,
    pub mirror_diff: Option<VerifyDiff>,
}

fn local_base_path(cfg: &Config) -> &str {
    match cfg.repository.storage_mode {
        StorageMode::LocalMirror => &cfg.repository.local_repo,
        StorageMode::DirectCloud => &cfg.repository.meta_dir,
    }
}

fn local_base_hash12(cfg: &Config) -> String {
    let normalized = normalize_posix_path(local_base_path(cfg));
    let digest = Sha256::digest(normalized.as_bytes());
    let mut hash12 = String::with_capacity(12);
    for b in &digest[..6] {
        let _ = write!(&mut hash12, "{b:02x}");
    }
    hash12
}

const SYSTEM_VIRTUAL_EXCLUDES: &[&str] = &["/proc", "/sys", "/dev", "/run"];

static WRITE_PROBE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Returns a user-writable fallback state directory (`$XDG_STATE_HOME/alpine-vault`,
/// `$HOME/.local/state/alpine-vault`, or `<temp_dir>/alpine-vault[-uid-<euid>]`).
pub(crate) fn fallback_state_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("alpine-vault");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join(".local")
                .join("state")
                .join("alpine-vault");
        }
    }
    #[cfg(unix)]
    if let Some(euid) = crate::platform::current_effective_uid() {
        return std::env::temp_dir().join(format!("alpine-vault-uid-{euid}"));
    }
    std::env::temp_dir().join("alpine-vault")
}

/// Creates `dir` if missing and verifies it is not a symlink or owned by an untrusted user
/// (defense against `/tmp` symlink/pre-creation hijacking when falling back to temp directories).
pub(crate) fn ensure_safe_state_dir(dir: &Path) -> Result<()> {
    if let Ok(sym_meta) = fs::symlink_metadata(dir) {
        if sym_meta.file_type().is_symlink() {
            bail!(
                "refusing to use state directory '{}' because it is a symbolic link",
                dir.display()
            );
        }
        if !sym_meta.is_dir() {
            bail!(
                "state directory path '{}' exists and is not a directory",
                dir.display()
            );
        }
    } else {
        fs::create_dir_all(dir)
            .with_context(|| format!("failed to create state directory '{}'", dir.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = fs::symlink_metadata(dir).with_context(|| {
            format!("failed to inspect state directory '{}'", dir.display())
        })?;
        if meta.file_type().is_symlink() {
            bail!(
                "refusing to use state directory '{}' because it is a symbolic link",
                dir.display()
            );
        }
        if let Some(my_uid) = crate::platform::current_effective_uid() {
            if meta.uid() != my_uid {
                bail!(
                    "refusing to use state directory '{}' owned by UID {} (expected current effective UID {})",
                    dir.display(),
                    meta.uid(),
                    my_uid
                );
            }
        }
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn dir_is_writable(dir: &Path) -> bool {
    let seq = WRITE_PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let probe = dir.join(format!(
        ".alpine-vault-write-probe-{}-{seq}",
        std::process::id()
    ));
    let ok = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(mut file) => {
            // Write a small non-empty block so filesystems at 0 free blocks (ENOSPC)
            // with free inodes still fail the probe and fall back cleanly.
            let payload = [b'x'; 512];
            file.write_all(&payload).is_ok() && file.flush().is_ok()
        }
        Err(_) => false,
    };
    let _ = fs::remove_file(&probe);
    ok
}

/// Resolves a writable state file path:
/// - If `preferred` already exists, verifies BOTH `dir_is_writable(parent)` AND that the existing
///   file can be opened for writing (`OpenOptions::new().write(true)`); if not writable, falls back
///   to `fallback_state_dir().join(fallback_name)`.
/// - Otherwise checks whether `parent` is writable (creating it if needed) and falls back if not.
pub(crate) fn resolve_writable_state_path(preferred: PathBuf, fallback_name: &str) -> PathBuf {
    let parent = preferred
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if preferred.exists() {
        let file_writable = fs::OpenOptions::new().write(true).open(&preferred).is_ok();
        if parent.is_dir() && dir_is_writable(parent) && file_writable {
            return preferred;
        }
        let fallback = fallback_state_dir().join(fallback_name);
        warn!(
            preferred = %preferred.display(),
            fallback = %fallback.display(),
            "existing preferred state path or its parent directory is not writable; using fallback state directory"
        );
        return fallback;
    }
    if parent.is_dir() {
        if dir_is_writable(parent) {
            return preferred;
        }
    } else if fs::create_dir_all(parent).is_ok() && dir_is_writable(parent) {
        return preferred;
    }
    let fallback = fallback_state_dir().join(fallback_name);
    warn!(
        preferred = %preferred.display(),
        fallback = %fallback.display(),
        "preferred state path parent directory is not writable; using fallback state directory"
    );
    fallback
}

/// Returns the legacy unhashed `<meta_dir>/../last-run.json` path (falling back to
/// `<meta_dir>/last-run.json`) so `doctor` can still read state files written before
/// per-config hash isolation.
pub(crate) fn legacy_last_run_path(cfg: &Config) -> PathBuf {
    let meta = Path::new(&cfg.repository.meta_dir);
    match meta.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("last-run.json"),
        _ => meta.join("last-run.json"),
    }
}

fn last_run_filename(cfg: &Config) -> String {
    format!("last-run-{}.json", local_base_hash12(cfg))
}

/// Returns the fallback `last-run-<hash12>.json` path under [`fallback_state_dir`].
pub(crate) fn fallback_last_run_path(cfg: &Config) -> PathBuf {
    fallback_state_dir().join(last_run_filename(cfg))
}

/// Returns the path to this configuration's `last-run` JSON state file:
/// - If `repository.state_file` is non-empty, returns that explicit path.
/// - Otherwise returns `<meta_dir>/../last-run-<hash12>.json` (falling back to
///   `<meta_dir>/last-run-<hash12>.json`) keyed by the normalized `local_base` hash
///   so multiple configs on the same host never overwrite each other's run state.
pub fn last_run_path(cfg: &Config) -> PathBuf {
    let explicit = cfg.repository.state_file.trim();
    if !explicit.is_empty() {
        return PathBuf::from(explicit);
    }
    let filename = last_run_filename(cfg);
    let meta = Path::new(&cfg.repository.meta_dir);
    match meta.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(filename),
        _ => meta.join(filename),
    }
}

/// Returns the most recent existing `last-run` state path, comparing primary and fallback
/// modification times when both exist so an older read-only primary file never masks a newer
/// fallback report.
pub(crate) fn existing_last_run_path(cfg: &Config) -> Option<PathBuf> {
    let primary = last_run_path(cfg);
    let fallback = fallback_last_run_path(cfg);
    let primary_exists = primary.exists();
    let fallback_exists = fallback != primary && fallback.exists();
    match (primary_exists, fallback_exists) {
        (true, true) => {
            let p_mtime = fs::metadata(&primary).and_then(|m| m.modified()).ok();
            let f_mtime = fs::metadata(&fallback).and_then(|m| m.modified()).ok();
            match (p_mtime, f_mtime) {
                (Some(pt), Some(ft)) if ft > pt => Some(fallback),
                _ => Some(primary),
            }
        }
        (true, false) => Some(primary),
        (false, true) => Some(fallback),
        (false, false) => None,
    }
}

fn quiesced_state_filename(cfg: &Config) -> String {
    format!("quiesced-services-{}.json", local_base_hash12(cfg))
}

/// Returns the fallback `quiesced-services-<hash12>.json` path under [`fallback_state_dir`].
pub(crate) fn fallback_quiesced_state_path(cfg: &Config) -> PathBuf {
    fallback_state_dir().join(quiesced_state_filename(cfg))
}

/// Returns the per-config persistent quiesce crash-recovery state file path:
/// `<parent_of_meta_dir>/quiesced-services-<hash12>.json` (falling back to `<meta_dir>/...`).
pub(crate) fn quiesced_state_path(cfg: &Config) -> PathBuf {
    let filename = quiesced_state_filename(cfg);
    let meta = Path::new(&cfg.repository.meta_dir);
    match meta.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(filename),
        _ => meta.join(filename),
    }
}

/// Returns the first existing quiesce crash-recovery state file path, checking primary then fallback.
pub(crate) fn existing_quiesced_state_path(cfg: &Config) -> Option<PathBuf> {
    let primary = quiesced_state_path(cfg);
    if primary.exists() {
        return Some(primary);
    }
    let fallback = fallback_quiesced_state_path(cfg);
    if fallback != primary && fallback.exists() {
        return Some(fallback);
    }
    None
}

fn optional_cache_dir(cfg: &Config) -> Option<String> {
    let trimmed = cfg.repository.cache_dir.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn optional_restic_timeout(cfg: &Config) -> Option<u64> {
    (cfg.repository.restic_timeout_secs > 0).then_some(cfg.repository.restic_timeout_secs)
}

fn optional_gomemlimit(cfg: &Config) -> Option<String> {
    let trimmed = cfg.repository.gomemlimit.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn tighten_cache_dir_permissions(cfg: &Config) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let trimmed = cfg.repository.cache_dir.trim();
        if !trimmed.is_empty() {
            let dir = Path::new(trimmed);
            if fs::create_dir_all(dir).is_ok() {
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = cfg;
}

fn active_restic_repo<'a>(runner: &'a dyn CommandRunner, cfg: &Config) -> ResticRepo<'a> {
    ResticRepo::new(
        runner,
        cfg.active_repo_path(),
        &cfg.repository.password_file,
        optional_cache_dir(cfg),
    )
    .with_timeout_secs(optional_restic_timeout(cfg))
    .with_gomaxprocs(cfg.repository.gomaxprocs)
    .with_gogc(cfg.repository.gogc)
    .with_gomemlimit(optional_gomemlimit(cfg))
}

/// Resolves a stable Restic `--host` identifier used consistently across `backup` and
/// `forget --prune` (preventing macOS DHCP hostname drift from splitting snapshot groups).
pub(crate) fn resolve_host_id(
    runner: &dyn CommandRunner,
    cfg: &Config,
    os: TargetOs,
) -> Option<String> {
    let configured = cfg.repository.host_id.trim();
    if !configured.is_empty() {
        return Some(configured.to_string());
    }
    if os == TargetOs::MacOs {
        if let Ok(out) = runner.run(
            &CommandSpec::new("scutil")
                .args(["--get", "LocalHostName"])
                .timeout_secs(10),
        ) {
            if out.success() {
                let name = out.stdout.trim();
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
        }
    }
    if let Some(h) = runner
        .run(&CommandSpec::new("hostname").timeout_secs(10))
        .ok()
        .filter(|o| o.success())
        .map(|o| o.stdout.trim().to_string())
        .filter(|h| !h.is_empty() && h != "unknown")
    {
        return Some(h);
    }
    if os.is_linux() {
        for path in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
            if let Ok(raw) = fs::read_to_string(path) {
                let trimmed = raw.trim();
                if !trimmed.is_empty() && trimmed != "unknown" {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

/// Derives primary and fallback advisory lock file paths strictly on local storage.
/// Primary is unified `<local_base>.lock` (`<local_repo>.lock` in `local-mirror`,
/// `<meta_dir>.lock` in `direct-cloud`, never inside `cloud.target_repo`); fallback is
/// `<fallback_state_dir>/alpine-vault-<hash12>.lock` so non-root users whose primary parent
/// directory (e.g. `/Volumes` or `/srv`) is root-owned `0755` still acquire a writable lock
/// while `FileLock::acquire` still refuses fallback if `primary` already exists.
fn lock_paths(cfg: &Config, _os: TargetOs) -> (PathBuf, PathBuf) {
    let local_base = local_base_path(cfg);
    let trimmed = local_base.trim().trim_end_matches(['/', '\\']);
    let primary = PathBuf::from(format!("{trimmed}.lock"));
    let fallback = fallback_state_dir().join(format!("alpine-vault-{}.lock", local_base_hash12(cfg)));
    (primary, fallback)
}

fn check_shutdown(flag: &ShutdownFlag, stage: &str) -> Result<()> {
    if flag.is_requested() {
        bail!("backup interrupted by termination signal before {stage}");
    }
    Ok(())
}

fn dedup_non_empty<I>(items: I) -> Vec<String>
where
    I: IntoIterator<Item = String>,
{
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

/// Ensures `/mnt`, `/media`, and `/Volumes` remain excluded during automatic mount discovery
/// even if an explicit `backup.include_paths` entry lives under one of those roots (preventing
/// unrelated mounts like `/mnt/usb` or `/mnt/other_hdd` from being auto-discovered).
pub(crate) fn build_mount_discovery_excludes(excludes: &[String]) -> Vec<String> {
    let mut out = excludes.to_vec();
    for mount_root in ["/mnt", "/media", "/Volumes"] {
        out.push(mount_root.to_string());
    }
    dedup_non_empty(out)
}

pub(crate) fn build_backup_paths_for_os_with_docker_root(
    cfg: &Config,
    os: TargetOs,
    excludes: &[String],
    docker_root: &str,
) -> Vec<String> {
    let mut raw = Vec::new();
    if cfg.backup.mode == BackupMode::FullSystem {
        raw.push("/".to_string());
        if os.is_linux() && cfg.backup.auto_discover_mounts {
            let discovery_excludes = build_mount_discovery_excludes(excludes);
            if let Ok(mountinfo) = fs::read_to_string("/proc/self/mountinfo") {
                raw.extend(discover_local_linux_mounts_from_mountinfo_with_docker_root(
                    &mountinfo,
                    &discovery_excludes,
                    docker_root,
                ));
            } else if let Ok(proc_mounts) = fs::read_to_string("/proc/mounts") {
                raw.extend(discover_local_linux_mounts(
                    &proc_mounts,
                    &discovery_excludes,
                ));
            }
        }
    }
    raw.extend(cfg.backup.include_paths.iter().cloned());
    raw.push(cfg.repository.meta_dir.clone());
    dedup_non_empty(raw)
}

pub(crate) fn build_backup_paths_for_os(
    cfg: &Config,
    os: TargetOs,
    excludes: &[String],
) -> Vec<String> {
    build_backup_paths_for_os_with_docker_root(cfg, os, excludes, "/var/lib/docker")
}

/// Filters uncovered Docker bind-mount sources before auto-including them in `directories` mode:
/// rejects `"/"`, any path under [`SYSTEM_VIRTUAL_EXCLUDES`] (`/proc`, `/sys`, `/dev`, `/run`) or `/tmp`,
/// any path under `docker_root` (M6: prevents double-backing up volumes or defeating `exclude_docker_overlay2`),
/// and any path overlapping `local_repo`, `cache_dir`, `cloud.mount_root`, `cloud.target_repo`,
/// `password_file`, or `meta_dir` (logging a warning for each skipped dangerous bind mount).
#[cfg(test)]
pub(crate) fn filter_safe_auto_include_binds(
    cfg: &Config,
    uncovered_binds: &[String],
) -> Vec<String> {
    filter_safe_auto_include_binds_for_os(cfg, TargetOs::Other, uncovered_binds, "/var/lib/docker")
}

#[cfg(test)]
pub(crate) fn filter_safe_auto_include_binds_with_docker_root(
    cfg: &Config,
    uncovered_binds: &[String],
    docker_root: &str,
) -> Vec<String> {
    filter_safe_auto_include_binds_for_os(cfg, TargetOs::Other, uncovered_binds, docker_root)
}

pub(crate) fn filter_safe_auto_include_binds_for_os(
    cfg: &Config,
    os: TargetOs,
    uncovered_binds: &[String],
    docker_root: &str,
) -> Vec<String> {
    let mut protected_paths: Vec<String> = Vec::new();
    let norm_docker_root = normalize_posix_path(docker_root);
    let effective_docker_root = if norm_docker_root.is_empty() || norm_docker_root == "/" {
        "/var/lib/docker"
    } else {
        norm_docker_root.as_str()
    };
    protected_paths.push(effective_docker_root.to_string());
    let canon_docker_root = canonicalize_best_effort(effective_docker_root);
    if !canon_docker_root.is_empty() && canon_docker_root != "/" {
        protected_paths.push(canon_docker_root);
    }
    for local_candidate in [
        &cfg.repository.local_repo,
        &cfg.repository.cache_dir,
        &cfg.repository.password_file,
        &cfg.repository.meta_dir,
    ] {
        let trimmed = local_candidate.trim();
        if !trimmed.is_empty() {
            protected_paths.push(trimmed.to_string());
            let canonical = canonicalize_best_effort(trimmed);
            if !canonical.is_empty() {
                protected_paths.push(canonical);
            }
        }
    }
    // Never canonicalize CloudDrive2 FUSE mount paths to avoid blocking stat/lstat calls.
    for cloud_candidate in [&cfg.cloud.mount_root, &cfg.cloud.target_repo] {
        let trimmed = cloud_candidate.trim();
        if !trimmed.is_empty() {
            protected_paths.push(trimmed.to_string());
        }
    }

    let mut safe = Vec::new();
    for bind in uncovered_binds {
        let trimmed = bind.trim();
        let norm = normalize_posix_path(trimmed);
        if norm.is_empty() || norm == "/" {
            warn!(
                bind_source = %trimmed,
                "skipping dangerous Docker bind-mount source '/' from auto_include_docker_binds"
            );
            continue;
        }
        // Check lexical virtual paths and lexical protected paths (including CloudDrive2 FUSE
        // `cloud.mount_root` / `cloud.target_repo`) BEFORE calling `canonicalize_best_effort`,
        // so a wedged FUSE bind mount (e.g. CloudDrive2/media container mounting `/mnt/clouddrive`)
        // never blocks the main thread while quiesced services are stopped.
        let lexically_in_virtual = SYSTEM_VIRTUAL_EXCLUDES
            .iter()
            .chain(["/tmp", "/private/tmp"].iter())
            .any(|v| path_is_same_or_under(&norm, v));
        if lexically_in_virtual {
            warn!(
                bind_source = %trimmed,
                "skipping dangerous system/virtual Docker bind-mount source from auto_include_docker_binds"
            );
            continue;
        }
        if cfg
            .backup
            .extra_excludes
            .iter()
            .any(|ex| exclude_matches_target(&norm, ex))
        {
            warn!(
                bind_source = %trimmed,
                "skipping Docker bind-mount source matched by backup.extra_excludes from auto_include_docker_binds"
            );
            continue;
        }
        // M1: Use OS-aware overlap check so macOS case-insensitive APFS paths (e.g.
        // `/Volumes/clouddrive/data` vs `/Volumes/CloudDrive`) never bypass the FUSE guard.
        if protected_paths
            .iter()
            .any(|p| paths_overlap_for_os(&norm, p, os))
        {
            warn!(
                bind_source = %trimmed,
                "skipping Docker bind-mount source overlapping repository/cloud/key/meta path from auto_include_docker_binds"
            );
            continue;
        }

        let canon = canonicalize_best_effort(&norm);
        if !canon.is_empty() && canon != norm {
            let canon_in_virtual = SYSTEM_VIRTUAL_EXCLUDES
                .iter()
                .chain(["/tmp", "/private/tmp"].iter())
                .any(|v| path_is_same_or_under(&canon, v));
            if canon_in_virtual {
                warn!(
                    bind_source = %trimmed,
                    canonical = %canon,
                    "skipping dangerous system/virtual Docker bind-mount source (via symlink) from auto_include_docker_binds"
                );
                continue;
            }
            if cfg
                .backup
                .extra_excludes
                .iter()
                .any(|ex| exclude_matches_target(&canon, ex))
            {
                warn!(
                    bind_source = %trimmed,
                    canonical = %canon,
                    "skipping Docker bind-mount source matched by backup.extra_excludes (via symlink) from auto_include_docker_binds"
                );
                continue;
            }
            if protected_paths
                .iter()
                .any(|p| paths_overlap_for_os(&canon, p, os))
            {
                warn!(
                    bind_source = %trimmed,
                    canonical = %canon,
                    "skipping Docker bind-mount source overlapping repository/cloud/key/meta path (via symlink) from auto_include_docker_binds"
                );
                continue;
            }
        }
        safe.push(trimmed.to_string());
    }
    safe
}

/// Returns the macOS `/var` <-> `/private/var`, `/tmp` <-> `/private/tmp`, or
/// `/etc` <-> `/private/etc` counterpart alias for a normalized path so Restic excludes match
/// regardless of which prefix `include_paths` uses (B7).
fn macos_private_counterpart_alias(path: &str) -> Option<String> {
    let norm = normalize_posix_path(path);
    let lower = norm.to_ascii_lowercase();
    for (private_pfx, short_pfx) in [
        ("/private/var", "/var"),
        ("/private/tmp", "/tmp"),
        ("/private/etc", "/etc"),
    ] {
        if lower == private_pfx {
            return Some(short_pfx.to_string());
        } else if let Some(rest) = lower
            .starts_with(&format!("{private_pfx}/"))
            .then(|| &norm[private_pfx.len()..])
        {
            return Some(format!("{short_pfx}{rest}"));
        } else if lower == short_pfx {
            return Some(private_pfx.to_string());
        } else if let Some(rest) = lower
            .starts_with(&format!("{short_pfx}/"))
            .then(|| &norm[short_pfx.len()..])
        {
            return Some(format!("{private_pfx}{rest}"));
        }
    }
    None
}

pub(crate) struct BackupExcludePlan {
    /// Unescaped literal + glob excludes for internal mount discovery (`platform::mount_is_excluded`).
    pub raw: Vec<String>,
    /// Case-sensitive Restic `--exclude` patterns.
    pub excludes: Vec<String>,
    /// Case-insensitive Restic `--iexclude` patterns (used on macOS case-insensitive APFS so
    /// `/Users/Alice` vs `/Users/alice` never bypasses critical auto-excludes).
    pub iexcludes: Vec<String>,
}

/// Builds a [`BackupExcludePlan`] with:
/// - `raw`: unescaped paths + globs for `platform::mount_is_excluded` / `simple_glob_match`.
/// - `excludes` / `iexcludes`: Restic glob-escaped literal auto-generated paths (`local_repo`,
///   `cache_dir`, `password_file`, lock/state paths, `cloud.mount_root`, `cloud.target_repo`,
///   `{docker_root}/...`), routed to `iexcludes` (`--iexclude`) with `/var`<->`/private/var` and
///   `/tmp`<->`/private/tmp` aliases on `TargetOs::MacOs`, while keeping user `extra_excludes`
///   and `**/...` globs verbatim (H1 / Round-7 H1).
pub(crate) fn build_backup_exclude_plan_with_docker_root(
    cfg: &Config,
    os: TargetOs,
    target_paths: &[String],
    docker_root: &str,
) -> BackupExcludePlan {
    let mut raw: Vec<String> = Vec::new();
    let mut excludes: Vec<String> = Vec::new();
    let mut iexcludes: Vec<String> = Vec::new();
    let is_macos = os == TargetOs::MacOs;

    for ex in os.default_excludes_with_docker_root(cfg.backup.exclude_docker_overlay2, docker_root)
    {
        let norm_ex = normalize_posix_path(&ex);
        let keep = SYSTEM_VIRTUAL_EXCLUDES.contains(&norm_ex.as_str())
            || !target_paths
                .iter()
                .any(|tp| crate::config::path_under_for_os(tp, &ex, os));
        if keep {
            // Only `**/...` entries in default_excludes are glob patterns; `/...` entries (including
            // custom `{docker_root}/overlay2` & `{docker_root}/buildkit`) are literal paths.
            let restic_entry = if ex.starts_with('/') {
                escape_restic_pattern(&ex)
            } else {
                ex.clone()
            };
            raw.push(ex.clone());
            if is_macos {
                iexcludes.push(restic_entry);
                if let Some(alias) = macos_private_counterpart_alias(&ex) {
                    raw.push(alias.clone());
                    iexcludes.push(escape_restic_pattern(&alias));
                }
            } else {
                excludes.push(restic_entry);
            }
        }
    }

    let mut push_literal = |p: &str| {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            raw.push(trimmed.to_string());
            let escaped = escape_restic_pattern(trimmed);
            if is_macos {
                iexcludes.push(escaped);
                if let Some(alias) = macos_private_counterpart_alias(trimmed) {
                    raw.push(alias.clone());
                    iexcludes.push(escape_restic_pattern(&alias));
                }
            } else {
                excludes.push(escaped);
            }
        }
    };

    // Exclude both raw and canonicalized local paths so symlinks cannot expose repos or keys.
    for local_candidate in [
        &cfg.repository.local_repo,
        &cfg.repository.cache_dir,
        &cfg.repository.password_file,
    ] {
        let trimmed = local_candidate.trim();
        if !trimmed.is_empty() {
            push_literal(trimmed);
            let canonical = canonicalize_best_effort(trimmed);
            if !canonical.is_empty() {
                push_literal(&canonical);
            }
        }
    }
    // Exclude runtime lock and state files (raw + canonicalized) so live `.lock`,
    // `quiesced-services-*.json`, and `last-run*.json` files never enter snapshots.
    let (primary_lock, fallback_lock) = lock_paths(cfg, os);
    for runtime_state_path in [
        primary_lock,
        fallback_lock,
        quiesced_state_path(cfg),
        fallback_quiesced_state_path(cfg),
        last_run_path(cfg),
        fallback_last_run_path(cfg),
        legacy_last_run_path(cfg),
    ] {
        let raw_path = runtime_state_path.to_string_lossy();
        let trimmed = raw_path.trim();
        if !trimmed.is_empty() {
            push_literal(trimmed);
            let canonical = canonicalize_best_effort(trimmed);
            if !canonical.is_empty() {
                push_literal(&canonical);
            }
        }
    }
    // Never canonicalize CloudDrive2 FUSE mount paths to avoid blocking stat/lstat calls.
    for cloud_candidate in [&cfg.cloud.mount_root, &cfg.cloud.target_repo] {
        push_literal(cloud_candidate);
    }
    // M18: Exclude transient `restic check` temp dirs if a prior crashed check left one behind
    // inside `cache_dir` or `meta_dir` / `local_repo` parent.
    let check_tmp_glob = "**/.alpine-vault-check-tmp-*".to_string();
    raw.push(check_tmp_glob.clone());
    if is_macos {
        iexcludes.push(check_tmp_glob);
    } else {
        excludes.push(check_tmp_glob);
    }
    for user_ex in &cfg.backup.extra_excludes {
        raw.push(user_ex.clone());
        excludes.push(user_ex.clone());
    }
    BackupExcludePlan {
        raw: dedup_non_empty(raw),
        excludes: dedup_non_empty(excludes),
        iexcludes: dedup_non_empty(iexcludes),
    }
}

#[cfg(test)]
pub(crate) fn build_backup_excludes_pair_with_docker_root(
    cfg: &Config,
    os: TargetOs,
    target_paths: &[String],
    docker_root: &str,
) -> (Vec<String>, Vec<String>) {
    let plan = build_backup_exclude_plan_with_docker_root(cfg, os, target_paths, docker_root);
    let mut combined = plan.iexcludes;
    combined.extend(plan.excludes);
    (plan.raw, dedup_non_empty(combined))
}

#[cfg(test)]
pub(crate) fn build_backup_excludes_with_docker_root(
    cfg: &Config,
    os: TargetOs,
    target_paths: &[String],
    docker_root: &str,
) -> Vec<String> {
    build_backup_excludes_pair_with_docker_root(cfg, os, target_paths, docker_root).1
}

#[cfg(test)]
pub(crate) fn build_backup_excludes(
    cfg: &Config,
    os: TargetOs,
    target_paths: &[String],
) -> Vec<String> {
    build_backup_excludes_with_docker_root(cfg, os, target_paths, "/var/lib/docker")
}

fn explicit_target_paths(cfg: &Config, extra_targets: &[String]) -> Vec<String> {
    let mut targets = Vec::with_capacity(cfg.backup.include_paths.len() + extra_targets.len() + 1);
    targets.extend(cfg.backup.include_paths.iter().cloned());
    targets.extend(extra_targets.iter().cloned());
    targets.push(cfg.repository.meta_dir.clone());
    dedup_non_empty(targets)
}

fn mount_dev_id(token: &MountToken) -> Option<u64> {
    #[cfg(unix)]
    {
        Some(token.dev_id)
    }
    #[cfg(not(unix))]
    {
        let _ = token;
        None
    }
}

pub(crate) fn build_backup_tags(cfg: &Config, os: TargetOs) -> Vec<String> {
    let mode_str = match cfg.backup.mode {
        BackupMode::FullSystem => "full-system",
        BackupMode::Directories => "directories",
    };
    let effective_retention_tag = {
        let t = cfg.repository.retention_tag.trim();
        if t.is_empty() {
            "alpine-vault"
        } else {
            t
        }
    };
    let mut tags = vec![
        effective_retention_tag.to_string(),
        os.as_str().to_string(),
        mode_str.to_string(),
    ];
    let norm_meta = normalize_posix_path(&cfg.repository.meta_dir);
    if !norm_meta.is_empty() {
        tags.push(format!("meta_dir:{norm_meta}"));
    }
    tags
}

struct VolumeArchiveCleanup<'a> {
    dir: &'a Path,
}

impl<'a> VolumeArchiveCleanup<'a> {
    fn new(dir: &'a Path) -> Self {
        Self { dir }
    }
}

impl Drop for VolumeArchiveCleanup<'_> {
    fn drop(&mut self) {
        if self.dir.exists() {
            if let Err(err) = fs::remove_dir_all(self.dir) {
                warn!(
                    path = %self.dir.display(),
                    error = %err,
                    "failed to remove temporary Docker volume archives directory"
                );
            }
        }
    }
}

fn cleanup_sensitive_meta_artifacts(meta_dir: &Path, include_volume_archives: bool) {
    let db_dumps_dir = meta_dir.join("db_dumps");
    if db_dumps_dir.exists() {
        if let Err(err) = fs::remove_dir_all(&db_dumps_dir) {
            warn!(
                path = %db_dumps_dir.display(),
                error = %err,
                "failed to remove sensitive db_dumps directory"
            );
        }
    }
    let docker_dir = meta_dir.join("docker");
    if include_volume_archives {
        let vol_dir = docker_dir.join("volume_archives");
        if vol_dir.exists() {
            if let Err(err) = fs::remove_dir_all(&vol_dir) {
                warn!(
                    path = %vol_dir.display(),
                    error = %err,
                    "failed to remove leftover Docker volume_archives directory"
                );
            }
        }
    }
    for secret_file in ["containers-inspect.json", "docker-compose.generated.yml"] {
        let path = docker_dir.join(secret_file);
        if path.exists() {
            if let Err(err) = fs::remove_file(&path) {
                warn!(
                    path = %path.display(),
                    error = %err,
                    "failed to remove sensitive Docker metadata file"
                );
            }
        }
    }
}

/// RAII guard that removes plaintext database dumps and `containers-inspect.json`
/// (which may contain container environment secrets) immediately after Restic finishes
/// snapshotting `meta_dir` (or if an error occurs mid-run).
struct SensitiveMetaCleanup<'a> {
    meta_dir: &'a Path,
    enabled: bool,
}

impl<'a> SensitiveMetaCleanup<'a> {
    fn new(meta_dir: &'a Path, enabled: bool) -> Self {
        Self { meta_dir, enabled }
    }
}

impl Drop for SensitiveMetaCleanup<'_> {
    fn drop(&mut self) {
        if !self.enabled {
            return;
        }
        cleanup_sensitive_meta_artifacts(self.meta_dir, false);
    }
}

/// Tightens Unix permissions on `meta_dir` (`0700`) and sensitive artifacts (`0600`)
/// so plaintext DB dumps and container environment secrets are never world-readable.
#[cfg(unix)]
fn tighten_meta_permissions(meta_dir: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let set_mode = |path: &Path, mode: u32| {
        if path.exists() {
            if let Err(err) = fs::set_permissions(path, fs::Permissions::from_mode(mode)) {
                warn!(
                    path = %path.display(),
                    mode = format_args!("{mode:04o}"),
                    error = %err,
                    "failed to tighten permissions on metadata path"
                );
            }
        }
    };

    set_mode(meta_dir, 0o700);
    let db_dumps_dir = meta_dir.join("db_dumps");
    set_mode(&db_dumps_dir, 0o700);
    let docker_dir = meta_dir.join("docker");
    set_mode(&docker_dir, 0o700);
    let volume_archives_dir = docker_dir.join("volume_archives");
    set_mode(&volume_archives_dir, 0o700);

    set_mode(&docker_dir.join("containers-inspect.json"), 0o600);
    set_mode(&docker_dir.join("docker-compose.generated.yml"), 0o600);

    if let Ok(entries) = fs::read_dir(&db_dumps_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                set_mode(&p, 0o600);
            }
        }
    }

    if let Ok(entries) = fs::read_dir(&volume_archives_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("tar") {
                set_mode(&p, 0o600);
            }
        }
    }
}

#[cfg(not(unix))]
fn tighten_meta_permissions(_meta_dir: &Path) {}

#[derive(Default)]
struct BackupProgress {
    lock_acquired: bool,
    current_stage: Option<&'static str>,
    host_id: Option<String>,
    services_resumed: Option<bool>,
    service_resume_error: Option<String>,
    mount_lost: bool,
    snapshot_id: Option<String>,
    partial_backup: bool,
    cloud_sync_status: Option<String>,
    synced_at: Option<String>,
    uploaded_files: usize,
    uploaded_bytes: u64,
    deleted_files: usize,
    warnings: Vec<String>,
    stages_ms: BTreeMap<String, u128>,
}

fn write_last_run_report(cfg: &Config, report: &LastRunReport) {
    let fallback_name = last_run_filename(cfg);
    let preferred = last_run_path(cfg);
    let path = resolve_writable_state_path(preferred.clone(), &fallback_name);
    let parent_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if path != preferred {
        if let Err(err) = ensure_safe_state_dir(parent_dir) {
            warn!(
                path = %path.display(),
                error = %err,
                "fallback state directory failed safety check; skipping last-run.json write"
            );
            return;
        }
    } else if parent_dir != Path::new(".") {
        if let Err(err) = fs::create_dir_all(parent_dir) {
            warn!(
                path = %path.display(),
                error = %err,
                "failed to create parent directory for last-run.json"
            );
            return;
        }
    }

    let json = match serde_json::to_string_pretty(report) {
        Ok(s) => s,
        Err(err) => {
            warn!(error = %err, "failed to serialize LastRunReport");
            return;
        }
    };

    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("last-run.json");

    let mut tmp = match tempfile::Builder::new()
        .prefix(&format!(".{base_name}."))
        .suffix(".tmp")
        .tempfile_in(parent_dir)
    {
        Ok(f) => f,
        Err(err) => {
            warn!(
                dir = %parent_dir.display(),
                error = %err,
                "failed to create exclusive temporary last-run.json file"
            );
            return;
        }
    };

    let write_res: std::io::Result<()> = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = tmp
                .as_file()
                .set_permissions(fs::Permissions::from_mode(0o600));
        }
        tmp.as_file_mut().write_all(json.as_bytes())?;
        tmp.as_file_mut().flush()?;
        tmp.as_file().sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        warn!(
            path = %tmp.path().display(),
            error = %err,
            "failed to write and fsync temporary last-run.json file"
        );
        return;
    }

    if let Err(err) = tmp.persist(&path) {
        warn!(
            path = %path.display(),
            error = %err.error,
            "failed to atomically persist temporary last-run.json into place"
        );
    }
}

const MAX_HOOK_ENV_BYTES: usize = 32 * 1024;

fn truncate_utf8_for_env(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...(truncated from {} bytes)", &s[..end], s.len())
}

fn run_hook(
    runner: &dyn CommandRunner,
    cmd: &str,
    timeout_secs: u64,
    report: &LastRunReport,
    ignore_shutdown: bool,
    command: &str,
) {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return;
    }

    // H1: Cap ALPINE_VAULT_ERROR and ALPINE_VAULT_WARNINGS to <= 32 KiB so Linux MAX_ARG_STRLEN
    // (128 KiB) / macOS ARG_MAX can never fail `execve` with E2BIG and drop operator alerts.
    let error_env = truncate_utf8_for_env(report.error.as_deref().unwrap_or(""), MAX_HOOK_ENV_BYTES);
    let warnings_joined = report.warnings.join("\n");
    let warnings_env = truncate_utf8_for_env(&warnings_joined, MAX_HOOK_ENV_BYTES);

    let spec = CommandSpec::new("sh")
        .arg("-c")
        .arg(trimmed)
        .timeout_secs(timeout_secs)
        .ignore_shutdown(ignore_shutdown)
        .env("ALPINE_VAULT_COMMAND", command)
        .env("ALPINE_VAULT_STATUS", &report.status)
        .env(
            "ALPINE_VAULT_SNAPSHOT_ID",
            report.snapshot_id.as_deref().unwrap_or(""),
        )
        .env("ALPINE_VAULT_ERROR", error_env)
        .env("ALPINE_VAULT_WARNINGS", warnings_env);

    match runner.run(&spec) {
        Ok(out) if out.success() => {
            info!(status = %report.status, "backup hook completed");
        }
        Ok(out) => {
            warn!(
                status = %report.status,
                exit_code = out.status_code,
                stderr = %out.stderr.trim(),
                "backup hook exited non-zero"
            );
        }
        Err(err) => {
            warn!(
                status = %report.status,
                error = %err,
                "failed to execute backup hook"
            );
        }
    }
}

/// Initializes the active Restic repository (and syncs initial config/keys to the cloud target
/// when in `local-mirror` mode with an active CloudDrive2 mount).
pub fn run_init(runner: &dyn CommandRunner, cfg: &Config, os: TargetOs) -> Result<String> {
    if !runner.which("restic") {
        bail!("restic binary not found in PATH; install restic before running init");
    }

    let (primary, fallback) = lock_paths(cfg, os);
    let _file_lock = FileLock::acquire(&primary, &fallback)?;

    let active_repo = cfg.active_repo_path();
    let repo = active_restic_repo(runner, cfg);
    let mut lines = Vec::new();

    if cfg.repository.storage_mode == StorageMode::DirectCloud {
        verify_cloud_mount_health(
            runner,
            os,
            Path::new(&cfg.cloud.mount_root),
            Path::new(&cfg.cloud.target_repo),
            true,
            cfg.cloud.write_probe,
            cfg.cloud.io_timeout_secs,
        )
        .context("direct-cloud init requires a healthy CloudDrive2 mount")?;
    }

    if !repo.check_initialized()? {
        repo.init()
            .with_context(|| format!("failed to initialize Restic repository at '{active_repo}'"))?;
        lines.push(format!(
            "Initialized Restic repository at '{active_repo}'."
        ));
    } else {
        lines.push(format!(
            "Restic repository at '{active_repo}' is already initialized."
        ));
    }

    if cfg.repository.storage_mode == StorageMode::LocalMirror && cfg.cloud.enabled {
        let mount_root = Path::new(&cfg.cloud.mount_root);
        let target_repo = Path::new(&cfg.cloud.target_repo);
        match verify_cloud_mount_health(
            runner,
            os,
            mount_root,
            target_repo,
            true,
            cfg.cloud.write_probe,
            cfg.cloud.io_timeout_secs,
        ) {
            Ok(mount_token) => {
                let owner_host =
                    resolve_host_id(runner, cfg, os).unwrap_or_else(|| "unknown-host".to_string());
                let owner_id = compute_mirror_owner_id(&owner_host, &cfg.repository.local_repo);
                let expected_dev = mount_dev_id(&mount_token);
                check_or_write_mirror_owner_for_repo_with_retry(
                    Path::new(&cfg.repository.local_repo),
                    target_repo,
                    &owner_id,
                    expected_dev,
                    cfg.cloud.io_timeout_secs,
                    false,
                    cfg.cloud.max_retries,
                    cfg.cloud.retry_base_delay_secs,
                )?;
                let mount_check =
                    make_throttled_mount_check(mount_token, os, cfg.cloud.io_timeout_secs);
                let stats = execute_sync_with_mount_dev(
                    Path::new(&cfg.repository.local_repo),
                    target_repo,
                    &cfg.cloud,
                    false,
                    false,
                    false,
                    Some(&mount_check),
                    expected_dev,
                    interruptible_sleep,
                )
                .context("failed to sync initialized repository metadata to cloud target")?;
                lines.push(format!(
                    "Synced initial repository to '{}' ({} file(s), {} bytes).",
                    cfg.cloud.target_repo, stats.uploaded_files, stats.uploaded_bytes
                ));
            }
            Err(err) => {
                warn!(
                    mount_root = %mount_root.display(),
                    error = %err,
                    "CloudDrive2 mount is offline during init; local repository is ready"
                );
                lines.push(format!(
                    "WARNING: CloudDrive2 mount at '{}' is currently offline ({err}). \
                     Local repository is initialized; run 'alpine-vault sync' once cloud mount is online.",
                    cfg.cloud.mount_root
                ));
            }
        }
    }

    lines.push(format!(
        "IMPORTANT: Back up your encryption key file '{}' off-device NOW \
         (e.g. password manager or printed copy). Without this key, encrypted backups CANNOT be recovered.",
        cfg.repository.password_file
    ));

    Ok(lines.join("\n"))
}

const MONITOR_TEARDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Background FUSE mount liveness monitor thread for `direct-cloud` Stage 4 (`restic backup`)
/// and Stage 5 (`restic forget --prune` / `restic check`).
///
/// On Linux, checks `/proc/mounts` first (non-blocking procfs read) and then runs `fs::metadata`
/// inside a bounded `run_with_timeout` watchdog so a hung `D`-state FUSE mount also triggers
/// `mount_lost = true` and `shutdown.request()`. Teardown waits at most 2 seconds before detaching
/// so a blocked FUSE call can never deadlock the main thread.
struct DirectCloudMountMonitor {
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
    mount_lost: Arc<AtomicBool>,
    done_rx: Option<mpsc::Receiver<()>>,
    teardown_timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MountProbeStatus {
    Alive,
    /// Mount definitively vanished from `/proc/mounts` or `st_dev` changed (local disk write penetration risk):
    /// requires immediate SIGKILL (`request_immediate()`).
    Unmounted,
    /// Mount is still present in `/proc/mounts` (or metadata check timed out under heavy FUSE saturation):
    /// request graceful SIGTERM (`request()`) so Restic can release its repository lock cleanly (B3).
    TimedOut,
}

impl DirectCloudMountMonitor {
    fn start(
        token: &MountToken,
        os: TargetOs,
        io_timeout_secs: u64,
        shutdown: &ShutdownFlag,
    ) -> Self {
        let mount_root = token.mount_root.clone();
        let matched_mount_root = token.matched_mount_root.clone();
        #[cfg(unix)]
        let expected_dev = token.dev_id;
        let probe_timeout_secs = io_timeout_secs.max(2);
        // On Linux, `/proc/mounts` is checked non-blockingly every 2s while threaded `fs::metadata`
        // runs every 5 ticks (10s), cutting watchdog thread churn 5x on multi-hour backups (B3).
        let mut tick_count: u64 = 0;

        Self::start_with_status_probe(
            Duration::from_secs(2),
            MONITOR_TEARDOWN_TIMEOUT,
            shutdown,
            move || {
                tick_count = tick_count.wrapping_add(1);
                let mut linux_proc_mounts_confirmed = false;
                if os.is_linux() {
                    match fs::read_to_string("/proc/mounts") {
                        Ok(content) => {
                            let matched_str = matched_mount_root.to_string_lossy();
                            let raw_str = mount_root.to_string_lossy();
                            let still_mounted = is_mounted_in_proc_mounts(&content, &matched_str)
                                || (raw_str != matched_str
                                    && is_mounted_in_proc_mounts(&content, &raw_str));
                            if !still_mounted {
                                error!(
                                    mount_root = %mount_root.display(),
                                    matched_mount_root = %matched_mount_root.display(),
                                    "CloudDrive2 FUSE mount disappeared from /proc/mounts during direct-cloud operation; requesting immediate shutdown"
                                );
                                return MountProbeStatus::Unmounted;
                            }
                            linux_proc_mounts_confirmed = true;
                        }
                        Err(err) => {
                            warn!(
                                error = %err,
                                "failed to read /proc/mounts in DirectCloudMountMonitor; falling back to bounded metadata check"
                            );
                        }
                    }
                    if linux_proc_mounts_confirmed && tick_count % 5 != 1 {
                        return MountProbeStatus::Alive;
                    }
                } else if tick_count % 5 != 1 {
                    // R3-B2: On macOS direct-cloud, match the 10s metadata probe cadence to avoid
                    // spawning ~1,800 watchdog threads/hour on multi-hour 1 TB+ backups.
                    return MountProbeStatus::Alive;
                }

                let mount_root_probe = mount_root.clone();
                let probe_res = run_with_timeout(
                    probe_timeout_secs,
                    "DirectCloud FUSE mount monitor metadata check",
                    move || {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::MetadataExt;
                            let meta = fs::metadata(&mount_root_probe).with_context(|| {
                                format!(
                                    "mount root '{}' disappeared or is inaccessible",
                                    mount_root_probe.display()
                                )
                            })?;
                            if !meta.is_dir() {
                                bail!(
                                    "mount root '{}' is no longer a directory",
                                    mount_root_probe.display()
                                );
                            }
                            if meta.dev() != expected_dev {
                                bail!(
                                    "mount root '{}' device ID changed (expected {}, actual {})",
                                    mount_root_probe.display(),
                                    expected_dev,
                                    meta.dev()
                                );
                            }
                        }
                        #[cfg(not(unix))]
                        {
                            let meta = fs::metadata(&mount_root_probe).with_context(|| {
                                format!(
                                    "mount root '{}' disappeared or is inaccessible",
                                    mount_root_probe.display()
                                )
                            })?;
                            if !meta.is_dir() {
                                bail!(
                                    "mount root '{}' is no longer a directory",
                                    mount_root_probe.display()
                                );
                            }
                        }
                        Ok(())
                    },
                );

                match probe_res {
                    Ok(()) => MountProbeStatus::Alive,
                    Err(err) => {
                        let msg = format!("{err:#}");
                        if msg.contains("timed out") {
                            error!(
                                mount_root = %mount_root.display(),
                                error = %err,
                                "CloudDrive2 FUSE metadata check timed out while mount entry still present; requesting graceful shutdown so restic can release its lock"
                            );
                            MountProbeStatus::TimedOut
                        } else {
                            error!(
                                mount_root = %mount_root.display(),
                                error = %err,
                                "CloudDrive2 FUSE mount health check failed during direct-cloud operation; requesting immediate shutdown"
                            );
                            MountProbeStatus::Unmounted
                        }
                    }
                }
            },
        )
    }

    #[cfg(test)]
    fn start_with_probe<F>(
        poll_interval: Duration,
        teardown_timeout: Duration,
        shutdown: &ShutdownFlag,
        mut probe: F,
    ) -> Self
    where
        F: FnMut() -> bool + Send + 'static,
    {
        Self::start_with_status_probe(poll_interval, teardown_timeout, shutdown, move || {
            if probe() {
                MountProbeStatus::Alive
            } else {
                MountProbeStatus::Unmounted
            }
        })
    }

    fn start_with_status_probe<F>(
        poll_interval: Duration,
        teardown_timeout: Duration,
        shutdown: &ShutdownFlag,
        mut probe: F,
    ) -> Self
    where
        F: FnMut() -> MountProbeStatus + Send + 'static,
    {
        let stop_signal = Arc::new((Mutex::new(false), Condvar::new()));
        let mount_lost = Arc::new(AtomicBool::new(false));
        let (done_tx, done_rx) = mpsc::channel();
        let stop_clone = Arc::clone(&stop_signal);
        let lost_clone = Arc::clone(&mount_lost);
        let shutdown_clone = shutdown.clone();

        if let Err(err) = std::thread::Builder::new()
            .name("av-dc-monitor".to_string())
            .spawn(move || {
                let (lock, cvar) = &*stop_clone;
                let mut stopped = lock.lock().unwrap_or_else(|e| e.into_inner());
                while !*stopped {
                    let (guard, _) = cvar
                        .wait_timeout(stopped, poll_interval)
                        .unwrap_or_else(|e| e.into_inner());
                    stopped = guard;
                    if *stopped || shutdown_clone.is_requested() {
                        break;
                    }
                    drop(stopped);

                    match probe() {
                        MountProbeStatus::Alive => {}
                        MountProbeStatus::Unmounted => {
                            // H1: Never misclassify an external SIGINT/SIGTERM (which aborts
                            // `run_with_timeout`) as CloudDrive2 mount loss or escalate to immediate SIGKILL.
                            let already_stopped = lock.lock().map(|g| *g).unwrap_or(false);
                            if !already_stopped && !shutdown_clone.is_requested() {
                                lost_clone.store(true, Ordering::SeqCst);
                                shutdown_clone.request_immediate();
                            }
                            break;
                        }
                        MountProbeStatus::TimedOut => {
                            let already_stopped = lock.lock().map(|g| *g).unwrap_or(false);
                            if !already_stopped && !shutdown_clone.is_requested() {
                                lost_clone.store(true, Ordering::SeqCst);
                                shutdown_clone.request();
                            }
                            break;
                        }
                    }

                    stopped = lock.lock().unwrap_or_else(|e| e.into_inner());
                }
                let _ = done_tx.send(());
            })
        {
            error!(
                error = %err,
                "failed to spawn DirectCloudMountMonitor background thread; FUSE mount liveness will not be polled asynchronously"
            );
            return Self {
                stop_signal,
                mount_lost,
                done_rx: None,
                teardown_timeout,
            };
        }

        Self {
            stop_signal,
            mount_lost,
            done_rx: Some(done_rx),
            teardown_timeout,
        }
    }

    /// Non-blocking stop signal: disarms the monitor immediately after `restic` returns
    /// (BEFORE `service_guard.resume()`) so a CloudDrive2 reconnect during 30s database startup
    /// cannot falsely mark a completed Stage 4 snapshot as `mount_lost` (M5).
    fn signal_stop(&self) {
        let (lock, cvar) = &*self.stop_signal;
        if let Ok(mut stopped) = lock.lock() {
            *stopped = true;
            cvar.notify_all();
        }
    }

    fn stop_and_join(mut self) -> bool {
        self.stop_inner();
        self.mount_lost.load(Ordering::SeqCst)
    }

    fn stop_inner(&mut self) {
        self.signal_stop();
        if let Some(rx) = self.done_rx.take() {
            match rx.recv_timeout(self.teardown_timeout) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    warn!(
                        timeout_ms = self.teardown_timeout.as_millis(),
                        "DirectCloudMountMonitor did not exit within teardown timeout (FUSE probe may be blocked); detaching monitor thread"
                    );
                }
            }
        }
    }
}

impl Drop for DirectCloudMountMonitor {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

#[derive(Deserialize)]
struct InspectContainerIdName {
    #[serde(rename = "Id", default)]
    id: String,
    #[serde(rename = "Name", default)]
    name: String,
}

/// Builds the set of quiesced Docker container names matching `manifest.running_volume_containers`:
/// normalizes each entry in `stop_docker_containers` (`trim().trim_start_matches('/')`) and, when
/// `meta_dir/docker/containers-inspect.json` is present, maps any configured full container ID or
/// >=12-char short ID prefix to the container's normalized name.
fn resolve_quiesced_container_names(
    stop_docker_containers: &[String],
    meta_dir: &Path,
) -> HashSet<String> {
    let configured: Vec<String> = stop_docker_containers
        .iter()
        .map(|s| s.trim().trim_start_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mut resolved: HashSet<String> = configured.iter().cloned().collect();
    if configured.is_empty() {
        return resolved;
    }

    let inspect_path = meta_dir.join("docker").join("containers-inspect.json");
    let Ok(raw) = fs::read_to_string(&inspect_path) else {
        return resolved;
    };
    let Ok(entries) = serde_json::from_str::<Vec<InspectContainerIdName>>(&raw) else {
        return resolved;
    };

    let configured_lower: Vec<String> = configured
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    for entry in entries {
        let cname = entry.name.trim().trim_start_matches('/');
        let cid_lower = entry.id.trim().to_ascii_lowercase();
        if cname.is_empty() || cid_lower.is_empty() {
            continue;
        }
        let matches_id = configured_lower.iter().any(|target| {
            *target == cid_lower || (target.len() >= 12 && cid_lower.starts_with(target.as_str()))
        });
        if matches_id {
            resolved.insert(cname.to_string());
        }
    }

    resolved
}

/// Reclaims leftover temporary Docker volume tar archives (unconditionally, to break ENOSPC
/// deadlocks before restarting stopped databases) and sensitive metadata artifacts (when enabled)
/// inside a verified alpine-vault `meta_dir` (H9).
fn reclaim_crash_leftover_meta_before_recovery(cfg: &Config) {
    let meta_dir = Path::new(&cfg.repository.meta_dir);
    if !meta_dir.is_dir() || !crate::inventory::system::is_verified_alpine_vault_meta_dir(meta_dir) {
        return;
    }
    if cfg.backup.cleanup_sensitive_meta_after_backup {
        cleanup_sensitive_meta_artifacts(meta_dir, true);
    } else {
        let vol_dir = meta_dir.join("docker").join("volume_archives");
        if vol_dir.exists() {
            if let Err(err) = fs::remove_dir_all(&vol_dir) {
                warn!(
                    path = %vol_dir.display(),
                    error = %err,
                    "failed to remove leftover Docker volume_archives directory before service recovery"
                );
            }
        }
    }
}

fn quiesce_state_candidates(cfg: &Config) -> Vec<PathBuf> {
    let primary = quiesced_state_path(cfg);
    let fallback = fallback_quiesced_state_path(cfg);
    if fallback != primary {
        vec![primary, fallback]
    } else {
        vec![primary]
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_backup_stages(
    runner: &dyn CommandRunner,
    cfg: &Config,
    os: TargetOs,
    skip_sync: bool,
    skip_prune: bool,
    dry_run: bool,
    shutdown: &ShutdownFlag,
    progress: &mut BackupProgress,
) -> Result<()> {
    // Stage 1: Config Validation, Pre-flight & Exclusive Lock
    progress.current_stage = Some("stage1_preflight");
    check_shutdown(shutdown, "stage1_preflight")?;
    let t1 = Instant::now();

    let validation = validate_config(cfg, os, true);
    if validation.has_errors() {
        bail!(
            "configuration validation failed:\n{}",
            validation.format_human()
        );
    }

    if !runner.which("restic") {
        bail!("restic binary not found in PATH");
    }

    // P1-1: Privilege & macOS TCC pre-flight checks
    if os.is_linux()
        && cfg.backup.mode == BackupMode::FullSystem
        && is_current_user_root() == Some(false)
    {
        bail!(
            "backup.mode = 'full-system' on Linux requires root privileges (effective UID 0); \
             run with 'sudo' or from root's crontab"
        );
    }
    if os == TargetOs::MacOs {
        for inc in &cfg.backup.include_paths {
            let trimmed = inc.trim();
            if trimmed.is_empty() {
                continue;
            }
            let p = Path::new(trimmed);
            // B12.1: Call `fs::read_dir` directly instead of gating on `p.is_dir()` (which
            // silently converts `EPERM` from `stat(2)` into `false` and bypasses TCC preflight).
            let dir_ok = match fs::read_dir(p) {
                Ok(_) => true,
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                    bail!(
                        "permission denied reading configured backup.include_paths entry '{}': \
                         grant macOS Full Disk Access (TCC) to your terminal / launchd binary in System Settings -> Privacy & Security -> Full Disk Access",
                        trimmed
                    );
                }
                Err(_) => false,
            };
            if dir_ok {
                // P1-6a / #2.15 / B12.1: On macOS case-insensitive APFS, listing `/Users/<name>` or
                // `/Users/<name>/Library` succeeds without Full Disk Access while TCC-protected children fail.
                let norm = normalize_posix_path(trimmed);
                let segments: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
                let tcc_children: &[&str] =
                    if segments.len() == 2 && segments[0].eq_ignore_ascii_case("Users") {
                        &[
                            "Documents",
                            "Desktop",
                            "Downloads",
                            "Library/Mail",
                            "Library/Messages",
                            "Library/Safari",
                            "Library/Calendars",
                            "Pictures/Photos Library.photoslibrary",
                        ]
                    } else if segments.len() == 3
                        && segments[0].eq_ignore_ascii_case("Users")
                        && segments[2].eq_ignore_ascii_case("Library")
                    {
                        &["Mail", "Messages", "Safari", "Calendars"]
                    } else if segments.len() == 3
                        && segments[0].eq_ignore_ascii_case("Users")
                        && segments[2].eq_ignore_ascii_case("Pictures")
                    {
                        &["Photos Library.photoslibrary"]
                    } else {
                        &[]
                    };
                for tcc_dir in tcc_children {
                    let child = p.join(tcc_dir);
                    let child_str = child.to_string_lossy();
                    let child_lower = child_str.to_ascii_lowercase();
                    let is_excluded = cfg.backup.extra_excludes.iter().any(|ex| {
                        exclude_matches_target(&child_str, ex)
                            || exclude_matches_target(&child_lower, &ex.to_ascii_lowercase())
                    });
                    if is_excluded {
                        continue;
                    }
                    if let Err(err) = fs::read_dir(&child) {
                        if err.kind() == std::io::ErrorKind::PermissionDenied {
                            bail!(
                                "permission denied reading macOS TCC-protected directory '{}' (under include_paths entry '{}'): \
                                 grant macOS Full Disk Access (TCC) to your terminal / launchd binary in System Settings -> Privacy & Security -> Full Disk Access \
                                 (or exclude this directory in backup.extra_excludes)",
                                child.display(),
                                trimmed
                            );
                        }
                    }
                }
            }
        }
    }

    let _file_lock = if dry_run {
        None
    } else {
        let (primary, fallback) = lock_paths(cfg, os);
        let lock = FileLock::acquire(&primary, &fallback)?;
        progress.lock_acquired = true;
        Some(lock)
    };

    if !dry_run {
        let qstate_candidates = quiesce_state_candidates(cfg);
        if qstate_candidates.iter().any(|p| p.exists()) {
            // H9: Free temporary volume archives/dumps BEFORE restarting crashed services so an
            // ENOSPC-induced SIGKILL/OOM never deadlocks Stage 1 orphan service recovery.
            reclaim_crash_leftover_meta_before_recovery(cfg);
        }
        for qstate in qstate_candidates {
            match recover_orphaned_quiesced_services(
                runner,
                &qstate,
                cfg.quiesce.command_timeout_secs,
            ) {
                Ok(true) => {
                    let msg = format!(
                        "[Stage 1] recovered orphaned quiesced services from prior interrupted run ('{}')",
                        qstate.display()
                    );
                    warn!("{msg}");
                    progress.warnings.push(msg);
                }
                Ok(false) => {}
                Err(err) => {
                    progress.services_resumed = Some(false);
                    progress.service_resume_error = Some(format!("{err}"));
                    bail!(
                        "failed to recover orphaned quiesced services from '{}' before starting backup: {err}; \
                         refusing to proceed because Stage 3 would overwrite the retained quiesce state file (run 'alpine-vault recover-services' or restart the services manually first)",
                        qstate.display()
                    );
                }
            }
        }
        tighten_cache_dir_permissions(cfg);
    }

    if cfg.backup.min_free_space_gib > 0 {
        let meta_avail_gib = available_space_gib(Path::new(&cfg.repository.meta_dir))?;
        if meta_avail_gib < cfg.backup.min_free_space_gib {
            bail!(
                "insufficient free space for meta_dir '{}': {} GiB available, {} GiB required",
                cfg.repository.meta_dir,
                meta_avail_gib,
                cfg.backup.min_free_space_gib
            );
        }
        let cache_dir_trimmed = cfg.repository.cache_dir.trim();
        if !cache_dir_trimmed.is_empty() {
            let cache_avail_gib = available_space_gib(Path::new(cache_dir_trimmed))?;
            if cache_avail_gib < cfg.backup.min_free_space_gib {
                bail!(
                    "insufficient free space for cache_dir '{}': {} GiB available, {} GiB required",
                    cache_dir_trimmed,
                    cache_avail_gib,
                    cfg.backup.min_free_space_gib
                );
            }
        }
    }

    match cfg.repository.storage_mode {
        StorageMode::DirectCloud => {
            verify_cloud_mount_health_with_wait(
                runner,
                os,
                Path::new(&cfg.cloud.mount_root),
                Path::new(&cfg.cloud.target_repo),
                !dry_run,
                cfg.cloud.write_probe,
                cfg.cloud.io_timeout_secs,
                cfg.cloud.wait_for_mount_secs,
            )
            .context("pre-flight CloudDrive2 mount health check failed for direct-cloud mode")?;
        }
        StorageMode::LocalMirror => {
            if cfg.backup.min_free_space_gib > 0 {
                let avail_gib = available_space_gib(Path::new(&cfg.repository.local_repo))?;
                if avail_gib < cfg.backup.min_free_space_gib {
                    bail!(
                        "insufficient free space for local_repo '{}': {} GiB available, {} GiB required",
                        cfg.repository.local_repo,
                        avail_gib,
                        cfg.backup.min_free_space_gib
                    );
                }
            }
        }
    }

    let repo = active_restic_repo(runner, cfg);
    // M1: In DirectCloud mode, run read-only preflight `check_initialized()` without taking a
    // FUSE lock file and with a bounded FUSE timeout when `restic_timeout_secs == 0`.
    let stage1_repo = if cfg.repository.storage_mode == StorageMode::DirectCloud {
        let mut r = active_restic_repo(runner, cfg).with_no_lock(true);
        if cfg.repository.restic_timeout_secs == 0 {
            r = r.with_timeout_secs(Some(cfg.cloud.io_timeout_secs.max(180)));
        }
        r
    } else {
        active_restic_repo(runner, cfg)
    };
    if !stage1_repo.check_initialized()? {
        bail!(
            "active Restic repository '{}' is not initialized; run 'alpine-vault init' first",
            cfg.active_repo_path()
        );
    }

    progress
        .stages_ms
        .insert("stage1_preflight".to_string(), t1.elapsed().as_millis());

    if dry_run {
        let candidate_targets = explicit_target_paths(cfg, &[]);
        let exclude_plan = build_backup_exclude_plan_with_docker_root(
            cfg,
            os,
            &candidate_targets,
            "/var/lib/docker",
        );
        let paths = build_backup_paths_for_os(cfg, os, &exclude_plan.raw);
        let tags = build_backup_tags(cfg, os);
        info!(
            target_repo = %cfg.active_repo_path(),
            paths = ?paths,
            excludes = ?exclude_plan.excludes,
            iexcludes = ?exclude_plan.iexcludes,
            tags = ?tags,
            storage_mode = ?cfg.repository.storage_mode,
            auto_prune = (!skip_prune && cfg.repository.auto_prune),
            cloud_sync = (cfg.repository.storage_mode == StorageMode::LocalMirror && cfg.cloud.enabled && !skip_sync),
            "dry-run backup plan prepared"
        );
        return Ok(());
    }

    // Stage 2: Platform + Docker Inventory
    progress.current_stage = Some("stage2_inventory");
    check_shutdown(shutdown, "stage2_inventory")?;
    let t2 = Instant::now();
    let meta_dir = Path::new(&cfg.repository.meta_dir);
    let mut manifest = collect_inventory(runner, cfg, os, meta_dir)
        .context("stage 2 (inventory collection) failed")?;
    if !manifest.docker_available
        && cfg.backup.export_docker_volumes == ExportVolumesMode::Auto
        && runner.which("docker")
    {
        let warning = "[Stage 2] Docker CLI is installed in PATH, but the Docker daemon was unreachable (`docker info` failed); \
                       skipped Docker container/compose inventory and named volume exports \
                       (start Docker Desktop/OrbStack/dockerd or set backup.export_docker_volumes = \"never\" to silence)";
        warn!("{warning}");
        progress.warnings.push(warning.to_string());
    }
    tighten_meta_permissions(meta_dir);
    // Declared BEFORE `archive_cleanup` and `service_guard` so on any early error LIFO drop order
    // restarts services first, then removes volume archives, then cleans up sensitive metadata.
    let sensitive_cleanup =
        SensitiveMetaCleanup::new(meta_dir, cfg.backup.cleanup_sensitive_meta_after_backup);
    progress
        .stages_ms
        .insert("stage2_inventory".to_string(), t2.elapsed().as_millis());

    // Stage 3: Consistency Quiesce, DB Dumps & Named Volume Export
    progress.current_stage = Some("stage3_quiesce");
    check_shutdown(shutdown, "stage3_quiesce")?;
    let t3 = Instant::now();
    let db_dumps_dir = meta_dir.join("db_dumps");
    let mut dump_files = run_db_dumps(
        runner,
        &cfg.quiesce.db_dumps,
        DumpTiming::BeforeStop,
        &db_dumps_dir,
        cfg.quiesce.dump_timeout_secs,
    )
    .context("before_stop db_dumps failed")?;
    tighten_meta_permissions(meta_dir);

    let need_volume_export = cfg.should_export_docker_volumes(os)
        && manifest.docker_available
        && !manifest.named_volumes.is_empty();

    // P1-5: Pre-pull Docker helper image BEFORE stopping any services so network pull latency
    // never extends service downtime.
    if need_volume_export {
        check_shutdown(shutdown, "stage3_docker_helper_prepull")?;
        let helper_image = {
            let trimmed = cfg.backup.docker_helper_image.trim();
            if trimmed.is_empty() {
                "alpine:latest"
            } else {
                trimmed
            }
        };
        let inspect_img = CommandSpec::new("docker")
            .args(["image", "inspect", helper_image])
            .timeout_secs(cfg.quiesce.command_timeout_secs);
        let image_present = runner
            .run(&inspect_img)
            .map(|o| o.success())
            .unwrap_or(false);
        if !image_present {
            info!(
                image = %helper_image,
                "pre-pulling Docker helper image before service quiesce"
            );
            let pull_cmd = CommandSpec::new("docker")
                .args(["pull", helper_image])
                .timeout_secs(cfg.quiesce.command_timeout_secs);
            let pull_out = runner
                .run(&pull_cmd)
                .with_context(|| format!("failed to execute `docker pull {helper_image}`"))?;
            if !pull_out.success() {
                bail!(
                    "failed to pre-pull Docker helper image '{}' before quiesce (exit {}): {}",
                    helper_image,
                    pull_out.status_code,
                    pull_out.stderr.trim()
                );
            }
        }
    }

    let volume_archives_dir = meta_dir.join("docker").join("volume_archives");
    // Declared BEFORE pre-quiesce volume export and `service_guard` so on any early error,
    // LIFO drop order restarts services first (`service_guard`), then removes temporary volume archives.
    let archive_cleanup = VolumeArchiveCleanup::new(&volume_archives_dir);

    let mut exported_volume_names: Vec<String> = Vec::new();
    let mut pre_quiesce_vols: Vec<String> = Vec::new();
    let mut quiesced_vols: Vec<String> = Vec::new();
    let vol_timeout = (cfg.quiesce.volume_export_timeout_secs > 0)
        .then_some(cfg.quiesce.volume_export_timeout_secs);

    // P1-2 / P1-7 / #2.6b: Warn whenever ANY non-excluded Docker named volume is mounted by a
    // running container not listed in `quiesce.stop_docker_containers` — BOTH when exporting
    // `.tar` archives AND in Alpine `full-system` mode where raw `{docker_root}/volumes/*/_data`
    // is snapshotted directly!
    let excluded_vols: HashSet<&str> = cfg
        .backup
        .exclude_docker_volumes
        .iter()
        .map(|s| s.trim())
        .collect();
    let quiesced_containers = if manifest.docker_available {
        resolve_quiesced_container_names(&cfg.quiesce.stop_docker_containers, meta_dir)
    } else {
        HashSet::new()
    };
    if manifest.docker_available && !manifest.running_volume_containers.is_empty() {
        let should_warn_volumes =
            need_volume_export || (os.is_linux() && cfg.backup.mode == BackupMode::FullSystem) || (os == TargetOs::Other && cfg.backup.mode == BackupMode::FullSystem);
        if should_warn_volumes {
            for (vol, containers) in &manifest.running_volume_containers {
                let vol_trimmed = vol.trim();
                if vol_trimmed.is_empty() || excluded_vols.contains(vol_trimmed) {
                    continue;
                }
                let unquiesced: Vec<&str> = containers
                    .iter()
                    .map(|c| c.as_str())
                    .filter(|c| !quiesced_containers.contains(*c))
                    .collect();
                if !unquiesced.is_empty() {
                    let action_desc = if need_volume_export {
                        "live volume tar export may capture inconsistent state"
                    } else {
                        "live filesystem snapshot of Docker volume _data may capture inconsistent database/application state"
                    };
                    let warning = format!(
                        "[Stage 3] Docker named volume '{vol_trimmed}' is mounted by running container(s) [{}] not listed in quiesce.stop_docker_containers; {action_desc}",
                        unquiesced.join(", ")
                    );
                    warn!("{warning}");
                    progress.warnings.push(warning);
                }
            }
        }
    }

    if need_volume_export {
        exported_volume_names = manifest
            .named_volumes
            .iter()
            .map(|v| v.trim())
            .filter(|v| !v.is_empty() && !excluded_vols.contains(*v))
            .map(ToString::to_string)
            .collect();

        // H2: Validate combined volume archive stems BEFORE splitting into pre-quiesce and
        // quiesced batches so two volumes whose sanitized names collide across batches cannot
        // silently overwrite each other's `.tar` archive.
        validate_volume_archive_names(&exported_volume_names, &cfg.backup.exclude_docker_volumes)
            .context("Docker named volume archive name validation failed")?;

        // #3.3: Export non-quiesced volumes BEFORE stopping services to minimize service downtime;
        // volumes mounted by a container in `stop_docker_containers` are exported WHILE stopped.
        for vol in &exported_volume_names {
            let belongs_to_quiesced = manifest
                .running_volume_containers
                .get(vol)
                .is_some_and(|containers| {
                    containers
                        .iter()
                        .any(|c| quiesced_containers.contains(c.as_str()))
                });
            if belongs_to_quiesced {
                quiesced_vols.push(vol.clone());
            } else {
                pre_quiesce_vols.push(vol.clone());
            }
        }

        if !pre_quiesce_vols.is_empty() {
            check_shutdown(shutdown, "stage3_pre_quiesce_volume_export")?;
            let (_, live_warnings) = export_named_volumes_with_live_tolerance(
                runner,
                &pre_quiesce_vols,
                &cfg.backup.exclude_docker_volumes,
                &volume_archives_dir,
                &cfg.backup.docker_helper_image,
                vol_timeout,
                true,
            )
            .context("pre-quiesce Docker named volume export failed")?;
            progress.warnings.extend(live_warnings);
            tighten_meta_permissions(meta_dir);
        }
    }

    check_shutdown(shutdown, "stage3_service_quiesce")?;
    let preferred_qstate = quiesced_state_path(cfg);
    let qstate_path =
        resolve_writable_state_path(preferred_qstate.clone(), &quiesced_state_filename(cfg));
    if qstate_path != preferred_qstate {
        if let Some(parent) = qstate_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            ensure_safe_state_dir(parent)?;
        }
    }
    let cleanup_sensitive_on_rollback = cfg.backup.cleanup_sensitive_meta_after_backup;
    let service_guard = match ServiceGuard::quiesce_with_state_file_and_cleanup(
        runner,
        &cfg.quiesce,
        os,
        Some(qstate_path.clone()),
        || {
            // M2: Reclaim pre-quiesce volume archives and db_dumps BEFORE ServiceGuard::drop
            // restarts already-stopped services (prevents ENOSPC database restart deadlock).
            if volume_archives_dir.exists() {
                let _ = fs::remove_dir_all(&volume_archives_dir);
            }
            if cleanup_sensitive_on_rollback && db_dumps_dir.exists() {
                let _ = fs::remove_dir_all(&db_dumps_dir);
            }
        },
    )
    .context("stage 3 service quiesce failed")
    {
        Ok(guard) => guard,
        Err(err) => {
            if qstate_path.exists() {
                progress.services_resumed = Some(false);
                progress.service_resume_error = Some(format!(
                    "quiesce rollback left retained state file '{}': {err:#}",
                    qstate_path.display()
                ));
            }
            return Err(err);
        }
    };
    let stopped_any_services = !service_guard.stopped_docker().is_empty()
        || !service_guard.stopped_openrc().is_empty()
        || !service_guard.stopped_brew().is_empty();

    let resume_and_record = |guard: ServiceGuard<'_>, progress: &mut BackupProgress| -> Result<()> {
        let res = guard.resume();
        if stopped_any_services {
            match &res {
                Ok(()) => progress.services_resumed = Some(true),
                Err(e) => {
                    progress.services_resumed = Some(false);
                    progress.service_resume_error = Some(format!("{e:#}"));
                }
            }
        }
        res
    };

    let while_stopped_dumps = match run_db_dumps(
        runner,
        &cfg.quiesce.db_dumps,
        DumpTiming::WhileStopped,
        &db_dumps_dir,
        cfg.quiesce.dump_timeout_secs,
    )
    .context("while_stopped db_dumps failed")
    {
        Ok(files) => files,
        Err(err) => {
            // Reclaim temporary archives/dumps BEFORE ServiceGuard restarts databases (avoids ENOSPC restart deadlock).
            drop(archive_cleanup);
            drop(sensitive_cleanup);
            if let Err(resume_err) = resume_and_record(service_guard, progress) {
                progress
                    .warnings
                    .push(format!("[Stage 3] {resume_err}"));
            }
            return Err(err);
        }
    };
    dump_files.extend(while_stopped_dumps);
    tighten_meta_permissions(meta_dir);

    manifest.db_dumps = dump_files;
    let manifest_path = meta_dir.join("manifest.json");
    let manifest_json = match serde_json::to_string_pretty(&manifest)
        .context("failed to serialize updated manifest.json")
    {
        Ok(json) => json,
        Err(err) => {
            drop(archive_cleanup);
            drop(sensitive_cleanup);
            if let Err(resume_err) = resume_and_record(service_guard, progress) {
                progress.warnings.push(format!("[Stage 3] {resume_err}"));
            }
            return Err(err);
        }
    };
    if let Err(err) = fs::write(&manifest_path, manifest_json).with_context(|| {
        format!(
            "failed to update manifest with db_dumps at '{}'",
            manifest_path.display()
        )
    }) {
        drop(archive_cleanup);
        drop(sensitive_cleanup);
        if let Err(resume_err) = resume_and_record(service_guard, progress) {
            progress.warnings.push(format!("[Stage 3] {resume_err}"));
        }
        return Err(err);
    }

    if !quiesced_vols.is_empty() {
        if let Err(err) = check_shutdown(shutdown, "stage3_volume_export").and_then(|()| {
            export_named_volumes(
                runner,
                &quiesced_vols,
                &cfg.backup.exclude_docker_volumes,
                &volume_archives_dir,
                &cfg.backup.docker_helper_image,
                vol_timeout,
            )
            .context("Docker named volume export failed")
        }) {
            drop(archive_cleanup);
            drop(sensitive_cleanup);
            if let Err(resume_err) = resume_and_record(service_guard, progress) {
                progress.warnings.push(format!("[Stage 3] {resume_err}"));
            }
            return Err(err);
        }
        tighten_meta_permissions(meta_dir);
    }
    progress
        .stages_ms
        .insert("stage3_quiesce".to_string(), t3.elapsed().as_millis());

    // Stage 4: Restic Snapshot -> Immediate Cleanup & Service Resume
    progress.current_stage = Some("stage4_restic_backup");
    if let Err(err) = check_shutdown(shutdown, "stage4_restic_backup") {
        drop(archive_cleanup);
        drop(sensitive_cleanup);
        if let Err(resume_err) = resume_and_record(service_guard, progress) {
            progress.warnings.push(format!("[Stage 4] {resume_err}"));
        }
        return Err(err);
    }
    let t4 = Instant::now();

    let docker_root = {
        let norm = normalize_posix_path(&manifest.docker_root_dir);
        if norm.is_empty() || norm == "/" {
            "/var/lib/docker".to_string()
        } else {
            norm
        }
    };

    // P1-8 / #2.2 / M6: In directories mode, verify Docker bind-mount sources are covered by
    // include_paths and reject dangerous system/virtual, docker_root, or overlapping repo/cloud/key/meta binds.
    let mut auto_included_binds: Vec<String> = Vec::new();
    if cfg.backup.mode == BackupMode::Directories && !manifest.bind_mount_sources.is_empty() {
        let uncovered_binds: Vec<String> = manifest
            .bind_mount_sources
            .iter()
            .filter(|src| {
                !cfg.backup
                    .include_paths
                    .iter()
                    .any(|inc| crate::config::path_under_for_os(src, inc, os))
            })
            .cloned()
            .collect();
        if !uncovered_binds.is_empty() {
            if cfg.backup.auto_include_docker_binds {
                let safe_binds = filter_safe_auto_include_binds_for_os(
                    cfg,
                    os,
                    &uncovered_binds,
                    &docker_root,
                );
                let mut existing_safe_binds = Vec::with_capacity(safe_binds.len());
                for bind_path in safe_binds {
                    if Path::new(&bind_path).exists() {
                        existing_safe_binds.push(bind_path);
                    } else {
                        let warning = format!(
                            "[Stage 4] skipping nonexistent Docker bind-mount source '{bind_path}' from auto_include_docker_binds \
                             (may belong to a stopped container or macOS Docker VM internal path)"
                        );
                        warn!("{warning}");
                        progress.warnings.push(warning);
                    }
                }
                if !existing_safe_binds.is_empty() {
                    info!(
                        bind_mounts = ?existing_safe_binds,
                        "auto-including uncovered Docker bind-mount sources in backup paths"
                    );
                    auto_included_binds = existing_safe_binds;
                }
            } else {
                let warning = format!(
                    "[Stage 4] Docker bind-mount source(s) are not covered by backup.include_paths: {} \
                     (add them to backup.include_paths or set backup.auto_include_docker_binds = true)",
                    uncovered_binds.join(", ")
                );
                warn!("{warning}");
                progress.warnings.push(warning);
            }
        }
    }
    let candidate_targets = explicit_target_paths(cfg, &auto_included_binds);
    let exclude_plan =
        build_backup_exclude_plan_with_docker_root(cfg, os, &candidate_targets, &docker_root);
    let mut raw_excludes = exclude_plan.raw;
    let mut excludes = exclude_plan.excludes;
    let iexcludes = exclude_plan.iexcludes;
    // P1-7 / H1: In Linux full-system mode, exclude only `{docker_root}/volumes/{vol}/_data` for
    // exported named volumes (avoiding double backup of tar archive + raw payload while keeping
    // volume metadata such as `opts.json`), and exclude `{docker_root}/volumes/{trimmed}` for
    // explicitly excluded Docker volumes (escaped for Restic glob matching).
    if os.is_linux() && cfg.backup.mode == BackupMode::FullSystem {
        if need_volume_export {
            for vol in &exported_volume_names {
                let p = format!("{docker_root}/volumes/{vol}/_data");
                excludes.push(escape_restic_pattern(&p));
                raw_excludes.push(p);
            }
        }
        for vol in manifest
            .excluded_docker_volumes
            .iter()
            .chain(cfg.backup.exclude_docker_volumes.iter())
        {
            let trimmed = vol.trim();
            if !trimmed.is_empty() {
                let p = format!("{docker_root}/volumes/{trimmed}");
                excludes.push(escape_restic_pattern(&p));
                raw_excludes.push(p);
            }
        }
        raw_excludes = dedup_non_empty(raw_excludes);
        excludes = dedup_non_empty(excludes);
    }
    let mut paths =
        build_backup_paths_for_os_with_docker_root(cfg, os, &raw_excludes, &docker_root);
    if !auto_included_binds.is_empty() {
        paths.extend(auto_included_binds);
        paths = dedup_non_empty(paths);
    }

    let host_id = resolve_host_id(runner, cfg, os);
    progress.host_id = host_id.clone();
    let req = BackupRequest {
        paths,
        excludes,
        iexcludes,
        tags: build_backup_tags(cfg, os),
        host_id: host_id.clone(),
        one_file_system: cfg.backup.mode == BackupMode::FullSystem,
        compression: cfg.repository.compression,
        pack_size_mib: cfg.repository.pack_size_mib,
        allow_partial_backup: cfg.repository.allow_partial_backup,
    };

    // #2.4: In direct-cloud mode, re-verify CloudDrive2 mount health right before Stage 4
    // and monitor `st_dev` on a background thread while `restic backup` is executing.
    let direct_cloud_stage4_token = if cfg.repository.storage_mode == StorageMode::DirectCloud {
        match verify_cloud_mount_health_with_wait(
            runner,
            os,
            Path::new(&cfg.cloud.mount_root),
            Path::new(&cfg.cloud.target_repo),
            true,
            cfg.cloud.write_probe,
            cfg.cloud.io_timeout_secs,
            cfg.cloud.wait_for_mount_secs,
        )
        .context("stage 4 CloudDrive2 mount health re-check failed for direct-cloud mode")
        {
            Ok(token) => Some(token),
            Err(err) => {
                drop(archive_cleanup);
                drop(sensitive_cleanup);
                if let Err(resume_err) = resume_and_record(service_guard, progress) {
                    progress.warnings.push(format!("[Stage 4] {resume_err}"));
                }
                return Err(err);
            }
        }
    } else {
        None
    };

    let mount_monitor = direct_cloud_stage4_token.as_ref().map(|token| {
        DirectCloudMountMonitor::start(token, os, cfg.cloud.io_timeout_secs, shutdown)
    });
    let backup_res = repo.backup(&req);

    // M5: Immediately disarm the FUSE mount monitor (non-blocking) once `restic backup` has
    // returned so a CloudDrive2 reconnect during 30s database startup cannot invalidate a
    // completed snapshot; keep the bounded join after `service_guard.resume()`.
    if let Some(ref mon) = mount_monitor {
        mon.signal_stop();
    }

    // Reclaim disk space from temporary Docker volume tar archives and sensitive plaintext dumps
    // BEFORE restarting quiesced services so a disk-full (ENOSPC) backup failure never deadlocks
    // database/Docker restarts, while still running BEFORE joining the FUSE mount monitor
    // so a hung FUSE probe can NEVER block service recovery.
    drop(archive_cleanup);
    drop(sensitive_cleanup);

    let resume_res = resume_and_record(service_guard, progress);

    let mount_lost = mount_monitor
        .map(DirectCloudMountMonitor::stop_and_join)
        .unwrap_or(false);

    if mount_lost {
        progress.mount_lost = true;
        if let Err(ref resume_err) = resume_res {
            progress.warnings.push(format!("[Stage 4] {resume_err}"));
        }
        bail!(
            "CloudDrive2 FUSE mount at '{}' disappeared or changed device ID during direct-cloud Stage 4 backup; aborted to protect local disk",
            cfg.cloud.mount_root
        );
    }

    let outcome = match backup_res {
        Ok(outcome) => outcome,
        Err(err) => {
            if let Err(ref resume_err) = resume_res {
                progress.warnings.push(format!("[Stage 4] {resume_err}"));
            }
            return Err(err).context("stage 4 (restic backup) failed");
        }
    };
    progress.snapshot_id = Some(outcome.snapshot_id);

    // #1.1: Fail backup loudly if any quiesced service failed to restart
    // (preserving snapshot_id above so last-run.json records both snapshot_id and status="failure").
    resume_res?;

    // B2: Every valid alpine-vault backup includes `meta_dir` (at least 4 metadata files).
    // Refuse to accept an empty (0-file) snapshot as a successful backup.
    if outcome.total_files_processed == Some(0) {
        bail!(
            "stage 4 (restic backup) reported 0 files processed for snapshot '{}' even though repository.meta_dir '{}' was included; refusing empty snapshot",
            progress.snapshot_id.as_deref().unwrap_or("<unknown>"),
            cfg.repository.meta_dir
        );
    }

    if let Some(warning) = outcome.partial_warning {
        // B2: When `restic backup` exits with code 3, we can only safely accept the partial
        // backup if we parsed at least one error path to verify that neither `meta_dir` nor any
        // configured top-level backup target failed.
        if outcome.error_paths.is_empty() {
            bail!(
                "stage 4 (restic backup) exited with code 3 (partial backup) without reporting any structured error paths; \
                 refusing partial backup because readability of repository.meta_dir '{}' and top-level include_paths cannot be verified ({warning})",
                cfg.repository.meta_dir
            );
        }

        // M4 / B2: Precompute normalized & canonicalized meta_dir and top-level target sets ONCE
        // (case-folded on macOS case-insensitive APFS).
        let fold_os_path = |p: String| -> String {
            if os == TargetOs::MacOs {
                p.to_ascii_lowercase()
            } else {
                p
            }
        };
        let norm_meta = fold_os_path(normalize_posix_path(&cfg.repository.meta_dir));
        let canon_meta = fold_os_path(canonicalize_best_effort(&cfg.repository.meta_dir));
        let meta_has_symlink = !canon_meta.is_empty() && canon_meta != norm_meta;

        let mut norm_targets: HashSet<String> = HashSet::with_capacity(req.paths.len());
        let mut canon_targets: HashSet<String> = HashSet::new();
        for target in &req.paths {
            let norm_t = fold_os_path(normalize_posix_path(target));
            if !norm_t.is_empty() {
                norm_targets.insert(norm_t);
            }
            let ct = fold_os_path(canonicalize_best_effort(target));
            if !ct.is_empty() {
                canon_targets.insert(ct);
            }
        }

        let mut failed_meta: Option<&String> = None;
        let mut failed_top_level: Option<&String> = None;
        for ep in &outcome.error_paths {
            let norm_ep = fold_os_path(normalize_posix_path(ep));
            // H3: Match both raw `norm_meta` and canonical `canon_meta` lexically BEFORE touching
            // the filesystem, and fall back to `canonicalize_best_effort(ep)` (longest existing
            // ancestor) so paths already deleted by `archive_cleanup`/`sensitive_cleanup` (like
            // `volume_archives/*.tar` or `db_dumps/*`) still match `meta_dir` through symlinks!
            let is_meta_lex = !norm_ep.is_empty()
                && ((!norm_meta.is_empty() && path_is_same_or_under(&norm_ep, &norm_meta))
                    || (meta_has_symlink && path_is_same_or_under(&norm_ep, &canon_meta)));
            if is_meta_lex {
                failed_meta = Some(ep);
                break;
            }
            if !norm_ep.is_empty()
                && (norm_targets.contains(&norm_ep) || canon_targets.contains(&norm_ep))
                && failed_top_level.is_none()
            {
                failed_top_level = Some(ep);
            }
            if meta_has_symlink || !canon_targets.is_empty() {
                let canon_ep = fold_os_path(canonicalize_best_effort(ep));
                if !canon_ep.is_empty() {
                    if meta_has_symlink && path_is_same_or_under(&canon_ep, &canon_meta) {
                        failed_meta = Some(ep);
                        break;
                    }
                    if failed_top_level.is_none() && canon_targets.contains(&canon_ep) {
                        failed_top_level = Some(ep);
                    }
                }
            }
        }

        if let Some(failed_meta_path) = failed_meta {
            bail!(
                "stage 4 (restic backup) failed to read critical metadata/dump/archive path '{}' inside repository.meta_dir '{}'; \
                 refusing partial backup even though allow_partial_backup = true ({warning})",
                failed_meta_path,
                cfg.repository.meta_dir
            );
        }
        if let Some(failed_target) = failed_top_level {
            bail!(
                "stage 4 (restic backup) failed to read configured top-level include_paths / backup path '{}'; \
                 refusing partial backup even though allow_partial_backup = true ({warning})",
                failed_target
            );
        }
        progress.partial_backup = true;
        progress.warnings.push(format!("[Stage 4] {warning}"));
    }
    progress
        .stages_ms
        .insert("stage4_restic_backup".to_string(), t4.elapsed().as_millis());

    // Stage 5: Retention Forget/Prune & Subset Check
    progress.current_stage = Some("stage5_forget_prune_check");
    check_shutdown(shutdown, "stage5_forget_prune_check")?;
    let t5 = Instant::now();
    let skip_prune_for_partial = progress.partial_backup && !skip_prune && cfg.repository.auto_prune;
    if skip_prune_for_partial {
        let msg = "[Stage 5] skipped Stage 5 `restic forget --prune` because Stage 4 completed as a partial backup (exit code 3); retaining existing complete snapshots until a clean backup succeeds".to_string();
        warn!("{msg}");
        progress.warnings.push(msg);
    }
    let will_prune = !skip_prune && cfg.repository.auto_prune && !progress.partial_backup;
    let direct_cloud_stage5_token = if cfg.repository.storage_mode == StorageMode::DirectCloud
        && (will_prune || cfg.repository.check_after_backup)
    {
        Some(
            verify_cloud_mount_health_with_wait(
                runner,
                os,
                Path::new(&cfg.cloud.mount_root),
                Path::new(&cfg.cloud.target_repo),
                will_prune,
                cfg.cloud.write_probe,
                cfg.cloud.io_timeout_secs,
                cfg.cloud.wait_for_mount_secs,
            )
            .context("stage 5 CloudDrive2 mount health re-check failed for direct-cloud mode")?,
        )
    } else {
        None
    };

    let stage5_monitor = direct_cloud_stage5_token.as_ref().map(|token| {
        DirectCloudMountMonitor::start(token, os, cfg.cloud.io_timeout_secs, shutdown)
    });

    let stage5_res: Result<()> = (|| {
        if !will_prune {
            info!(
                skip_prune,
                auto_prune = cfg.repository.auto_prune,
                "skipping restic forget --prune in Stage 5"
            );
        } else {
            if cfg.repository.storage_mode == StorageMode::DirectCloud && host_id.is_none() {
                bail!(
                    "refusing to run un-scoped 'restic forget --prune' on shared direct-cloud repository without a resolved host_id; \
                     set repository.host_id explicitly in your configuration"
                );
            }
            let retention_tag = {
                let trimmed = cfg.repository.retention_tag.trim();
                (!trimmed.is_empty()).then_some(trimmed)
            };
            repo.forget_and_prune(
                &cfg.repository.retention,
                &cfg.repository.prune_max_unused,
                host_id.as_deref(),
                retention_tag,
            )
            .context("stage 5 (restic forget --prune) failed")?;
        }
        if cfg.repository.check_after_backup {
            check_shutdown(shutdown, "stage5_restic_check")?;
            if cfg.repository.storage_mode == StorageMode::DirectCloud {
                // M1 / Round-7 M2: Use `--no-lock` when running `restic check` directly against
                // CloudDrive2 FUSE (so transient FUSE errors never leave stale lock files), while
                // honoring configured `repository.restic_timeout_secs` and relying on
                // `DirectCloudMountMonitor` for FUSE stall/disconnect aborts (matching `run_verify`,
                // so 1 TB+ / cold-cache FUSE repos never hit a hardcoded 180s wall-clock cap).
                active_restic_repo(runner, cfg)
                    .with_no_lock(true)
                    .check("")
                    .context("stage 5 (restic check) failed")?;
            } else {
                repo.check(&cfg.repository.check_read_subset)
                    .context("stage 5 (restic check) failed")?;
            }
        } else {
            info!("skipping restic check in Stage 5 (repository.check_after_backup = false)");
        }
        Ok(())
    })();

    let stage5_mount_lost = stage5_monitor
        .map(DirectCloudMountMonitor::stop_and_join)
        .unwrap_or(false);
    if stage5_mount_lost {
        progress.mount_lost = true;
        bail!(
            "CloudDrive2 FUSE mount at '{}' disappeared or became unresponsive during direct-cloud Stage 5 maintenance; aborted to protect local disk",
            cfg.cloud.mount_root
        );
    }
    stage5_res?;
    progress.stages_ms.insert(
        "stage5_forget_prune_check".to_string(),
        t5.elapsed().as_millis(),
    );

    // Stage 6: CloudDrive2 Safe Incremental Sync (LocalMirror only)
    if cfg.repository.storage_mode == StorageMode::LocalMirror && cfg.cloud.enabled && !skip_sync {
        progress.current_stage = Some("stage6_cloud_sync");
        check_shutdown(shutdown, "stage6_cloud_sync")?;
        let t6 = Instant::now();
        let mount_root = Path::new(&cfg.cloud.mount_root);
        let target_repo = Path::new(&cfg.cloud.target_repo);
        let stage6_res: Result<SyncStats> = (|| {
            let mount_token = verify_cloud_mount_health_with_wait(
                runner,
                os,
                mount_root,
                target_repo,
                true,
                cfg.cloud.write_probe,
                cfg.cloud.io_timeout_secs,
                cfg.cloud.wait_for_mount_secs,
            )
            .context("stage 6 CloudDrive2 mount health check failed")?;
            let owner_host = host_id.as_deref().unwrap_or("unknown-host");
            let owner_id = compute_mirror_owner_id(owner_host, &cfg.repository.local_repo);
            let expected_dev = mount_dev_id(&mount_token);
            check_or_write_mirror_owner_for_repo_with_retry(
                Path::new(&cfg.repository.local_repo),
                target_repo,
                &owner_id,
                expected_dev,
                cfg.cloud.io_timeout_secs,
                false,
                cfg.cloud.max_retries,
                cfg.cloud.retry_base_delay_secs,
            )
            .context("stage 6 CloudDrive2 mirror owner check failed")?;
            let mount_check =
                make_throttled_mount_check(mount_token, os, cfg.cloud.io_timeout_secs);
            execute_sync_with_mount_dev(
                Path::new(&cfg.repository.local_repo),
                target_repo,
                &cfg.cloud,
                false,
                false,
                false,
                Some(&mount_check),
                expected_dev,
                interruptible_sleep,
            )
            .context("stage 6 CloudDrive2 incremental sync failed")
        })();
        match stage6_res {
            Ok(sync_stats) => {
                progress.uploaded_files = sync_stats.uploaded_files;
                progress.uploaded_bytes = sync_stats.uploaded_bytes;
                progress.deleted_files = sync_stats.deleted_files;
                progress.cloud_sync_status = Some("success".to_string());
                progress.synced_at = Some(Utc::now().to_rfc3339());
                progress
                    .stages_ms
                    .insert("stage6_cloud_sync".to_string(), t6.elapsed().as_millis());
            }
            Err(err) => {
                progress.cloud_sync_status = Some("failure".to_string());
                return Err(err);
            }
        }
    } else {
        progress.cloud_sync_status = Some("skipped".to_string());
    }

    Ok(())
}

/// Runs the full 6-stage backup pipeline with default `skip_prune = false`.
pub fn run_backup(
    runner: &dyn CommandRunner,
    cfg: &Config,
    os: TargetOs,
    skip_sync: bool,
    dry_run: bool,
) -> Result<LastRunReport> {
    run_backup_with_options(runner, cfg, os, skip_sync, false, dry_run)
}

/// Best-effort macOS sleep-prevention guard spawning `/usr/bin/caffeinate -is -w <pid>`
/// internally so `launchd` can invoke `alpine-vault` directly (preserving TCC Full Disk Access
/// attribution on the `alpine-vault` binary itself rather than `/usr/bin/caffeinate`).
pub(crate) struct MacOsCaffeinateGuard {
    #[cfg(target_os = "macos")]
    child: Option<std::process::Child>,
}

impl MacOsCaffeinateGuard {
    pub(crate) fn acquire(dry_run: bool) -> Self {
        #[cfg(target_os = "macos")]
        {
            if dry_run {
                return Self { child: None };
            }
            let pid = std::process::id().to_string();
            let child = std::process::Command::new("/usr/bin/caffeinate")
                .args(["-is", "-w", &pid])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .ok();
            Self { child }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = dry_run;
            Self {}
        }
    }
}

impl Drop for MacOsCaffeinateGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn is_linux_external_power_supply_kind(kind: &str) -> bool {
    let k = kind.trim();
    k.eq_ignore_ascii_case("Mains")
        || k.eq_ignore_ascii_case("USB")
        || k.eq_ignore_ascii_case("USB_PD")
        || k.eq_ignore_ascii_case("USB_PD_DRP")
        || k.eq_ignore_ascii_case("USB_C")
        || k.eq_ignore_ascii_case("USB_DCP")
        || k.eq_ignore_ascii_case("USB_CDP")
        || k.eq_ignore_ascii_case("USB_ACA")
}

/// Pure Linux battery-power detector operating on `(supply_type, online)` pairs parsed from
/// `/sys/class/power_supply/*`. Returns `true` iff at least one `"Battery"` supply exists and
/// at least one external power supply (`"Mains"`, `"USB"`, `"USB_PD"`, `"USB_PD_DRP"`, `"USB_C"`,
/// `"USB_DCP"`, `"USB_CDP"`, `"USB_ACA"`) exists with ALL external supplies reporting `online == Some(0)`.
pub(crate) fn is_linux_on_battery_from_supplies(supplies: &[(&str, Option<u8>)]) -> bool {
    let has_battery = supplies
        .iter()
        .any(|(kind, _)| kind.trim().eq_ignore_ascii_case("Battery"));
    if !has_battery {
        return false;
    }
    let external: Vec<Option<u8>> = supplies
        .iter()
        .filter(|(kind, _)| is_linux_external_power_supply_kind(kind))
        .map(|(_, online)| *online)
        .collect();
    !external.is_empty() && external.iter().all(|online| *online == Some(0))
}

pub(crate) struct LinuxPowerSupplyEntry<'a> {
    pub kind: &'a str,
    pub scope: Option<&'a str>,
    pub status: Option<&'a str>,
    pub online: Option<u8>,
}

/// Pure Linux battery-power detector operating on entries parsed from `/sys/class/power_supply/*`.
/// Strictly ignores peripheral device batteries (`scope == "Device"`, e.g. wireless mice,
/// Bluetooth keyboards, styluses) so desktop hosts never falsely skip backups.
pub(crate) fn is_linux_on_battery_from_entries(entries: &[LinuxPowerSupplyEntry<'_>]) -> bool {
    let mut supplies: Vec<(&str, Option<u8>)> = Vec::new();
    let mut any_system_battery_discharging = false;
    let mut any_system_battery_charging_or_full = false;
    let mut has_external_supply = false;

    for entry in entries {
        if entry
            .scope
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("Device"))
        {
            continue;
        }
        let k = entry.kind.trim();
        if k.eq_ignore_ascii_case("Battery") {
            if let Some(status) = entry.status.map(str::trim) {
                if status.eq_ignore_ascii_case("Discharging") {
                    any_system_battery_discharging = true;
                } else if status.eq_ignore_ascii_case("Charging")
                    || status.eq_ignore_ascii_case("Full")
                {
                    any_system_battery_charging_or_full = true;
                }
            }
        } else if is_linux_external_power_supply_kind(k) {
            has_external_supply = true;
        }
        supplies.push((k, entry.online));
    }

    if any_system_battery_charging_or_full && !any_system_battery_discharging {
        return false;
    }

    if has_external_supply {
        is_linux_on_battery_from_supplies(&supplies)
    } else {
        any_system_battery_discharging
    }
}

struct OwnedLinuxPowerSupply {
    kind: String,
    scope: Option<String>,
    status: Option<String>,
    online: Option<u8>,
}

fn is_running_on_battery(runner: &dyn CommandRunner, os: TargetOs) -> bool {
    if os == TargetOs::MacOs {
        let batt_cmd = CommandSpec::new("pmset")
            .args(["-g", "batt"])
            .timeout_secs(10);
        if let Ok(out) = runner.run(&batt_cmd) {
            if out.success() && out.stdout.contains("Battery Power") {
                return true;
            }
        }
        return false;
    }
    if os.is_linux() {
        let Ok(entries) = fs::read_dir("/sys/class/power_supply") else {
            return false;
        };
        let mut owned: Vec<OwnedLinuxPowerSupply> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = fs::read_to_string(path.join("type")) else {
                continue;
            };
            let scope = fs::read_to_string(path.join("scope")).ok();
            let status = fs::read_to_string(path.join("status")).ok();
            let online = fs::read_to_string(path.join("online"))
                .ok()
                .and_then(|s| s.trim().parse::<u8>().ok());
            owned.push(OwnedLinuxPowerSupply {
                kind,
                scope,
                status,
                online,
            });
        }
        let borrowed: Vec<LinuxPowerSupplyEntry<'_>> = owned
            .iter()
            .map(|e| LinuxPowerSupplyEntry {
                kind: e.kind.as_str(),
                scope: e.scope.as_deref(),
                status: e.status.as_deref(),
                online: e.online,
            })
            .collect();
        return is_linux_on_battery_from_entries(&borrowed);
    }
    false
}

fn dispatch_notify_event(
    cfg: &Config,
    event: &NotificationEvent,
    transport: Option<&dyn HttpTransport>,
) {
    match transport {
        Some(t) => notify::dispatch_best_effort_with_transport(cfg, event, t),
        None => notify::dispatch_best_effort(cfg, event),
    }
}

fn completed_stages_ordered(stages_ms: &BTreeMap<String, u128>) -> Vec<String> {
    const ORDER: &[&str] = &[
        "stage1_preflight",
        "stage2_inventory",
        "stage3_quiesce",
        "stage4_restic_backup",
        "stage5_forget_prune_check",
        "stage6_cloud_sync",
    ];
    let mut out = Vec::new();
    for s in ORDER {
        if stages_ms.contains_key(*s) {
            out.push((*s).to_string());
        }
    }
    for k in stages_ms.keys() {
        if !ORDER.contains(&k.as_str()) {
            out.push(k.clone());
        }
    }
    out
}

fn build_backup_event(
    cfg: &Config,
    report: &LastRunReport,
    host_id: String,
    duration_secs: u64,
    mount_lost: bool,
) -> NotificationEvent {
    let severity = if report.status == "failure" {
        if report.services_resumed == Some(false) || mount_lost {
            NotifySeverity::Critical
        } else {
            NotifySeverity::Error
        }
    } else if report.status == "skipped-battery"
        || report.partial_backup
        || !report.warnings.is_empty()
    {
        NotifySeverity::Warning
    } else {
        NotifySeverity::Success
    };

    let local_snapshot_safe = report.snapshot_id.as_ref().and_then(|_| {
        if cfg.repository.storage_mode == StorageMode::LocalMirror {
            Some(true)
        } else if severity == NotifySeverity::Success {
            None
        } else {
            Some(false)
        }
    });

    let mut event = NotificationEvent {
        command: NotifyCommand::Backup,
        severity,
        host_id,
        source_os: report.source_os,
        storage_mode: report.storage_mode,
        status_label: report.status.clone(),
        started_at: report.started_at.clone(),
        finished_at: report.finished_at.clone(),
        duration_secs,
        failed_stage: report.failed_stage.clone(),
        completed_stages: completed_stages_ordered(&report.stages_ms),
        snapshot_id: report.snapshot_id.clone(),
        local_snapshot_safe,
        services_resumed: report.services_resumed,
        service_resume_error: report.service_resume_error.clone(),
        cloud_sync_status: report.cloud_sync_status.clone(),
        uploaded_files: report.uploaded_files,
        uploaded_bytes: report.uploaded_bytes,
        deleted_files: report.deleted_files,
        error: report.error.clone(),
        warnings: report.warnings.clone(),
        check_items: Vec::new(),
        remediations: Vec::new(),
        is_test: false,
    };
    let mount_root =
        (!cfg.cloud.mount_root.trim().is_empty()).then_some(cfg.cloud.mount_root.as_str());
    event.remediations =
        notify::remediation::generate_remediations(&event, cfg.notify.locale, mount_root);
    event
}

fn build_sync_event(
    cfg: &Config,
    report: &LastRunReport,
    host_id: String,
    duration_secs: u64,
) -> NotificationEvent {
    let severity = if report.status == "failure" {
        NotifySeverity::Error
    } else if report.partial_backup || !report.warnings.is_empty() {
        NotifySeverity::Warning
    } else {
        NotifySeverity::Success
    };

    let mut event = NotificationEvent {
        command: NotifyCommand::Sync,
        severity,
        host_id,
        source_os: report.source_os,
        storage_mode: report.storage_mode,
        status_label: report.status.clone(),
        started_at: report.started_at.clone(),
        finished_at: report.finished_at.clone(),
        duration_secs,
        failed_stage: if report.status == "failure" {
            Some("stage6_cloud_sync".to_string())
        } else {
            None
        },
        completed_stages: Vec::new(),
        snapshot_id: report.snapshot_id.clone(),
        local_snapshot_safe: report
            .snapshot_id
            .as_ref()
            .map(|_| cfg.repository.storage_mode == StorageMode::LocalMirror),
        services_resumed: None,
        service_resume_error: None,
        cloud_sync_status: report.cloud_sync_status.clone(),
        uploaded_files: report.uploaded_files,
        uploaded_bytes: report.uploaded_bytes,
        deleted_files: report.deleted_files,
        error: report.error.clone(),
        warnings: report.warnings.clone(),
        check_items: Vec::new(),
        remediations: Vec::new(),
        is_test: false,
    };
    let mount_root =
        (!cfg.cloud.mount_root.trim().is_empty()).then_some(cfg.cloud.mount_root.as_str());
    event.remediations =
        notify::remediation::generate_remediations(&event, cfg.notify.locale, mount_root);
    event
}

fn should_notify_for_policy(
    policy: CommandNotifyPolicy,
    notify_override: Option<bool>,
    is_failure: bool,
) -> bool {
    let effective = match notify_override {
        Some(true) => CommandNotifyPolicy::Always,
        Some(false) => CommandNotifyPolicy::Never,
        None => policy,
    };
    match effective {
        CommandNotifyPolicy::Never => false,
        CommandNotifyPolicy::OnFailure => is_failure,
        CommandNotifyPolicy::Always => true,
    }
}

/// Runs the full 6-stage backup pipeline, writes `last-run.json` on both success and failure
/// (when `!dry_run` and the exclusive lock was acquired), triggers hooks, and dispatches built-in
/// notifications.
pub fn run_backup_with_options(
    runner: &dyn CommandRunner,
    cfg: &Config,
    os: TargetOs,
    skip_sync: bool,
    skip_prune: bool,
    dry_run: bool,
) -> Result<LastRunReport> {
    run_backup_with_notify(runner, cfg, os, skip_sync, skip_prune, dry_run, false, None)
}

#[allow(clippy::too_many_arguments)]
pub fn run_backup_with_notify(
    runner: &dyn CommandRunner,
    cfg: &Config,
    os: TargetOs,
    skip_sync: bool,
    skip_prune: bool,
    dry_run: bool,
    no_notify: bool,
    transport: Option<&dyn HttpTransport>,
) -> Result<LastRunReport> {
    let started_instant = Instant::now();
    let started_at = Utc::now().to_rfc3339();

    if cfg.backup.skip_on_battery && !dry_run && is_running_on_battery(runner, os) {
        info!(
            os = %os.as_str(),
            "host is running on battery power and backup.skip_on_battery = true; skipping backup"
        );
        let will_notify_battery = !no_notify && cfg.notify.enabled && cfg.notify.notify_on_skip_battery;
        let host_id = if will_notify_battery {
            resolve_host_id(runner, cfg, os)
        } else {
            None
        };
        let report = LastRunReport {
            started_at,
            finished_at: Utc::now().to_rfc3339(),
            source_os: os,
            storage_mode: cfg.repository.storage_mode,
            status: "skipped-battery".to_string(),
            host_id: host_id.clone(),
            failed_stage: None,
            services_resumed: None,
            service_resume_error: None,
            partial_backup: false,
            snapshot_id: None,
            cloud_sync_status: Some("skipped".to_string()),
            synced_at: None,
            uploaded_files: 0,
            uploaded_bytes: 0,
            deleted_files: 0,
            error: None,
            warnings: Vec::new(),
            stages_ms: BTreeMap::new(),
        };
        if will_notify_battery {
            let event = build_backup_event(
                cfg,
                &report,
                host_id.unwrap_or_else(|| "unknown-host".to_string()),
                started_instant.elapsed().as_secs(),
                false,
            );
            dispatch_notify_event(cfg, &event, transport);
        }
        return Ok(report);
    }

    let _caffeinate_guard = MacOsCaffeinateGuard::acquire(dry_run);
    let shutdown = ShutdownFlag::install_signal_handler().unwrap_or_else(|_| ShutdownFlag::new());
    let mut progress = BackupProgress::default();

    let res = execute_backup_stages(
        runner,
        cfg,
        os,
        skip_sync,
        skip_prune,
        dry_run,
        &shutdown,
        &mut progress,
    );

    let finished_at = Utc::now().to_rfc3339();
    let duration_secs = started_instant.elapsed().as_secs();

    if dry_run && res.is_ok() {
        return Ok(LastRunReport {
            started_at,
            finished_at,
            source_os: os,
            storage_mode: cfg.repository.storage_mode,
            status: "dry-run".to_string(),
            host_id: progress.host_id,
            failed_stage: None,
            services_resumed: None,
            service_resume_error: None,
            partial_backup: false,
            snapshot_id: None,
            cloud_sync_status: None,
            synced_at: None,
            uploaded_files: 0,
            uploaded_bytes: 0,
            deleted_files: 0,
            error: None,
            warnings: progress.warnings,
            stages_ms: progress.stages_ms,
        });
    }

    let resolved_host = progress
        .host_id
        .clone()
        .or_else(|| {
            if !no_notify && cfg.notify.enabled {
                resolve_host_id(runner, cfg, os)
            } else {
                None
            }
        });

    match res {
        Ok(()) => {
            let status = if progress.partial_backup {
                "partial_success".to_string()
            } else {
                "success".to_string()
            };
            let report = LastRunReport {
                started_at,
                finished_at,
                source_os: os,
                storage_mode: cfg.repository.storage_mode,
                status,
                host_id: resolved_host.clone(),
                failed_stage: None,
                services_resumed: progress.services_resumed,
                service_resume_error: progress.service_resume_error,
                partial_backup: progress.partial_backup,
                snapshot_id: progress.snapshot_id,
                cloud_sync_status: progress.cloud_sync_status,
                synced_at: progress.synced_at,
                uploaded_files: progress.uploaded_files,
                uploaded_bytes: progress.uploaded_bytes,
                deleted_files: progress.deleted_files,
                error: None,
                warnings: progress.warnings,
                stages_ms: progress.stages_ms,
            };
            write_last_run_report(cfg, &report);
            let completion_hook = if progress.partial_backup
                && !cfg.hooks.on_warning_cmd.trim().is_empty()
            {
                &cfg.hooks.on_warning_cmd
            } else {
                &cfg.hooks.on_success_cmd
            };
            run_hook(
                runner,
                completion_hook,
                cfg.hooks.timeout_secs,
                &report,
                false,
                "backup",
            );
            if !no_notify {
                let event = build_backup_event(
                    cfg,
                    &report,
                    resolved_host.unwrap_or_else(|| "unknown-host".to_string()),
                    duration_secs,
                    false,
                );
                dispatch_notify_event(cfg, &event, transport);
            }
            Ok(report)
        }
        Err(err) => {
            let report = LastRunReport {
                started_at,
                finished_at,
                source_os: os,
                storage_mode: cfg.repository.storage_mode,
                status: "failure".to_string(),
                host_id: resolved_host.clone(),
                failed_stage: progress.current_stage.map(ToString::to_string),
                services_resumed: progress.services_resumed,
                service_resume_error: progress.service_resume_error,
                partial_backup: progress.partial_backup,
                snapshot_id: progress.snapshot_id,
                cloud_sync_status: progress.cloud_sync_status,
                synced_at: progress.synced_at,
                uploaded_files: progress.uploaded_files,
                uploaded_bytes: progress.uploaded_bytes,
                deleted_files: progress.deleted_files,
                error: Some(format!("{err:#}")),
                warnings: progress.warnings,
                stages_ms: progress.stages_ms,
            };
            if !dry_run {
                if progress.lock_acquired {
                    write_last_run_report(cfg, &report);
                }
                run_hook(
                    runner,
                    &cfg.hooks.on_failure_cmd,
                    cfg.hooks.timeout_secs,
                    &report,
                    report.status == "failure",
                    "backup",
                );
                if !no_notify {
                    let event = build_backup_event(
                        cfg,
                        &report,
                        resolved_host.unwrap_or_else(|| "unknown-host".to_string()),
                        duration_secs,
                        progress.mount_lost,
                    );
                    dispatch_notify_event(cfg, &event, transport);
                }
            }
            Err(err)
        }
    }
}

/// Removes stale locks from the active Restic repository (`restic unlock`),
/// acquiring the local exclusive `FileLock` unless `force == true` and verifying
/// CloudDrive2 mount health first in `direct-cloud` mode.
pub fn run_unlock(
    runner: &dyn CommandRunner,
    cfg: &Config,
    os: TargetOs,
    force: bool,
) -> Result<String> {
    if !runner.which("restic") {
        bail!("restic binary not found in PATH");
    }

    let _file_lock = if force {
        None
    } else {
        let (primary, fallback) = lock_paths(cfg, os);
        Some(FileLock::acquire(&primary, &fallback)?)
    };

    if cfg.repository.storage_mode == StorageMode::DirectCloud {
        verify_cloud_mount_health(
            runner,
            os,
            Path::new(&cfg.cloud.mount_root),
            Path::new(&cfg.cloud.target_repo),
            true,
            cfg.cloud.write_probe,
            cfg.cloud.io_timeout_secs,
        )
        .context("direct-cloud unlock requires a healthy CloudDrive2 mount")?;
    }

    active_restic_repo(runner, cfg).unlock()
}

/// Standalone recovery for orphaned quiesced services recorded after an interrupted backup
/// (e.g. SIGKILL / OOM / power loss) or after a partial service restart failure.
/// Acquires the local exclusive `FileLock`, restarts recorded services in strict reverse order,
/// and scrubs any leftover plaintext sensitive metadata in `meta_dir` when
/// `backup.cleanup_sensitive_meta_after_backup = true`.
/// Returns `Ok(true)` if orphaned services were recovered, or `Ok(false)` if no state file existed.
pub fn run_recover_services(
    runner: &dyn CommandRunner,
    cfg: &Config,
    os: TargetOs,
) -> Result<bool> {
    let (primary, fallback) = lock_paths(cfg, os);
    let _file_lock = FileLock::acquire(&primary, &fallback)?;
    // H9: Reclaim leftover temporary volume archives/dumps BEFORE restarting services so an ENOSPC
    // crash never blocks database startup, and recover across BOTH primary and fallback WAL paths.
    reclaim_crash_leftover_meta_before_recovery(cfg);
    let mut any_recovered = false;
    let mut first_err: Option<anyhow::Error> = None;
    for qstate in quiesce_state_candidates(cfg) {
        match recover_orphaned_quiesced_services(runner, &qstate, cfg.quiesce.command_timeout_secs)
        {
            Ok(true) => any_recovered = true,
            Ok(false) => {}
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(any_recovered)
}

/// Runs standalone CloudDrive2 incremental sync (`local-mirror` mode only).
/// Acquires the exclusive `FileLock` and macOS caffeinate guard when `!dry_run` so manual
/// `sync` cannot race with a concurrent `backup`/`prune`.
pub fn run_sync(
    runner: &dyn CommandRunner,
    cfg: &Config,
    os: TargetOs,
    dry_run: bool,
    verify_existing: bool,
    prune_remote: bool,
) -> Result<SyncStats> {
    run_sync_with_subset(runner, cfg, os, dry_run, verify_existing, None, prune_remote)
}

/// Same as [`run_sync`], allowing an optional `--subset` expression (e.g. `"1/20"`, `"10%"`)
/// to partition `verify_existing` SHA-256 repair across multiple runs on large repositories.
pub fn run_sync_with_subset(
    runner: &dyn CommandRunner,
    cfg: &Config,
    os: TargetOs,
    dry_run: bool,
    verify_existing: bool,
    verify_subset: Option<&str>,
    prune_remote: bool,
) -> Result<SyncStats> {
    run_sync_with_notify(
        runner,
        cfg,
        os,
        dry_run,
        verify_existing,
        verify_subset,
        prune_remote,
        false,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_sync_with_notify(
    runner: &dyn CommandRunner,
    cfg: &Config,
    os: TargetOs,
    dry_run: bool,
    verify_existing: bool,
    verify_subset: Option<&str>,
    prune_remote: bool,
    no_notify: bool,
    transport: Option<&dyn HttpTransport>,
) -> Result<SyncStats> {
    if !cfg.cloud.enabled {
        bail!("cloud sync is disabled (cloud.enabled = false)");
    }
    if cfg.repository.storage_mode != StorageMode::LocalMirror {
        bail!(
            "cloud sync is only applicable in storage_mode = 'local-mirror'; \
             current storage_mode = 'direct-cloud' writes snapshots directly to '{}'",
            cfg.cloud.target_repo
        );
    }

    let verify_sample = match verify_subset.map(str::trim).filter(|s| !s.is_empty()) {
        Some(spec) => parse_data_sample(spec),
        None => DataSample::All,
    };

    let started_instant = Instant::now();
    let started_at = Utc::now().to_rfc3339();
    let _caffeinate_guard = MacOsCaffeinateGuard::acquire(dry_run);
    let owner_host =
        resolve_host_id(runner, cfg, os).unwrap_or_else(|| "unknown-host".to_string());
    let owner_id = compute_mirror_owner_id(&owner_host, &cfg.repository.local_repo);
    let mount_root = Path::new(&cfg.cloud.mount_root);
    let target_repo = Path::new(&cfg.cloud.target_repo);

    let sync_res: Result<SyncStats> = (|| {
        let _file_lock = if dry_run {
            None
        } else {
            let (primary, fallback) = lock_paths(cfg, os);
            Some(FileLock::acquire(&primary, &fallback)?)
        };
        let mount_token = verify_cloud_mount_health_with_wait(
            runner,
            os,
            mount_root,
            target_repo,
            !dry_run,
            cfg.cloud.write_probe,
            cfg.cloud.io_timeout_secs,
            cfg.cloud.wait_for_mount_secs,
        )?;
        let expected_dev = mount_dev_id(&mount_token);
        check_or_write_mirror_owner_for_repo_with_retry(
            Path::new(&cfg.repository.local_repo),
            target_repo,
            &owner_id,
            expected_dev,
            cfg.cloud.io_timeout_secs,
            dry_run,
            cfg.cloud.max_retries,
            cfg.cloud.retry_base_delay_secs,
        )?;
        let mount_check = make_throttled_mount_check(mount_token, os, cfg.cloud.io_timeout_secs);
        execute_sync_with_sample(
            Path::new(&cfg.repository.local_repo),
            target_repo,
            &cfg.cloud,
            dry_run,
            verify_existing,
            verify_sample,
            prune_remote,
            Some(&mount_check),
            expected_dev,
            interruptible_sleep,
        )
    })();

    // Exclusive `_file_lock` is already released before executing hooks / network notifications.
    let duration_secs = started_instant.elapsed().as_secs();

    match sync_res {
        Ok(stats) => {
            if !dry_run {
                let now = Utc::now().to_rfc3339();
                let mut hook_report: Option<LastRunReport> = None;
                let lr_path = existing_last_run_path(cfg).unwrap_or_else(|| last_run_path(cfg));
                if let Ok(raw) = fs::read_to_string(&lr_path) {
                    if let Ok(mut existing) = serde_json::from_str::<LastRunReport>(&raw) {
                        // Only update `last-run.json` when the prior run reached Stage 6
                        // (`cloud_sync_status` is `Some("failure")` or `Some("skipped")`).
                        // Never whitewash a Stage 1–5 failure (`cloud_sync_status == None`).
                        let can_update = matches!(
                            existing.cloud_sync_status.as_deref(),
                            Some("failure") | Some("skipped")
                        );
                        if can_update {
                            existing.status = if existing.partial_backup {
                                "partial_success".to_string()
                            } else {
                                "success".to_string()
                            };
                            existing.failed_stage = None;
                            existing.cloud_sync_status = Some("success".to_string());
                            existing.synced_at = Some(now.clone());
                            existing.uploaded_files = stats.uploaded_files;
                            existing.uploaded_bytes = stats.uploaded_bytes;
                            existing.deleted_files = stats.deleted_files;
                            existing.error = None;
                            write_last_run_report(cfg, &existing);
                            hook_report = Some(existing);
                        }
                    }
                }
                let report = hook_report.unwrap_or(LastRunReport {
                    started_at,
                    finished_at: now.clone(),
                    source_os: os,
                    storage_mode: cfg.repository.storage_mode,
                    status: "success".to_string(),
                    host_id: Some(owner_host.clone()),
                    failed_stage: None,
                    services_resumed: None,
                    service_resume_error: None,
                    partial_backup: false,
                    snapshot_id: None,
                    cloud_sync_status: Some("success".to_string()),
                    synced_at: Some(now),
                    uploaded_files: stats.uploaded_files,
                    uploaded_bytes: stats.uploaded_bytes,
                    deleted_files: stats.deleted_files,
                    error: None,
                    warnings: Vec::new(),
                    stages_ms: BTreeMap::new(),
                });
                let sync_hook = if report.partial_backup
                    && !cfg.hooks.on_warning_cmd.trim().is_empty()
                {
                    &cfg.hooks.on_warning_cmd
                } else {
                    &cfg.hooks.on_success_cmd
                };
                run_hook(
                    runner,
                    sync_hook,
                    cfg.hooks.timeout_secs,
                    &report,
                    false,
                    "sync",
                );
                if !no_notify {
                    let event = build_sync_event(cfg, &report, owner_host, duration_secs);
                    dispatch_notify_event(cfg, &event, transport);
                }
            }
            Ok(stats)
        }
        Err(err) => {
            if !dry_run {
                let fail_report = LastRunReport {
                    started_at,
                    finished_at: Utc::now().to_rfc3339(),
                    source_os: os,
                    storage_mode: cfg.repository.storage_mode,
                    status: "failure".to_string(),
                    host_id: Some(owner_host.clone()),
                    failed_stage: Some("stage6_cloud_sync".to_string()),
                    services_resumed: None,
                    service_resume_error: None,
                    partial_backup: false,
                    snapshot_id: None,
                    cloud_sync_status: Some("failure".to_string()),
                    synced_at: None,
                    uploaded_files: 0,
                    uploaded_bytes: 0,
                    deleted_files: 0,
                    error: Some(format!("{err:#}")),
                    warnings: Vec::new(),
                    stages_ms: BTreeMap::new(),
                };
                run_hook(
                    runner,
                    &cfg.hooks.on_failure_cmd,
                    cfg.hooks.timeout_secs,
                    &fail_report,
                    true,
                    "sync",
                );
                if !no_notify {
                    let event = build_sync_event(cfg, &fail_report, owner_host, duration_secs);
                    dispatch_notify_event(cfg, &event, transport);
                }
            }
            Err(err)
        }
    }
}

enum VerifyFailureKind {
    Operational(anyhow::Error),
    Critical(anyhow::Error),
}

/// Runs `restic check` on the active repository and (in `local-mirror` mode with cloud enabled)
/// verifies remote mirror integrity against the local repository.
pub fn run_verify(
    runner: &dyn CommandRunner,
    cfg: &Config,
    os: TargetOs,
    subset: Option<&str>,
    full_hash: bool,
) -> Result<VerifyReport> {
    run_verify_with_notify(runner, cfg, os, subset, full_hash, None, None)
}

pub fn run_verify_with_notify(
    runner: &dyn CommandRunner,
    cfg: &Config,
    os: TargetOs,
    subset: Option<&str>,
    full_hash: bool,
    notify_override: Option<bool>,
    transport: Option<&dyn HttpTransport>,
) -> Result<VerifyReport> {
    let started_instant = Instant::now();
    let started_at = Utc::now().to_rfc3339();
    let verify_res: std::result::Result<VerifyReport, VerifyFailureKind> = (|| {
        if !runner.which("restic") {
            return Err(VerifyFailureKind::Operational(anyhow::anyhow!(
                "restic binary not found in PATH"
            )));
        }

        let _caffeinate_guard = MacOsCaffeinateGuard::acquire(false);
        let shutdown =
            ShutdownFlag::install_signal_handler().unwrap_or_else(|_| ShutdownFlag::new());
        let (primary, fallback) = lock_paths(cfg, os);
        let _file_lock =
            FileLock::acquire(&primary, &fallback).map_err(VerifyFailureKind::Operational)?;

        let direct_cloud_token = if cfg.repository.storage_mode == StorageMode::DirectCloud {
            Some(
                verify_cloud_mount_health(
                    runner,
                    os,
                    Path::new(&cfg.cloud.mount_root),
                    Path::new(&cfg.cloud.target_repo),
                    false,
                    cfg.cloud.write_probe,
                    cfg.cloud.io_timeout_secs,
                )
                .map_err(VerifyFailureKind::Operational)?,
            )
        } else {
            None
        };

        // H8: Only select a `check_tmpdir_base` that is actually writable by the current user
        // (avoiding EACCES on root-owned `/Volumes` or `/srv`), falling back to `fallback_state_dir()`.
        let check_tmpdir_base = [
            Path::new(local_base_path(cfg)).parent().map(Path::to_path_buf),
            Path::new(&cfg.repository.meta_dir)
                .parent()
                .map(Path::to_path_buf),
            Some(fallback_state_dir()),
        ]
        .into_iter()
        .flatten()
        .find(|p| {
            if p.as_os_str().is_empty() || *p == Path::new("/") {
                return false;
            }
            if p.is_dir() {
                dir_is_writable(p)
            } else if p == &fallback_state_dir() {
                ensure_safe_state_dir(p).is_ok() && dir_is_writable(p)
            } else {
                false
            }
        })
        .map(|p| p.to_string_lossy().into_owned());
        let repo = if cfg.repository.storage_mode == StorageMode::DirectCloud {
            active_restic_repo(runner, cfg)
                .with_no_lock(true)
                .with_check_tmpdir_base(check_tmpdir_base)
        } else {
            active_restic_repo(runner, cfg).with_check_tmpdir_base(check_tmpdir_base)
        };
        let effective_subset = subset.unwrap_or(&cfg.repository.check_read_subset);
        let verify_monitor = direct_cloud_token.as_ref().map(|token| {
            DirectCloudMountMonitor::start(token, os, cfg.cloud.io_timeout_secs, &shutdown)
        });
        let check_res = repo.check_fresh(effective_subset);
        let verify_mount_lost = verify_monitor
            .map(DirectCloudMountMonitor::stop_and_join)
            .unwrap_or(false);
        if verify_mount_lost {
            return Err(VerifyFailureKind::Critical(anyhow::anyhow!(
                "CloudDrive2 FUSE mount at '{}' disappeared or became unresponsive during direct-cloud verify; aborted",
                cfg.cloud.mount_root
            )));
        }
        let restic_check_output = check_res.map_err(VerifyFailureKind::Critical)?;

        let mirror_diff =
            if cfg.repository.storage_mode == StorageMode::LocalMirror && cfg.cloud.enabled {
                let mount_root = Path::new(&cfg.cloud.mount_root);
                let target_repo = Path::new(&cfg.cloud.target_repo);
                let mount_token = verify_cloud_mount_health(
                    runner,
                    os,
                    mount_root,
                    target_repo,
                    false,
                    cfg.cloud.write_probe,
                    cfg.cloud.io_timeout_secs,
                )
                .map_err(VerifyFailureKind::Operational)?;
                let expected_dev = mount_dev_id(&mount_token);
                let mount_check =
                    make_throttled_mount_check(mount_token, os, cfg.cloud.io_timeout_secs);
                let data_sample = if full_hash {
                    DataSample::All
                } else {
                    parse_data_sample(effective_subset)
                };
                let effective_verify_mode = if full_hash {
                    VerifyMode::Sha256
                } else {
                    cfg.cloud.verify_mode
                };
                Some(
                    verify_remote_mirror_with_mount_dev(
                        Path::new(&cfg.repository.local_repo),
                        target_repo,
                        effective_verify_mode,
                        data_sample,
                        cfg.cloud.io_timeout_secs,
                        Some(&mount_check),
                        expected_dev,
                        cfg.cloud.max_retries,
                        cfg.cloud.retry_base_delay_secs,
                        interruptible_sleep,
                    )
                    .map_err(VerifyFailureKind::Operational)?,
                )
            } else {
                None
            };

        Ok(VerifyReport {
            restic_check_output,
            mirror_diff,
        })
    })();

    let finished_at = Utc::now().to_rfc3339();
    let duration_secs = started_instant.elapsed().as_secs();
    let mount_root =
        (!cfg.cloud.mount_root.trim().is_empty()).then_some(cfg.cloud.mount_root.as_str());

    match verify_res {
        Ok(report) => {
            let mut check_items = vec![NotifyCheckItem {
                name: "restic_check".to_string(),
                ok: true,
                detail: "Restic repository check passed".to_string(),
            }];
            let mut is_failure = false;
            let mut severity = NotifySeverity::Success;

            if let Some(ref diff) = report.mirror_diff {
                if !diff.hash_mismatched.is_empty() {
                    is_failure = true;
                    severity = NotifySeverity::Critical;
                    check_items.push(NotifyCheckItem {
                        name: "hash_mismatched".to_string(),
                        ok: false,
                        detail: format!(
                            "{} file(s): {}",
                            diff.hash_mismatched.len(),
                            diff.hash_mismatched.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
                        ),
                    });
                }
                if !diff.missing_on_remote.is_empty() {
                    is_failure = true;
                    if severity < NotifySeverity::Error {
                        severity = NotifySeverity::Error;
                    }
                    check_items.push(NotifyCheckItem {
                        name: "missing_on_remote".to_string(),
                        ok: false,
                        detail: format!(
                            "{} file(s): {}",
                            diff.missing_on_remote.len(),
                            diff.missing_on_remote.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
                        ),
                    });
                }
                if !diff.size_mismatched.is_empty() {
                    is_failure = true;
                    if severity < NotifySeverity::Error {
                        severity = NotifySeverity::Error;
                    }
                    check_items.push(NotifyCheckItem {
                        name: "size_mismatched".to_string(),
                        ok: false,
                        detail: format!(
                            "{} file(s): {}",
                            diff.size_mismatched.len(),
                            diff.size_mismatched.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
                        ),
                    });
                }
                if !diff.extra_on_remote.is_empty() {
                    if !cfg.cloud.defer_delete {
                        is_failure = true;
                        if severity < NotifySeverity::Error {
                            severity = NotifySeverity::Error;
                        }
                        check_items.push(NotifyCheckItem {
                            name: "extra_on_remote".to_string(),
                            ok: false,
                            detail: format!("{} stale remote file(s)", diff.extra_on_remote.len()),
                        });
                    } else {
                        check_items.push(NotifyCheckItem {
                            name: "extra_on_remote".to_string(),
                            ok: true,
                            detail: format!(
                                "{} deferred stale remote file(s) (defer_delete = true; run 'alpine-vault sync --prune-remote' when ready)",
                                diff.extra_on_remote.len()
                            ),
                        });
                    }
                }
            }

            if should_notify_for_policy(cfg.notify.notify_on_verify, notify_override, is_failure) {
                if !cfg.notify.enabled {
                    if notify_override == Some(true) {
                        info!("verify --notify requested, but notify.enabled = false; skipping notification");
                    }
                } else {
                let host_id =
                    resolve_host_id(runner, cfg, os).unwrap_or_else(|| "unknown-host".to_string());
                let mut event = NotificationEvent {
                    command: NotifyCommand::Verify,
                    severity,
                    host_id,
                    source_os: os,
                    storage_mode: cfg.repository.storage_mode,
                    status_label: if is_failure {
                        "failure".to_string()
                    } else {
                        "success".to_string()
                    },
                    started_at,
                    finished_at,
                    duration_secs,
                    failed_stage: None,
                    completed_stages: Vec::new(),
                    snapshot_id: None,
                    local_snapshot_safe: None,
                    services_resumed: None,
                    service_resume_error: None,
                    cloud_sync_status: None,
                    uploaded_files: 0,
                    uploaded_bytes: 0,
                    deleted_files: 0,
                    error: if is_failure {
                        Some("Cloud mirror verification detected discrepancies".to_string())
                    } else {
                        None
                    },
                    warnings: Vec::new(),
                    check_items,
                    remediations: Vec::new(),
                    is_test: false,
                };
                event.remediations = notify::remediation::generate_remediations(
                    &event,
                    cfg.notify.locale,
                    mount_root,
                );
                dispatch_notify_event(cfg, &event, transport);
                }
            }

            Ok(report)
        }
        Err(kind) => {
            let (severity, err) = match kind {
                VerifyFailureKind::Critical(e) => (NotifySeverity::Critical, e),
                VerifyFailureKind::Operational(e) => (NotifySeverity::Error, e),
            };
            if should_notify_for_policy(cfg.notify.notify_on_verify, notify_override, true) {
                if !cfg.notify.enabled {
                    if notify_override == Some(true) {
                        info!("verify --notify requested, but notify.enabled = false; skipping notification");
                    }
                } else {
                let host_id =
                    resolve_host_id(runner, cfg, os).unwrap_or_else(|| "unknown-host".to_string());
                let mut event = NotificationEvent {
                    command: NotifyCommand::Verify,
                    severity,
                    host_id,
                    source_os: os,
                    storage_mode: cfg.repository.storage_mode,
                    status_label: "failure".to_string(),
                    started_at,
                    finished_at,
                    duration_secs,
                    failed_stage: None,
                    completed_stages: Vec::new(),
                    snapshot_id: None,
                    local_snapshot_safe: None,
                    services_resumed: None,
                    service_resume_error: None,
                    cloud_sync_status: None,
                    uploaded_files: 0,
                    uploaded_bytes: 0,
                    deleted_files: 0,
                    error: Some(format!("{err:#}")),
                    warnings: Vec::new(),
                    check_items: Vec::new(),
                    remediations: Vec::new(),
                    is_test: false,
                };
                event.remediations = notify::remediation::generate_remediations(
                    &event,
                    cfg.notify.locale,
                    mount_root,
                );
                dispatch_notify_event(cfg, &event, transport);
                }
            }
            Err(err)
        }
    }
}

/// Lists snapshots stored in either the active repository (`cloud == false`) or the remote
/// CloudDrive2 target repository (`cloud == true`).
pub fn run_list(
    runner: &dyn CommandRunner,
    cfg: &Config,
    os: TargetOs,
    cloud: bool,
) -> Result<Vec<SnapshotInfo>> {
    if !runner.which("restic") {
        bail!("restic binary not found in PATH");
    }

    let cloud_timeout = if cfg.repository.restic_timeout_secs > 0 {
        cfg.repository.restic_timeout_secs
    } else {
        cfg.cloud.io_timeout_secs.max(120)
    };

    if cloud {
        if !cfg.cloud.enabled {
            bail!("cannot list cloud snapshots because cloud.enabled = false");
        }
        verify_cloud_mount_health(
            runner,
            os,
            Path::new(&cfg.cloud.mount_root),
            Path::new(&cfg.cloud.target_repo),
            false,
            cfg.cloud.write_probe,
            cfg.cloud.io_timeout_secs,
        )?;
        let cloud_repo = ResticRepo::new(
            runner,
            &cfg.cloud.target_repo,
            &cfg.repository.password_file,
            optional_cache_dir(cfg),
        )
        .with_no_cache(true)
        .with_no_lock(true)
        .with_timeout_secs(Some(cloud_timeout))
        .with_gomaxprocs(cfg.repository.gomaxprocs)
        .with_gogc(cfg.repository.gogc)
        .with_gomemlimit(optional_gomemlimit(cfg));
        return cloud_repo.snapshots();
    }

    if cfg.repository.storage_mode == StorageMode::DirectCloud {
        verify_cloud_mount_health(
            runner,
            os,
            Path::new(&cfg.cloud.mount_root),
            Path::new(&cfg.cloud.target_repo),
            false,
            cfg.cloud.write_probe,
            cfg.cloud.io_timeout_secs,
        )?;
        return active_restic_repo(runner, cfg)
            .with_no_lock(true)
            .with_timeout_secs(Some(cloud_timeout))
            .snapshots();
    }

    active_restic_repo(runner, cfg)
        .with_no_lock(true)
        .snapshots()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        BackupConfig, CloudConfig, CompressionMode, DbDumpConfig, ExportVolumesMode, HooksConfig,
        QuiesceConfig, RepositoryConfig, RetentionConfig,
    };
    use crate::inventory::Manifest;
    use crate::runner::{CommandOutput, MockRunner};
    use tempfile::TempDir;

    fn write_repo_file(base: &Path, rel: &str, data: &[u8]) {
        let mut p = base.to_path_buf();
        for seg in rel.split('/') {
            p.push(seg);
        }
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, data).unwrap();
    }

    fn write_password_file(path: &Path) {
        fs::write(path, "super-secret-key\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    fn build_local_mirror_config(tmp: &TempDir) -> Config {
        let local_repo = tmp.path().join("local_repo");
        let meta_dir = tmp.path().join("state").join("meta");
        let cloud_mount = tmp.path().join("cloud_mount");
        let cloud_repo = cloud_mount.join("repo");
        let pw_file = tmp.path().join("restic.key");
        let data_dir = tmp.path().join("data_to_backup");

        fs::create_dir_all(&local_repo).unwrap();
        fs::create_dir_all(&cloud_mount).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        write_password_file(&pw_file);

        write_repo_file(&local_repo, "config", b"restic-config-v2");
        write_repo_file(&local_repo, "keys/k1", b"key-json-data");
        write_repo_file(&local_repo, "data/00/pack1", b"pack-payload-bytes");
        write_repo_file(&local_repo, "snapshots/s1", b"snapshot-json");

        Config {
            backup: BackupConfig {
                mode: BackupMode::Directories,
                include_paths: vec![data_dir.to_string_lossy().to_string()],
                extra_excludes: vec!["*.tmp".to_string()],
                exclude_docker_overlay2: false,
                export_docker_volumes: ExportVolumesMode::Always,
                exclude_docker_volumes: vec![],
                docker_helper_image: "alpine:latest".to_string(),
                min_free_space_gib: 0,
                auto_discover_mounts: true,
                auto_include_docker_binds: false,
                include_anonymous_docker_volumes: false,
                cleanup_sensitive_meta_after_backup: true,
                max_backup_age_days: 8,
                skip_on_battery: false,
            },
            repository: RepositoryConfig {
                storage_mode: StorageMode::LocalMirror,
                local_repo: local_repo.to_string_lossy().to_string(),
                meta_dir: meta_dir.to_string_lossy().to_string(),
                cache_dir: String::new(),
                password_file: pw_file.to_string_lossy().to_string(),
                pack_size_mib: 64,
                compression: CompressionMode::Auto,
                prune_max_unused: "10%".to_string(),
                check_read_subset: "5%".to_string(),
                allow_partial_backup: true,
                auto_prune: true,
                check_after_backup: true,
                state_file: String::new(),
                host_id: String::new(),
                retention_tag: String::new(),
                restic_timeout_secs: 0,
                gomaxprocs: 0,
                gogc: 0,
                gomemlimit: String::new(),
                retention: RetentionConfig::default(),
            },
            cloud: CloudConfig {
                enabled: true,
                mount_root: cloud_mount.to_string_lossy().to_string(),
                target_repo: cloud_repo.to_string_lossy().to_string(),
                verify_mode: VerifyMode::Sha256,
                bandwidth_limit_mbps: 0,
                bandwidth_limit_kbps: 0,
                max_retries: 2,
                retry_base_delay_secs: 0,
                io_timeout_secs: 60,
                flush_timeout_secs: 0,
                defer_delete: false,
                post_upload_settle_secs: 0,
                wait_for_mount_secs: 0,
                write_probe: true,
            },
            quiesce: QuiesceConfig {
                stop_openrc_services: vec![],
                stop_brew_services: vec![],
                stop_docker_containers: vec!["app-db".to_string()],
                command_timeout_secs: 300,
                dump_timeout_secs: 1800,
                docker_stop_timeout_secs: 60,
                volume_export_timeout_secs: 1800,
                db_dumps: vec![
                    DbDumpConfig {
                        name: "pg-before".to_string(),
                        command: "pg_dumpall".to_string(),
                        output_filename: "pg.sql".to_string(),
                        when: DumpTiming::BeforeStop,
                    },
                    DbDumpConfig {
                        name: "sqlite-stopped".to_string(),
                        command: "sqlite3 app.db .dump".to_string(),
                        output_filename: "app.sql".to_string(),
                        when: DumpTiming::WhileStopped,
                    },
                ],
            },
            hooks: HooksConfig {
                on_success_cmd: "echo ok".to_string(),
                on_warning_cmd: String::new(),
                on_failure_cmd: "echo fail".to_string(),
                timeout_secs: 60,
            },
            notify: crate::config::NotifyConfig::default(),
        }
    }

    #[test]
    fn test_backup_pipeline_local_mirror_end_to_end_with_mock_runner() {
        let tmp = TempDir::new().unwrap();
        let cfg = build_local_mirror_config(&tmp);

        let mock = MockRunner::new();
        mock.allow_bin("restic");
        mock.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock.push_response("docker info", CommandOutput::ok("Server Version: 26.1\n"));
        mock.push_response("docker ps -aq", CommandOutput::ok("cid-app-db\n"));
        let inspect_json = r#"[{
            "Name": "/app-db",
            "State": { "Running": true, "Status": "running" },
            "Config": { "Image": "postgres:16-alpine" },
            "HostConfig": { "NetworkMode": "bridge" },
            "Mounts": [
                { "Type": "volume", "Name": "pg_data", "Source": "/var/lib/docker/volumes/pg_data/_data", "Destination": "/var/lib/postgresql/data", "RW": true }
            ],
            "NetworkSettings": { "Networks": {} }
        }]"#;
        mock.push_response(
            "docker info --format {{.DockerRootDir}}",
            CommandOutput::ok("/var/lib/docker\n"),
        );
        mock.push_response("docker inspect cid-app-db", CommandOutput::ok(inspect_json));
        mock.push_response(
            "docker volume ls --format {{json .}}",
            CommandOutput::ok(
                "{\"Driver\":\"local\",\"Name\":\"static_assets\"}\n{\"Driver\":\"local\",\"Name\":\"pg_data\"}\n",
            ),
        );
        mock.push_response(
            "docker network ls --format {{json .}}",
            CommandOutput::ok("{\"Driver\":\"bridge\",\"Name\":\"bridge\"}\n"),
        );
        mock.push_response("sh -ec pg_dumpall", CommandOutput::ok("-- pg dump\n"));
        mock.push_response(
            "docker image inspect alpine:latest",
            CommandOutput::ok("[]\n"),
        );
        mock.push_response("docker", CommandOutput::ok("fake-tar-static"));
        mock.push_response(
            "docker inspect -f {{.State.Running}} app-db",
            CommandOutput::ok("true\n"),
        );
        mock.push_response("docker stop -t 60 app-db", CommandOutput::ok("app-db\n"));
        mock.push_response(
            "sh -ec sqlite3 app.db .dump",
            CommandOutput::ok("-- sqlite dump\n"),
        );
        mock.push_response("docker", CommandOutput::ok("fake-tar-pg"));
        mock.push_response("docker start app-db", CommandOutput::ok("app-db\n"));
        mock.push_response(
            "restic",
            CommandOutput::ok(
                "{\"message_type\":\"summary\",\"snapshot_id\":\"snap1234567890ab\"}\n",
            ),
        );

        // Pass TargetOs::Other so verify_cloud_mount_health runs directory+probe checks
        // cross-platform without requiring /proc/mounts.
        let report = run_backup(&mock, &cfg, TargetOs::Other, false, false)
            .expect("local-mirror backup should succeed");

        assert_eq!(report.status, "success");
        assert_eq!(report.storage_mode, StorageMode::LocalMirror);
        assert_eq!(report.snapshot_id.as_deref(), Some("snap1234567890ab"));
        assert_eq!(report.uploaded_files, 4);
        assert!(report.uploaded_bytes > 0);
        assert_eq!(report.deleted_files, 0);
        assert!(report.error.is_none());
        for stage in [
            "stage1_preflight",
            "stage2_inventory",
            "stage3_quiesce",
            "stage4_restic_backup",
            "stage5_forget_prune_check",
            "stage6_cloud_sync",
        ] {
            assert!(
                report.stages_ms.contains_key(stage),
                "missing stage timing for {stage}"
            );
        }

        // Verify full call ordering (#3.3):
        // before_stop dump < pre-quiesce non-quiesced vol export < docker stop < while_stopped dump < quiesced vol export < restic backup < docker start < restic forget < restic check
        let calls = mock.calls();
        let idx_before_dump = calls
            .iter()
            .position(|c| c.program == "sh" && c.args == ["-ec", "pg_dumpall"])
            .expect("before_stop db dump call");
        let idx_pre_quiesce_vol = calls
            .iter()
            .position(|c| {
                c.program == "docker"
                    && c.args.first().map(String::as_str) == Some("run")
                    && c.args.iter().any(|a| a.starts_with("static_assets:"))
            })
            .expect("pre-quiesce non-quiesced volume export call");
        let idx_stop = calls
            .iter()
            .position(|c| c.program == "docker" && c.args == ["stop", "-t", "60", "app-db"])
            .expect("docker stop call");
        let idx_while_dump = calls
            .iter()
            .position(|c| c.program == "sh" && c.args == ["-ec", "sqlite3 app.db .dump"])
            .expect("while_stopped db dump call");
        let idx_vol_export = calls
            .iter()
            .position(|c| {
                c.program == "docker"
                    && c.args.first().map(String::as_str) == Some("run")
                    && c.args.iter().any(|a| a.starts_with("pg_data:"))
            })
            .expect("quiesced docker volume export call");
        let idx_backup = calls
            .iter()
            .position(|c| c.program == "restic" && c.args.first().map(String::as_str) == Some("backup"))
            .expect("restic backup call");
        let idx_start = calls
            .iter()
            .position(|c| c.program == "docker" && c.args == ["start", "app-db"])
            .expect("docker start call");
        let idx_forget = calls
            .iter()
            .position(|c| c.program == "restic" && c.args.first().map(String::as_str) == Some("forget"))
            .expect("restic forget call");
        let idx_check = calls
            .iter()
            .position(|c| c.program == "restic" && c.args.first().map(String::as_str) == Some("check"))
            .expect("restic check call");

        assert!(idx_before_dump < idx_pre_quiesce_vol);
        assert!(idx_pre_quiesce_vol < idx_stop);
        assert!(idx_stop < idx_while_dump);
        assert!(idx_while_dump < idx_vol_export);
        assert!(idx_vol_export < idx_backup);
        assert!(idx_backup < idx_start);
        assert!(idx_start < idx_forget);
        assert!(idx_forget < idx_check);

        // Verify volume_archives and sensitive db_dumps were cleaned up immediately after Stage 4
        let vol_archives = Path::new(&cfg.repository.meta_dir)
            .join("docker")
            .join("volume_archives");
        assert!(
            !vol_archives.exists(),
            "temporary volume_archives directory must be removed"
        );
        let db_dumps_dir = Path::new(&cfg.repository.meta_dir).join("db_dumps");
        assert!(
            !db_dumps_dir.exists(),
            "sensitive db_dumps directory must be removed when cleanup_sensitive_meta_after_backup = true"
        );
        assert_eq!(report.cloud_sync_status.as_deref(), Some("success"));
        assert!(report.synced_at.is_some());

        // Verify manifest.json recorded db_dumps
        let manifest_raw =
            fs::read_to_string(Path::new(&cfg.repository.meta_dir).join("manifest.json")).unwrap();
        let manifest: Manifest = serde_json::from_str(&manifest_raw).unwrap();
        assert_eq!(manifest.db_dumps, vec!["pg.sql", "app.sql"]);

        // Verify last-run.json was persisted with status == "success"
        let lr_path = last_run_path(&cfg);
        assert!(lr_path.exists(), "last-run.json should be written");
        let saved: LastRunReport =
            serde_json::from_str(&fs::read_to_string(&lr_path).unwrap()).unwrap();
        assert_eq!(saved.status, "success");
        assert_eq!(saved.snapshot_id.as_deref(), Some("snap1234567890ab"));
        assert_eq!(saved.uploaded_files, 4);

        // Verify on_success_cmd hook was called with expected env vars and timeout
        let hook_call = calls
            .iter()
            .find(|c| c.program == "sh" && c.args == ["-c", "echo ok"])
            .expect("on_success_cmd hook should be invoked");
        assert_eq!(hook_call.timeout_secs, Some(60));
        assert!(!hook_call.ignore_shutdown);
        assert!(hook_call
            .envs
            .contains(&("ALPINE_VAULT_COMMAND".to_string(), "backup".to_string())));
        assert!(hook_call
            .envs
            .contains(&("ALPINE_VAULT_STATUS".to_string(), "success".to_string())));
        assert!(hook_call.envs.contains(&(
            "ALPINE_VAULT_SNAPSHOT_ID".to_string(),
            "snap1234567890ab".to_string()
        )));
        assert!(hook_call
            .envs
            .contains(&("ALPINE_VAULT_ERROR".to_string(), String::new())));
        assert!(!calls
            .iter()
            .any(|c| c.program == "sh" && c.args == ["-c", "echo fail"]));

        // Verify files were actually synced to cloud_mount/repo
        let cloud_repo = Path::new(&cfg.cloud.target_repo);
        assert_eq!(
            fs::read(cloud_repo.join("config")).unwrap(),
            b"restic-config-v2"
        );
        assert_eq!(
            fs::read(cloud_repo.join("data").join("00").join("pack1")).unwrap(),
            b"pack-payload-bytes"
        );
        assert_eq!(
            fs::read(cloud_repo.join("snapshots").join("s1")).unwrap(),
            b"snapshot-json"
        );
    }

    #[test]
    fn test_backup_pipeline_direct_cloud_skips_local_sync() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.repository.storage_mode = StorageMode::DirectCloud;
        cfg.repository.local_repo = String::new();
        cfg.quiesce.stop_docker_containers.clear();
        cfg.quiesce.db_dumps.clear();
        cfg.backup.export_docker_volumes = ExportVolumesMode::Never;

        // Verify lock path is strictly local (<meta_dir>.lock) with a distinct writable fallback, never inside cloud.target_repo.
        let (primary_lock, fallback_lock) = lock_paths(&cfg, TargetOs::Other);
        let expected_local_lock = PathBuf::from(format!("{}.lock", cfg.repository.meta_dir));
        assert_eq!(primary_lock, expected_local_lock);
        assert_ne!(fallback_lock, expected_local_lock);
        assert!(!primary_lock.starts_with(Path::new(&cfg.cloud.mount_root)));
        assert!(!fallback_lock.starts_with(Path::new(&cfg.cloud.mount_root)));

        let mock = MockRunner::new();
        mock.allow_bin("restic");
        // Stage 2 inventory + Stage 4 resolve_host_id both invoke `hostname` when repository.host_id is empty.
        mock.push_response("hostname", CommandOutput::ok("direct-host\n"));
        mock.push_response("hostname", CommandOutput::ok("direct-host\n"));
        mock.push_response("restic --no-lock cat config", CommandOutput::ok("{}\n"));
        mock.push_response("docker info", CommandOutput::err(1, "no docker"));
        mock.push_response(
            "restic",
            CommandOutput::ok("{\"message_type\":\"summary\",\"snapshot_id\":\"direct9999\"}\n"),
        );

        let report = run_backup(&mock, &cfg, TargetOs::Other, false, false)
            .expect("direct-cloud backup should succeed");

        assert_eq!(report.status, "success");
        assert_eq!(report.storage_mode, StorageMode::DirectCloud);
        assert_eq!(report.snapshot_id.as_deref(), Some("direct9999"));
        assert_eq!(report.uploaded_files, 0);
        assert_eq!(report.uploaded_bytes, 0);
        assert!(!report.stages_ms.contains_key("stage6_cloud_sync"));

        // Verify restic backup targeted cloud.target_repo directly, and Stage 5 `restic check`
        // ran metadata-only with `--no-lock` (M1) in direct-cloud mode.
        let calls = mock.calls();
        let backup_call = calls
            .iter()
            .find(|c| c.program == "restic" && c.args.first().map(String::as_str) == Some("backup"))
            .expect("restic backup call");
        assert!(backup_call.envs.contains(&(
            "RESTIC_REPOSITORY".to_string(),
            cfg.cloud.target_repo.clone()
        )));
        let check_call = calls
            .iter()
            .find(|c| c.program == "restic" && c.args.iter().any(|a| a == "check"))
            .expect("restic check call");
        assert_eq!(
            check_call.args,
            vec!["--no-lock", "check", "--with-cache"],
            "direct-cloud Stage 5 check must use --no-lock, be metadata-only, and reuse cache"
        );

        // Verify cloud_mount/repo did NOT receive files from local_repo or any lock file
        assert!(!Path::new(&cfg.cloud.target_repo).join("data").exists());
        assert!(!PathBuf::from(format!("{}.lock", cfg.cloud.target_repo)).exists());

        // #2.10: DirectCloud MUST refuse un-scoped `restic forget --prune` when host_id cannot be resolved.
        let mock_no_host = MockRunner::new();
        mock_no_host.allow_bin("restic");
        mock_no_host.push_response("restic --no-lock cat config", CommandOutput::ok("{}\n"));
        mock_no_host.push_response("docker info", CommandOutput::err(1, "no docker"));
        mock_no_host.push_response(
            "restic",
            CommandOutput::ok("{\"message_type\":\"summary\",\"snapshot_id\":\"direct_nohost\"}\n"),
        );
        let err = run_backup(&mock_no_host, &cfg, TargetOs::Other, false, false)
            .expect_err("direct-cloud forget --prune without host_id must fail");
        assert!(
            err.to_string().contains("host_id"),
            "expected host_id refusal error, got: {err}"
        );
    }

    #[test]
    fn test_backup_pipeline_failure_triggers_on_failure_hook_and_restarts_services() {
        let tmp = TempDir::new().unwrap();
        let cfg = build_local_mirror_config(&tmp);

        let mock = MockRunner::new();
        mock.allow_bin("restic");
        mock.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock.push_response("docker info", CommandOutput::ok("Server Version: 26.1\n"));
        mock.push_response(
            "docker info --format {{.DockerRootDir}}",
            CommandOutput::ok("/var/lib/docker\n"),
        );
        mock.push_response(
            "docker network ls --format {{json .}}",
            CommandOutput::ok(""),
        );
        mock.push_response("docker ps -aq", CommandOutput::ok(""));
        mock.push_response(
            "docker volume ls --format {{json .}}",
            CommandOutput::ok("{\"Driver\":\"local\",\"Name\":\"pg_data\"}\n"),
        );
        mock.push_response("sh -ec pg_dumpall", CommandOutput::ok("-- pg dump\n"));
        mock.push_response(
            "docker image inspect alpine:latest",
            CommandOutput::ok("[]\n"),
        );
        mock.push_response("docker", CommandOutput::ok("fake-tar-pg"));
        mock.push_response(
            "docker inspect -f {{.State.Running}} app-db",
            CommandOutput::ok("true\n"),
        );
        mock.push_response("docker stop -t 60 app-db", CommandOutput::ok("app-db\n"));
        mock.push_response(
            "sh -ec sqlite3 app.db .dump",
            CommandOutput::ok("-- sqlite dump\n"),
        );
        mock.push_response("docker start app-db", CommandOutput::ok("app-db\n"));
        // Simulate restic backup failure
        mock.push_response("restic", CommandOutput::err(1, "disk full during pack write"));

        let err = run_backup(&mock, &cfg, TargetOs::Other, false, false)
            .expect_err("backup should fail when restic backup fails");
        assert!(err.to_string().contains("stage 4"));

        let calls = mock.calls();

        // ServiceGuard MUST have restarted app-db even on failure
        assert!(
            calls
                .iter()
                .any(|c| c.program == "docker" && c.args == ["stop", "-t", "60", "app-db"]),
            "container should have been stopped"
        );
        assert!(
            calls
                .iter()
                .any(|c| c.program == "docker" && c.args == ["start", "app-db"]),
            "container MUST be restarted on backup failure"
        );

        // Temporary volume_archives must still be cleaned up on failure
        let vol_archives = Path::new(&cfg.repository.meta_dir)
            .join("docker")
            .join("volume_archives");
        assert!(!vol_archives.exists());

        // last-run.json must be written with status == "failure"
        let lr_path = last_run_path(&cfg);
        assert!(lr_path.exists());
        let saved: LastRunReport =
            serde_json::from_str(&fs::read_to_string(&lr_path).unwrap()).unwrap();
        assert_eq!(saved.status, "failure");
        assert!(saved
            .error
            .as_deref()
            .is_some_and(|e| e.contains("disk full during pack write")));

        // on_failure_cmd hook must be invoked with ALPINE_VAULT_STATUS=failure, ignore_shutdown=true, and non-empty error
        let fail_hook = calls
            .iter()
            .find(|c| c.program == "sh" && c.args == ["-c", "echo fail"])
            .expect("on_failure_cmd hook should be invoked");
        assert!(fail_hook.ignore_shutdown);
        assert!(fail_hook
            .envs
            .contains(&("ALPINE_VAULT_STATUS".to_string(), "failure".to_string())));
        let err_env = fail_hook
            .envs
            .iter()
            .find(|(k, _)| k == "ALPINE_VAULT_ERROR")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        assert!(
            err_env.contains("disk full during pack write"),
            "ALPINE_VAULT_ERROR should contain root error, got: {err_env}"
        );
        assert!(!calls
            .iter()
            .any(|c| c.program == "sh" && c.args == ["-c", "echo ok"]));
    }

    #[test]
    fn test_dry_run_init_sync_verify_list_and_lock_guardrails() {
        let tmp = TempDir::new().unwrap();
        let cfg = build_local_mirror_config(&tmp);

        let mock = MockRunner::new();
        mock.allow_bin("restic");
        mock.push_response("restic cat config", CommandOutput::ok("{}\n"));

        // Dry run returns status == "dry-run" without mutating last-run.json or stopping services
        let dry = run_backup(&mock, &cfg, TargetOs::Other, false, true).expect("dry-run backup");
        assert_eq!(dry.status, "dry-run");
        assert!(!last_run_path(&cfg).exists());
        assert!(!mock.calls().iter().any(|c| c.program == "docker"));

        // Stage 1 rejects invalid config before acquiring lock
        let mut invalid_cfg = cfg.clone();
        invalid_cfg.repository.pack_size_mib = 999;
        let val_err = run_backup(&mock, &invalid_cfg, TargetOs::Other, false, false)
            .expect_err("invalid config must fail in Stage 1");
        assert!(val_err.to_string().contains("configuration validation failed"));

        // Lock contention must NOT overwrite an existing last-run.json
        let lr_path = last_run_path(&cfg);
        fs::create_dir_all(lr_path.parent().unwrap()).unwrap();
        fs::write(&lr_path, r#"{"status":"previous-active"}"#).unwrap();
        let (p_lock, f_lock) = lock_paths(&cfg, TargetOs::Other);
        let held_lock = FileLock::acquire(&p_lock, &f_lock).expect("acquire test lock");
        let contention_err = run_backup(&mock, &cfg, TargetOs::Other, false, false)
            .expect_err("backup should fail on lock contention");
        assert!(contention_err
            .to_string()
            .contains("already running"));
        assert_eq!(
            fs::read_to_string(&lr_path).unwrap(),
            r#"{"status":"previous-active"}"#,
            "blocked invocation must not overwrite active backup's last-run.json"
        );
        // run_sync (!dry_run), run_init, run_verify, and run_unlock (!force) must all respect FileLock;
        // run_unlock (force=true) bypasses FileLock.
        let sync_lock_err = run_sync(&mock, &cfg, TargetOs::Other, false, false, false)
            .expect_err("run_sync should fail on lock contention");
        assert!(sync_lock_err.to_string().contains("already running"));
        let init_lock_err = run_init(&mock, &cfg, TargetOs::Other)
            .expect_err("run_init should fail on lock contention");
        assert!(init_lock_err.to_string().contains("already running"));
        let verify_lock_err = run_verify(&mock, &cfg, TargetOs::Other, None, false)
            .expect_err("run_verify should fail on lock contention");
        assert!(verify_lock_err.to_string().contains("already running"));
        let unlock_lock_err = run_unlock(&mock, &cfg, TargetOs::Other, false)
            .expect_err("run_unlock(force=false) should fail on lock contention");
        assert!(unlock_lock_err.to_string().contains("already running"));
        mock.push_response("restic unlock", CommandOutput::ok("forced unlock\n"));
        assert_eq!(
            run_unlock(&mock, &cfg, TargetOs::Other, true).expect("run_unlock(force=true) bypasses lock"),
            "forced unlock\n"
        );
        drop(held_lock);

        // run_init initializes uninitialized repo and syncs to mounted cloud target
        let init_mock = MockRunner::new();
        init_mock.allow_bin("restic");
        init_mock.push_response("restic cat config", CommandOutput::err(10, "not found"));
        let summary = run_init(&init_mock, &cfg, TargetOs::Other).expect("run_init should succeed");
        assert!(summary.contains(&cfg.repository.password_file));
        assert!(summary.contains("Synced initial repository"));

        // run_init with offline CloudDrive2 mount warns and still succeeds
        let mut offline_cfg = cfg.clone();
        offline_cfg.cloud.mount_root = tmp
            .path()
            .join("nonexistent_mount")
            .to_string_lossy()
            .to_string();
        offline_cfg.cloud.target_repo = tmp
            .path()
            .join("nonexistent_mount")
            .join("repo")
            .to_string_lossy()
            .to_string();
        let offline_mock = MockRunner::new();
        offline_mock.allow_bin("restic");
        offline_mock.push_response("restic cat config", CommandOutput::ok("{}\n"));
        let offline_summary =
            run_init(&offline_mock, &offline_cfg, TargetOs::Other).expect("offline init succeeds");
        assert!(offline_summary.contains("WARNING"));
        assert!(offline_summary.contains(&offline_cfg.repository.password_file));

        // run_sync dry_run and error in direct-cloud / cloud-disabled modes
        let sync_stats =
            run_sync(&init_mock, &cfg, TargetOs::Other, true, false, false).expect("run_sync");
        assert_eq!(sync_stats.skipped_files, 4);

        let mut direct_cfg = cfg.clone();
        direct_cfg.repository.storage_mode = StorageMode::DirectCloud;
        assert!(run_sync(&init_mock, &direct_cfg, TargetOs::Other, false, false, false).is_err());

        let mut disabled_cfg = cfg.clone();
        disabled_cfg.cloud.enabled = false;
        assert!(run_sync(&init_mock, &disabled_cfg, TargetOs::Other, false, false, false).is_err());

        // last_run_path uses per-config hash and falls back to <meta_dir>/last-run-<hash12>.json
        // when meta_dir has no parent; repository.state_file overrides it explicitly.
        let mut root_meta_cfg = cfg.clone();
        root_meta_cfg.repository.meta_dir = "meta".to_string();
        assert_eq!(
            last_run_path(&root_meta_cfg),
            PathBuf::from(format!("meta/last-run-{}.json", local_base_hash12(&root_meta_cfg)))
        );
        assert_eq!(
            legacy_last_run_path(&root_meta_cfg),
            PathBuf::from("meta/last-run.json")
        );
        let mut custom_state_cfg = cfg.clone();
        custom_state_cfg.repository.state_file = "/var/lib/alpine-vault/custom.json".to_string();
        assert_eq!(
            last_run_path(&custom_state_cfg),
            PathBuf::from("/var/lib/alpine-vault/custom.json")
        );

        // run_verify checks restic (without --with-cache to detect repo metadata bitrot) + remote mirror
        let verify_mock = MockRunner::new();
        verify_mock.allow_bin("restic");
        verify_mock.push_response(
            "restic check --read-data-subset=5%",
            CommandOutput::ok("no errors\n"),
        );
        let verify =
            run_verify(&verify_mock, &cfg, TargetOs::Other, None, false).expect("run_verify");
        assert_eq!(verify.restic_check_output, "no errors\n");
        assert!(verify.mirror_diff.as_ref().unwrap().is_clean());
        assert!(
            !verify_mock
                .calls()
                .iter()
                .any(|c| c.program == "restic" && c.args.iter().any(|a| a == "--with-cache")),
            "explicit run_verify must omit --with-cache so stale cache cannot mask repository bitrot"
        );

        // run_list with cloud=false lists active local repo with --no-lock; cloud=true verifies mount & lists cloud.target_repo with --no-cache --no-lock
        verify_mock.push_response(
            "restic --no-lock snapshots --json",
            CommandOutput::ok(
                r#"[{"id":"aaaa1111","short_id":"aaaa","time":"2026-12-18T00:00:00Z","hostname":"h","paths":["/etc"],"tags":["alpine-vault"]}]"#,
            ),
        );
        verify_mock.push_response(
            "restic --no-cache --no-lock snapshots --json",
            CommandOutput::ok(
                r#"[{"id":"cccc3333","short_id":"cccc","time":"2026-12-18T00:00:00Z","hostname":"h","paths":["/etc"],"tags":["alpine-vault"]}]"#,
            ),
        );
        let local_snaps = run_list(&verify_mock, &cfg, TargetOs::Other, false).expect("local list");
        assert_eq!(local_snaps.len(), 1);
        assert_eq!(local_snaps[0].id, "aaaa1111");

        let cloud_snaps = run_list(&verify_mock, &cfg, TargetOs::Other, true).expect("cloud list");
        assert_eq!(cloud_snaps.len(), 1);
        assert_eq!(cloud_snaps[0].id, "cccc3333");

        let list_calls = verify_mock.calls();
        let snap_calls: Vec<_> = list_calls
            .iter()
            .filter(|c| c.program == "restic" && c.args.iter().any(|a| a == "snapshots"))
            .collect();
        assert_eq!(snap_calls.len(), 2);
        assert_eq!(snap_calls[0].args, vec!["--no-lock", "snapshots", "--json"]);
        assert!(snap_calls[0].envs.contains(&(
            "RESTIC_REPOSITORY".to_string(),
            cfg.repository.local_repo.clone()
        )));
        assert_eq!(
            snap_calls[1].args,
            vec!["--no-cache", "--no-lock", "snapshots", "--json"]
        );
        assert!(snap_calls[1].envs.contains(&(
            "RESTIC_REPOSITORY".to_string(),
            cfg.cloud.target_repo.clone()
        )));

        // run_list with cloud=true fails cleanly when cloud is disabled
        assert!(run_list(&verify_mock, &disabled_cfg, TargetOs::Other, true).is_err());
    }

    #[test]
    fn test_lock_paths_tags_partial_backup_skip_prune_and_unlock() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.quiesce.stop_docker_containers.clear();
        cfg.quiesce.db_dumps.clear();
        cfg.backup.export_docker_volumes = ExportVolumesMode::Never;
        cfg.cloud.enabled = false;

        // 1. Unified lock_paths uses `<local_base>.lock` on ALL platforms (including Linux)
        //    so root cron jobs and non-root manual invocations share the exact same lock file.
        let mut cfg_a = cfg.clone();
        cfg_a.repository.local_repo = "/var/backups/site-a/repo".to_string();
        let mut cfg_a_slash = cfg.clone();
        cfg_a_slash.repository.local_repo = "/var/backups/site-a/repo/".to_string();
        let mut cfg_b = cfg.clone();
        cfg_b.repository.local_repo = "/var/backups/site-b/repo".to_string();

        let (lock_a, fallback_a) = lock_paths(&cfg_a, TargetOs::Alpine);
        let (lock_a_slash, fallback_a_slash) = lock_paths(&cfg_a_slash, TargetOs::Alpine);
        let (lock_b, fallback_b) = lock_paths(&cfg_b, TargetOs::Alpine);
        assert_eq!(lock_a, PathBuf::from("/var/backups/site-a/repo.lock"));
        assert_ne!(lock_a, fallback_a);
        assert_eq!(lock_a, lock_a_slash);
        assert_eq!(fallback_a, fallback_a_slash);
        assert_eq!(lock_b, PathBuf::from("/var/backups/site-b/repo.lock"));
        assert_ne!(lock_b, fallback_b);
        assert_ne!(lock_a, lock_b);
        assert_ne!(fallback_a, fallback_b);

        // 2. build_backup_tags includes normalized meta_dir tag
        let tags = build_backup_tags(&cfg, TargetOs::Alpine);
        assert!(tags.iter().any(|t| t.starts_with("meta_dir:")));

        // 3. Partial backup (exit 3) records warning in LastRunReport & skip_prune skips forget --prune
        let mock = MockRunner::new();
        mock.allow_bin("restic");
        mock.push_response("hostname", CommandOutput::ok("alpine-host\n"));
        mock.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock.push_response("docker info", CommandOutput::err(1, "no docker"));
        mock.push_response(
            "restic",
            CommandOutput {
                status_code: 3,
                stdout: concat!(
                    r#"{"message_type":"error","item":"/var/tmp/unreadable.sock"}"#,
                    "\n",
                    r#"{"message_type":"summary","snapshot_id":"part8888","total_files_processed":10}"#,
                    "\n"
                )
                .to_string(),
                stderr: "unreadable socket".to_string(),
            },
        );

        let report = run_backup_with_options(&mock, &cfg, TargetOs::Other, true, true, false)
            .expect("partial backup with skip_prune should succeed");
        assert_eq!(report.status, "partial_success");
        assert_eq!(report.cloud_sync_status.as_deref(), Some("skipped"));
        assert_eq!(report.snapshot_id.as_deref(), Some("part8888"));
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].contains("code 3"));

        let calls = mock.calls();
        let hook_call = calls
            .iter()
            .find(|c| c.program == "sh" && c.args == ["-c", "echo ok"])
            .expect("on_success_cmd hook should be invoked");
        assert!(hook_call.envs.iter().any(|(k, v)| {
            k == "ALPINE_VAULT_WARNINGS" && v.contains("code 3")
        }));
        assert!(
            !calls
                .iter()
                .any(|c| c.program == "restic" && c.args.first().map(String::as_str) == Some("forget")),
            "skip_prune=true must skip restic forget --prune"
        );
        assert!(
            calls
                .iter()
                .any(|c| c.program == "restic" && c.args.first().map(String::as_str) == Some("check")),
            "restic check should still run when skip_prune=true"
        );

        // 4. run_unlock executes `restic unlock`
        let unlock_mock = MockRunner::new();
        unlock_mock.allow_bin("restic");
        unlock_mock.push_response("restic unlock", CommandOutput::ok("unlocked\n"));
        assert_eq!(
            run_unlock(&unlock_mock, &cfg, TargetOs::Other, false).unwrap(),
            "unlocked\n"
        );
    }

    #[test]
    fn test_hardening_prepull_top_level_error_host_id_binds_and_sync_recovery() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.repository.host_id = "stable-host-01".to_string();

        // 1. Pre-pull helper image happens BEFORE docker stop when image inspect fails,
        //    and top-level include_paths error in restic exit 3 causes bail even when allow_partial_backup=true
        let inc_path = cfg.backup.include_paths[0].clone();
        let mock_top_err = MockRunner::new();
        mock_top_err.allow_bin("restic");
        mock_top_err.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock_top_err.push_response("docker info", CommandOutput::ok("Server Version: 26.1\n"));
        mock_top_err.push_response(
            "docker info --format {{.DockerRootDir}}",
            CommandOutput::ok("/var/lib/docker\n"),
        );
        mock_top_err.push_response(
            "docker network ls --format {{json .}}",
            CommandOutput::ok(""),
        );
        mock_top_err.push_response("docker ps -aq", CommandOutput::ok(""));
        mock_top_err.push_response(
            "docker volume ls --format {{json .}}",
            CommandOutput::ok("{\"Driver\":\"local\",\"Name\":\"pg_data\"}\n"),
        );
        mock_top_err.push_response("sh -ec pg_dumpall", CommandOutput::ok("-- pg dump\n"));
        mock_top_err.push_response(
            "docker image inspect alpine:latest",
            CommandOutput::err(1, "No such image"),
        );
        mock_top_err.push_response("docker pull alpine:latest", CommandOutput::ok("Pulled\n"));
        mock_top_err.push_response("docker", CommandOutput::ok("fake-tar-pg"));
        mock_top_err.push_response(
            "docker inspect -f {{.State.Running}} app-db",
            CommandOutput::ok("true\n"),
        );
        mock_top_err.push_response("docker stop -t 60 app-db", CommandOutput::ok("app-db\n"));
        mock_top_err.push_response(
            "sh -ec sqlite3 app.db .dump",
            CommandOutput::ok("-- sqlite dump\n"),
        );
        mock_top_err.push_response("docker start app-db", CommandOutput::ok("app-db\n"));
        let err_json = format!(
            "{{\"message_type\":\"error\",\"item\":\"{}\"}}\n{{\"message_type\":\"summary\",\"snapshot_id\":\"badtop99\"}}\n",
            inc_path.replace('\\', "\\\\")
        );
        mock_top_err.push_response(
            "restic",
            CommandOutput {
                status_code: 3,
                stdout: err_json,
                stderr: "permission denied on top-level dir".to_string(),
            },
        );

        let err = run_backup(&mock_top_err, &cfg, TargetOs::Other, true, false)
            .expect_err("top-level include_paths error must fail even with allow_partial_backup=true");
        assert!(err.to_string().contains("top-level include_paths"));

        let calls = mock_top_err.calls();
        let idx_pull = calls
            .iter()
            .position(|c| c.program == "docker" && c.args == ["pull", "alpine:latest"])
            .expect("docker pull must run before quiesce");
        let idx_stop = calls
            .iter()
            .position(|c| c.program == "docker" && c.args == ["stop", "-t", "60", "app-db"])
            .expect("docker stop call");
        assert!(idx_pull < idx_stop, "docker pull must run BEFORE docker stop");

        // Verify `--host stable-host-01` was passed to `restic backup`
        let backup_call = calls
            .iter()
            .find(|c| c.program == "restic" && c.args.first().map(String::as_str) == Some("backup"))
            .expect("restic backup call");
        assert!(backup_call.args.windows(2).any(|w| w == ["--host", "stable-host-01"]));

        // 2. resolve_host_id uses scutil LocalHostName on macOS when repository.host_id is empty
        let mut mac_cfg = cfg.clone();
        mac_cfg.repository.host_id = String::new();
        let mac_mock = MockRunner::new();
        mac_mock.push_response(
            "scutil --get LocalHostName",
            CommandOutput::ok("Alices-MacBook-Pro\n"),
        );
        assert_eq!(
            resolve_host_id(&mac_mock, &mac_cfg, TargetOs::MacOs).as_deref(),
            Some("Alices-MacBook-Pro")
        );

        // 3. Stage 6 failure marks cloud_sync_status="failure", and subsequent run_sync recovers last-run.json
        let mut sync_cfg = build_local_mirror_config(&tmp);
        sync_cfg.quiesce.stop_docker_containers.clear();
        sync_cfg.quiesce.db_dumps.clear();
        sync_cfg.backup.export_docker_volumes = ExportVolumesMode::Never;
        let saved_mount = sync_cfg.cloud.mount_root.clone();
        let saved_target = sync_cfg.cloud.target_repo.clone();
        // Force Stage 6 failure with missing mount root
        sync_cfg.cloud.mount_root = tmp.path().join("offline_mnt").to_string_lossy().to_string();
        sync_cfg.cloud.target_repo = tmp
            .path()
            .join("offline_mnt")
            .join("repo")
            .to_string_lossy()
            .to_string();

        let fail_s6_mock = MockRunner::new();
        fail_s6_mock.allow_bin("restic");
        fail_s6_mock.push_response("restic cat config", CommandOutput::ok("{}\n"));
        fail_s6_mock.push_response("docker info", CommandOutput::err(1, "no docker"));
        fail_s6_mock.push_response(
            "restic",
            CommandOutput::ok("{\"message_type\":\"summary\",\"snapshot_id\":\"snap_s6fail\"}\n"),
        );
        assert!(run_backup(&fail_s6_mock, &sync_cfg, TargetOs::Other, false, false).is_err());

        let lr_after_fail: LastRunReport =
            serde_json::from_str(&fs::read_to_string(last_run_path(&sync_cfg)).unwrap()).unwrap();
        assert_eq!(lr_after_fail.status, "failure");
        assert_eq!(lr_after_fail.cloud_sync_status.as_deref(), Some("failure"));
        assert_eq!(lr_after_fail.snapshot_id.as_deref(), Some("snap_s6fail"));

        // Restore online mount and run manual `run_sync` -> recovers last-run.json to success!
        sync_cfg.cloud.mount_root = saved_mount;
        sync_cfg.cloud.target_repo = saved_target;
        run_sync(&fail_s6_mock, &sync_cfg, TargetOs::Other, false, false, false)
            .expect("manual run_sync should succeed");

        let lr_recovered: LastRunReport =
            serde_json::from_str(&fs::read_to_string(last_run_path(&sync_cfg)).unwrap()).unwrap();
        assert_eq!(lr_recovered.status, "success");
        assert_eq!(lr_recovered.cloud_sync_status.as_deref(), Some("success"));
        assert!(lr_recovered.synced_at.is_some());
        assert!(lr_recovered.error.is_none());
    }

    #[test]
    fn test_directories_mode_uncovered_docker_binds_warn_or_auto_include_and_sensitive_cleanup() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.quiesce.stop_docker_containers.clear();
        cfg.quiesce.db_dumps.clear();
        cfg.backup.export_docker_volumes = ExportVolumesMode::Never;
        cfg.cloud.enabled = false;

        let real_bind_dir = tmp.path().join("uncovered_bind");
        fs::create_dir_all(&real_bind_dir).unwrap();
        let real_bind_str = real_bind_dir.to_string_lossy().replace('\\', "/");
        let inspect_json = format!(
            r#"[{{
            "Name": "/web",
            "Config": {{ "Image": "nginx:alpine", "Env": ["SECRET=1"] }},
            "HostConfig": {{ "NetworkMode": "bridge" }},
            "Mounts": [
                {{ "Type": "bind", "Source": "{real_bind_str}", "Destination": "/data", "RW": true }}
            ],
            "NetworkSettings": {{ "Networks": {{}} }}
        }}]"#
        );

        let make_mock = || {
            let mock = MockRunner::new();
            mock.allow_bin("restic");
            mock.push_response("restic cat config", CommandOutput::ok("{}\n"));
            mock.push_response("docker info", CommandOutput::ok("Server Version: 26.1\n"));
            mock.push_response("docker ps -aq", CommandOutput::ok("cid1\n"));
            mock.push_response("docker inspect cid1", CommandOutput::ok(inspect_json.clone()));
            mock.push_response(
                "restic",
                CommandOutput::ok("{\"message_type\":\"summary\",\"snapshot_id\":\"bind1111\"}\n"),
            );
            mock
        };

        // 1. Default auto_include_docker_binds=false warns & does NOT add bind path;
        //    cleanup_sensitive_meta_after_backup=true removes containers-inspect.json
        let mock_warn = make_mock();
        let report_warn = run_backup(&mock_warn, &cfg, TargetOs::Other, true, false).unwrap();
        assert!(report_warn
            .warnings
            .iter()
            .any(|w| w.contains(&real_bind_str)));
        let warn_backup_call = mock_warn
            .calls()
            .into_iter()
            .find(|c| c.program == "restic" && c.args.first().map(String::as_str) == Some("backup"))
            .unwrap();
        assert!(!warn_backup_call
            .args
            .iter()
            .any(|a| a == &real_bind_str));
        assert!(!Path::new(&cfg.repository.meta_dir)
            .join("docker")
            .join("containers-inspect.json")
            .exists());
        assert!(!Path::new(&cfg.repository.meta_dir)
            .join("docker")
            .join("docker-compose.generated.yml")
            .exists());

        // 2. auto_include_docker_binds=true appends existing bind path without warning;
        //    cleanup_sensitive_meta_after_backup=false retains containers-inspect.json & docker-compose.generated.yml
        cfg.backup.auto_include_docker_binds = true;
        cfg.backup.cleanup_sensitive_meta_after_backup = false;
        let mock_auto = make_mock();
        let report_auto = run_backup(&mock_auto, &cfg, TargetOs::Other, true, false).unwrap();
        assert!(report_auto.warnings.is_empty());
        let auto_backup_call = mock_auto
            .calls()
            .into_iter()
            .find(|c| c.program == "restic" && c.args.first().map(String::as_str) == Some("backup"))
            .unwrap();
        assert!(auto_backup_call
            .args
            .iter()
            .any(|a| a == &real_bind_str));

        // 3. Nonexistent bind-mount source (e.g. stopped container or macOS Docker VM internal path)
        //    is skipped with a warning instead of being passed to `restic backup` and failing Stage 4.
        let missing_inspect = r#"[{
            "Name": "/vm-agent",
            "Config": { "Image": "promtail:latest" },
            "HostConfig": { "NetworkMode": "bridge" },
            "Mounts": [
                { "Type": "bind", "Source": "/nonexistent/docker-vm-internal/path", "Destination": "/vm", "RW": false }
            ],
            "NetworkSettings": { "Networks": {} }
        }]"#;
        let mock_missing = MockRunner::new();
        mock_missing.allow_bin("restic");
        mock_missing.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock_missing.push_response("docker info", CommandOutput::ok("Server Version: 26.1\n"));
        mock_missing.push_response("docker ps -aq", CommandOutput::ok("cid2\n"));
        mock_missing.push_response("docker inspect cid2", CommandOutput::ok(missing_inspect));
        mock_missing.push_response(
            "restic",
            CommandOutput::ok("{\"message_type\":\"summary\",\"snapshot_id\":\"bind2222\"}\n"),
        );
        let report_missing = run_backup(&mock_missing, &cfg, TargetOs::Other, true, false).unwrap();
        assert!(
            report_missing
                .warnings
                .iter()
                .any(|w| w.contains("nonexistent Docker bind-mount source")
                    && w.contains("/nonexistent/docker-vm-internal/path")),
            "expected warning for nonexistent auto-included bind, got: {:?}",
            report_missing.warnings
        );
        let missing_backup_call = mock_missing
            .calls()
            .into_iter()
            .find(|c| c.program == "restic" && c.args.first().map(String::as_str) == Some("backup"))
            .unwrap();
        assert!(!missing_backup_call
            .args
            .iter()
            .any(|a| a == "/nonexistent/docker-vm-internal/path"));
        assert!(Path::new(&cfg.repository.meta_dir)
            .join("docker")
            .join("containers-inspect.json")
            .exists());
        assert!(Path::new(&cfg.repository.meta_dir)
            .join("docker")
            .join("docker-compose.generated.yml")
            .exists());
    }

    #[test]
    fn test_build_backup_excludes_preserves_include_paths_under_mnt_and_volumes_and_excludes_password_file(
    ) {
        let tmp = TempDir::new().unwrap();

        // 1. macOS: include_paths under /Volumes must drop "/Volumes" from default excludes
        //    while ALWAYS keeping cloud.mount_root, cloud.target_repo, local_repo, cache_dir, and password_file.
        let mut mac_cfg = build_local_mirror_config(&tmp);
        mac_cfg.backup.include_paths = vec!["/Volumes/WorkSSD/Projects".to_string()];
        mac_cfg.cloud.mount_root = "/Volumes/CloudDrive".to_string();
        mac_cfg.cloud.target_repo = "/Volumes/CloudDrive/repo".to_string();
        mac_cfg.repository.password_file = "/Users/admin/.config/alpine-vault/restic.key".to_string();
        let mac_targets = explicit_target_paths(&mac_cfg, &[]);
        let mac_excludes = build_backup_excludes(&mac_cfg, TargetOs::MacOs, &mac_targets);
        assert!(
            !mac_excludes.iter().any(|e| e == "/Volumes"),
            "default /Volumes exclude must be skipped when include_paths is under /Volumes: {mac_excludes:?}"
        );
        assert!(mac_excludes.contains(&"/Volumes/CloudDrive".to_string()));
        assert!(mac_excludes.contains(&"/Volumes/CloudDrive/repo".to_string()));
        assert!(mac_excludes.contains(&mac_cfg.repository.password_file));
        assert!(mac_excludes.contains(&mac_cfg.repository.local_repo));

        // 2. Linux: include_paths or meta_dir under /mnt must drop "/mnt" from default excludes
        //    while keeping /mnt/clouddrive, /proc, /sys, and password_file excluded.
        let mut linux_cfg = build_local_mirror_config(&tmp);
        linux_cfg.backup.mode = BackupMode::FullSystem;
        linux_cfg.backup.include_paths = vec!["/mnt/data/app".to_string()];
        linux_cfg.repository.meta_dir = "/mnt/data/meta".to_string();
        linux_cfg.cloud.mount_root = "/mnt/clouddrive".to_string();
        linux_cfg.cloud.target_repo = "/mnt/clouddrive/repo".to_string();
        linux_cfg.repository.password_file = "/etc/alpine-vault/restic.key".to_string();
        let linux_targets = explicit_target_paths(&linux_cfg, &[]);
        let linux_excludes = build_backup_excludes(&linux_cfg, TargetOs::Alpine, &linux_targets);
        assert!(
            !linux_excludes.iter().any(|e| e == "/mnt"),
            "default /mnt exclude must be skipped when target paths are under /mnt: {linux_excludes:?}"
        );
        assert!(linux_excludes.contains(&"/mnt/clouddrive".to_string()));
        assert!(linux_excludes.contains(&"/mnt/clouddrive/repo".to_string()));
        assert!(linux_excludes.contains(&"/etc/alpine-vault/restic.key".to_string()));
        assert!(linux_excludes.contains(&"/proc".to_string()));
        assert!(linux_excludes.contains(&"/sys".to_string()));

        // 3. When no target is under /mnt, "/mnt" stays in default excludes
        linux_cfg.backup.include_paths = vec!["/srv/app".to_string()];
        linux_cfg.repository.meta_dir = "/var/backups/meta".to_string();
        let plain_targets = explicit_target_paths(&linux_cfg, &[]);
        let plain_excludes = build_backup_excludes(&linux_cfg, TargetOs::Alpine, &plain_targets);
        assert!(plain_excludes.contains(&"/mnt".to_string()));
        assert!(plain_excludes.contains(&"/etc/alpine-vault/restic.key".to_string()));
    }

    #[test]
    fn test_skip_on_battery_check_after_backup_and_sync_never_whitewashes_stage5_failure() {
        let tmp = TempDir::new().unwrap();

        // 1. macOS skip_on_battery skips cleanly without stopping services or touching last-run.json
        let mut mac_cfg = build_local_mirror_config(&tmp);
        mac_cfg.backup.skip_on_battery = true;
        let batt_mock = MockRunner::new();
        batt_mock.push_response(
            "pmset -g batt",
            CommandOutput::ok("Now drawing from 'Battery Power'\n -InternalBattery-0\t72%; discharging\n"),
        );
        let batt_report = run_backup(&batt_mock, &mac_cfg, TargetOs::MacOs, false, false)
            .expect("battery skip should return Ok");
        assert_eq!(batt_report.status, "skipped-battery");
        assert!(!last_run_path(&mac_cfg).exists());
        assert_eq!(batt_mock.calls().len(), 1);
        assert_eq!(batt_mock.calls()[0].program, "pmset");
        assert_eq!(batt_mock.calls()[0].timeout_secs, Some(10));

        // 2. check_after_backup = false skips Stage 5 `restic check`
        let mut no_check_cfg = build_local_mirror_config(&tmp);
        no_check_cfg.quiesce.stop_docker_containers.clear();
        no_check_cfg.quiesce.db_dumps.clear();
        no_check_cfg.backup.export_docker_volumes = ExportVolumesMode::Never;
        no_check_cfg.cloud.enabled = false;
        no_check_cfg.repository.check_after_backup = false;
        let no_check_mock = MockRunner::new();
        no_check_mock.allow_bin("restic");
        no_check_mock.push_response("restic cat config", CommandOutput::ok("{}\n"));
        no_check_mock.push_response("docker info", CommandOutput::err(1, "no docker"));
        no_check_mock.push_response(
            "restic",
            CommandOutput::ok("{\"message_type\":\"summary\",\"snapshot_id\":\"nocheck1\"}\n"),
        );
        run_backup(&no_check_mock, &no_check_cfg, TargetOs::Other, true, false)
            .expect("backup without check_after_backup should succeed");
        assert!(!no_check_mock
            .calls()
            .iter()
            .any(|c| c.program == "restic" && c.args.first().map(String::as_str) == Some("check")));

        // 3. run_sync must NEVER whitewash a Stage 5 failure (cloud_sync_status == None),
        //    and MUST preserve partial_success when recovering a Stage 6 failure with warnings,
        //    and fire on_success_cmd with ALPINE_VAULT_COMMAND=sync!
        let sync_cfg = build_local_mirror_config(&tmp);
        let stage5_fail_report = LastRunReport {
            started_at: "2026-12-20T03:00:00Z".into(),
            finished_at: "2026-12-20T03:02:00Z".into(),
            source_os: TargetOs::Other,
            storage_mode: StorageMode::LocalMirror,
            status: "failure".into(),
            host_id: None,
            failed_stage: Some("stage5_forget_prune_check".into()),
            services_resumed: None,
            service_resume_error: None,
            partial_backup: false,
            snapshot_id: Some("snap_s5".into()),
            cloud_sync_status: None,
            synced_at: None,
            uploaded_files: 0,
            uploaded_bytes: 0,
            deleted_files: 0,
            error: Some("stage 5 (restic check) failed: pack corrupted".into()),
            warnings: vec![],
            stages_ms: BTreeMap::new(),
        };
        write_last_run_report(&sync_cfg, &stage5_fail_report);

        let sync_mock = MockRunner::new();
        run_sync(&sync_mock, &sync_cfg, TargetOs::Other, false, false, false)
            .expect("run_sync should succeed");
        let after_s5: LastRunReport =
            serde_json::from_str(&fs::read_to_string(last_run_path(&sync_cfg)).unwrap()).unwrap();
        assert_eq!(
            after_s5.status, "failure",
            "run_sync must NOT whitewash a Stage 5 failure where cloud_sync_status is None"
        );
        assert!(after_s5.cloud_sync_status.is_none());
        assert!(sync_mock.calls().iter().any(|c| {
            c.program == "sh"
                && c.args == ["-c", "echo ok"]
                && c.envs
                    .contains(&("ALPINE_VAULT_COMMAND".to_string(), "sync".to_string()))
        }));

        // Recovering a Stage 6 failure that had Stage 4 partial backup (exit 3) sets status = "partial_success"
        let s6_partial_fail = LastRunReport {
            partial_backup: true,
            cloud_sync_status: Some("failure".into()),
            warnings: vec!["restic backup exited with code 3: skipped socket".into()],
            ..stage5_fail_report
        };
        write_last_run_report(&sync_cfg, &s6_partial_fail);
        run_sync(&sync_mock, &sync_cfg, TargetOs::Other, false, false, false)
            .expect("run_sync should recover Stage 6 failure");
        let after_s6: LastRunReport =
            serde_json::from_str(&fs::read_to_string(last_run_path(&sync_cfg)).unwrap()).unwrap();
        assert_eq!(after_s6.status, "partial_success");
        assert_eq!(after_s6.cloud_sync_status.as_deref(), Some("success"));
        assert!(after_s6.error.is_none());
    }

    #[test]
    fn test_run_verify_full_hash_forces_sha256_even_when_verify_mode_is_size_and_direct_cloud_uses_no_lock()
    {
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.cloud.verify_mode = VerifyMode::Size;

        // Populate remote mirror with identical file sizes, but corrupt pack1 bytes (same 18-byte length).
        let cloud_repo = Path::new(&cfg.cloud.target_repo);
        write_repo_file(cloud_repo, "config", b"restic-config-v2");
        write_repo_file(cloud_repo, "keys/k1", b"key-json-data");
        write_repo_file(cloud_repo, "data/00/pack1", b"CORRUPTED-PAYLOAD!");
        write_repo_file(cloud_repo, "snapshots/s1", b"snapshot-json");

        let mock = MockRunner::new();
        mock.allow_bin("restic");
        mock.push_response(
            "restic check --read-data-subset=5%",
            CommandOutput::ok("ok\n"),
        );
        mock.push_response(
            "restic check --read-data-subset=5%",
            CommandOutput::ok("ok\n"),
        );

        // Without full_hash, verify_mode = Size only checks sizes -> misses same-length corruption.
        let size_report =
            run_verify(&mock, &cfg, TargetOs::Other, None, false).expect("size verify");
        assert!(size_report.mirror_diff.as_ref().unwrap().is_clean());

        // With full_hash = true, VerifyMode::Sha256 is forced -> detects the bitrot!
        let hash_report =
            run_verify(&mock, &cfg, TargetOs::Other, None, true).expect("full-hash verify");
        let diff = hash_report.mirror_diff.as_ref().unwrap();
        assert!(diff.hashed_files > 0, "full_hash must hash files");
        assert!(!diff.is_clean(), "full_hash must detect same-size corruption");
        assert!(
            diff.hash_mismatched.iter().any(|p| p.contains("pack1")),
            "expected pack1 in hash_mismatched: {:?}",
            diff.hash_mismatched
        );

        // DirectCloud run_verify passes --no-lock (and omits --with-cache) so read-only checks
        // never create lock files on FUSE and read fresh index/tree metadata directly from remote.
        let mut direct_cfg = cfg.clone();
        direct_cfg.repository.storage_mode = StorageMode::DirectCloud;
        let direct_mock = MockRunner::new();
        direct_mock.allow_bin("restic");
        direct_mock.push_response(
            "restic --no-lock check --read-data-subset=5%",
            CommandOutput::ok("direct ok\n"),
        );
        let direct_report =
            run_verify(&direct_mock, &direct_cfg, TargetOs::Other, None, false)
                .expect("direct-cloud verify");
        assert_eq!(direct_report.restic_check_output, "direct ok\n");
        assert!(direct_mock.calls().iter().any(|c| {
            c.program == "restic"
                && c.args == ["--no-lock", "check", "--read-data-subset=5%"]
        }));
    }

    #[test]
    fn test_canonical_local_excludes_and_mount_discovery_never_leaks_mnt_usb() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.backup.mode = BackupMode::FullSystem;
        cfg.backup.include_paths = vec!["/mnt/data".to_string()];
        cfg.repository.meta_dir = "/var/backups/meta".to_string();
        cfg.repository.cache_dir = tmp.path().join("cache").to_string_lossy().to_string();
        fs::create_dir_all(&cfg.repository.cache_dir).unwrap();

        let targets = explicit_target_paths(&cfg, &[]);
        let excludes = build_backup_excludes(&cfg, TargetOs::Alpine, &targets);

        // Both raw and canonicalized local paths are excluded.
        let canon_local = canonicalize_best_effort(&cfg.repository.local_repo);
        let canon_cache = canonicalize_best_effort(&cfg.repository.cache_dir);
        let canon_pw = canonicalize_best_effort(&cfg.repository.password_file);
        assert!(excludes.contains(&cfg.repository.local_repo));
        assert!(excludes.contains(&canon_local));
        assert!(excludes.contains(&cfg.repository.cache_dir));
        assert!(excludes.contains(&canon_cache));
        assert!(excludes.contains(&cfg.repository.password_file));
        assert!(excludes.contains(&canon_pw));

        // `/mnt` was dropped from Restic excludes so `/mnt/data` can be backed up...
        assert!(!excludes.contains(&"/mnt".to_string()));
        // ...yet mount discovery MUST keep `/mnt`, `/media`, `/Volumes` excluded so `/mnt/usb` is never auto-discovered!
        let mountinfo = "\
22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
23 22 8:1 / /boot rw,relatime shared:2 - ext4 /dev/sda1 rw
30 22 8:16 / /mnt/data rw,relatime shared:3 - ext4 /dev/sdb1 rw
31 22 8:32 / /mnt/usb rw,relatime shared:4 - ext4 /dev/sdc1 rw
32 22 8:48 / /media/sdcard rw,relatime shared:5 - vfat /dev/sdd1 rw
";
        let discovery_excludes = build_mount_discovery_excludes(&excludes);
        let discovered = discover_local_linux_mounts_from_mountinfo_with_docker_root(
            mountinfo,
            &discovery_excludes,
            "/var/lib/docker",
        );
        assert_eq!(discovered, vec!["/boot".to_string()]);
        assert!(!discovered.contains(&"/mnt/usb".to_string()));
        assert!(!discovered.contains(&"/media/sdcard".to_string()));
    }

    #[test]
    fn test_hot_volume_export_warns_when_running_container_not_quiesced() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.quiesce.stop_docker_containers.clear();
        cfg.quiesce.db_dumps.clear();
        cfg.cloud.enabled = false;
        cfg.backup.export_docker_volumes = ExportVolumesMode::Always;

        let inspect_json = r#"[{
            "Name": "/live-postgres",
            "State": { "Running": true, "Status": "running" },
            "Config": { "Image": "postgres:16-alpine" },
            "HostConfig": { "NetworkMode": "bridge" },
            "Mounts": [
                { "Type": "volume", "Name": "pg_data", "Source": "/var/lib/docker/volumes/pg_data/_data", "Destination": "/var/lib/postgresql/data", "RW": true }
            ],
            "NetworkSettings": { "Networks": {} }
        }]"#;

        let mock = MockRunner::new();
        mock.allow_bin("restic");
        mock.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock.push_response("docker info", CommandOutput::ok("Server Version: 26.1\n"));
        mock.push_response(
            "docker info --format {{.DockerRootDir}}",
            CommandOutput::ok("/var/lib/docker\n"),
        );
        mock.push_response(
            "docker network ls --format {{json .}}",
            CommandOutput::ok(""),
        );
        mock.push_response("docker ps -aq", CommandOutput::ok("cid1\n"));
        mock.push_response("docker inspect cid1", CommandOutput::ok(inspect_json));
        mock.push_response(
            "docker volume ls --format {{json .}}",
            CommandOutput::ok("{\"Driver\":\"local\",\"Name\":\"pg_data\"}\n"),
        );
        mock.push_response(
            "docker image inspect alpine:latest",
            CommandOutput::ok("[]\n"),
        );
        mock.push_response("docker", CommandOutput::ok("fake-tar-pg"));
        mock.push_response(
            "restic",
            CommandOutput::ok("{\"message_type\":\"summary\",\"snapshot_id\":\"hotvol1\"}\n"),
        );

        let report = run_backup(&mock, &cfg, TargetOs::Other, true, false)
            .expect("backup should succeed with hot-volume warning");
        assert!(
            report.warnings.iter().any(|w| {
                w.contains("pg_data")
                    && w.contains("live-postgres")
                    && w.contains("stop_docker_containers")
            }),
            "expected hot-volume warning in {:?}",
            report.warnings
        );
    }

    #[test]
    fn test_retention_tag_isolation_sync_status_and_cloud_list_fallback_timeout() {
        let tmp = TempDir::new().unwrap();

        // 1. N2: build_backup_tags with custom retention_tag = "media" MUST NOT emit "alpine-vault",
        //    whereas empty retention_tag emits "alpine-vault".
        let mut cfg_default = build_local_mirror_config(&tmp);
        cfg_default.repository.retention_tag = String::new();
        let default_tags = build_backup_tags(&cfg_default, TargetOs::Alpine);
        assert!(default_tags.contains(&"alpine-vault".to_string()));

        let mut cfg_media = cfg_default.clone();
        cfg_media.repository.retention_tag = "media".to_string();
        let media_tags = build_backup_tags(&cfg_media, TargetOs::Alpine);
        assert!(media_tags.contains(&"media".to_string()));
        assert!(
            !media_tags.contains(&"alpine-vault".to_string()),
            "custom retention_tag must not also emit 'alpine-vault': {media_tags:?}"
        );

        // 2. N3: Clean exit-0 backup with informational warnings that fails Stage 6 and later
        //    recovers via run_sync gets status == "success" (and doctor last_run check ok == true),
        //    while an actual exit-3 partial backup stays status == "partial_success".
        let mut cfg_info = build_local_mirror_config(&tmp);
        cfg_info.quiesce.stop_docker_containers.clear();
        cfg_info.quiesce.db_dumps.clear();
        cfg_info.backup.export_docker_volumes = ExportVolumesMode::Never;
        let saved_mount = cfg_info.cloud.mount_root.clone();
        let saved_target = cfg_info.cloud.target_repo.clone();
        // Force Stage 6 failure via offline mount
        cfg_info.cloud.mount_root = tmp.path().join("offline_n3").to_string_lossy().to_string();
        cfg_info.cloud.target_repo = tmp
            .path()
            .join("offline_n3")
            .join("repo")
            .to_string_lossy()
            .to_string();

        let inspect_json = r#"[{
            "Name": "/web",
            "Config": { "Image": "nginx:alpine" },
            "HostConfig": { "NetworkMode": "bridge" },
            "Mounts": [
                { "Type": "bind", "Source": "/srv/uncovered_n3", "Destination": "/data", "RW": true }
            ],
            "NetworkSettings": { "Networks": {} }
        }]"#;
        let mock_info = MockRunner::new();
        mock_info.allow_bin("restic");
        mock_info.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock_info.push_response("docker info", CommandOutput::ok("Server Version: 26.1\n"));
        mock_info.push_response("docker ps -aq", CommandOutput::ok("cid1\n"));
        mock_info.push_response("docker inspect cid1", CommandOutput::ok(inspect_json));
        mock_info.push_response(
            "restic",
            CommandOutput::ok("{\"message_type\":\"summary\",\"snapshot_id\":\"clean_warn_01\"}\n"),
        );
        assert!(run_backup(&mock_info, &cfg_info, TargetOs::Other, false, false).is_err());

        let lr_failed: LastRunReport =
            serde_json::from_str(&fs::read_to_string(last_run_path(&cfg_info)).unwrap()).unwrap();
        assert_eq!(lr_failed.status, "failure");
        assert!(!lr_failed.partial_backup, "exit-0 backup must have partial_backup == false");
        assert!(
            lr_failed.warnings.iter().any(|w| w.contains("/srv/uncovered_n3")),
            "informational warning should be recorded"
        );

        // Recover via run_sync -> status MUST become "success", NOT "partial_success"!
        cfg_info.cloud.mount_root = saved_mount.clone();
        cfg_info.cloud.target_repo = saved_target.clone();
        run_sync(&mock_info, &cfg_info, TargetOs::Other, false, false, false)
            .expect("run_sync recovery should succeed");
        let lr_synced: LastRunReport =
            serde_json::from_str(&fs::read_to_string(last_run_path(&cfg_info)).unwrap()).unwrap();
        assert_eq!(
            lr_synced.status, "success",
            "informational warnings on an exit-0 backup must NOT turn run_sync into partial_success"
        );
        assert!(!lr_synced.partial_backup);
        assert!(!lr_synced.warnings.is_empty());

        // Verify doctor reports last_run ok == true for this recovered report!
        let cfg_file = tmp.path().join("n3_doctor.toml");
        let toml_path = |s: &str| s.replace('\\', "/");
        fs::write(
            &cfg_file,
            format!(
                r#"
[backup]
mode = "directories"
include_paths = ["{}"]
min_free_space_gib = 0

[repository]
storage_mode = "local-mirror"
local_repo = "{}"
meta_dir = "{}"
password_file = "{}"

[cloud]
enabled = false
"#,
                toml_path(&cfg_info.backup.include_paths[0]),
                toml_path(&cfg_info.repository.local_repo),
                toml_path(&cfg_info.repository.meta_dir),
                toml_path(&cfg_info.repository.password_file),
            ),
        )
        .unwrap();
        let doc_mock = MockRunner::new();
        doc_mock.allow_bin("restic");
        doc_mock.push_response("restic version", CommandOutput::ok("restic 0.17.3\n"));
        doc_mock.push_response("restic --no-lock cat config", CommandOutput::ok("{}\n"));
        doc_mock.push_response(
            "restic --no-lock snapshots --json",
            CommandOutput::ok("[]"),
        );
        let doc_checks = crate::doctor::run_doctor(&doc_mock, &cfg_file, TargetOs::Other);
        let lr_check = doc_checks.iter().find(|c| c.name == "last_run").unwrap();
        assert!(
            lr_check.ok,
            "doctor last_run check must pass after recovering clean exit-0 backup with informational warnings: {}",
            lr_check.detail
        );

        // Actual exit-3 partial backup failing Stage 6 and recovering via run_sync stays partial_success
        cfg_info.cloud.mount_root = tmp.path().join("offline_n3b").to_string_lossy().to_string();
        cfg_info.cloud.target_repo = tmp
            .path()
            .join("offline_n3b")
            .join("repo")
            .to_string_lossy()
            .to_string();
        let mock_partial = MockRunner::new();
        mock_partial.allow_bin("restic");
        mock_partial.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock_partial.push_response("docker info", CommandOutput::err(1, "no docker"));
        mock_partial.push_response(
            "restic",
            CommandOutput {
                status_code: 3,
                stdout: concat!(
                    r#"{"message_type":"error","item":"/var/tmp/unreadable.file"}"#,
                    "\n",
                    r#"{"message_type":"summary","snapshot_id":"part_s6_01","total_files_processed":10}"#,
                    "\n"
                )
                .to_string(),
                stderr: "unreadable file".to_string(),
            },
        );
        assert!(run_backup(&mock_partial, &cfg_info, TargetOs::Other, false, false).is_err());
        cfg_info.cloud.mount_root = saved_mount;
        cfg_info.cloud.target_repo = saved_target;
        run_sync(&mock_partial, &cfg_info, TargetOs::Other, false, false, false)
            .expect("run_sync recovery for exit-3 backup should succeed");
        let lr_partial_synced: LastRunReport =
            serde_json::from_str(&fs::read_to_string(last_run_path(&cfg_info)).unwrap()).unwrap();
        assert_eq!(lr_partial_synced.status, "partial_success");
        assert!(lr_partial_synced.partial_backup);

        // 3. N7: run_list --cloud and DirectCloud apply fallback timeout io_timeout_secs.max(120)
        //    when restic_timeout_secs == 0.
        let mut list_cfg = build_local_mirror_config(&tmp);
        list_cfg.repository.restic_timeout_secs = 0;
        list_cfg.cloud.io_timeout_secs = 60;
        let list_mock = MockRunner::new();
        list_mock.allow_bin("restic");
        list_mock.push_response(
            "restic --no-cache --no-lock snapshots --json",
            CommandOutput::ok("[]\n"),
        );
        run_list(&list_mock, &list_cfg, TargetOs::Other, true).unwrap();
        assert_eq!(list_mock.calls()[0].timeout_secs, Some(120));

        list_cfg.repository.storage_mode = StorageMode::DirectCloud;
        list_mock.push_response("restic --no-lock snapshots --json", CommandOutput::ok("[]\n"));
        run_list(&list_mock, &list_cfg, TargetOs::Other, false).unwrap();
        assert_eq!(list_mock.calls()[1].timeout_secs, Some(120));
    }

    #[test]
    fn test_backup_fails_when_service_guard_leaves_unrecovered_quiesce_state() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.quiesce.db_dumps.clear();
        cfg.backup.export_docker_volumes = ExportVolumesMode::Never;
        cfg.cloud.enabled = false;
        cfg.quiesce.stop_docker_containers = vec!["app-db".to_string()];

        let mock = MockRunner::new();
        mock.allow_bin("restic");
        mock.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock.push_response("docker info", CommandOutput::ok("Server Version: 26.1\n"));
        mock.push_response("docker ps -aq", CommandOutput::ok(""));
        mock.push_response(
            "docker inspect -f {{.State.Running}} app-db",
            CommandOutput::ok("true\n"),
        );
        mock.push_response("docker stop -t 60 app-db", CommandOutput::ok("app-db\n"));
        mock.push_response(
            "restic",
            CommandOutput::ok(
                "{\"message_type\":\"summary\",\"snapshot_id\":\"snap_unrecovered_01\"}\n",
            ),
        );
        // ServiceGuard::drop attempts `docker start app-db` — simulate failure so state file stays on disk!
        mock.push_response(
            "docker start app-db",
            CommandOutput::err(1, "OCI runtime start failed"),
        );

        let err = run_backup(&mock, &cfg, TargetOs::Other, true, false)
            .expect_err("backup MUST fail when ServiceGuard::drop leaves unrecovered services");
        let msg = err.to_string();
        assert!(
            msg.contains("failed to restart") && msg.contains("recover-services"),
            "unexpected error message: {msg}"
        );

        // Quiesced state file must remain on disk for `alpine-vault recover-services`.
        let qstate = quiesced_state_path(&cfg);
        assert!(
            qstate.exists(),
            "quiesce state file '{}' must remain when service restart fails",
            qstate.display()
        );

        // last-run.json must record BOTH the snapshot_id AND status == "failure".
        let lr_path = last_run_path(&cfg);
        assert!(lr_path.exists());
        let saved: LastRunReport =
            serde_json::from_str(&fs::read_to_string(&lr_path).unwrap()).unwrap();
        assert_eq!(saved.status, "failure");
        assert_eq!(saved.snapshot_id.as_deref(), Some("snap_unrecovered_01"));
        assert!(saved
            .error
            .as_deref()
            .is_some_and(|e| e.contains("recover-services")));

        // on_failure_cmd must be triggered (and NOT on_success_cmd).
        let calls = mock.calls();
        assert!(calls
            .iter()
            .any(|c| c.program == "sh" && c.args == ["-c", "echo fail"]));
        assert!(!calls
            .iter()
            .any(|c| c.program == "sh" && c.args == ["-c", "echo ok"]));
    }

    #[test]
    fn test_lock_paths_has_writable_fallback_different_from_primary() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.repository.local_repo = "/Volumes/BackupSSD/restic-repo".to_string();

        let (primary, fallback) = lock_paths(&cfg, TargetOs::MacOs);
        assert_eq!(primary, PathBuf::from("/Volumes/BackupSSD/restic-repo.lock"));
        assert_ne!(
            primary, fallback,
            "fallback lock path must differ from primary so unwritable parent dirs can fall back"
        );
        assert_eq!(
            fallback,
            fallback_state_dir().join(format!("alpine-vault-{}.lock", local_base_hash12(&cfg)))
        );

        // resolve_writable_state_path returns preferred when parent is writable...
        let writable_pref = tmp.path().join("writable_dir").join("last-run-test.json");
        let resolved_writable =
            resolve_writable_state_path(writable_pref.clone(), "last-run-test.json");
        assert_eq!(resolved_writable, writable_pref);

        // ...and falls back to fallback_state_dir() when preferred parent cannot be created/written.
        let blocker_file = tmp.path().join("not_a_dir");
        fs::write(&blocker_file, b"regular file").unwrap();
        let unwritable_pref = blocker_file.join("nested").join("last-run-fallback.json");
        let resolved_fallback =
            resolve_writable_state_path(unwritable_pref, "last-run-fallback.json");
        assert_eq!(
            resolved_fallback,
            fallback_state_dir().join("last-run-fallback.json")
        );
    }

    #[test]
    fn test_auto_include_docker_binds_filters_dangerous_system_and_repo_paths() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.repository.cache_dir = tmp.path().join("restic_cache").to_string_lossy().to_string();
        fs::create_dir_all(&cfg.repository.cache_dir).unwrap();

        let local_repo = cfg.repository.local_repo.clone();
        let local_repo_sub = Path::new(&local_repo)
            .join("data")
            .to_string_lossy()
            .to_string();
        let repo_parent = tmp.path().to_string_lossy().to_string();
        let cache_dir = cfg.repository.cache_dir.clone();
        let cloud_mount = cfg.cloud.mount_root.clone();
        let cloud_repo = cfg.cloud.target_repo.clone();
        let pw_file = cfg.repository.password_file.clone();
        let meta_dir = cfg.repository.meta_dir.clone();

        let candidates = vec![
            "/".to_string(),
            "/proc/cpuinfo".to_string(),
            "/sys/fs/cgroup".to_string(),
            "/dev/null".to_string(),
            "/run/docker.sock".to_string(),
            "/tmp/build-cache".to_string(),
            "/private/tmp/mac-scratch".to_string(),
            local_repo,
            local_repo_sub,
            repo_parent,
            cache_dir,
            cloud_mount,
            cloud_repo,
            pw_file,
            meta_dir,
            "/srv/app-data".to_string(),
            "/opt/configs".to_string(),
        ];

        let safe = filter_safe_auto_include_binds(&cfg, &candidates);
        assert_eq!(
            safe,
            vec!["/srv/app-data".to_string(), "/opt/configs".to_string()],
            "only safe non-system, non-overlapping bind mounts may be auto-included"
        );

        // SYSTEM_VIRTUAL_EXCLUDES must NEVER be dropped from excludes even if a target path matches them.
        let virtual_targets = vec![
            "/proc/self".to_string(),
            "/sys/class".to_string(),
            "/dev/shm".to_string(),
            "/run/docker.sock".to_string(),
            "/tmp/app".to_string(),
            "/mnt/data".to_string(),
        ];
        let excludes = build_backup_excludes(&cfg, TargetOs::Alpine, &virtual_targets);
        for v in SYSTEM_VIRTUAL_EXCLUDES {
            assert!(
                excludes.contains(&(*v).to_string()),
                "system virtual exclude '{v}' must NEVER be dropped: {excludes:?}"
            );
        }
        assert!(
            !excludes.contains(&"/mnt".to_string()),
            "/mnt should still be exempted when an explicit target lives under /mnt"
        );
        assert!(
            !excludes.contains(&"/tmp".to_string()),
            "/tmp should be exempted when an explicit target lives under /tmp: {excludes:?}"
        );
    }

    #[test]
    fn test_build_backup_excludes_excludes_lock_quiesce_and_last_run_files() {
        let tmp = TempDir::new().unwrap();
        let cfg = build_local_mirror_config(&tmp);
        let targets = explicit_target_paths(&cfg, &[]);
        let excludes = build_backup_excludes(&cfg, TargetOs::Alpine, &targets);

        let (primary_lock, fallback_lock) = lock_paths(&cfg, TargetOs::Alpine);
        let qstate = quiesced_state_path(&cfg);
        let lr = last_run_path(&cfg);
        let legacy_lr = legacy_last_run_path(&cfg);

        for expected_path in [primary_lock, fallback_lock, qstate, lr, legacy_lr] {
            let raw = expected_path.to_string_lossy().to_string();
            let canon = canonicalize_best_effort(&raw);
            assert!(
                excludes.contains(&raw),
                "expected runtime state path '{raw}' to be excluded: {excludes:?}"
            );
            assert!(
                excludes.contains(&canon),
                "expected canonical runtime state path '{canon}' to be excluded: {excludes:?}"
            );
        }
    }

    #[test]
    fn test_linux_on_battery_detection_from_power_supplies() {
        // No supplies at all (server / VM / container) -> AC / not on battery
        assert!(!is_linux_on_battery_from_supplies(&[]));
        // Desktop with Bluetooth mouse battery but no Mains supply -> NOT on battery
        assert!(!is_linux_on_battery_from_supplies(&[("Battery", None)]));
        // Laptop plugged into AC Mains (online == 1) -> NOT on battery
        assert!(!is_linux_on_battery_from_supplies(&[
            ("Battery", None),
            ("Mains", Some(1)),
        ]));
        // Laptop with two Mains (e.g. barrel unplugged, USB-C plugged) -> NOT on battery
        assert!(!is_linux_on_battery_from_supplies(&[
            ("Battery", None),
            ("Mains", Some(0)),
            ("Mains", Some(1)),
        ]));
        // Laptop with Battery and single Mains offline (online == 0) -> ON battery
        assert!(is_linux_on_battery_from_supplies(&[
            ("Battery\n", None),
            ("Mains\n", Some(0)),
        ]));
        // Laptop with Battery and all Mains offline -> ON battery
        assert!(is_linux_on_battery_from_supplies(&[
            ("Battery", None),
            ("Mains", Some(0)),
            ("Mains", Some(0)),
        ]));
        // Laptop with unreadable Mains online file -> conservative false
        assert!(!is_linux_on_battery_from_supplies(&[
            ("Battery", None),
            ("Mains", None),
        ]));
    }

    #[test]
    fn test_direct_cloud_mount_monitor_teardown_never_deadlocks_and_triggers_shutdown_on_loss() {
        // 1. Healthy monitor stops cleanly without deadlock or triggering shutdown
        let tmp = TempDir::new().unwrap();
        let token = MountToken {
            mount_root: tmp.path().to_path_buf(),
            matched_mount_root: tmp.path().to_path_buf(),
            target_repo: tmp.path().join("repo"),
            #[cfg(unix)]
            dev_id: {
                use std::os::unix::fs::MetadataExt;
                fs::metadata(tmp.path()).unwrap().dev()
            },
        };
        let shutdown = ShutdownFlag::new();
        let monitor = DirectCloudMountMonitor::start(&token, TargetOs::Other, 5, &shutdown);
        let lost = monitor.stop_and_join();
        assert!(!lost, "healthy mount must not report mount_lost");
        assert!(
            !shutdown.is_requested(),
            "healthy mount teardown must not request shutdown"
        );

        // 2. Hung FUSE probe (simulated blocking probe) detaches within teardown_timeout
        //    instead of deadlocking `stop_and_join`, and never blocks service recovery!
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let shutdown_hung = ShutdownFlag::new();
        let hung_monitor = DirectCloudMountMonitor::start_with_probe(
            Duration::from_millis(10),
            Duration::from_millis(100),
            &shutdown_hung,
            move || {
                let _ = entered_tx.send(());
                let _ = release_rx.recv();
                true
            },
        );
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("probe should enter blocked state");

        let started = Instant::now();
        let lost_hung = hung_monitor.stop_and_join();
        let elapsed = started.elapsed();
        let _ = release_tx.send(());
        assert!(!lost_hung);
        assert!(
            elapsed < Duration::from_secs(1),
            "stop_and_join must detach after teardown timeout instead of deadlocking (took {elapsed:?})"
        );

        // 3. Failing probe triggers mount_lost = true and shutdown.request()
        let shutdown_lost = ShutdownFlag::new();
        let (fail_tx, fail_rx) = mpsc::channel();
        let failing_monitor = DirectCloudMountMonitor::start_with_probe(
            Duration::from_millis(10),
            Duration::from_millis(500),
            &shutdown_lost,
            move || {
                let _ = fail_tx.send(());
                false
            },
        );
        fail_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("failing probe should run");
        // Wait briefly for thread to store mount_lost and set shutdown flag
        let deadline = Instant::now() + Duration::from_secs(2);
        while !shutdown_lost.is_requested() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(shutdown_lost.is_requested());
        assert!(failing_monitor.stop_and_join());

        // 4. Verify in DirectCloud backup pipeline that ServiceGuard restarts services IMMEDIATELY
        //    after `restic backup` completes (before Stage 5 or teardown errors).
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.repository.storage_mode = StorageMode::DirectCloud;
        cfg.repository.local_repo = String::new();
        cfg.repository.host_id = "direct-host".to_string();
        cfg.quiesce.stop_docker_containers = vec!["app-db".to_string()];
        cfg.quiesce.db_dumps.clear();
        cfg.backup.export_docker_volumes = ExportVolumesMode::Never;

        let mock = MockRunner::new();
        mock.allow_bin("restic");
        mock.push_response("restic --no-lock cat config", CommandOutput::ok("{}\n"));
        mock.push_response("docker info", CommandOutput::ok("Server Version: 26.1\n"));
        mock.push_response("docker ps -aq", CommandOutput::ok(""));
        mock.push_response(
            "docker inspect -f {{.State.Running}} app-db",
            CommandOutput::ok("true\n"),
        );
        mock.push_response(
            "restic",
            CommandOutput::ok("{\"message_type\":\"summary\",\"snapshot_id\":\"direct_sg_01\"}\n"),
        );

        let report = run_backup(&mock, &cfg, TargetOs::Other, false, false)
            .expect("direct-cloud backup with quiesced container should succeed");
        assert_eq!(report.snapshot_id.as_deref(), Some("direct_sg_01"));
        let calls = mock.calls();
        let idx_backup = calls
            .iter()
            .position(|c| c.program == "restic" && c.args.first().map(String::as_str) == Some("backup"))
            .unwrap();
        let idx_start = calls
            .iter()
            .position(|c| c.program == "docker" && c.args == ["start", "app-db"])
            .unwrap();
        let idx_forget = calls
            .iter()
            .position(|c| c.program == "restic" && c.args.first().map(String::as_str) == Some("forget"))
            .unwrap();
        assert!(idx_backup < idx_start);
        assert!(idx_start < idx_forget);
    }

    #[test]
    fn test_resolve_quiesced_container_names_normalizes_slash_and_maps_container_ids() {
        let tmp = TempDir::new().unwrap();
        let meta_dir = tmp.path().join("meta");
        let docker_dir = meta_dir.join("docker");
        fs::create_dir_all(&docker_dir).unwrap();
        fs::write(
            docker_dir.join("containers-inspect.json"),
            r#"[
                {
                    "Id": "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
                    "Name": "/pg-primary"
                },
                {
                    "Id": "9999888877776666555544443333222211110000aaaabbbbccccddddeeeeffff",
                    "Name": "/redis-cache"
                },
                {
                    "Id": "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
                    "Name": "/app-db"
                }
            ]"#,
        )
        .unwrap();

        let configured = vec![
            "/app-db".to_string(),
            "abcdef123456".to_string(), // 12-char short ID for pg-primary
            "9999888877776666555544443333222211110000aaaabbbbccccddddeeeeffff".to_string(), // full ID for redis-cache
        ];
        let resolved = resolve_quiesced_container_names(&configured, &meta_dir);
        assert!(resolved.contains("app-db"), "leading '/' must be stripped: {resolved:?}");
        assert!(resolved.contains("pg-primary"), "12-char short ID must resolve to container name: {resolved:?}");
        assert!(resolved.contains("redis-cache"), "full ID must resolve to container name: {resolved:?}");

        // End-to-end check: `/app-db` in stop_docker_containers classifies `pg_data` into quiesced_vols
        // (exported AFTER docker stop) with zero hot-volume warnings!
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.cloud.enabled = false;
        cfg.quiesce.db_dumps.clear();
        cfg.quiesce.stop_docker_containers = vec!["/app-db".to_string()];

        let inspect_json = r#"[{
            "Id": "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
            "Name": "/app-db",
            "State": { "Running": true, "Status": "running" },
            "Config": { "Image": "postgres:16-alpine" },
            "HostConfig": { "NetworkMode": "bridge" },
            "Mounts": [
                { "Type": "volume", "Name": "pg_data", "Source": "/var/lib/docker/volumes/pg_data/_data", "Destination": "/var/lib/postgresql/data", "RW": true }
            ],
            "NetworkSettings": { "Networks": {} }
        }]"#;

        let mock = MockRunner::new();
        mock.allow_bin("restic");
        mock.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock.push_response("docker info", CommandOutput::ok("Server Version: 26.1\n"));
        mock.push_response(
            "docker info --format {{.DockerRootDir}}",
            CommandOutput::ok("/var/lib/docker\n"),
        );
        mock.push_response(
            "docker network ls --format {{json .}}",
            CommandOutput::ok(""),
        );
        mock.push_response("docker ps -aq", CommandOutput::ok("cid-app-db\n"));
        mock.push_response("docker inspect cid-app-db", CommandOutput::ok(inspect_json));
        mock.push_response(
            "docker volume ls --format {{json .}}",
            CommandOutput::ok("{\"Driver\":\"local\",\"Name\":\"pg_data\"}\n"),
        );
        mock.push_response(
            "docker image inspect alpine:latest",
            CommandOutput::ok("[]\n"),
        );
        mock.push_response(
            "docker inspect -f {{.State.Running}} /app-db",
            CommandOutput::ok("true\n"),
        );
        mock.push_response("docker stop -t 60 /app-db", CommandOutput::ok("/app-db\n"));
        mock.push_response("docker", CommandOutput::ok("fake-tar-pg"));
        mock.push_response("docker start /app-db", CommandOutput::ok("/app-db\n"));
        mock.push_response(
            "restic",
            CommandOutput::ok("{\"message_type\":\"summary\",\"snapshot_id\":\"norm_vol_01\"}\n"),
        );

        let report = run_backup(&mock, &cfg, TargetOs::Other, true, false)
            .expect("backup with leading-slash container name should succeed");
        assert!(
            report.warnings.is_empty(),
            "leading-slash /app-db must NOT trigger false hot-volume warning: {:?}",
            report.warnings
        );
        let calls = mock.calls();
        let idx_stop = calls
            .iter()
            .position(|c| c.program == "docker" && c.args == ["stop", "-t", "60", "/app-db"])
            .expect("docker stop /app-db");
        let idx_export = calls
            .iter()
            .position(|c| {
                c.program == "docker"
                    && c.args.first().map(String::as_str) == Some("run")
                    && c.args.iter().any(|a| a.starts_with("pg_data:"))
            })
            .expect("pg_data volume export");
        assert!(
            idx_stop < idx_export,
            "pg_data mounted by /app-db must be exported AFTER docker stop"
        );
    }

    #[test]
    fn test_resolve_writable_state_path_falls_back_on_readonly_existing_file() {
        let tmp = TempDir::new().unwrap();
        let existing_ro = tmp.path().join("readonly-last-run.json");
        fs::write(&existing_ro, r#"{"status":"success"}"#).unwrap();

        let mut perms = fs::metadata(&existing_ro).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&existing_ro, perms).unwrap();

        // Only run the fallback assertion when the current user cannot open a readonly file for writing
        // (e.g. non-root Unix user or Windows user; root on Unix bypasses mode bits).
        let can_write_ro = fs::OpenOptions::new().write(true).open(&existing_ro).is_ok();
        if !can_write_ro {
            let resolved =
                resolve_writable_state_path(existing_ro.clone(), "readonly-last-run.json");
            assert_eq!(
                resolved,
                fallback_state_dir().join("readonly-last-run.json"),
                "existing unwritable state file must fall back to fallback_state_dir"
            );
        }

        // Restore writable permission so TempDir cleanup succeeds on Windows
        let mut rw_perms = fs::metadata(&existing_ro).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        rw_perms.set_readonly(false);
        let _ = fs::set_permissions(&existing_ro, rw_perms);
    }

    #[test]
    fn test_system_virtual_excludes_allows_explicit_tmp_while_locking_proc_sys_dev_run() {
        assert_eq!(SYSTEM_VIRTUAL_EXCLUDES, &["/proc", "/sys", "/dev", "/run"]);

        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.backup.include_paths = vec!["/tmp/explicit-app-data".to_string()];
        cfg.repository.meta_dir = "/tmp/explicit-meta".to_string();

        let targets = explicit_target_paths(&cfg, &[]);
        let excludes = build_backup_excludes(&cfg, TargetOs::Alpine, &targets);
        assert!(
            !excludes.contains(&"/tmp".to_string()),
            "explicit /tmp/... include_paths or meta_dir must exempt /tmp from default excludes: {excludes:?}"
        );
        for locked in ["/proc", "/sys", "/dev", "/run"] {
            assert!(
                excludes.contains(&locked.to_string()),
                "virtual filesystem '{locked}' must remain hard-locked in excludes: {excludes:?}"
            );
        }
    }

    #[test]
    fn test_stage1_aborts_when_orphaned_quiesce_recovery_fails_and_usb_pd_battery() {
        // 1. USB-PD power supply online=1 means NOT on battery; online=0 means on battery
        assert!(!is_linux_on_battery_from_supplies(&[
            ("Battery", None),
            ("Mains", Some(0)),
            ("USB_PD", Some(1)),
        ]));
        assert!(is_linux_on_battery_from_supplies(&[
            ("Battery", None),
            ("USB", Some(0)),
        ]));

        // 2. Stage 1 orphaned quiesced service recovery failure MUST abort backup and preserve WAL file
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.cloud.enabled = false;
        let qstate = quiesced_state_path(&cfg);
        fs::create_dir_all(qstate.parent().unwrap()).unwrap();
        fs::write(
            &qstate,
            r#"{"stopped_docker":["postgres-orphan"],"stopped_openrc":[],"stopped_brew":[],"created_at":"2026-12-20T03:00:00Z"}"#,
        )
        .unwrap();

        let mock = MockRunner::new();
        mock.allow_bin("restic");
        mock.push_response(
            "docker start postgres-orphan",
            CommandOutput::err(1, "docker daemon unreachable"),
        );

        let err = run_backup(&mock, &cfg, TargetOs::Other, true, false)
            .expect_err("failed orphaned service recovery in Stage 1 must abort backup")
            .to_string();
        assert!(
            err.contains("failed to recover orphaned quiesced services")
                && err.contains("Stage 3 would overwrite"),
            "unexpected error: {err}"
        );
        assert!(
            qstate.is_file(),
            "WAL file with unrecovered postgres-orphan must remain intact"
        );
        let retained = fs::read_to_string(&qstate).unwrap();
        assert!(retained.contains("postgres-orphan"));
        // Verify Stage 4 restic backup was NEVER invoked
        assert!(!mock
            .calls()
            .iter()
            .any(|c| c.program == "restic" && c.args.iter().any(|a| a == "backup")));
    }

    #[test]
    fn test_partial_backup_fails_on_meta_dir_child_error_and_skips_prune_on_non_meta_partial() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.quiesce.stop_docker_containers.clear();
        cfg.quiesce.db_dumps.clear();
        cfg.backup.export_docker_volumes = ExportVolumesMode::Never;
        cfg.cloud.enabled = false;
        cfg.repository.auto_prune = true;
        cfg.repository.allow_partial_backup = true;

        // 1. Exit code 3 with an error path INSIDE `meta_dir` (e.g. db_dumps/prod.sql) MUST fail loudly
        let meta_child = format!(
            "{}/db_dumps/prod.sql",
            normalize_posix_path(&cfg.repository.meta_dir)
        );
        let mock_meta_err = MockRunner::new();
        mock_meta_err.allow_bin("restic");
        mock_meta_err.push_response("hostname", CommandOutput::ok("node1\n"));
        mock_meta_err.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock_meta_err.push_response("docker info", CommandOutput::err(1, "no docker"));
        mock_meta_err.push_response(
            "restic",
            CommandOutput {
                status_code: 3,
                stdout: format!(
                    "{{\"message_type\":\"error\",\"item\":\"{meta_child}\"}}\n{{\"message_type\":\"summary\",\"snapshot_id\":\"badmeta1\"}}\n"
                ),
                stderr: "i/o error reading dump".to_string(),
            },
        );
        let meta_err = run_backup_with_options(&mock_meta_err, &cfg, TargetOs::Other, true, false, false)
            .expect_err("error inside meta_dir must fail backup even when allow_partial_backup=true")
            .to_string();
        assert!(
            meta_err.contains("meta_dir") || meta_err.contains("db_dumps/prod.sql"),
            "unexpected error: {meta_err}"
        );

        // 2. Exit code 3 on an unrelated non-meta path MUST skip Stage 5 `restic forget --prune`
        //    even when `auto_prune = true` and `skip_prune = false`, protecting healthy snapshots
        let mock_partial = MockRunner::new();
        mock_partial.allow_bin("restic");
        mock_partial.push_response("hostname", CommandOutput::ok("node1\n"));
        mock_partial.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock_partial.push_response("docker info", CommandOutput::err(1, "no docker"));
        mock_partial.push_response(
            "restic",
            CommandOutput {
                status_code: 3,
                stdout: concat!(
                    r#"{"message_type":"error","item":"/var/tmp/ephemeral.sock"}"#,
                    "\n",
                    r#"{"message_type":"summary","snapshot_id":"part_ok_99"}"#,
                    "\n"
                )
                .to_string(),
                stderr: "open /var/tmp/ephemeral.sock: permission denied".to_string(),
            },
        );
        let report =
            run_backup_with_options(&mock_partial, &cfg, TargetOs::Other, true, false, false)
                .expect("non-meta partial backup should succeed as partial_success");
        assert_eq!(report.status, "partial_success");
        assert!(report.partial_backup);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("forget --prune") && w.contains("partial")),
            "expected warning explaining skipped forget --prune on partial backup: {:?}",
            report.warnings
        );
        let calls = mock_partial.calls();
        assert!(
            !calls
                .iter()
                .any(|c| c.program == "restic" && c.args.first().map(String::as_str) == Some("forget")),
            "partial backup must NEVER run restic forget --prune and evict complete snapshots"
        );
        assert!(
            calls
                .iter()
                .any(|c| c.program == "restic" && c.args.first().map(String::as_str) == Some("check")),
            "restic check should still run on partial backup"
        );
    }

    #[test]
    fn test_p0_p1_battery_device_scope_warning_hook_docker_warn_and_recover_scrubs_secrets() {
        // 1. Linux peripheral device batteries (`scope == "Device"`, e.g. wireless mouse/keyboard)
        //    must NEVER cause a desktop host without Mains to falsely skip backups.
        assert!(!is_linux_on_battery_from_entries(&[LinuxPowerSupplyEntry {
            kind: "Battery",
            scope: Some("Device"),
            status: Some("Discharging"),
            online: None,
        }]));
        // System battery discharging with no external supply -> on battery
        assert!(is_linux_on_battery_from_entries(&[LinuxPowerSupplyEntry {
            kind: "Battery",
            scope: Some("System"),
            status: Some("Discharging"),
            online: None,
        }]));
        // External Mains online=1 + peripheral Device battery discharging -> NOT on battery
        assert!(!is_linux_on_battery_from_entries(&[
            LinuxPowerSupplyEntry {
                kind: "Mains",
                scope: None,
                status: None,
                online: Some(1),
            },
            LinuxPowerSupplyEntry {
                kind: "Battery",
                scope: Some("Device"),
                status: Some("Discharging"),
                online: None,
            },
        ]));
        // External Mains online=0 + System battery -> on battery
        assert!(is_linux_on_battery_from_entries(&[
            LinuxPowerSupplyEntry {
                kind: "Mains",
                scope: None,
                status: None,
                online: Some(0),
            },
            LinuxPowerSupplyEntry {
                kind: "Battery",
                scope: Some("System"),
                status: Some("Discharging"),
                online: None,
            },
        ]));

        // 2. partial_success invokes `hooks.on_warning_cmd` when configured (instead of on_success_cmd)
        //    AND Stage 2 emits a warning when `docker` CLI is in PATH (`allow_bin("docker")`)
        //    with `export_docker_volumes = "auto"` yet `docker info` fails.
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.quiesce.stop_docker_containers.clear();
        cfg.quiesce.db_dumps.clear();
        cfg.backup.export_docker_volumes = ExportVolumesMode::Auto;
        cfg.cloud.enabled = false;
        cfg.hooks.on_warning_cmd = "echo partial-alert".to_string();

        let mock = MockRunner::new();
        mock.allow_bin("restic");
        mock.allow_bin("docker");
        mock.push_response("hostname", CommandOutput::ok("node1\n"));
        mock.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock.push_response("docker info", CommandOutput::err(1, "daemon stopped"));
        mock.push_response(
            "restic",
            CommandOutput {
                status_code: 3,
                stdout: concat!(
                    r#"{"message_type":"error","item":"/var/tmp/ephemeral.sock"}"#,
                    "\n",
                    r#"{"message_type":"summary","snapshot_id":"warn_hook_1"}"#,
                    "\n"
                )
                .to_string(),
                stderr: "permission denied".to_string(),
            },
        );
        let report = run_backup_with_options(&mock, &cfg, TargetOs::Other, true, true, false)
            .expect("partial backup should succeed");
        assert_eq!(report.status, "partial_success");
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("Docker CLI is installed") && w.contains("unreachable")),
            "expected unreachable Docker CLI warning: {:?}",
            report.warnings
        );
        let calls = mock.calls();
        let warn_hook = calls
            .iter()
            .find(|c| c.program == "sh" && c.args == ["-c", "echo partial-alert"])
            .expect("on_warning_cmd must be invoked on partial_success");
        assert!(warn_hook
            .envs
            .contains(&("ALPINE_VAULT_STATUS".to_string(), "partial_success".to_string())));
        assert!(
            !calls
                .iter()
                .any(|c| c.program == "sh" && c.args == ["-c", "echo ok"]),
            "on_success_cmd must not also run when on_warning_cmd handles partial_success"
        );

        // 3. run_recover_services scrubs leftover plaintext sensitive metadata from a prior SIGKILL
        let meta_dir = Path::new(&cfg.repository.meta_dir);
        fs::create_dir_all(meta_dir.join("db_dumps")).unwrap();
        fs::create_dir_all(meta_dir.join("docker/volume_archives")).unwrap();
        fs::write(meta_dir.join(".alpine-vault-meta"), b"alpine-vault-meta-v1\n").unwrap();
        fs::write(meta_dir.join("db_dumps/prod.sql"), b"SECRET SQL").unwrap();
        fs::write(meta_dir.join("docker/containers-inspect.json"), b"[{}]").unwrap();
        fs::write(meta_dir.join("docker/docker-compose.generated.yml"), b"services: {}\n").unwrap();
        fs::write(meta_dir.join("docker/volume_archives/pg.tar"), b"tar").unwrap();

        let rec_mock = MockRunner::new();
        let recovered = run_recover_services(&rec_mock, &cfg, TargetOs::Other).unwrap();
        assert!(!recovered);
        assert!(!meta_dir.join("db_dumps").exists());
        assert!(!meta_dir.join("docker/containers-inspect.json").exists());
        assert!(!meta_dir.join("docker/docker-compose.generated.yml").exists());
        assert!(!meta_dir.join("docker/volume_archives").exists());
    }

    #[test]
    fn test_stage4_cleans_temp_archives_before_service_resume_and_full_system_warns_unquiesced_docker_vols(
    ) {
        // 1. Verify volume_archives/ is removed BEFORE `docker start db` runs so ENOSPC cannot
        //    prevent quiesced databases/containers from restarting.
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.cloud.enabled = false;
        cfg.quiesce.stop_docker_containers = vec!["db".to_string()];
        cfg.quiesce.db_dumps.clear();
        cfg.backup.export_docker_volumes = ExportVolumesMode::Always;

        let inspect_json = r#"[{
            "Name": "/db",
            "State": { "Running": true, "Status": "running" },
            "Config": { "Image": "postgres:16-alpine" },
            "HostConfig": { "NetworkMode": "bridge" },
            "Mounts": [{
                "Type": "volume",
                "Name": "pg_data",
                "Source": "/var/lib/docker/volumes/pg_data/_data",
                "Destination": "/var/lib/postgresql/data",
                "RW": true
            }],
            "NetworkSettings": { "Networks": {} }
        }]"#;

        struct CleanupOrderRunner {
            inner: MockRunner,
            vol_archives_dir: PathBuf,
            archives_removed_before_start: Arc<AtomicBool>,
        }
        impl CommandRunner for CleanupOrderRunner {
            fn run(&self, spec: &CommandSpec) -> Result<CommandOutput> {
                if spec.program == "docker" && spec.args == ["start", "db"] {
                    self.archives_removed_before_start
                        .store(!self.vol_archives_dir.exists(), Ordering::SeqCst);
                }
                self.inner.run(spec)
            }
            fn run_to_file(&self, spec: &CommandSpec, stdout_path: &Path) -> Result<CommandOutput> {
                let out = self.inner.run(spec)?;
                if out.success() {
                    fs::write(stdout_path, b"dummy-tar-payload")?;
                }
                Ok(out)
            }
            fn which(&self, program: &str) -> bool {
                self.inner.which(program)
            }
        }

        let inner = MockRunner::new();
        inner.allow_bin("restic");
        inner.allow_bin("docker");
        inner.push_response("restic cat config", CommandOutput::ok("{}\n"));
        inner.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        inner.push_response(
            "docker info --format {{.DockerRootDir}}",
            CommandOutput::ok("/var/lib/docker\n"),
        );
        inner.push_response("docker network ls --format {{json .}}", CommandOutput::ok(""));
        inner.push_response("docker ps -aq", CommandOutput::ok("cid1\n"));
        inner.push_response("docker inspect cid1", CommandOutput::ok(inspect_json));
        inner.push_response(
            "docker volume ls --format {{json .}}",
            CommandOutput::ok("{\"Name\":\"pg_data\"}\n"),
        );
        inner.push_response(
            "docker image inspect alpine:latest",
            CommandOutput::ok("[{\"Id\":\"sha256:abc\"}]"),
        );
        inner.push_response(
            "docker inspect -f {{.State.Running}} db",
            CommandOutput::ok("true\n"),
        );
        inner.push_response("docker", CommandOutput::ok("ok")); // stop db
        inner.push_response("docker", CommandOutput::ok("tar-ok")); // volume export
        inner.push_response(
            "restic",
            CommandOutput::err(1, "ENOSPC: no space left on device"),
        );
        let archives_removed = Arc::new(AtomicBool::new(false));
        let runner = CleanupOrderRunner {
            inner,
            vol_archives_dir: Path::new(&cfg.repository.meta_dir)
                .join("docker")
                .join("volume_archives"),
            archives_removed_before_start: Arc::clone(&archives_removed),
        };

        let _ = run_backup(&runner, &cfg, TargetOs::Other, true, false)
            .expect_err("simulated ENOSPC backup failure");
        assert!(
            archives_removed.load(Ordering::SeqCst),
            "temporary volume_archives/ must be deleted BEFORE service_guard.resume() runs `docker start db`"
        );

        // 2. Alpine full-system mode with `export_docker_volumes = "auto"` (no tar export) MUST
        //    still warn when a running container mounts a volume not in `stop_docker_containers`.
        let tmp2 = TempDir::new().unwrap();
        let mut cfg2 = build_local_mirror_config(&tmp2);
        cfg2.backup.mode = BackupMode::FullSystem;
        cfg2.backup.include_paths.clear();
        cfg2.backup.export_docker_volumes = ExportVolumesMode::Auto;
        cfg2.quiesce.stop_docker_containers.clear();
        cfg2.quiesce.db_dumps.clear();
        cfg2.cloud.enabled = false;

        let mock2 = MockRunner::new();
        mock2.allow_bin("restic");
        mock2.allow_bin("docker");
        mock2.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock2.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        mock2.push_response(
            "docker info --format {{.DockerRootDir}}",
            CommandOutput::ok("/var/lib/docker\n"),
        );
        mock2.push_response("docker network ls --format {{json .}}", CommandOutput::ok(""));
        mock2.push_response("docker ps -aq", CommandOutput::ok("cid1\n"));
        mock2.push_response("docker inspect cid1", CommandOutput::ok(inspect_json));
        mock2.push_response(
            "docker volume ls --format {{json .}}",
            CommandOutput::ok("{\"Name\":\"pg_data\"}\n"),
        );
        mock2.push_response(
            "restic",
            CommandOutput::ok(r#"{"message_type":"summary","snapshot_id":"fullsys123"}"#),
        );
        mock2.push_response("restic", CommandOutput::ok("pruned\n"));
        mock2.push_response("restic", CommandOutput::ok("checked\n"));

        let report = run_backup(&mock2, &cfg2, TargetOs::Other, true, false)
            .expect("full-system backup should succeed with warning");
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("pg_data") && w.contains("db") && w.contains("stop_docker_containers")),
            "full-system mode must warn about unquiesced running container mounting pg_data; warnings={:?}",
            report.warnings
        );

        // 3. run_verify with empty cache_dir = "" (the default) MUST still redirect Restic's
        //    fresh check TMPDIR onto persistent local storage (local_repo/meta_dir parent), NOT RAM /tmp.
        let verify_tmp = TempDir::new().unwrap();
        let mut verify_cfg = build_local_mirror_config(&verify_tmp);
        verify_cfg.cloud.enabled = false;
        verify_cfg.repository.cache_dir.clear();
        let verify_mock = MockRunner::new();
        verify_mock.allow_bin("restic");
        verify_mock.push_response(
            "restic check --read-data-subset=5%",
            CommandOutput::ok("no errors\n"),
        );
        run_verify(&verify_mock, &verify_cfg, TargetOs::Other, None, false)
            .expect("run_verify with empty cache_dir should succeed");
        let check_call = verify_mock
            .calls()
            .into_iter()
            .find(|c| c.program == "restic" && c.args.iter().any(|a| a == "check"))
            .expect("expected restic check call");
        let tmpdir_env = check_call
            .envs
            .iter()
            .find(|(k, _)| k == "TMPDIR")
            .map(|(_, v)| v.as_str())
            .expect("run_verify with empty cache_dir must set TMPDIR to persistent local disk");
        let expected_parent = Path::new(&verify_cfg.repository.local_repo)
            .parent()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            tmpdir_env.starts_with(&expected_parent),
            "check_fresh TMPDIR '{tmpdir_env}' must live under persistent local parent '{expected_parent}'"
        );

        // 4. H1: Hook env vars are capped <= 32 KiB so execve never fails with E2BIG
        let huge = "X".repeat(100 * 1024);
        let capped = truncate_utf8_for_env(&huge, MAX_HOOK_ENV_BYTES);
        assert!(capped.len() < MAX_HOOK_ENV_BYTES + 64);
        assert!(capped.contains("truncated"));

        // 5. M6: filter_safe_auto_include_binds rejects docker_root bind mounts
        let filtered = filter_safe_auto_include_binds_with_docker_root(
            &verify_cfg,
            &[
                "/var/lib/docker".to_string(),
                "/var/lib/docker/volumes".to_string(),
                "/srv/safe-app".to_string(),
            ],
            "/var/lib/docker",
        );
        assert_eq!(filtered, vec!["/srv/safe-app".to_string()]);
    }

    #[test]
    fn test_round5_monitor_external_shutdown_not_mount_loss_and_excludes_check_tmpdir() {
        // H1: External SIGINT/SIGTERM (`shutdown.request()`) must NOT be misclassified by
        // DirectCloudMountMonitor as mount loss or escalated to `request_immediate()`.
        let shutdown = ShutdownFlag::new();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let monitor = DirectCloudMountMonitor::start_with_probe(
            Duration::from_millis(10),
            Duration::from_secs(2),
            &shutdown,
            move || {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(2));
                false
            },
        );
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("probe should start");
        // Simulate external graceful SIGTERM arriving while probe is in flight
        shutdown.request();
        let _ = release_tx.send(());
        let mount_lost = monitor.stop_and_join();
        assert!(
            !mount_lost,
            "external shutdown during in-flight probe must NOT report false mount loss"
        );
        assert!(
            !shutdown.is_immediate_requested(),
            "external graceful shutdown must NOT escalate to immediate SIGKILL"
        );

        // M18: build_backup_excludes excludes transient `.alpine-vault-check-tmp-*` directories
        let tmp = TempDir::new().unwrap();
        let cfg = build_local_mirror_config(&tmp);
        let excludes = build_backup_excludes(&cfg, TargetOs::Alpine, &[]);
        assert!(excludes.iter().any(|e| e == "**/.alpine-vault-check-tmp-*"));
    }

    #[test]
    fn test_round6_backup_excludes_escape_glob_chars_and_macos_binds_case_insensitive_fuse_guard() {
        // H1: Literal auto-generated excludes containing `[` / `*` / `?` are escaped for Restic
        // while keeping unescaped raw excludes for mount discovery and preserving user globs.
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.backup.mode = BackupMode::Directories;
        cfg.backup.exclude_docker_overlay2 = true;
        cfg.backup.include_paths = vec!["/Users/alice".into()];
        cfg.backup.extra_excludes = vec!["**/[keep-glob]*".into()];
        cfg.repository.local_repo = "/Users/alice/[Backups]/repo".into();
        cfg.repository.meta_dir = "/Users/alice/[Backups]/meta".into();
        cfg.repository.cache_dir = "/Users/alice/[Backups]/cache".into();
        cfg.repository.password_file = "/Users/alice/[Backups]/restic.key".into();
        cfg.cloud.enabled = true;
        cfg.cloud.mount_root = "/mnt/[CloudDrive]".into();
        cfg.cloud.target_repo = "/mnt/[CloudDrive]/repo".into();

        let (raw_ex, restic_ex) = build_backup_excludes_pair_with_docker_root(
            &cfg,
            TargetOs::Alpine,
            &cfg.backup.include_paths,
            "/var/lib/[docker]",
        );
        assert!(raw_ex.contains(&"/Users/alice/[Backups]/restic.key".to_string()));
        assert!(restic_ex.contains(&r"/Users/alice/\[Backups]/restic.key".to_string()));
        assert!(restic_ex.contains(&r"/Users/alice/\[Backups]/repo".to_string()));
        assert!(restic_ex.contains(&r"/mnt/\[CloudDrive]".to_string()));
        assert!(restic_ex.contains(&r"/var/lib/\[docker]/overlay2".to_string()));
        // User globs and `**/.alpine-vault-check-tmp-*` remain unescaped
        assert!(restic_ex.contains(&"**/[keep-glob]*".to_string()));
        assert!(restic_ex.contains(&"**/.alpine-vault-check-tmp-*".to_string()));

        // M1: macOS case-insensitive FUSE bind guard blocks `/Volumes/clouddrive/data` against `/Volumes/CloudDrive`
        let mut mac_cfg = build_local_mirror_config(&tmp);
        mac_cfg.cloud.enabled = true;
        mac_cfg.cloud.mount_root = "/Volumes/CloudDrive".into();
        mac_cfg.cloud.target_repo = "/Volumes/CloudDrive/repo".into();
        let filtered = filter_safe_auto_include_binds_for_os(
            &mac_cfg,
            TargetOs::MacOs,
            &[
                "/Volumes/clouddrive/data".to_string(),
                "/Users/alice/safe_app".to_string(),
            ],
            "/var/lib/docker",
        );
        assert_eq!(filtered, vec!["/Users/alice/safe_app".to_string()]);

        // Round-7 H1: On macOS, critical auto-excludes go to `iexcludes` (`--iexclude`) AND
        // emit `/var` <-> `/private/var` and `/tmp` <-> `/private/tmp` counterpart aliases.
        mac_cfg.backup.mode = BackupMode::Directories;
        mac_cfg.backup.include_paths = vec!["/Users/Alice".into()];
        mac_cfg.backup.extra_excludes = vec!["*.user-case-sensitive".into()];
        mac_cfg.repository.local_repo = "/private/var/backups/repo".into();
        mac_cfg.repository.password_file = "/Users/alice/.config/restic.key".into();
        mac_cfg.repository.cache_dir = "/tmp/restic-cache".into();
        let plan = build_backup_exclude_plan_with_docker_root(
            &mac_cfg,
            TargetOs::MacOs,
            &mac_cfg.backup.include_paths,
            "/var/lib/docker",
        );
        assert!(plan
            .iexcludes
            .contains(&"/Users/alice/.config/restic.key".to_string()));
        assert!(plan
            .iexcludes
            .contains(&"/private/var/backups/repo".to_string()));
        assert!(plan.iexcludes.contains(&"/var/backups/repo".to_string()));
        assert!(plan
            .iexcludes
            .contains(&"/private/tmp/restic-cache".to_string()));
        assert!(plan.iexcludes.contains(&"/Volumes/CloudDrive".to_string()));
        assert!(plan
            .excludes
            .contains(&"*.user-case-sensitive".to_string()));
        assert!(!plan
            .iexcludes
            .contains(&"*.user-case-sensitive".to_string()));
    }

    #[test]
    fn test_round1_backup_guards_etc_alias_zero_files_empty_partial_timedout_and_usb_drp() {
        // B7: macOS `/etc` <-> `/private/etc` counterpart alias
        assert_eq!(
            macos_private_counterpart_alias("/private/etc/alpine-vault/restic.key").as_deref(),
            Some("/etc/alpine-vault/restic.key")
        );
        assert_eq!(
            macos_private_counterpart_alias("/etc/alpine-vault/restic.key").as_deref(),
            Some("/private/etc/alpine-vault/restic.key")
        );

        // B12.3: USB_PD_DRP / USB_DCP online and Charging battery status must NOT skip backup
        assert!(!is_linux_on_battery_from_entries(&[
            LinuxPowerSupplyEntry {
                kind: "Battery",
                scope: Some("System"),
                status: Some("Charging"),
                online: None,
            },
            LinuxPowerSupplyEntry {
                kind: "USB_PD_DRP",
                scope: Some("System"),
                status: None,
                online: Some(1),
            },
        ]));
        assert!(is_linux_on_battery_from_entries(&[
            LinuxPowerSupplyEntry {
                kind: "Battery",
                scope: Some("System"),
                status: Some("Discharging"),
                online: None,
            },
            LinuxPowerSupplyEntry {
                kind: "USB_PD_DRP",
                scope: Some("System"),
                status: None,
                online: Some(0),
            },
        ]));

        // B3: DirectCloudMountMonitor TimedOut requests graceful shutdown (NOT immediate SIGKILL)
        let shutdown_to = ShutdownFlag::new();
        let (tx, rx) = mpsc::channel();
        let mon = DirectCloudMountMonitor::start_with_status_probe(
            Duration::from_millis(10),
            Duration::from_millis(500),
            &shutdown_to,
            move || {
                let _ = tx.send(());
                MountProbeStatus::TimedOut
            },
        );
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !shutdown_to.is_requested() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(shutdown_to.is_requested());
        assert!(
            !shutdown_to.is_immediate_requested(),
            "TimedOut while still mounted must request graceful SIGTERM, not immediate SIGKILL"
        );
        assert!(mon.stop_and_join());

        // B2: 0-file backup and exit-3 partial backup with empty error_paths must both fail loudly
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.quiesce.stop_docker_containers.clear();
        cfg.quiesce.db_dumps.clear();
        cfg.backup.export_docker_volumes = ExportVolumesMode::Never;
        cfg.cloud.enabled = false;

        let mock_zero = MockRunner::new();
        mock_zero.allow_bin("restic");
        mock_zero.push_response("hostname", CommandOutput::ok("alpine-host\n"));
        mock_zero.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock_zero.push_response("docker info", CommandOutput::err(1, "no docker"));
        mock_zero.push_response(
            "restic",
            CommandOutput::ok(
                r#"{"message_type":"summary","snapshot_id":"empty000","total_files_processed":0}"#,
            ),
        );
        let err_zero = run_backup_with_options(&mock_zero, &cfg, TargetOs::Other, true, true, false)
            .expect_err("0-file snapshot must be rejected");
        assert!(err_zero.to_string().contains("0 files processed"));

        let mock_empty_err = MockRunner::new();
        mock_empty_err.allow_bin("restic");
        mock_empty_err.push_response("hostname", CommandOutput::ok("alpine-host\n"));
        mock_empty_err.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock_empty_err.push_response("docker info", CommandOutput::err(1, "no docker"));
        mock_empty_err.push_response(
            "restic",
            CommandOutput {
                status_code: 3,
                stdout: r#"{"message_type":"summary","snapshot_id":"part_no_err","total_files_processed":5}"#
                    .to_string(),
                stderr: "unstructured error".to_string(),
            },
        );
        let err_unparsed =
            run_backup_with_options(&mock_empty_err, &cfg, TargetOs::Other, true, true, false)
                .expect_err("exit-3 partial backup without structured error_paths must fail");
        assert!(err_unparsed.to_string().contains("without reporting any structured error paths"));
    }

    fn enable_webhook_notify(cfg: &mut Config, min_level: crate::config::NotifyLevel) {
        cfg.notify.enabled = true;
        cfg.notify.max_retries = 0;
        cfg.notify.min_level = crate::config::NotifyLevel::All;
        cfg.notify.webhook.push(crate::config::WebhookChannelConfig {
            name: "test-wh".to_string(),
            enabled: true,
            min_level: Some(min_level),
            url: "https://example.com/hook".to_string(),
            method: crate::config::WebhookMethod::Post,
            headers: BTreeMap::new(),
        });
    }

    #[test]
    fn test_last_run_report_deserializes_legacy_json_without_new_fields() {
        let legacy = r#"{
            "started_at": "2026-12-24T03:00:00Z",
            "finished_at": "2026-12-24T03:01:00Z",
            "source_os": "alpine",
            "storage_mode": "local-mirror",
            "status": "success",
            "snapshot_id": "abc12345",
            "uploaded_files": 2,
            "uploaded_bytes": 1024,
            "deleted_files": 0,
            "error": null,
            "stages_ms": {}
        }"#;
        let report: LastRunReport = serde_json::from_str(legacy).expect("legacy json must parse");
        assert_eq!(report.status, "success");
        assert!(report.host_id.is_none());
        assert!(report.failed_stage.is_none());
        assert!(report.services_resumed.is_none());
        assert!(report.service_resume_error.is_none());
    }

    #[test]
    fn test_backup_notifies_stage6_failure_with_local_snapshot_safe_and_services_resumed() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.quiesce.db_dumps.clear();
        cfg.backup.export_docker_volumes = ExportVolumesMode::Never;
        cfg.quiesce.stop_docker_containers = vec!["db".to_string()];
        cfg.repository.host_id = "alpine-nas".to_string();
        // Point cloud mount_root at a nonexistent dir so Stage 6 mount probe fails
        cfg.cloud.enabled = true;
        cfg.cloud.mount_root = tmp.path().join("missing-mount").to_string_lossy().to_string();
        cfg.cloud.target_repo = tmp.path().join("missing-mount/repo").to_string_lossy().to_string();
        enable_webhook_notify(&mut cfg, crate::config::NotifyLevel::All);

        let mock = MockRunner::new();
        mock.allow_bin("restic");
        mock.allow_bin("docker");
        mock.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        mock.push_response("docker info --format {{.DockerRootDir}}", CommandOutput::ok("/var/lib/docker\n"));
        mock.push_response("docker network ls --format {{json .}}", CommandOutput::ok(""));
        mock.push_response("docker ps -aq", CommandOutput::ok(""));
        mock.push_response("docker volume ls --format {{json .}}", CommandOutput::ok(""));
        mock.push_response("docker inspect -f {{.State.Running}} db", CommandOutput::ok("true\n"));
        mock.push_response("docker", CommandOutput::ok("stopped\n"));
        mock.push_response(
            "restic",
            CommandOutput::ok(r#"{"message_type":"summary","snapshot_id":"snap6666","total_files_processed":10}"#),
        );
        mock.push_response("docker", CommandOutput::ok("started\n"));
        mock.push_response("restic", CommandOutput::ok("pruned\n"));
        mock.push_response("restic", CommandOutput::ok("checked\n"));

        let transport = crate::notify::test_support::MockTransport::ok_json("ok");
        let err = run_backup_with_notify(&mock, &cfg, TargetOs::Other, false, false, false, false, Some(&transport))
            .expect_err("Stage 6 must fail when mount is missing");
        let _ = err;

        let saved: LastRunReport = serde_json::from_str(&fs::read_to_string(last_run_path(&cfg)).unwrap()).unwrap();
        assert_eq!(saved.failed_stage.as_deref(), Some("stage6_cloud_sync"));
        assert_eq!(saved.services_resumed, Some(true));
        assert_eq!(saved.snapshot_id.as_deref(), Some("snap6666"));

        let reqs = transport.recorded_requests();
        assert_eq!(reqs.len(), 1);
        let payload: serde_json::Value = serde_json::from_str(&reqs[0].body).unwrap();
        assert_eq!(payload["event"]["severity"], "error");
        assert_eq!(payload["event"]["failed_stage"], "stage6_cloud_sync");
        assert_eq!(payload["event"]["local_snapshot_safe"], true);
        assert_eq!(payload["event"]["services_resumed"], true);
        assert!(payload["summary_text"].as_str().unwrap().contains("alpine-vault sync"));
    }

    #[test]
    fn test_backup_notifies_critical_when_service_resume_fails() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.quiesce.db_dumps.clear();
        cfg.backup.export_docker_volumes = ExportVolumesMode::Never;
        cfg.quiesce.stop_docker_containers = vec!["db".to_string()];
        cfg.repository.host_id = "alpine-nas".to_string();
        cfg.cloud.enabled = false;
        enable_webhook_notify(&mut cfg, crate::config::NotifyLevel::All);

        let mock = MockRunner::new();
        mock.allow_bin("restic");
        mock.allow_bin("docker");
        mock.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        mock.push_response("docker info --format {{.DockerRootDir}}", CommandOutput::ok("/var/lib/docker\n"));
        mock.push_response("docker network ls --format {{json .}}", CommandOutput::ok(""));
        mock.push_response("docker ps -aq", CommandOutput::ok(""));
        mock.push_response("docker volume ls --format {{json .}}", CommandOutput::ok(""));
        mock.push_response("docker inspect -f {{.State.Running}} db", CommandOutput::ok("true\n"));
        mock.push_response("docker", CommandOutput::ok("stopped\n"));
        mock.push_response(
            "restic",
            CommandOutput::ok(r#"{"message_type":"summary","snapshot_id":"snap7777","total_files_processed":10}"#),
        );
        // docker start db fails -> ServiceGuard::resume() returns Err
        mock.push_response("docker", CommandOutput::err(1, "cannot start db"));

        let transport = crate::notify::test_support::MockTransport::ok_json("ok");
        let _ = run_backup_with_notify(&mock, &cfg, TargetOs::Other, true, true, false, false, Some(&transport))
            .expect_err("service resume failure must fail backup");

        let saved: LastRunReport = serde_json::from_str(&fs::read_to_string(last_run_path(&cfg)).unwrap()).unwrap();
        assert_eq!(saved.services_resumed, Some(false));

        let reqs = transport.recorded_requests();
        assert_eq!(reqs.len(), 1);
        let payload: serde_json::Value = serde_json::from_str(&reqs[0].body).unwrap();
        assert_eq!(payload["event"]["severity"], "critical");
        assert!(payload["event"]["remediations"][0].as_str().unwrap().contains("alpine-vault recover-services"));
    }

    #[test]
    fn test_backup_notifies_warning_on_clean_exit_with_stage_warnings_and_skips_when_no_notify() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.quiesce.db_dumps.clear();
        cfg.quiesce.stop_docker_containers.clear();
        cfg.backup.export_docker_volumes = ExportVolumesMode::Auto;
        cfg.cloud.enabled = false;
        enable_webhook_notify(&mut cfg, crate::config::NotifyLevel::All);

        let setup_mock = || {
            let m = MockRunner::new();
            m.allow_bin("restic");
            m.allow_bin("docker");
            m.push_response("hostname", CommandOutput::ok("mac-host\n"));
            m.push_response("restic cat config", CommandOutput::ok("{}\n"));
            // docker in PATH but unreachable -> Stage 2 warning
            m.push_response("docker info", CommandOutput::err(1, "daemon down"));
            m.push_response(
                "restic",
                CommandOutput::ok(r#"{"message_type":"summary","snapshot_id":"snap8888","total_files_processed":5}"#),
            );
            m
        };

        let t1 = crate::notify::test_support::MockTransport::ok_json("ok");
        let rep = run_backup_with_notify(&setup_mock(), &cfg, TargetOs::Other, true, true, false, false, Some(&t1))
            .expect("backup should succeed with warning");
        assert_eq!(rep.status, "success");
        assert!(!rep.warnings.is_empty());
        assert!(rep.warnings[0].starts_with("[Stage 2]"), "warning: {}", rep.warnings[0]);
        let reqs = t1.recorded_requests();
        assert_eq!(reqs.len(), 1);
        let payload: serde_json::Value = serde_json::from_str(&reqs[0].body).unwrap();
        assert_eq!(payload["event"]["severity"], "warning");

        // no_notify = true sends 0 requests
        let t2 = crate::notify::test_support::MockTransport::ok_json("ok");
        run_backup_with_notify(&setup_mock(), &cfg, TargetOs::Other, true, true, false, true, Some(&t2))
            .expect("backup with no_notify should succeed");
        assert!(t2.recorded_requests().is_empty());
    }

    #[test]
    fn test_backup_notification_failure_does_not_fail_backup() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.quiesce.db_dumps.clear();
        cfg.quiesce.stop_docker_containers.clear();
        cfg.backup.export_docker_volumes = ExportVolumesMode::Never;
        cfg.cloud.enabled = false;
        enable_webhook_notify(&mut cfg, crate::config::NotifyLevel::All);

        let mock = MockRunner::new();
        mock.allow_bin("restic");
        mock.push_response("hostname", CommandOutput::ok("alpine-nas\n"));
        mock.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock.push_response("docker info", CommandOutput::err(1, "no docker"));
        mock.push_response(
            "restic",
            CommandOutput::ok(r#"{"message_type":"summary","snapshot_id":"snap9999","total_files_processed":5}"#),
        );

        let failing_transport = crate::notify::test_support::MockTransport::failing(
            crate::notify::TransportError::Network("network unreachable".to_string()),
        );
        let report = run_backup_with_notify(&mock, &cfg, TargetOs::Other, true, true, false, false, Some(&failing_transport))
            .expect("notification error must never fail backup");
        assert_eq!(report.status, "success");
        assert_eq!(failing_transport.recorded_requests().len(), 1);
    }

    #[test]
    fn test_sync_notifies_on_success_and_failure() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.repository.host_id = "alpine-nas".to_string();
        cfg.cloud.enabled = true;
        cfg.cloud.write_probe = false;
        enable_webhook_notify(&mut cfg, crate::config::NotifyLevel::All);

        let mock = MockRunner::new();

        // 1. Success sync
        let t_ok = crate::notify::test_support::MockTransport::ok_json("ok");
        run_sync_with_notify(&mock, &cfg, TargetOs::Other, false, false, None, false, false, Some(&t_ok))
            .expect("sync should succeed");
        assert_eq!(t_ok.recorded_requests().len(), 1);
        let p_ok: serde_json::Value = serde_json::from_str(&t_ok.recorded_requests()[0].body).unwrap();
        assert_eq!(p_ok["event"]["command"], "sync");
        assert_eq!(p_ok["event"]["severity"], "success");

        // 2. no_notify suppresses
        let t_mute = crate::notify::test_support::MockTransport::ok_json("ok");
        run_sync_with_notify(&mock, &cfg, TargetOs::Other, false, false, None, false, true, Some(&t_mute))
            .expect("sync with no_notify should succeed");
        assert!(t_mute.recorded_requests().is_empty());

        // 3. Failure sync notifies Error
        cfg.cloud.mount_root = tmp.path().join("missing-mount").to_string_lossy().to_string();
        cfg.cloud.target_repo = tmp.path().join("missing-mount/repo").to_string_lossy().to_string();
        let t_fail = crate::notify::test_support::MockTransport::ok_json("ok");
        let _ = run_sync_with_notify(&mock, &cfg, TargetOs::Other, false, false, None, false, false, Some(&t_fail))
            .expect_err("sync should fail");
        assert_eq!(t_fail.recorded_requests().len(), 1);
        let p_fail: serde_json::Value = serde_json::from_str(&t_fail.recorded_requests()[0].body).unwrap();
        assert_eq!(p_fail["event"]["severity"], "error");
    }

    #[test]
    fn test_verify_notify_policy_defer_delete_and_critical_classification() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.cloud.enabled = true;
        cfg.cloud.write_probe = false;
        cfg.cloud.defer_delete = true;
        cfg.notify.enabled = true;
        cfg.notify.max_retries = 0;
        cfg.notify.webhook.push(crate::config::WebhookChannelConfig {
            name: "all-wh".to_string(),
            enabled: true,
            min_level: Some(crate::config::NotifyLevel::All),
            url: "https://example.com/all".to_string(),
            method: crate::config::WebhookMethod::Post,
            headers: BTreeMap::new(),
        });
        cfg.notify.webhook.push(crate::config::WebhookChannelConfig {
            name: "crit-wh".to_string(),
            enabled: true,
            min_level: Some(crate::config::NotifyLevel::Critical),
            url: "https://example.com/crit".to_string(),
            method: crate::config::WebhookMethod::Post,
            headers: BTreeMap::new(),
        });

        // First sync local -> remote cleanly, then add an extra stale file on remote
        let setup_mock = MockRunner::new();
        setup_mock.push_response("hostname", CommandOutput::ok("alpine-nas\n"));
        run_sync_with_notify(&setup_mock, &cfg, TargetOs::Other, false, false, None, false, true, None).unwrap();
        write_repo_file(Path::new(&cfg.cloud.target_repo), "data/00/stale_extra_pack", b"stale");

        let make_verify_mock = || {
            let m = MockRunner::new();
            m.allow_bin("restic");
            m.push_response("hostname", CommandOutput::ok("alpine-nas\n"));
            m.push_response("restic check --read-data-subset=5%", CommandOutput::ok("no errors\n"));
            m
        };

        // 1. defer_delete = true + extra_on_remote only + default OnFailure -> 0 notifications
        let t1 = crate::notify::test_support::MockTransport::ok_json("ok");
        run_verify_with_notify(&make_verify_mock(), &cfg, TargetOs::Other, None, false, None, Some(&t1))
            .expect("verify should succeed");
        assert!(t1.recorded_requests().is_empty(), "defer_delete=true extra-only must stay silent under on_failure");

        // 1b. notify_override = Some(true) (--notify) -> sends Success ONLY to all-wh, NOT crit-wh
        let t1b = crate::notify::test_support::MockTransport::ok_json("ok");
        run_verify_with_notify(&make_verify_mock(), &cfg, TargetOs::Other, None, false, Some(true), Some(&t1b))
            .expect("verify --notify should succeed");
        let reqs_1b = t1b.recorded_requests();
        assert_eq!(reqs_1b.len(), 1, "Success must not leak into Critical-only channel");
        assert_eq!(reqs_1b[0].url, "https://example.com/all");
        let p1b: serde_json::Value = serde_json::from_str(&reqs_1b[0].body).unwrap();
        assert_eq!(p1b["event"]["severity"], "success");
        assert!(p1b["summary_text"].as_str().unwrap().contains("sync --prune-remote"));

        // 2. defer_delete = false + extra_on_remote only + OnFailure -> Error sent to all-wh (not crit-wh)
        cfg.cloud.defer_delete = false;
        let t2 = crate::notify::test_support::MockTransport::ok_json("ok");
        run_verify_with_notify(&make_verify_mock(), &cfg, TargetOs::Other, None, false, None, Some(&t2))
            .expect("verify returns report with extra_on_remote");
        let reqs_2 = t2.recorded_requests();
        assert_eq!(reqs_2.len(), 1);
        let p2: serde_json::Value = serde_json::from_str(&reqs_2[0].body).unwrap();
        assert_eq!(p2["event"]["severity"], "error");

        // 3. restic check failure -> Critical sent to BOTH all-wh and crit-wh
        let m_bad = MockRunner::new();
        m_bad.allow_bin("restic");
        m_bad.push_response("hostname", CommandOutput::ok("alpine-nas\n"));
        m_bad.push_response("restic check --read-data-subset=5%", CommandOutput::err(1, "pack corrupted"));
        let t3 = crate::notify::test_support::MockTransport::ok_json("ok");
        let _ = run_verify_with_notify(&m_bad, &cfg, TargetOs::Other, None, false, None, Some(&t3))
            .expect_err("restic check failure must return Err");
        assert_eq!(t3.recorded_requests().len(), 2, "Critical must hit both all-wh and crit-wh");
        let p3: serde_json::Value = serde_json::from_str(&t3.recorded_requests()[0].body).unwrap();
        assert_eq!(p3["event"]["severity"], "critical");

        // 4. Pre-check failure (restic missing) -> Error (NOT Critical)
        let m_missing = MockRunner::new();
        m_missing.allow_bin("unrelated-bin");
        m_missing.push_response("hostname", CommandOutput::ok("alpine-nas\n"));
        let t4 = crate::notify::test_support::MockTransport::ok_json("ok");
        let _ = run_verify_with_notify(&m_missing, &cfg, TargetOs::Other, None, false, None, Some(&t4))
            .expect_err("missing restic must return Err");
        assert_eq!(t4.recorded_requests().len(), 1, "Pre-check Error must only hit all-wh, not crit-wh");
        let p4: serde_json::Value = serde_json::from_str(&t4.recorded_requests()[0].body).unwrap();
        assert_eq!(p4["event"]["severity"], "error");
    }

    #[test]
    fn test_backup_notifies_critical_when_stage3_quiesce_rollback_retains_state_file() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.quiesce.db_dumps.clear();
        cfg.backup.export_docker_volumes = ExportVolumesMode::Never;
        cfg.quiesce.stop_docker_containers = vec!["app".to_string(), "db".to_string()];
        cfg.repository.host_id = "alpine-nas".to_string();
        cfg.cloud.enabled = false;
        enable_webhook_notify(&mut cfg, crate::config::NotifyLevel::All);

        let mock = MockRunner::new();
        mock.allow_bin("restic");
        mock.allow_bin("docker");
        mock.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        mock.push_response("docker info --format {{.DockerRootDir}}", CommandOutput::ok("/var/lib/docker\n"));
        mock.push_response("docker network ls --format {{json .}}", CommandOutput::ok(""));
        mock.push_response("docker ps -aq", CommandOutput::ok(""));
        mock.push_response("docker volume ls --format {{json .}}", CommandOutput::ok(""));
        // Stop 1st container "app" succeeds; stopping 2nd container "db" fails; rollback `docker start app` ALSO fails!
        mock.push_response("docker inspect -f {{.State.Running}} app", CommandOutput::ok("true\n"));
        mock.push_response("docker stop -t 60 app", CommandOutput::ok("app\n"));
        mock.push_response("docker inspect -f {{.State.Running}} db", CommandOutput::ok("true\n"));
        mock.push_response("docker stop -t 60 db", CommandOutput::err(1, "db stop failed"));
        mock.push_response("docker start app", CommandOutput::err(1, "rollback start app failed"));

        let transport = crate::notify::test_support::MockTransport::ok_json("ok");
        let _ = run_backup_with_notify(&mock, &cfg, TargetOs::Other, true, true, false, false, Some(&transport))
            .expect_err("Stage 3 quiesce failure must fail backup");

        let saved: LastRunReport = serde_json::from_str(&fs::read_to_string(last_run_path(&cfg)).unwrap()).unwrap();
        assert_eq!(saved.services_resumed, Some(false), "retained quiesced state file must set services_resumed=Some(false)");
        let reqs = transport.recorded_requests();
        assert_eq!(reqs.len(), 1);
        let payload: serde_json::Value = serde_json::from_str(&reqs[0].body).unwrap();
        assert_eq!(payload["event"]["severity"], "critical");
        assert!(payload["event"]["remediations"][0].as_str().unwrap().contains("alpine-vault recover-services"));
    }

    #[test]
    fn test_sync_lock_contention_notifies_error_and_battery_skip_and_verify_hash_mismatch() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = build_local_mirror_config(&tmp);
        cfg.repository.host_id = "alpine-nas".to_string();
        cfg.cloud.enabled = true;
        cfg.cloud.write_probe = false;
        enable_webhook_notify(&mut cfg, crate::config::NotifyLevel::All);

        // 1. Sync lock contention must emit Error notification with unlock remediation
        let (primary_lock, fallback_lock) = lock_paths(&cfg, TargetOs::Other);
        let _held = FileLock::acquire(&primary_lock, &fallback_lock).expect("acquire test lock");
        let mock = MockRunner::new();
        let t_lock = crate::notify::test_support::MockTransport::ok_json("ok");
        let _ = run_sync_with_notify(&mock, &cfg, TargetOs::Other, false, false, None, false, false, Some(&t_lock))
            .expect_err("sync under held lock must fail");
        assert_eq!(t_lock.recorded_requests().len(), 1);
        let p_lock: serde_json::Value = serde_json::from_str(&t_lock.recorded_requests()[0].body).unwrap();
        assert_eq!(p_lock["event"]["severity"], "error");
        assert!(p_lock["summary_text"].as_str().unwrap().contains("alpine-vault unlock"));
        drop(_held);

        // 2. Battery skip notifies Warning ONLY when notify_on_skip_battery = true
        cfg.backup.skip_on_battery = true;
        let batt_mock = MockRunner::new();
        batt_mock.push_response(
            "pmset -g batt",
            CommandOutput::ok("Now drawing from 'Battery Power'\n -InternalBattery-0\t60%; discharging\n"),
        );
        cfg.notify.notify_on_skip_battery = false;
        let t_batt_off = crate::notify::test_support::MockTransport::ok_json("ok");
        run_backup_with_notify(&batt_mock, &cfg, TargetOs::MacOs, false, false, false, false, Some(&t_batt_off))
            .expect("battery skip off");
        assert!(t_batt_off.recorded_requests().is_empty());

        batt_mock.push_response(
            "pmset -g batt",
            CommandOutput::ok("Now drawing from 'Battery Power'\n -InternalBattery-0\t60%; discharging\n"),
        );
        cfg.notify.notify_on_skip_battery = true;
        let t_batt_on = crate::notify::test_support::MockTransport::ok_json("ok");
        run_backup_with_notify(&batt_mock, &cfg, TargetOs::MacOs, false, false, false, false, Some(&t_batt_on))
            .expect("battery skip on");
        assert_eq!(t_batt_on.recorded_requests().len(), 1);
        let p_batt: serde_json::Value = serde_json::from_str(&t_batt_on.recorded_requests()[0].body).unwrap();
        assert_eq!(p_batt["event"]["severity"], "warning");
        assert_eq!(p_batt["event"]["status_label"], "skipped-battery");

        // 3. Verify hash_mismatched on remote pack -> Critical notification
        run_sync_with_notify(&MockRunner::new(), &cfg, TargetOs::Other, false, false, None, false, true, None).unwrap();
        // Corrupt remote pack with same byte length so size matches but SHA-256 differs
        let pack_rel = "data/00/pack1";
        let local_len = fs::metadata(Path::new(&cfg.repository.local_repo).join(pack_rel)).unwrap().len() as usize;
        fs::write(Path::new(&cfg.cloud.target_repo).join(pack_rel), vec![b'Z'; local_len]).unwrap();
        let vm = MockRunner::new();
        vm.allow_bin("restic");
        vm.push_response("restic check --read-data-subset=5%", CommandOutput::ok("no errors\n"));
        let t_hash = crate::notify::test_support::MockTransport::ok_json("ok");
        run_verify_with_notify(&vm, &cfg, TargetOs::Other, None, true, None, Some(&t_hash))
            .expect("verify returns VerifyReport with hash_mismatched");
        assert_eq!(t_hash.recorded_requests().len(), 1);
        let p_hash: serde_json::Value = serde_json::from_str(&t_hash.recorded_requests()[0].body).unwrap();
        assert_eq!(p_hash["event"]["severity"], "critical");
        assert!(p_hash["summary_text"].as_str().unwrap().contains("sync --verify-existing"));
    }
}
