use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tracing::{debug, info, warn};
use walkdir::WalkDir;

use crate::config::{CloudConfig, VerifyMode};
use crate::platform::{normalize_posix_path, path_is_same_or_under, TargetOs};
use crate::runner::{CommandRunner, CommandSpec};

const STREAM_BUF_SIZE: usize = 256 * 1024;
const PROBE_PREFIX: &str = ".alpine-vault-probe";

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
}

impl VerifyDiff {
    pub fn is_clean(&self) -> bool {
        self.missing_on_remote.is_empty()
            && self.size_mismatched.is_empty()
            && self.hash_mismatched.is_empty()
            && self.extra_on_remote.is_empty()
    }
}

/// Unescapes standard octal escape sequences used in Linux `/proc/mounts`
/// (`\040` space, `\011` tab, `\012` newline, `\134` backslash).
fn unescape_proc_mount_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            match &bytes[i + 1..i + 4] {
                b"040" => {
                    out.push(' ');
                    i += 4;
                    continue;
                }
                b"011" => {
                    out.push('\t');
                    i += 4;
                    continue;
                }
                b"012" => {
                    out.push('\n');
                    i += 4;
                    continue;
                }
                b"134" => {
                    out.push('\\');
                    i += 4;
                    continue;
                }
                _ => {}
            }
        }
        let Some(ch) = raw[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Parses Linux `/proc/mounts` content and returns `true` iff `mount_root` itself
/// or a non-root ancestor is an active mountpoint.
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
        if path_is_same_or_under(&norm_root, &mp) {
            return true;
        }
    }

    false
}

/// Parses macOS `mount` output (`<src> on <mountpoint> (<opts>)`) and returns `true`
/// iff `mount_root` itself or a non-root ancestor is an active non-root mountpoint.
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
        let Some(on_idx) = trimmed.find(" on ") else {
            continue;
        };
        let after_on = &trimmed[on_idx + 4..];
        let Some(opts_idx) = after_on.rfind(" (") else {
            continue;
        };
        let raw_mp = &after_on[..opts_idx];
        let mp = normalize_posix_path(raw_mp);
        if mp.is_empty() || mp == "/" {
            continue;
        }
        if path_is_same_or_under(&norm_root, &mp) {
            return true;
        }
    }

    false
}

struct ProbeGuard<'a> {
    path: &'a Path,
    armed: bool,
}

impl<'a> ProbeGuard<'a> {
    fn new(path: &'a Path) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(self.path);
        }
    }
}

/// Verifies that the CloudDrive2 mountpoint is genuinely mounted, readable, and
/// writable (via a write/read/delete probe file inside `target_repo`).
pub fn verify_cloud_mount_health(
    runner: &dyn CommandRunner,
    os: TargetOs,
    mount_root: &Path,
    target_repo: &Path,
) -> Result<()> {
    if !mount_root.exists() || !mount_root.is_dir() {
        bail!(
            "cloud mount root '{}' does not exist or is not a directory",
            mount_root.display()
        );
    }

    let mount_root_str = mount_root.to_string_lossy();
    if os.is_linux() {
        let content = fs::read_to_string("/proc/mounts")
            .context("failed to read /proc/mounts while verifying CloudDrive2 mount")?;
        if !is_mounted_in_proc_mounts(&content, &mount_root_str) {
            bail!(
                "CloudDrive2 is not mounted at '{}' (no active non-root mount in /proc/mounts); refusing to write into local root disk",
                mount_root.display()
            );
        }
    } else if os == TargetOs::MacOs {
        let out = runner
            .run(&CommandSpec::new("mount"))
            .context("failed to run `mount` to verify macOS CloudDrive2 mount")?;
        if !out.success() {
            bail!(
                "`mount` exited with status {} while checking CloudDrive2 mount: {}",
                out.status_code,
                out.stderr.trim()
            );
        }
        if !is_mounted_in_macos_mount_output(&out.stdout, &mount_root_str) {
            bail!(
                "CloudDrive2 is not mounted at '{}' (no active non-root mount in `mount` output); refusing to write into local root disk",
                mount_root.display()
            );
        }
    }

    // Verify readability on target_repo (or its parent / mount_root if target_repo doesn't exist yet).
    let dir_to_read = if target_repo.exists() {
        target_repo
    } else if let Some(parent) = target_repo.parent().filter(|p| p.exists()) {
        parent
    } else {
        mount_root
    };
    fs::read_dir(dir_to_read).with_context(|| {
        format!(
            "cloud directory '{}' is not readable (FUSE mount may be stale or disconnected)",
            dir_to_read.display()
        )
    })?;

    // Lightweight write / read / delete probe inside target_repo.
    fs::create_dir_all(target_repo).with_context(|| {
        format!(
            "failed to create cloud target repository directory '{}'",
            target_repo.display()
        )
    })?;

    let pid = std::process::id();
    let probe_path = target_repo.join(format!("{PROBE_PREFIX}-{pid}"));
    let payload = format!("alpine-vault-probe-pid-{pid}\n");

    let mut probe_guard = ProbeGuard::new(&probe_path);

    fs::write(&probe_path, payload.as_bytes()).with_context(|| {
        format!(
            "failed to write cloud mount health probe '{}'",
            probe_path.display()
        )
    })?;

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

    probe_guard.disarm();
    fs::remove_file(&probe_path).with_context(|| {
        format!(
            "failed to delete cloud mount health probe '{}'",
            probe_path.display()
        )
    })?;

    info!(
        mount_root = %mount_root.display(),
        target_repo = %target_repo.display(),
        "cloud mount health probe passed"
    );
    Ok(())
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

fn is_ignored_rel_path(rel: &str) -> bool {
    if rel == "locks" || rel.starts_with("locks/") {
        return true;
    }
    let file_name = rel.rsplit('/').next().unwrap_or(rel);
    file_name.starts_with(PROBE_PREFIX)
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
        if name.starts_with(PROBE_PREFIX) {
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

/// Scans `local_repo` and `remote_repo` and builds a deterministic 4-batch sync plan:
/// - Batch 1 (upload): `config`, `keys/*`, `data/*`
/// - Batch 2 (upload): `index/*`, `snapshots/*`, and any other files
/// - Batch 3 (delete): stale remote `snapshots/*`, `index/*`
/// - Batch 4 (delete): stale remote `data/*`, `keys/*` (never `config`)
///
/// Strictly ignores `locks/` and `.alpine-vault-probe*` files on both sides, and
/// refuses to sync an uninitialized/empty local repository (missing `config`) onto
/// a non-empty remote repository.
pub fn plan_sync(local_repo: &Path, remote_repo: &Path) -> Result<SyncPlan> {
    if !local_repo.exists() || !local_repo.is_dir() {
        bail!(
            "local repository '{}' does not exist or is not a directory",
            local_repo.display()
        );
    }

    let local_files = scan_repo_files(local_repo)?;
    let remote_files = if remote_repo.exists() {
        if !remote_repo.is_dir() {
            bail!(
                "remote repository path '{}' exists but is not a directory",
                remote_repo.display()
            );
        }
        scan_repo_files(remote_repo)?
    } else {
        BTreeMap::new()
    };

    if !local_files.contains_key("config") && !remote_files.is_empty() {
        bail!(
            "refusing to sync uninitialized or empty local repository '{}' (missing 'config') onto non-empty remote repository '{}'",
            local_repo.display(),
            remote_repo.display()
        );
    }

    let mut plan = SyncPlan::default();

    for (rel, &local_size) in &local_files {
        match remote_files.get(rel) {
            Some(&remote_size) if remote_size == local_size => {
                plan.skipped_unchanged += 1;
            }
            _ => {
                plan.bytes_to_upload = plan.bytes_to_upload.saturating_add(local_size);
                if rel == "config" || rel.starts_with("keys/") || rel.starts_with("data/") {
                    plan.batch1_upload.push(rel.clone());
                } else {
                    plan.batch2_upload.push(rel.clone());
                }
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
    }

    Ok(finalize_sha256_hex(hasher))
}

fn retry_backoff(base_delay_secs: u64, attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(6);
    Duration::from_secs(base_delay_secs.saturating_mul(1u64 << shift))
}

fn stream_copy_with_hash<F>(
    src_file: &mut File,
    src: &Path,
    mut dst_file: File,
    dst: &Path,
    compute_hash: bool,
    bandwidth_limit_mbps: u64,
    sleep_fn: &mut F,
) -> Result<(u64, Option<String>)>
where
    F: FnMut(Duration),
{
    let mut buf = vec![0u8; STREAM_BUF_SIZE];
    let mut hasher = compute_hash.then(Sha256::new);
    let bytes_per_sec = if bandwidth_limit_mbps > 0 {
        Some((bandwidth_limit_mbps.saturating_mul(1024 * 1024)) as f64)
    } else {
        None
    };

    let start = Instant::now();
    let mut total_written: u64 = 0;

    loop {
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

    dst_file
        .flush()
        .with_context(|| format!("failed to flush remote file '{}'", dst.display()))?;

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

    drop(dst_file);

    Ok((total_written, hasher.map(finalize_sha256_hex)))
}

fn copy_and_verify_file<F>(
    src: &Path,
    dst: &Path,
    verify_mode: VerifyMode,
    bandwidth_limit_mbps: u64,
    sleep_fn: &mut F,
) -> Result<u64>
where
    F: FnMut(Duration),
{
    copy_and_verify_file_with(
        src,
        dst,
        verify_mode,
        bandwidth_limit_mbps,
        sleep_fn,
        sha256_file,
    )
}

fn copy_and_verify_file_with<F, H>(
    src: &Path,
    dst: &Path,
    verify_mode: VerifyMode,
    bandwidth_limit_mbps: u64,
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

    let mut src_file = File::open(src)
        .with_context(|| format!("failed to open local file '{}'", src.display()))?;
    let expected_len = src_file
        .metadata()
        .with_context(|| format!("failed to stat local file '{}'", src.display()))?
        .len();

    let dst_file = File::create(dst)
        .with_context(|| format!("failed to create remote file '{}'", dst.display()))?;

    let result = (|| -> Result<u64> {
        let (total_written, local_hash) = stream_copy_with_hash(
            &mut src_file,
            src,
            dst_file,
            dst,
            verify_mode == VerifyMode::Sha256,
            bandwidth_limit_mbps,
            sleep_fn,
        )?;

        let remote_len = fs::metadata(dst)
            .with_context(|| {
                format!("failed to stat remote file '{}' after upload", dst.display())
            })?
            .len();
        if remote_len != expected_len {
            bail!(
                "remote file size mismatch for '{}': expected {} bytes, got {} bytes",
                dst.display(),
                expected_len,
                remote_len
            );
        }

        if let Some(expected_hash) = local_hash {
            let remote_hash = remote_hash_fn(dst)?;
            if remote_hash != expected_hash {
                bail!(
                    "remote SHA-256 mismatch for '{}': local={} remote={}",
                    dst.display(),
                    expected_hash,
                    remote_hash
                );
            }
        }

        Ok(total_written)
    })();

    if result.is_err() {
        let _ = fs::remove_file(dst);
    }

    result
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
    execute_sync_with_sleep(local_repo, remote_repo, cfg, dry_run, std::thread::sleep)
}

/// Same as [`execute_sync`], accepting a custom sleep callback for deterministic testing.
pub fn execute_sync_with_sleep<F>(
    local_repo: &Path,
    remote_repo: &Path,
    cfg: &CloudConfig,
    dry_run: bool,
    mut sleep_fn: F,
) -> Result<SyncStats>
where
    F: FnMut(Duration),
{
    let plan = plan_sync(local_repo, remote_repo)?;

    if dry_run {
        return Ok(SyncStats {
            uploaded_files: plan.batch1_upload.len() + plan.batch2_upload.len(),
            uploaded_bytes: plan.bytes_to_upload,
            deleted_files: plan.batch3_delete.len() + plan.batch4_delete.len(),
            skipped_files: plan.skipped_unchanged,
        });
    }

    fs::create_dir_all(remote_repo).with_context(|| {
        format!(
            "failed to create remote repository directory '{}'",
            remote_repo.display()
        )
    })?;

    let max_attempts = cfg.max_retries.max(1);
    let mut stats = SyncStats {
        skipped_files: plan.skipped_unchanged,
        ..Default::default()
    };

    // Execute Batch 1 uploads, then Batch 2 uploads.
    for rel in plan.batch1_upload.iter().chain(plan.batch2_upload.iter()) {
        let src = join_rel_posix(local_repo, rel);
        let dst = join_rel_posix(remote_repo, rel);

        let mut succeeded = false;
        let mut last_err = None;

        for attempt in 1..=max_attempts {
            match copy_and_verify_file(
                &src,
                &dst,
                cfg.verify_mode,
                cfg.bandwidth_limit_mbps,
                &mut sleep_fn,
            ) {
                Ok(written) => {
                    stats.uploaded_files += 1;
                    stats.uploaded_bytes = stats.uploaded_bytes.saturating_add(written);
                    debug!(file = %rel, bytes = written, attempt, "uploaded and verified file");
                    succeeded = true;
                    break;
                }
                Err(err) => {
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

    // Only after ALL Batch 1 & Batch 2 uploads succeed, execute Batch 3 & Batch 4 deletions.
    for rel in plan.batch3_delete.iter().chain(plan.batch4_delete.iter()) {
        let dst = join_rel_posix(remote_repo, rel);

        let mut deleted = false;
        let mut last_err = None;

        for attempt in 1..=max_attempts {
            match fs::remove_file(&dst) {
                Ok(()) => {
                    stats.deleted_files += 1;
                    debug!(file = %rel, attempt, "deleted stale remote file");
                    deleted = true;
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    stats.deleted_files += 1;
                    deleted = true;
                    break;
                }
                Err(err) => {
                    warn!(
                        file = %rel,
                        attempt,
                        max_attempts,
                        error = %err,
                        "remote delete attempt failed"
                    );
                    last_err = Some(anyhow::Error::new(err).context(format!(
                        "failed to remove stale remote file '{}'",
                        dst.display()
                    )));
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

    info!(
        uploaded_files = stats.uploaded_files,
        uploaded_bytes = stats.uploaded_bytes,
        deleted_files = stats.deleted_files,
        skipped_files = stats.skipped_files,
        "cloud sync completed"
    );
    Ok(stats)
}

/// Compares `local_repo` against `remote_repo` (ignoring `locks/` and probe files),
/// reporting missing files, size mismatches, extra remote files, and (when
/// `VerifyMode::Sha256`) SHA-256 content mismatches.
pub fn verify_remote_mirror(
    local_repo: &Path,
    remote_repo: &Path,
    verify_mode: VerifyMode,
) -> Result<VerifyDiff> {
    if !local_repo.exists() || !local_repo.is_dir() {
        bail!(
            "local repository '{}' does not exist or is not a directory",
            local_repo.display()
        );
    }

    let local_files = scan_repo_files(local_repo)?;
    let remote_files = if remote_repo.exists() {
        if !remote_repo.is_dir() {
            bail!(
                "remote repository path '{}' exists but is not a directory",
                remote_repo.display()
            );
        }
        scan_repo_files(remote_repo)?
    } else {
        BTreeMap::new()
    };

    let mut diff = VerifyDiff::default();

    for (rel, &local_size) in &local_files {
        diff.checked_files += 1;
        match remote_files.get(rel) {
            None => diff.missing_on_remote.push(rel.clone()),
            Some(&remote_size) if remote_size != local_size => {
                diff.size_mismatched.push(rel.clone());
            }
            Some(_) => {
                if verify_mode == VerifyMode::Sha256 {
                    let local_path = join_rel_posix(local_repo, rel);
                    let remote_path = join_rel_posix(remote_repo, rel);
                    if sha256_file(&local_path)? != sha256_file(&remote_path)? {
                        diff.hash_mismatched.push(rel.clone());
                    }
                }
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
        let diff = verify_remote_mirror(local.path(), remote.path(), VerifyMode::Sha256).unwrap();
        assert!(diff.is_clean(), "expected clean mirror, got: {diff:?}");
        assert_eq!(diff.checked_files, 5);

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

        let cfg = CloudConfig::default();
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

        // Stale remote files that MUST NOT be deleted if upload fails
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
        let size_diff =
            verify_remote_mirror(local.path(), remote.path(), VerifyMode::Size).unwrap();
        assert!(size_diff.is_clean());
        assert_eq!(size_diff.checked_files, 3);

        // SHA-256 mode catches the corrupted file
        let hash_diff =
            verify_remote_mirror(local.path(), remote.path(), VerifyMode::Sha256).unwrap();
        assert!(!hash_diff.is_clean());
        assert_eq!(hash_diff.hash_mismatched, vec!["data/ab/pack1".to_string()]);
        assert!(hash_diff.missing_on_remote.is_empty());
        assert!(hash_diff.size_mismatched.is_empty());
        assert!(hash_diff.extra_on_remote.is_empty());

        // Also verify missing, size mismatch, and extra detection
        fs::remove_file(join_rel_posix(remote.path(), "snapshots/s1")).unwrap();
        write_file(remote.path(), "config", b"short");
        write_file(remote.path(), "data/ff/orphan", b"extra");

        let full_diff =
            verify_remote_mirror(local.path(), remote.path(), VerifyMode::Sha256).unwrap();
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
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
CloudFS /mnt/clouddrive fuse.cloudfs rw,nosuid,nodev,relatime 0 0
CloudFS /mnt/My\\040Cloud\\011Drive fuse.cloudfs rw,relatime 0 0
CloudFS /mnt/slash\\134dir fuse.cloudfs rw,relatime 0 0
";

        assert!(is_mounted_in_proc_mounts(proc_mounts, "/mnt/clouddrive"));
        assert!(is_mounted_in_proc_mounts(
            proc_mounts,
            "/mnt/clouddrive/BaiduNetdisk/repo"
        ));
        assert!(is_mounted_in_proc_mounts(
            proc_mounts,
            "/mnt/My Cloud\tDrive"
        ));
        assert!(is_mounted_in_proc_mounts(
            proc_mounts,
            "/mnt/My Cloud\tDrive/backups/repo"
        ));
        assert!(!is_mounted_in_proc_mounts(proc_mounts, "/mnt/clouddrive2"));
        assert!(!is_mounted_in_proc_mounts(proc_mounts, "/var/backups"));
        assert!(!is_mounted_in_proc_mounts(proc_mounts, "/"));

        let macos_mount = "\
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
devfs on /dev (devfs, local, nobrowse)
clouddrive@macfuse0 on /Volumes/My CloudDrive (macfuse, nodev, nosuid, synchronous)
";

        assert!(is_mounted_in_macos_mount_output(
            macos_mount,
            "/Volumes/My CloudDrive"
        ));
        assert!(is_mounted_in_macos_mount_output(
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
        mock.push_response(
            "mount",
            CommandOutput::ok(format!(
                "/dev/disk3s1s1 on / (apfs, sealed)\nclouddrive@macfuse0 on {mount_root_posix} (macfuse, nodev)\n"
            )),
        );

        verify_cloud_mount_health(&mock, TargetOs::MacOs, &mount_root, &target_repo).unwrap();
        assert!(target_repo.is_dir());

        // Ensure probe file was cleaned up
        let remaining: Vec<_> = fs::read_dir(&target_repo)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(
            remaining.is_empty(),
            "probe file should be removed after health check"
        );

        // Unmounted mount_root must fail
        mock.push_response(
            "mount",
            CommandOutput::ok("/dev/disk3s1s1 on / (apfs, sealed)\n"),
        );
        let err = verify_cloud_mount_health(&mock, TargetOs::MacOs, &mount_root, &target_repo)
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

        let diff = verify_remote_mirror(local.path(), &remote, VerifyMode::Sha256).unwrap();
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
            0,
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
    }
}
