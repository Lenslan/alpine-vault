use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::config::{CompressionMode, RetentionConfig};
use crate::runner::{CommandRunner, CommandSpec};

fn deserialize_null_default<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotInfo {
    pub id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub short_id: String,
    pub time: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub hostname: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub paths: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupOutcome {
    pub snapshot_id: String,
    pub partial_warning: Option<String>,
    pub error_paths: Vec<String>,
    pub total_files_processed: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct BackupRequest {
    pub paths: Vec<String>,
    pub excludes: Vec<String>,
    /// Case-insensitive exclude patterns passed via `restic --iexclude` (used on macOS
    /// case-insensitive APFS so `/Users/Alice` vs `/Users/alice` never bypasses auto-excludes).
    pub iexcludes: Vec<String>,
    pub tags: Vec<String>,
    pub host_id: Option<String>,
    pub one_file_system: bool,
    pub compression: CompressionMode,
    pub pack_size_mib: u32,
    pub allow_partial_backup: bool,
}

#[derive(Debug, Deserialize)]
struct FindResultEntry {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    matches: Vec<FindMatch>,
}

#[derive(Debug, Deserialize)]
struct FindMatch {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    path: String,
}

fn stale_lock_hint(stderr: &str) -> &'static str {
    if stderr.to_lowercase().contains("already locked") {
        " (hint: if a stale lock remains from a crashed run, run 'alpine-vault unlock')"
    } else {
        ""
    }
}

/// Returns `true` if a Restic error represents a fatal repository-open or authentication failure
/// (wrong password, missing key/repository, repository lock, read-only/permission error) where
/// retrying additional metadata discovery fallbacks would only waste time and repeat the failure.
pub fn is_fatal_restic_repo_error(err: &anyhow::Error) -> bool {
    let lower = format!("{err:#}").to_ascii_lowercase();
    lower.contains("wrong password")
        || lower.contains("no key found")
        || lower.contains("is there a repository")
        || lower.contains("repository does not exist")
        || lower.contains("config file does not exist")
        || lower.contains("already locked")
        || lower.contains("read-only")
}

const MAX_ERROR_STDERR_SNIPPET_BYTES: usize = 4096;

fn truncate_stderr_snippet(stderr: &str, max_bytes: usize) -> String {
    let trimmed = stderr.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_string();
    }
    let mut start = trimmed.len().saturating_sub(max_bytes);
    while start < trimmed.len() && !trimmed.is_char_boundary(start) {
        start += 1;
    }
    format!(
        "...(stderr truncated, showing last {} of {} bytes)... {}",
        trimmed.len() - start,
        trimmed.len(),
        &trimmed[start..]
    )
}

fn parse_backup_json_output(stdout: &str, stderr: &str) -> (String, Option<u64>, Vec<String>) {
    let mut snapshot_id: Option<String> = None;
    let mut total_files_processed: Option<u64> = None;
    let mut error_paths: Vec<String> = Vec::new();
    let mut seen_errors: std::collections::HashSet<String> = std::collections::HashSet::new();

    // Official Restic writes `status`/`summary` JSON to stdout and `error` JSON to stderr.
    // Parse both streams so critical error paths are always detected regardless of Restic version.
    for line in stdout.lines().chain(stderr.lines()) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        match val.get("message_type").and_then(|v| v.as_str()) {
            Some("summary") => {
                if let Some(id) = val
                    .get("snapshot_id")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    snapshot_id = Some(id.to_string());
                }
                if let Some(total) = val.get("total_files_processed").and_then(|v| v.as_u64()) {
                    total_files_processed = Some(total);
                }
            }
            Some("error") => {
                if let Some(item) = val
                    .get("item")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if seen_errors.insert(item.to_string()) {
                        error_paths.push(item.to_string());
                    }
                }
            }
            _ => {}
        }
    }

    (
        snapshot_id.unwrap_or_else(|| "unknown".to_string()),
        total_files_processed,
        error_paths,
    )
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResticRuntimeTuning {
    pub gomaxprocs: u32,
    pub gogc: u32,
    pub gomemlimit: Option<String>,
}

/// Wrapper around the official `restic` CLI binary.
///
/// Repository location and password file are always passed via environment variables
/// (`RESTIC_REPOSITORY`, `RESTIC_PASSWORD_FILE`) and never as CLI arguments.
pub struct ResticRepo<'a> {
    runner: &'a dyn CommandRunner,
    repo_path: String,
    password_file: String,
    cache_dir: Option<String>,
    check_tmpdir_base: Option<String>,
    no_cache: bool,
    no_lock: bool,
    timeout_secs: Option<u64>,
    gomaxprocs: Option<u32>,
    gogc: Option<u32>,
    gomemlimit: Option<String>,
}

/// Parses the semantic version `(major, minor, patch)` from `restic version` output,
/// e.g. `"restic 0.17.3 compiled with go1.22..."` -> `Some((0, 17, 3))`.
pub fn parse_restic_version(output: &str) -> Option<(u32, u32, u32)> {
    let mut tokens = output.split_whitespace();
    while let Some(tok) = tokens.next() {
        if tok.eq_ignore_ascii_case("restic") {
            let ver_tok = tokens.next()?.trim_start_matches('v');
            let core = ver_tok.split(['-', '+']).next().unwrap_or(ver_tok);
            let mut parts = core.split('.');
            let major = parts.next()?.parse::<u32>().ok()?;
            let minor = parts.next()?.parse::<u32>().ok()?;
            let patch = match parts.next() {
                Some(p) => p.parse::<u32>().ok()?,
                None => 0,
            };
            return Some((major, minor, patch));
        }
    }
    None
}

/// Returns true when `restic backup` failed because Restic `< 0.17.0` does not recognize `--group-by`.
fn is_unknown_group_by_flag_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("unknown flag") && lower.contains("--group-by")
}

/// Returns true if `repo` looks like a remote Restic backend URI (e.g. `s3:`, `sftp:`, `rest:`, `rclone:`).
fn is_remote_repo(repo: &str) -> bool {
    if repo.contains("://") {
        return true;
    }
    if let Some((scheme, _)) = repo.split_once(':') {
        // Require length >= 2 so Windows drive letters like `C:\...` are treated as local paths.
        return scheme.len() >= 2
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    }
    false
}

impl<'a> ResticRepo<'a> {
    pub fn new(
        runner: &'a dyn CommandRunner,
        repo_path: impl Into<String>,
        password_file: impl Into<String>,
        cache_dir: Option<String>,
    ) -> Self {
        let normalized_cache = cache_dir
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self {
            runner,
            repo_path: repo_path.into(),
            password_file: password_file.into(),
            cache_dir: normalized_cache,
            check_tmpdir_base: None,
            no_cache: false,
            no_lock: false,
            timeout_secs: None,
            gomaxprocs: None,
            gogc: None,
            gomemlimit: None,
        }
    }

    /// Sets a fallback persistent local directory for `restic check` temporary caches
    /// (`TMPDIR`) when `cache_dir` is not explicitly configured, avoiding RAM `/tmp` ENOSPC.
    pub fn with_check_tmpdir_base(mut self, dir: Option<String>) -> Self {
        self.check_tmpdir_base = dir
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self
    }

    pub fn with_no_cache(mut self, no_cache: bool) -> Self {
        self.no_cache = no_cache;
        self
    }

    pub fn with_no_lock(mut self, no_lock: bool) -> Self {
        self.no_lock = no_lock;
        self
    }

    pub fn with_timeout_secs(mut self, timeout_secs: Option<u64>) -> Self {
        self.timeout_secs = timeout_secs.filter(|&s| s > 0);
        self
    }

    pub fn with_gomaxprocs(mut self, procs: u32) -> Self {
        self.gomaxprocs = (procs > 0).then_some(procs);
        self
    }

    pub fn with_gogc(mut self, gogc: u32) -> Self {
        self.gogc = (gogc > 0).then_some(gogc);
        self
    }

    pub fn with_gomemlimit(mut self, limit: Option<String>) -> Self {
        self.gomemlimit = limit
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self
    }

    pub fn with_tuning(self, tuning: &ResticRuntimeTuning) -> Self {
        self.with_gomaxprocs(tuning.gomaxprocs)
            .with_gogc(tuning.gogc)
            .with_gomemlimit(tuning.gomemlimit.clone())
    }

    fn base_cmd(&self) -> CommandSpec {
        let mut cmd = CommandSpec::new("restic")
            .env_remove("RESTIC_PASSWORD")
            .env_remove("RESTIC_PASSWORD_COMMAND")
            .env_remove("RESTIC_REPOSITORY_FILE")
            .env("RESTIC_REPOSITORY", &self.repo_path)
            .env("RESTIC_PASSWORD_FILE", &self.password_file)
            .grace_period_secs(10);
        if let Some(procs) = self.gomaxprocs.filter(|&n| n > 0) {
            cmd = cmd.env("GOMAXPROCS", procs.to_string());
        }
        if let Some(gogc) = self.gogc.filter(|&n| n > 0) {
            cmd = cmd.env("GOGC", gogc.to_string());
        }
        if let Some(ref limit) = self.gomemlimit {
            cmd = cmd.env("GOMEMLIMIT", limit);
        }
        if self.no_cache {
            cmd = cmd.arg("--no-cache");
        } else if let Some(ref dir) = self.cache_dir {
            cmd = cmd.args(["--cache-dir", dir]);
        }
        if self.no_lock {
            cmd = cmd.arg("--no-lock");
        }
        if let Some(secs) = self.timeout_secs {
            cmd = cmd.timeout_secs(secs);
        }
        cmd
    }

    /// Checks whether the Restic repository is initialized by running `restic cat config`.
    ///
    /// Distinguishes an uninitialized repository (`Ok(false)`: exit code 10 or missing-config
    /// stderr) from real operational failures such as wrong password, stale lock, permission
    /// denied, or FUSE I/O errors (`Err(...)`).
    pub fn check_initialized(&self) -> Result<bool> {
        let cmd = self.base_cmd().args(["cat", "config"]);
        let out = self
            .runner
            .run(&cmd)
            .context("failed to execute `restic cat config`")?;
        if out.success() {
            return Ok(true);
        }
        let stderr = out.stderr.trim();
        let stderr_lower = stderr.to_lowercase();
        if out.status_code == 10
            || stderr_lower.contains("is there a repository")
            || stderr_lower.contains("config file does not exist")
            || stderr_lower.contains("repository does not exist")
        {
            return Ok(false);
        }
        let hint = stale_lock_hint(stderr);
        bail!(
            "failed to open Restic repository '{}' (exit {}): {stderr}{hint}",
            self.repo_path,
            out.status_code
        );
    }

    pub fn is_initialized(&self) -> bool {
        self.check_initialized().unwrap_or(false)
    }

    pub fn init(&self) -> Result<()> {
        if !is_remote_repo(&self.repo_path) {
            if let Some(parent) = Path::new(&self.repo_path).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).with_context(|| {
                        format!(
                            "failed to create parent directory '{}' for restic repository",
                            parent.display()
                        )
                    })?;
                }
            }
        }

        let cmd = self.base_cmd().arg("init");
        let out = self
            .runner
            .run(&cmd)
            .context("failed to execute `restic init`")?;
        if !out.success() {
            bail!(
                "restic init failed (exit {}): {}",
                out.status_code,
                out.stderr.trim()
            );
        }
        Ok(())
    }

    fn build_backup_cmd(&self, req: &BackupRequest, include_group_by: bool) -> CommandSpec {
        let mut meta_dir_prefixes: Vec<String> = Vec::new();
        for tag in &req.tags {
            if let Some(raw_meta) = tag.trim().strip_prefix("meta_dir:").map(str::trim) {
                if !raw_meta.is_empty() && raw_meta != "/" {
                    meta_dir_prefixes.push(raw_meta.to_string());
                    // H3: Also pin the canonicalized meta_dir path so errors emitted under a
                    // symlink target (e.g. `/private/var/...` on macOS or `/mnt/data/...`) are
                    // never evicted from the bounded stdout/stderr buffer.
                    if let Ok(canon) = std::fs::canonicalize(raw_meta) {
                        let canon_str = canon.to_string_lossy().into_owned();
                        if !canon_str.is_empty() && canon_str != "/" && canon_str != raw_meta {
                            meta_dir_prefixes.push(canon_str);
                        }
                    }
                }
            }
        }

        let mut cmd = self
            .base_cmd()
            .stream_stderr(true)
            .max_stdout_bytes(4 * 1024 * 1024)
            .priority_stdout_substrings(req.paths.iter().cloned())
            .priority_stdout_prefixes(meta_dir_prefixes)
            .args(["backup", "--json"]);
        if include_group_by {
            cmd = cmd.args(["--group-by", "host,tags"]);
        }
        cmd = cmd.args([
            "--compression",
            req.compression.as_str(),
            "--pack-size",
            &req.pack_size_mib.to_string(),
        ]);

        if req.one_file_system {
            cmd = cmd.arg("--one-file-system");
        }
        if let Some(host) = req
            .host_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            cmd = cmd.args(["--host", host]);
        }
        for tag in req.tags.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
            cmd = cmd.args(["--tag", tag]);
        }
        for exclude in req
            .excludes
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            cmd = cmd.args(["--exclude", exclude]);
        }
        for iexclude in req
            .iexcludes
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            cmd = cmd.args(["--iexclude", iexclude]);
        }
        cmd.arg("--").args(req.paths.iter().cloned())
    }

    pub fn backup(&self, req: &BackupRequest) -> Result<BackupOutcome> {
        if req.paths.is_empty() {
            bail!("restic backup requires at least one path");
        }

        let cmd = self.build_backup_cmd(req, true);
        let mut out = self
            .runner
            .run(&cmd)
            .context("failed to execute `restic backup`")?;

        // R2-B1: `restic backup --group-by` was added in Restic 0.17.0; hosts running Alpine 3.19/3.20
        // or Ubuntu 24.04 ship Restic 0.16.x which exits immediately with `unknown flag: --group-by`.
        // Automatically retry without `--group-by` so 0.16.x hosts succeed cleanly.
        if !out.success() && is_unknown_group_by_flag_error(&out.stderr) {
            tracing::warn!(
                stderr = %out.stderr.trim(),
                "restic < 0.17.0 does not support `restic backup --group-by`; retrying backup without --group-by (upgrade to restic >= 0.17.0 for host+tags parent snapshot grouping)"
            );
            let fallback_cmd = self.build_backup_cmd(req, false);
            out = self
                .runner
                .run(&fallback_cmd)
                .context("failed to execute fallback `restic backup` without --group-by")?;
        }

        let (snapshot_id, total_files_processed, error_paths) =
            parse_backup_json_output(&out.stdout, &out.stderr);

        if out.status_code == 0 {
            return Ok(BackupOutcome {
                snapshot_id,
                partial_warning: None,
                error_paths,
                total_files_processed,
            });
        }

        let stderr_snippet = truncate_stderr_snippet(&out.stderr, MAX_ERROR_STDERR_SNIPPET_BYTES);
        if out.status_code == 3 && req.allow_partial_backup && snapshot_id != "unknown" {
            let warning = format!(
                "restic backup exited with code 3 (partial backup; snapshot created with skipped/unreadable files): {stderr_snippet}"
            );
            tracing::warn!(snapshot_id = %snapshot_id, error_paths = ?error_paths, "{warning}");
            return Ok(BackupOutcome {
                snapshot_id,
                partial_warning: Some(warning),
                error_paths,
                total_files_processed,
            });
        }

        let hint = stale_lock_hint(&out.stderr);
        bail!(
            "restic backup failed (exit {}): {stderr_snippet}{hint}",
            out.status_code
        );
    }

    pub fn unlock(&self) -> Result<String> {
        let cmd = self.base_cmd().arg("unlock").stream_stderr(true);
        let out = self
            .runner
            .run(&cmd)
            .context("failed to execute `restic unlock`")?;
        if !out.success() {
            bail!(
                "restic unlock failed (exit {}): {}",
                out.status_code,
                out.stderr.trim()
            );
        }
        Ok(out.stdout)
    }

    pub fn forget_and_prune(
        &self,
        retention: &RetentionConfig,
        max_unused: &str,
        hostname: Option<&str>,
        retention_tag: Option<&str>,
    ) -> Result<String> {
        if retention.keep_last == 0 && retention.keep_weekly == 0 && retention.keep_monthly == 0 {
            bail!("restic forget --prune refused: retention policy must keep at least 1 snapshot");
        }

        let effective_tag = retention_tag
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("alpine-vault");

        let mut cmd = self
            .base_cmd()
            .stream_stderr(true)
            .max_stdout_bytes(4 * 1024 * 1024)
            .args([
                "forget",
                "--prune",
                "--group-by",
                "host",
                "--tag",
                effective_tag,
            ]);
        if let Some(host) = hostname.map(str::trim).filter(|s| !s.is_empty()) {
            cmd = cmd.args(["--host", host]);
        }
        let max_unused = max_unused.trim();
        if !max_unused.is_empty() {
            cmd = cmd.args(["--max-unused", max_unused]);
        }
        if retention.keep_last > 0 {
            cmd = cmd.args(["--keep-last", &retention.keep_last.to_string()]);
        }
        if retention.keep_weekly > 0 {
            cmd = cmd.args(["--keep-weekly", &retention.keep_weekly.to_string()]);
        }
        if retention.keep_monthly > 0 {
            cmd = cmd.args(["--keep-monthly", &retention.keep_monthly.to_string()]);
        }

        let out = self
            .runner
            .run(&cmd)
            .context("failed to execute `restic forget --prune`")?;
        if !out.success() {
            let stderr = out.stderr.trim();
            let hint = stale_lock_hint(stderr);
            bail!(
                "restic forget --prune failed (exit {}): {stderr}{hint}",
                out.status_code
            );
        }
        Ok(out.stdout)
    }

    fn check_with_cache(&self, subset: &str, use_cache: bool) -> Result<String> {
        let mut cmd = self
            .base_cmd()
            .stream_stderr(true)
            .max_stdout_bytes(4 * 1024 * 1024)
            .arg("check");
        // Keep an RAII temp directory on persistent local storage when running fresh `restic check`
        // (without `--with-cache`), because official Restic creates `restic-check-cache-*` under
        // `$TMPDIR` (default `/tmp`, often a small RAM tmpfs on Alpine) when `--with-cache` is omitted.
        let mut _fresh_check_tmpdir: Option<tempfile::TempDir> = None;
        if use_cache && !self.no_cache {
            cmd = cmd.arg("--with-cache");
        } else if !use_cache && !self.no_cache {
            if let Some(base_dir) = self
                .cache_dir
                .as_deref()
                .or(self.check_tmpdir_base.as_deref())
            {
                let base_path = Path::new(base_dir);
                let repo_prefix = check_tmpdir_prefix_for_repo(&self.repo_path);
                let created_tmp = std::fs::create_dir_all(base_path).ok().and_then(|()| {
                    // M18 / B8: Reclaim stale `.alpine-vault-check-tmp-<repo_hash12>-*` dirs left
                    // by a prior SIGKILL/OOM crash for THIS repository only so concurrent
                    // multi-config `verify` runs sharing a parent/cache dir never wipe each other.
                    sweep_stale_check_tmpdirs(base_path, &repo_prefix);
                    tempfile::Builder::new()
                        .prefix(&repo_prefix)
                        .tempdir_in(base_path)
                        .ok()
                });
                if let Some(tmp_dir) = created_tmp {
                    cmd = cmd.env("TMPDIR", tmp_dir.path().to_string_lossy().into_owned());
                    _fresh_check_tmpdir = Some(tmp_dir);
                } else {
                    tracing::warn!(
                        dir = %base_dir,
                        "could not create temporary restic check directory inside persistent base; leaving TMPDIR inherited"
                    );
                }
            }
        }
        let subset = subset.trim();
        if !subset.is_empty() {
            cmd = cmd.arg(format!("--read-data-subset={subset}"));
        }

        let out = self
            .runner
            .run(&cmd)
            .context("failed to execute `restic check`")?;
        if !out.success() {
            let stderr = out.stderr.trim();
            let hint = stale_lock_hint(stderr);
            bail!(
                "restic check failed (exit {}): {stderr}{hint}",
                out.status_code
            );
        }
        Ok(out.stdout)
    }

    pub fn check(&self, subset: &str) -> Result<String> {
        self.check_with_cache(subset, true)
    }

    /// Runs `restic check` WITHOUT `--with-cache` so explicit `alpine-vault verify` reads fresh
    /// index and tree metadata directly from the repository rather than potentially stale cache.
    pub fn check_fresh(&self, subset: &str) -> Result<String> {
        self.check_with_cache(subset, false)
    }

    pub fn snapshots(&self) -> Result<Vec<SnapshotInfo>> {
        self.snapshots_for_host(None)
    }

    pub fn snapshots_for_host(&self, host: Option<&str>) -> Result<Vec<SnapshotInfo>> {
        let mut cmd = self.base_cmd().args(["snapshots", "--json"]);
        if let Some(h) = host.map(str::trim).filter(|s| !s.is_empty()) {
            cmd = cmd.args(["--host", h]);
        }
        let out = self
            .runner
            .run(&cmd)
            .context("failed to execute `restic snapshots --json`")?;
        if !out.success() {
            bail!(
                "restic snapshots failed (exit {}): {}",
                out.status_code,
                out.stderr.trim()
            );
        }

        let trimmed = out.stdout.trim();
        if trimmed.is_empty() || trimmed == "null" {
            return Ok(Vec::new());
        }

        let parsed: Option<Vec<SnapshotInfo>> = serde_json::from_str(trimmed)
            .context("failed to parse `restic snapshots --json` output")?;
        Ok(parsed.unwrap_or_default())
    }

    /// Resolves `snapshot` (`"latest"`, full ID, short ID, or prefix) in a single
    /// `restic snapshots --json` call and returns both the concrete snapshot ID and the matched
    /// [`SnapshotInfo`] (including `meta_dir:` tags), avoiding a redundant second `snapshots`
    /// round-trip over high-latency FUSE mounts (L4).
    pub fn resolve_snapshot_info(
        &self,
        snapshot: &str,
        host: Option<&str>,
    ) -> Result<(String, Option<SnapshotInfo>)> {
        let trimmed = snapshot.trim();
        let effective_host = host.map(str::trim).filter(|s| !s.is_empty());
        let snaps = self.snapshots_for_host(effective_host)?;
        if let Some(matched) = match_snapshot_info(&snaps, trimmed) {
            return Ok((matched.id.clone(), Some(matched.clone())));
        }
        if trimmed.eq_ignore_ascii_case("latest") {
            if let Some(h) = effective_host {
                bail!(
                    "no snapshots found for host '{h}' in repository '{}'",
                    self.repo_path
                );
            }
        }
        Ok((trimmed.to_string(), None))
    }

    /// Resolves `"latest"` to a concrete snapshot ID (optionally filtered by `host`) so that
    /// multi-step restore operations (`find_paths`, `ls_paths`, `restore`) all pin to the exact
    /// same snapshot even if a concurrent backup adds a newer snapshot mid-restore.
    ///
    /// When `host` is `Some(h)` and no snapshots exist for that host, returns an error.
    /// When `host` is `None` and `snapshots_for_host(None)` yields no snapshots, returns `"latest"`.
    pub fn resolve_snapshot_id(&self, snapshot: &str, host: Option<&str>) -> Result<String> {
        let trimmed = snapshot.trim();
        if trimmed.eq_ignore_ascii_case("latest") {
            let (id, _) = self.resolve_snapshot_info(trimmed, host)?;
            return Ok(id);
        }
        Ok(trimmed.to_string())
    }

    pub fn find_paths(&self, snapshot: &str, pattern: &str) -> Result<Vec<String>> {
        self.find_paths_multi(snapshot, &[pattern])
    }

    /// Runs a single `restic find --json --snapshot <id> -- <patterns...>` query so searching for
    /// both `manifest.json` and `system.json` traverses the snapshot tree only once (L3).
    pub fn find_paths_multi(&self, snapshot: &str, patterns: &[&str]) -> Result<Vec<String>> {
        let snapshot = snapshot.trim();
        if snapshot.is_empty() {
            bail!("restic find requires a non-empty snapshot ID");
        }
        let cleaned: Vec<&str> = patterns
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .collect();
        if cleaned.is_empty() {
            bail!("restic find requires at least one non-empty pattern");
        }

        let mut cmd = self
            .base_cmd()
            .max_stdout_bytes(16 * 1024 * 1024)
            .args(["find", "--json", "--snapshot", snapshot, "--"]);
        for pat in cleaned {
            cmd = cmd.arg(pat);
        }
        let out = self
            .runner
            .run(&cmd)
            .with_context(|| format!("failed to execute `restic find` for snapshot '{snapshot}'"))?;
        if !out.success() {
            bail!(
                "restic find '{snapshot}' failed (exit {}): {}",
                out.status_code,
                out.stderr.trim()
            );
        }

        let trimmed = out.stdout.trim();
        if trimmed.is_empty() || trimmed == "null" {
            return Ok(Vec::new());
        }

        let entries: Option<Vec<FindResultEntry>> = serde_json::from_str(trimmed)
            .context("failed to parse `restic find --json` output")?;
        let mut paths = Vec::new();
        for entry in entries.unwrap_or_default() {
            for m in entry.matches {
                if !m.path.is_empty() {
                    paths.push(m.path);
                }
            }
        }
        Ok(paths)
    }

    pub fn ls_paths(&self, snapshot: &str) -> Result<Vec<String>> {
        let snapshot = snapshot.trim();
        if snapshot.is_empty() {
            bail!("restic ls requires a non-empty snapshot ID");
        }

        let cmd = self
            .base_cmd()
            .max_stdout_bytes(16 * 1024 * 1024)
            .args(["ls", "--", snapshot]);
        let out = self
            .runner
            .run(&cmd)
            .with_context(|| format!("failed to execute `restic ls {snapshot}`"))?;
        if !out.success() {
            bail!(
                "restic ls '{snapshot}' failed (exit {}): {}",
                out.status_code,
                out.stderr.trim()
            );
        }

        let paths = out
            .stdout
            .lines()
            .map(|line| line.trim_end_matches('\r'))
            .filter(|line| line.starts_with('/'))
            .map(ToString::to_string)
            .collect();
        Ok(paths)
    }

    /// Streams `restic ls -- <snapshot>` using O(1) suffix filtering to retain only metadata
    /// marker paths (`*/manifest.json` and `*/system.json`), preventing early `/etc/...` or
    /// `/home/...` metadata paths from being evicted behind massive `/usr`/`/var` listings.
    pub fn ls_meta_marker_paths(&self, snapshot: &str) -> Result<Vec<String>> {
        let snapshot = snapshot.trim();
        if snapshot.is_empty() {
            bail!("restic ls requires a non-empty snapshot ID");
        }

        let cmd = self
            .base_cmd()
            .stdout_line_suffix_filter(["/manifest.json", "/system.json"])
            .args(["ls", "--", snapshot]);
        let out = self
            .runner
            .run(&cmd)
            .with_context(|| format!("failed to execute `restic ls {snapshot}`"))?;
        if !out.success() {
            bail!(
                "restic ls '{snapshot}' failed (exit {}): {}",
                out.status_code,
                out.stderr.trim()
            );
        }

        let paths = out
            .stdout
            .lines()
            .map(|line| line.trim_end_matches('\r'))
            .filter(|line| {
                line.starts_with('/')
                    && (line.ends_with("/manifest.json") || line.ends_with("/system.json"))
            })
            .map(ToString::to_string)
            .collect();
        Ok(paths)
    }

    /// Looks up the `meta_dir:<path>` tag recorded on `snapshot` (or the last snapshot when
    /// `snapshot == "latest"`), optionally filtered by `host`, propagating fatal repository/auth
    /// errors (`wrong password`, missing repo, stale lock) immediately.
    pub fn snapshot_meta_dir_tag_checked(
        &self,
        snapshot: &str,
        host: Option<&str>,
    ) -> Result<Option<String>> {
        let snapshot = snapshot.trim();
        if snapshot.is_empty() {
            return Ok(None);
        }
        let snaps = match self.snapshots_for_host(host) {
            Ok(s) => s,
            Err(err) if is_fatal_restic_repo_error(&err) => return Err(err),
            Err(_) => return Ok(None),
        };
        let Some(matched) = match_snapshot_info(&snaps, snapshot) else {
            return Ok(None);
        };

        Ok(snapshot_info_meta_dir_tag(matched))
    }

    /// Looks up the `meta_dir:<path>` tag recorded on `snapshot` (or the last snapshot when
    /// `snapshot == "latest"`), optionally filtered by `host`, enabling O(1) metadata discovery
    /// without `restic ls`.
    pub fn snapshot_meta_dir_tag(&self, snapshot: &str, host: Option<&str>) -> Option<String> {
        self.snapshot_meta_dir_tag_checked(snapshot, host)
            .ok()
            .flatten()
    }

    pub fn restore(&self, snapshot: &str, target: &Path, includes: &[String]) -> Result<()> {
        self.restore_with_excludes(snapshot, target, includes, &[])
    }

    pub fn restore_with_excludes(
        &self,
        snapshot: &str,
        target: &Path,
        includes: &[String],
        excludes: &[String],
    ) -> Result<()> {
        let snapshot = snapshot.trim();
        if snapshot.is_empty() {
            bail!("restic restore requires a non-empty snapshot ID");
        }

        let target_str = target.to_string_lossy().into_owned();
        let mut cmd = self
            .base_cmd()
            .stream_stderr(true)
            .max_stdout_bytes(4 * 1024 * 1024)
            .args(["restore", "--target", &target_str]);
        for inc in includes.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
            cmd = cmd.args(["--include", inc]);
        }
        for ex in excludes.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
            cmd = cmd.args(["--exclude", ex]);
        }
        cmd = cmd.args(["--", snapshot]);

        let out = self
            .runner
            .run(&cmd)
            .with_context(|| format!("failed to execute `restic restore {snapshot}`"))?;
        if !out.success() {
            let stderr = out.stderr.trim();
            let hint = stale_lock_hint(stderr);
            bail!(
                "restic restore '{snapshot}' failed (exit {}): {stderr}{hint}",
                out.status_code
            );
        }
        Ok(())
    }
}

/// Escapes Restic glob metacharacters (`\`, `*`, `?`, `[`) in a literal snapshot/host path so
/// paths containing literal brackets or wildcards (e.g. `/Users/alice/Documents/[2025]`) match
/// literally when passed to `restic restore --include`/`--exclude` or `restic backup --exclude` (H7/H1).
pub fn escape_restic_pattern(literal_path: &str) -> String {
    let bytes = literal_path.as_bytes();
    let is_windows_drive = bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':';
    let (prefix, rest) = if let Some(after) = literal_path.strip_prefix("/?/") {
        ("/?/", after)
    } else if let Some(after) = literal_path.strip_prefix(r"\\?\") {
        (r"\\?\", after)
    } else {
        ("", literal_path)
    };
    let treat_backslash_as_sep = is_windows_drive || !prefix.is_empty();
    let mut out = String::with_capacity(literal_path.len());
    out.push_str(prefix);
    for ch in rest.chars() {
        match ch {
            '\\' if !treat_backslash_as_sep => {
                out.push('\\');
                out.push(ch);
            }
            '*' | '?' | '[' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Computes a per-repository temp directory prefix `.alpine-vault-check-tmp-<hash12>-` so
/// concurrent `verify` processes on distinct configs sharing a parent/cache dir never sweep
/// each other's active `restic check` `TMPDIR` (B8).
fn check_tmpdir_prefix_for_repo(repo_path: &str) -> String {
    use sha2::{Digest, Sha256};
    let norm = crate::platform::normalize_posix_path(repo_path);
    let mut hasher = Sha256::new();
    hasher.update(norm.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(12);
    for byte in &digest[..6] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    format!(".alpine-vault-check-tmp-{hex}-")
}

/// Removes leftover `prefix*` directories under `base_path` left behind by an
/// earlier `SIGKILL`/OOM crash during `restic check` (M18 / B8).
fn sweep_stale_check_tmpdirs(base_path: &Path, prefix: &str) {
    let Ok(entries) = std::fs::read_dir(base_path) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.starts_with(prefix) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() && !meta.file_type().is_symlink() {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

/// Extracts the `meta_dir:<path>` tag value from a [`SnapshotInfo`], if present.
pub fn snapshot_info_meta_dir_tag(info: &SnapshotInfo) -> Option<String> {
    info.tags.iter().find_map(|tag| {
        tag.strip_prefix("meta_dir:")
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToString::to_string)
    })
}

/// Matches a requested snapshot selector (`"latest"`, full ID, `short_id`, or ID prefix) against a
/// slice returned by `restic snapshots --json`.
fn match_snapshot_info<'a>(snaps: &'a [SnapshotInfo], snapshot: &str) -> Option<&'a SnapshotInfo> {
    let trimmed = snapshot.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("latest") {
        snaps.last()
    } else {
        snaps.iter().find(|s| {
            s.id == trimmed
                || (!s.short_id.is_empty() && s.short_id == trimmed)
                || s.id.starts_with(trimmed)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{CommandOutput, MockRunner};

    #[test]
    fn test_restic_uses_env_vars_never_password_in_args() {
        let mock = MockRunner::new();
        mock.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock.push_response(
            "restic check --with-cache --read-data-subset=5%",
            CommandOutput::ok("no errors\n"),
        );
        mock.push_response(
            "restic ls -- latest",
            CommandOutput::ok("snapshot abcdef12 of [/etc] at 2026-01-01:\n/etc\n/etc/hosts\n"),
        );

        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("nested").join("repo");
        let repo_str = repo_dir.to_string_lossy().into_owned();
        let pw_file = "/etc/alpine-vault/restic.key";

        let repo = ResticRepo::new(&mock, &repo_str, pw_file, Some("   ".into()));
        assert!(repo.is_initialized());
        repo.init().unwrap();
        assert!(repo_dir.parent().unwrap().exists());
        assert_eq!(repo.check("5%").unwrap(), "no errors\n");
        assert_eq!(
            repo.ls_paths("latest").unwrap(),
            vec!["/etc".to_string(), "/etc/hosts".to_string()]
        );
        assert!(repo.ls_paths("   ").is_err());

        let calls = mock.calls();
        assert_eq!(calls.len(), 4);
        for call in &calls {
            assert_eq!(call.program, "restic");
            assert!(call
                .envs
                .contains(&("RESTIC_REPOSITORY".to_string(), repo_str.clone())));
            assert!(call
                .envs
                .contains(&("RESTIC_PASSWORD_FILE".to_string(), pw_file.to_string())));
            for arg in &call.args {
                assert!(
                    !arg.contains("password"),
                    "password flag must never appear in CLI args: {:?}",
                    call.args
                );
                assert!(
                    !arg.contains(pw_file),
                    "password file path must never appear in CLI args: {:?}",
                    call.args
                );
                assert_ne!(arg, "--cache-dir", "whitespace cache_dir should be treated as None");
            }
        }
    }

    #[test]
    fn test_restic_backup_builds_flags_and_parses_snapshot_id() {
        let mock = MockRunner::new();
        let ndjson = concat!(
            r#"{"message_type":"status","percent_done":0.5}"#,
            "\n",
            r#"{"message_type":"summary","files_new":12,"total_files_processed":42,"snapshot_id":"deadbeef12345678"}"#,
            "\n"
        );
        mock.push_response("restic", CommandOutput::ok(ndjson));

        let repo = ResticRepo::new(&mock, "/var/backups/repo", "/etc/alpine-vault/restic.key", None)
            .with_timeout_secs(Some(7200));
        let req = BackupRequest {
            paths: vec!["/etc".into(), "/var/data".into()],
            excludes: vec!["/tmp".into(), "   ".into(), "*.log".into()],
            iexcludes: vec![],
            tags: vec!["alpine-vault".into(), "".into(), "scheduled".into()],
            host_id: Some("alpine-prod-01".into()),
            one_file_system: true,
            compression: CompressionMode::Max,
            pack_size_mib: 64,
            allow_partial_backup: true,
        };

        let outcome = repo.backup(&req).unwrap();
        assert_eq!(outcome.snapshot_id, "deadbeef12345678");
        assert!(outcome.partial_warning.is_none());
        assert!(outcome.error_paths.is_empty());
        assert_eq!(outcome.total_files_processed, Some(42));

        let calls = mock.calls();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].stream_stderr);
        assert_eq!(calls[0].max_stdout_bytes, Some(4 * 1024 * 1024));
        assert_eq!(calls[0].timeout_secs, Some(7200));
        assert_eq!(
            calls[0].args,
            vec![
                "backup",
                "--json",
                "--group-by",
                "host,tags",
                "--compression",
                "max",
                "--pack-size",
                "64",
                "--one-file-system",
                "--host",
                "alpine-prod-01",
                "--tag",
                "alpine-vault",
                "--tag",
                "scheduled",
                "--exclude",
                "/tmp",
                "--exclude",
                "*.log",
                "--",
                "/etc",
                "/var/data",
            ]
        );

        // Summary without snapshot_id falls back to "unknown"
        mock.push_response("restic", CommandOutput::ok(r#"{"message_type":"summary"}"#));
        assert_eq!(repo.backup(&req).unwrap().snapshot_id, "unknown");

        // Empty paths must fail without invoking runner
        let empty_req = BackupRequest {
            paths: vec![],
            ..req
        };
        assert!(repo.backup(&empty_req).is_err());
    }

    #[test]
    fn test_restic_backup_exit_code_3_partial_and_stale_lock_hint() {
        let mock = MockRunner::new();
        let repo = ResticRepo::new(&mock, "/var/backups/repo", "/etc/alpine-vault/restic.key", None);
        let req = BackupRequest {
            paths: vec!["/etc".into()],
            excludes: vec![],
            iexcludes: vec![],
            tags: vec!["alpine-vault".into()],
            host_id: None,
            one_file_system: true,
            compression: CompressionMode::Auto,
            pack_size_mib: 64,
            allow_partial_backup: true,
        };

        // Exit code 3 with valid snapshot_id & allow_partial_backup=true -> Ok with partial_warning and parsed error_paths
        mock.push_response(
            "restic",
            CommandOutput {
                status_code: 3,
                stdout: concat!(
                    r#"{"message_type":"error","error":{"message":"permission denied"},"during":"archival","item":"/var/run/sock"}"#,
                    "\n",
                    r#"{"message_type":"summary","total_files_processed":100,"snapshot_id":"partial12345678"}"#,
                    "\n"
                )
                .to_string(),
                stderr: "open /var/run/sock: permission denied\n".to_string(),
            },
        );
        let outcome = repo.backup(&req).expect("partial backup should succeed");
        assert_eq!(outcome.snapshot_id, "partial12345678");
        assert_eq!(outcome.total_files_processed, Some(100));
        assert_eq!(outcome.error_paths, vec!["/var/run/sock".to_string()]);
        assert!(outcome
            .partial_warning
            .as_deref()
            .is_some_and(|w| w.contains("code 3") && w.contains("permission denied")));

        // Exit code 3 with allow_partial_backup=false -> Err
        let strict_req = BackupRequest {
            allow_partial_backup: false,
            ..req.clone()
        };
        mock.push_response(
            "restic",
            CommandOutput {
                status_code: 3,
                stdout: r#"{"message_type":"summary","snapshot_id":"partial12345678"}"#.to_string(),
                stderr: "unreadable file".to_string(),
            },
        );
        assert!(repo.backup(&strict_req).is_err());

        // Exit code 3 with snapshot_id == "unknown" -> Err even when allow_partial_backup=true
        mock.push_response("restic", CommandOutput::err(3, "no snapshot created"));
        assert!(repo.backup(&req).is_err());

        // Stale lock error includes actionable unlock hint
        mock.push_response(
            "restic",
            CommandOutput::err(1, "unable to create lock in backend: repository is already locked exclusively"),
        );
        let lock_err = repo.backup(&req).unwrap_err();
        assert!(lock_err.to_string().contains("alpine-vault unlock"));
    }

    #[test]
    fn test_restic_unlock_and_find_paths() {
        let mock = MockRunner::new();
        mock.push_response("restic unlock", CommandOutput::ok("successfully removed locks\n"));
        mock.push_response(
            "restic find --json --snapshot abc123 -- manifest.json",
            CommandOutput::ok(
                r#"[
                    {
                        "hits": 2,
                        "snapshot": "abc123",
                        "matches": [
                            {"path": "/var/backups/alpine-vault/meta/manifest.json"},
                            {"path": "/srv/other/manifest.json"}
                        ]
                    },
                    {
                        "hits": 0,
                        "snapshot": "abc123",
                        "matches": null
                    }
                ]"#,
            ),
        );
        mock.push_response(
            "restic find --json --snapshot abc123 -- missing.json",
            CommandOutput::ok("null\n"),
        );

        let repo = ResticRepo::new(&mock, "/var/backups/repo", "/etc/alpine-vault/restic.key", None);
        assert_eq!(repo.unlock().unwrap(), "successfully removed locks\n");

        let paths = repo.find_paths("abc123", "manifest.json").unwrap();
        assert_eq!(
            paths,
            vec![
                "/var/backups/alpine-vault/meta/manifest.json".to_string(),
                "/srv/other/manifest.json".to_string(),
            ]
        );
        assert!(repo.find_paths("abc123", "missing.json").unwrap().is_empty());
        assert!(repo.find_paths("   ", "manifest.json").is_err());
        assert!(repo.find_paths("abc123", "   ").is_err());

        let calls = mock.calls();
        assert_eq!(calls[0].args, vec!["unlock"]);
        assert!(calls[0].stream_stderr);
    }

    #[test]
    fn test_restic_forget_passes_max_unused_and_retention() {
        let mock = MockRunner::new();
        mock.push_response("restic", CommandOutput::ok("pruned\n"));

        let repo = ResticRepo::new(&mock, "/var/backups/repo", "/etc/alpine-vault/restic.key", None);
        let retention = RetentionConfig {
            keep_last: 4,
            keep_weekly: 4,
            keep_monthly: 1,
        };
        let out = repo
            .forget_and_prune(&retention, "10%", Some("alpine-node-01"), None)
            .unwrap();
        assert_eq!(out, "pruned\n");

        let calls = mock.calls();
        assert!(calls[0].stream_stderr);
        assert_eq!(
            calls[0].args,
            vec![
                "forget",
                "--prune",
                "--group-by",
                "host",
                "--tag",
                "alpine-vault",
                "--host",
                "alpine-node-01",
                "--max-unused",
                "10%",
                "--keep-last",
                "4",
                "--keep-weekly",
                "4",
                "--keep-monthly",
                "1",
            ]
        );

        // Zero retention values and None hostname are omitted; whitespace retention_tag falls back to "alpine-vault"
        let partial_retention = RetentionConfig {
            keep_last: 2,
            keep_weekly: 0,
            keep_monthly: 0,
        };
        repo.forget_and_prune(&partial_retention, "unlimited", None, Some("   "))
            .unwrap();
        assert_eq!(
            mock.calls()[1].args,
            vec![
                "forget",
                "--prune",
                "--group-by",
                "host",
                "--tag",
                "alpine-vault",
                "--max-unused",
                "unlimited",
                "--keep-last",
                "2",
            ]
        );

        // Custom retention_tag isolates retention for multi-config setups sharing a repository
        repo.forget_and_prune(&partial_retention, "10%", Some("alpine-node-01"), Some("db-tier"))
            .unwrap();
        assert_eq!(
            mock.calls()[2].args,
            vec![
                "forget",
                "--prune",
                "--group-by",
                "host",
                "--tag",
                "db-tier",
                "--host",
                "alpine-node-01",
                "--max-unused",
                "10%",
                "--keep-last",
                "2",
            ]
        );

        // All-zero retention is refused before invoking restic
        let zero_retention = RetentionConfig {
            keep_last: 0,
            keep_weekly: 0,
            keep_monthly: 0,
        };
        assert!(repo
            .forget_and_prune(&zero_retention, "10%", None, None)
            .is_err());
        assert_eq!(mock.calls().len(), 3);

        // Stale lock hint on forget_and_prune failure
        mock.push_response(
            "restic",
            CommandOutput::err(1, "repository is already locked by PID 42"),
        );
        let err = repo
            .forget_and_prune(&partial_retention, "10%", Some("alpine-node-01"), None)
            .unwrap_err();
        assert!(err.to_string().contains("alpine-vault unlock"));
    }

    #[test]
    fn test_restic_snapshots_parses_json_and_null() {
        let mock = MockRunner::new();
        mock.push_response(
            "restic snapshots --json",
            CommandOutput::ok(
                r#"[
                    {
                        "id": "1111111111111111",
                        "short_id": "11111111",
                        "time": "2026-12-18T02:00:00Z",
                        "hostname": "alpine-box",
                        "paths": ["/etc", "/var/backups/meta"],
                        "tags": ["alpine-vault"]
                    },
                    {
                        "id": "2222222222222222",
                        "short_id": null,
                        "time": "2026-12-17T02:00:00Z",
                        "hostname": null,
                        "paths": null,
                        "tags": null
                    }
                ]"#,
            ),
        );
        mock.push_response("restic snapshots --json", CommandOutput::ok("null\n"));
        mock.push_response("restic snapshots --json", CommandOutput::ok("   \n"));

        let repo = ResticRepo::new(&mock, "/var/backups/repo", "/etc/alpine-vault/restic.key", None);

        let snaps = repo.snapshots().unwrap();
        assert_eq!(snaps.len(), 2);
        assert_eq!(snaps[0].id, "1111111111111111");
        assert_eq!(snaps[0].short_id, "11111111");
        assert_eq!(snaps[0].hostname, "alpine-box");
        assert_eq!(snaps[0].paths, vec!["/etc", "/var/backups/meta"]);
        assert_eq!(snaps[0].tags, vec!["alpine-vault"]);
        assert_eq!(snaps[1].id, "2222222222222222");
        assert_eq!(snaps[1].short_id, "");
        assert_eq!(snaps[1].hostname, "");
        assert!(snaps[1].paths.is_empty());
        assert!(snaps[1].tags.is_empty());

        assert!(repo.snapshots().unwrap().is_empty());
        assert!(repo.snapshots().unwrap().is_empty());
    }

    #[test]
    fn test_restic_restore_passes_includes_and_cache_dir() {
        let mock = MockRunner::new();
        let repo = ResticRepo::new(
            &mock,
            "/mnt/clouddrive/repo",
            "/etc/alpine-vault/restic.key",
            Some("/var/cache/alpine-vault".into()),
        );

        let includes = vec!["/etc/nginx".to_string(), "/var/www".to_string()];
        repo.restore("latest", Path::new("/tmp/restore-target"), &includes)
            .unwrap();

        // Empty snapshot rejected before invoking restic
        assert!(repo
            .restore("   ", Path::new("/tmp/restore-target"), &includes)
            .is_err());

        let calls = mock.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].program, "restic");
        assert_eq!(
            calls[0].args,
            vec![
                "--cache-dir",
                "/var/cache/alpine-vault",
                "restore",
                "--target",
                "/tmp/restore-target",
                "--include",
                "/etc/nginx",
                "--include",
                "/var/www",
                "--",
                "latest",
            ]
        );
        assert!(calls[0].envs.contains(&(
            "RESTIC_REPOSITORY".to_string(),
            "/mnt/clouddrive/repo".to_string()
        )));
        assert!(calls[0].envs.contains(&(
            "RESTIC_PASSWORD_FILE".to_string(),
            "/etc/alpine-vault/restic.key".to_string()
        )));
    }

    #[test]
    fn test_restic_restore_with_excludes_and_snapshot_meta_dir_tag() {
        let mock = MockRunner::new();
        let repo = ResticRepo::new(&mock, "/var/backups/repo", "/etc/alpine-vault/restic.key", None);

        let includes = vec!["/etc".to_string()];
        let excludes = vec![
            "/etc/shadow".to_string(),
            "   ".to_string(),
            "/etc/gshadow".to_string(),
        ];
        repo.restore_with_excludes("latest", Path::new("/tmp/out"), &includes, &excludes)
            .unwrap();

        let calls = mock.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].args,
            vec![
                "restore",
                "--target",
                "/tmp/out",
                "--include",
                "/etc",
                "--exclude",
                "/etc/shadow",
                "--exclude",
                "/etc/gshadow",
                "--",
                "latest",
            ]
        );

        let snaps_json = r#"[
            {
                "id": "aaaa111122223333",
                "short_id": "aaaa1111",
                "time": "2026-12-18T02:00:00Z",
                "hostname": "host-a",
                "paths": ["/"],
                "tags": ["alpine-vault", "meta_dir:/opt/custom/meta"]
            },
            {
                "id": "bbbb444455556666",
                "short_id": "bbbb4444",
                "time": "2026-12-19T02:00:00Z",
                "hostname": "host-b",
                "paths": ["/Users/alice"],
                "tags": ["alpine-vault", "meta_dir:/Users/alice/.local/share/alpine-vault/meta"]
            }
        ]"#;
        mock.push_response("restic snapshots --json", CommandOutput::ok(snaps_json));
        mock.push_response("restic snapshots --json", CommandOutput::ok(snaps_json));
        mock.push_response("restic snapshots --json", CommandOutput::ok(snaps_json));
        mock.push_response("restic snapshots --json", CommandOutput::ok(snaps_json));

        assert_eq!(
            repo.snapshot_meta_dir_tag("latest", None).as_deref(),
            Some("/Users/alice/.local/share/alpine-vault/meta")
        );
        assert_eq!(
            repo.snapshot_meta_dir_tag("aaaa1111", None).as_deref(),
            Some("/opt/custom/meta")
        );
        assert_eq!(
            repo.snapshot_meta_dir_tag("aaaa111122223333", None).as_deref(),
            Some("/opt/custom/meta")
        );
        assert_eq!(repo.snapshot_meta_dir_tag("nonexistent", None), None);
        assert_eq!(repo.snapshot_meta_dir_tag("   ", None), None);

        // Multi-host snapshot resolution and host-filtered meta_dir tag lookup
        let host_a_json = r#"[
            {
                "id": "aaaa111122223333",
                "short_id": "aaaa1111",
                "time": "2026-12-18T02:00:00Z",
                "hostname": "host-a",
                "paths": ["/"],
                "tags": ["alpine-vault", "meta_dir:/opt/custom/meta"]
            }
        ]"#;
        mock.push_response(
            "restic snapshots --json --host host-a",
            CommandOutput::ok(host_a_json),
        );
        mock.push_response(
            "restic snapshots --json --host host-a",
            CommandOutput::ok(host_a_json),
        );
        mock.push_response(
            "restic snapshots --json --host ghost-host",
            CommandOutput::ok("[]\n"),
        );

        assert_eq!(
            repo.resolve_snapshot_id("latest", Some("host-a")).unwrap(),
            "aaaa111122223333"
        );
        assert_eq!(
            repo.snapshot_meta_dir_tag("latest", Some("host-a"))
                .as_deref(),
            Some("/opt/custom/meta")
        );
        let missing_err = repo
            .resolve_snapshot_id("latest", Some("ghost-host"))
            .unwrap_err();
        assert!(missing_err.to_string().contains("ghost-host"));
        // Concrete snapshot ID or empty host does not query restic snapshots
        assert_eq!(
            repo.resolve_snapshot_id("aaaa1111", Some("host-a")).unwrap(),
            "aaaa1111"
        );
        assert_eq!(repo.resolve_snapshot_id("latest", None).unwrap(), "latest");
    }

    #[test]
    fn test_restic_no_cache_overrides_cache_dir_and_sets_timeout() {
        let mock = MockRunner::new();
        mock.push_response(
            "restic --no-cache snapshots --json",
            CommandOutput::ok("[]\n"),
        );

        let repo = ResticRepo::new(
            &mock,
            "/mnt/clouddrive/repo",
            "/etc/alpine-vault/restic.key",
            Some("/var/cache/alpine-vault".into()),
        )
        .with_no_cache(true)
        .with_timeout_secs(Some(300));

        assert!(repo.snapshots().unwrap().is_empty());
        let calls = mock.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].args, vec!["--no-cache", "snapshots", "--json"]);
        assert!(!calls[0].args.iter().any(|a| a == "--cache-dir"));
        assert_eq!(calls[0].timeout_secs, Some(300));

        // timeout_secs Some(0) is treated as None
        let repo_no_timeout = ResticRepo::new(&mock, "/r", "/k", None).with_timeout_secs(Some(0));
        mock.push_response("restic snapshots --json", CommandOutput::ok("[]\n"));
        assert!(repo_no_timeout.snapshots().unwrap().is_empty());
        assert_eq!(mock.calls()[1].timeout_secs, None);
        assert_eq!(mock.calls()[1].grace_period_secs, Some(10));
    }

    #[test]
    fn test_check_initialized_distinguishes_uninitialized_from_real_errors() {
        let mock = MockRunner::new();
        let repo = ResticRepo::new(&mock, "/var/backups/repo", "/etc/alpine-vault/restic.key", None);

        // 1. Exit 0 -> Ok(true)
        mock.push_response("restic cat config", CommandOutput::ok("{\"version\":2}\n"));
        assert!(repo.check_initialized().unwrap());

        // 2. Exit 10 (Restic standard repo-not-found exit code) -> Ok(false)
        mock.push_response("restic cat config", CommandOutput::err(10, "repository does not exist"));
        assert!(!repo.check_initialized().unwrap());

        // 3. Exit 1 with "Is there a repository" -> Ok(false)
        mock.push_response(
            "restic cat config",
            CommandOutput::err(
                1,
                "Fatal: unable to open config file: stat /var/backups/repo/config: no such file or directory\nIs there a repository at the following location?",
            ),
        );
        assert!(!repo.check_initialized().unwrap());

        // 4. Exit 1 with "config file does not exist" -> Ok(false)
        mock.push_response(
            "restic cat config",
            CommandOutput::err(1, "Fatal: config file does not exist"),
        );
        assert!(!repo.check_initialized().unwrap());

        // 5. Wrong password -> Err(...) preserving stderr (NEVER misreported as Ok(false))
        mock.push_response(
            "restic cat config",
            CommandOutput::err(1, "Fatal: wrong password or no key found"),
        );
        let pw_err = repo
            .check_initialized()
            .expect_err("wrong password must return Err");
        assert!(pw_err.to_string().contains("wrong password"));

        // 6. Stale lock -> Err(...) with unlock hint
        mock.push_response(
            "restic cat config",
            CommandOutput::err(1, "repository is already locked exclusively by PID 99"),
        );
        let lock_err = repo
            .check_initialized()
            .expect_err("locked repo must return Err");
        assert!(lock_err.to_string().contains("already locked"));
        assert!(lock_err.to_string().contains("alpine-vault unlock"));

        // Verify base_cmd always sets 10s SIGTERM grace period
        for call in mock.calls() {
            assert_eq!(call.grace_period_secs, Some(10));
        }
    }

    #[test]
    fn test_restic_with_no_lock_appends_flag_for_read_only_repos() {
        let mock = MockRunner::new();
        mock.push_response(
            "restic --no-cache --no-lock snapshots --json",
            CommandOutput::ok("[]\n"),
        );
        mock.push_response(
            "restic --no-cache --no-lock restore --target /mnt/target -- latest",
            CommandOutput::ok(""),
        );

        let repo = ResticRepo::new(&mock, "/mnt/ro-usb/repo", "/etc/alpine-vault/restic.key", None)
            .with_no_cache(true)
            .with_no_lock(true);

        assert!(repo.snapshots().unwrap().is_empty());
        repo.restore("latest", Path::new("/mnt/target"), &[])
            .unwrap();

        let calls = mock.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[0].args,
            vec!["--no-cache", "--no-lock", "snapshots", "--json"]
        );
        assert_eq!(
            calls[1].args,
            vec![
                "--no-cache",
                "--no-lock",
                "restore",
                "--target",
                "/mnt/target",
                "--",
                "latest"
            ]
        );
    }

    #[test]
    fn test_parse_restic_version() {
        assert_eq!(
            parse_restic_version("restic 0.17.3 compiled with go1.22.5 on linux/amd64\n"),
            Some((0, 17, 3))
        );
        assert_eq!(parse_restic_version("restic 0.16.4"), Some((0, 16, 4)));
        assert_eq!(
            parse_restic_version("restic v0.18.0-dev compiled with go1.23"),
            Some((0, 18, 0))
        );
        assert_eq!(parse_restic_version("restic 1.2"), Some((1, 2, 0)));
        assert_eq!(parse_restic_version("restic unknown"), None);
        assert_eq!(parse_restic_version(""), None);
    }

    #[test]
    fn test_with_gomaxprocs_and_stdout_bounds() {
        let mock = MockRunner::new();
        mock.push_response("restic check", CommandOutput::ok("ok\n"));
        mock.push_response("restic forget", CommandOutput::ok("pruned\n"));
        mock.push_response("restic ls", CommandOutput::ok("/etc\n"));
        mock.push_response("restic restore", CommandOutput::ok(""));

        let repo = ResticRepo::new(&mock, "/var/backups/repo", "/etc/alpine-vault/restic.key", None)
            .with_gomaxprocs(2);

        repo.check("").unwrap();
        let retention = RetentionConfig {
            keep_last: 2,
            keep_weekly: 0,
            keep_monthly: 0,
        };
        repo.forget_and_prune(&retention, "10%", None, None).unwrap();
        repo.ls_paths("abc123").unwrap();
        repo.restore("abc123", Path::new("/tmp/out"), &[]).unwrap();

        let calls = mock.calls();
        assert_eq!(calls.len(), 4);
        for call in &calls {
            assert!(
                call.envs
                    .contains(&("GOMAXPROCS".to_string(), "2".to_string())),
                "expected GOMAXPROCS=2 in envs: {:?}",
                call.envs
            );
        }
        assert_eq!(calls[0].max_stdout_bytes, Some(4 * 1024 * 1024));
        assert_eq!(calls[1].max_stdout_bytes, Some(4 * 1024 * 1024));
        assert_eq!(calls[2].max_stdout_bytes, Some(16 * 1024 * 1024));
        assert_eq!(calls[3].max_stdout_bytes, Some(4 * 1024 * 1024));

        // with_gomaxprocs(0) leaves GOMAXPROCS unset
        let repo_zero = ResticRepo::new(&mock, "/r", "/k", None).with_gomaxprocs(0);
        mock.push_response("restic snapshots --json", CommandOutput::ok("[]\n"));
        repo_zero.snapshots().unwrap();
        assert!(
            !mock.calls()[4]
                .envs
                .iter()
                .any(|(k, _)| k == "GOMAXPROCS"),
            "with_gomaxprocs(0) must not set GOMAXPROCS"
        );
    }

    #[test]
    fn test_check_initialized_rejects_missing_password_file_does_not_exist_as_err() {
        let mock = MockRunner::new();
        let repo = ResticRepo::new(&mock, "/var/backups/repo", "/etc/alpine-vault/restic.key", None);

        // Missing password file says "does not exist" -> MUST return Err, not Ok(false)
        mock.push_response(
            "restic cat config",
            CommandOutput::err(
                1,
                "Fatal: loading password failed: open /etc/alpine-vault/restic.key: file does not exist",
            ),
        );
        let err = repo
            .check_initialized()
            .expect_err("missing password file must surface as Err, not uninitialized repo");
        assert!(err.to_string().contains("restic.key"));

        // Missing cache directory says "does not exist" -> MUST return Err
        mock.push_response(
            "restic cat config",
            CommandOutput::err(1, "Fatal: cache directory /var/cache/restic does not exist"),
        );
        assert!(repo.check_initialized().is_err());

        // Explicit "repository does not exist" -> Ok(false)
        mock.push_response(
            "restic cat config",
            CommandOutput::err(1, "Fatal: repository does not exist"),
        );
        assert!(!repo.check_initialized().unwrap());
    }

    #[test]
    fn test_resolve_snapshot_id_resolves_latest_without_host_to_concrete_id() {
        let mock = MockRunner::new();
        let snaps_json = r#"[
            {
                "id": "1111aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777000088889999",
                "short_id": "1111aaaa",
                "time": "2026-12-18T02:00:00Z",
                "hostname": "host-a",
                "paths": ["/"],
                "tags": ["alpine-vault"]
            },
            {
                "id": "9999ffff8888eeee7777dddd6666cccc5555bbbb4444aaaa3333222211110000",
                "short_id": "9999ffff",
                "time": "2026-12-19T02:00:00Z",
                "hostname": "host-b",
                "paths": ["/"],
                "tags": ["alpine-vault"]
            }
        ]"#;
        mock.push_response("restic snapshots --json", CommandOutput::ok(snaps_json));

        let repo = ResticRepo::new(&mock, "/var/backups/repo", "/etc/alpine-vault/restic.key", None);
        assert_eq!(
            repo.resolve_snapshot_id("latest", None).unwrap(),
            "9999ffff8888eeee7777dddd6666cccc5555bbbb4444aaaa3333222211110000"
        );
        // Empty repo with host=None falls back to "latest"
        mock.push_response("restic snapshots --json", CommandOutput::ok("[]\n"));
        assert_eq!(repo.resolve_snapshot_id("latest", None).unwrap(), "latest");
    }

    #[test]
    fn test_ls_meta_marker_paths_sets_suffix_filter_and_backup_sets_priority_substrings() {
        let mock = MockRunner::new();
        mock.push_response(
            "restic ls -- deadbeef",
            CommandOutput::ok(concat!(
                "snapshot deadbeef of [/] at 2026-12-22:\n",
                "/etc/alpine-vault/meta/manifest.json\r\n",
                "/usr/bin/env\n",
                "/var/backups/alpine-vault/meta/system.json\n",
                "relative/manifest.json\n",
            )),
        );
        mock.push_response(
            "restic",
            CommandOutput::ok(r#"{"message_type":"summary","snapshot_id":"deadbeef"}"#),
        );

        let repo = ResticRepo::new(&mock, "/var/backups/repo", "/etc/alpine-vault/restic.key", None);
        let markers = repo.ls_meta_marker_paths("deadbeef").unwrap();
        assert_eq!(
            markers,
            vec![
                "/etc/alpine-vault/meta/manifest.json".to_string(),
                "/var/backups/alpine-vault/meta/system.json".to_string(),
            ]
        );
        assert!(repo.ls_meta_marker_paths("   ").is_err());

        let req = BackupRequest {
            paths: vec!["/srv/data".into(), "/var/backups/meta".into()],
            excludes: vec![],
            iexcludes: vec![],
            tags: vec!["alpine-vault".into()],
            host_id: None,
            one_file_system: false,
            compression: CompressionMode::Auto,
            pack_size_mib: 64,
            allow_partial_backup: true,
        };
        repo.backup(&req).unwrap();

        let calls = mock.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].args, vec!["ls", "--", "deadbeef"]);
        assert_eq!(
            calls[0].stdout_line_suffix_filter,
            vec!["/manifest.json".to_string(), "/system.json".to_string()]
        );
        assert_eq!(
            calls[1].priority_stdout_substrings,
            vec!["/srv/data".to_string(), "/var/backups/meta".to_string()]
        );
    }

    #[test]
    fn test_with_gogc_and_gomemlimit_sets_env_vars() {
        let mock = MockRunner::new();
        mock.push_response("restic snapshots --json", CommandOutput::ok("[]\n"));
        mock.push_response("restic snapshots --json", CommandOutput::ok("[]\n"));

        let repo = ResticRepo::new(&mock, "/var/backups/repo", "/etc/alpine-vault/restic.key", None)
            .with_gogc(20)
            .with_gomemlimit(Some("512MiB".to_string()));
        repo.snapshots().unwrap();

        let repo_default =
            ResticRepo::new(&mock, "/var/backups/repo", "/etc/alpine-vault/restic.key", None)
                .with_gogc(0)
                .with_gomemlimit(Some("   ".to_string()));
        repo_default.snapshots().unwrap();

        let calls = mock.calls();
        assert!(calls[0]
            .envs
            .contains(&("GOGC".to_string(), "20".to_string())));
        assert!(calls[0]
            .envs
            .contains(&("GOMEMLIMIT".to_string(), "512MiB".to_string())));
        assert!(!calls[1].envs.iter().any(|(k, _)| k == "GOGC"));
        assert!(!calls[1].envs.iter().any(|(k, _)| k == "GOMEMLIMIT"));
    }

    #[test]
    fn test_base_cmd_strips_conflicting_restic_password_envs_and_check_uses_with_cache() {
        let mock = MockRunner::new();
        mock.push_response(
            "restic --cache-dir /var/cache/av check --with-cache --read-data-subset=5%",
            CommandOutput::ok("no errors\n"),
        );
        mock.push_response(
            "restic check --with-cache",
            CommandOutput::ok("no errors\n"),
        );
        mock.push_response(
            "restic --no-cache check --read-data-subset=5%",
            CommandOutput::ok("no errors\n"),
        );

        let repo_cached = ResticRepo::new(
            &mock,
            "/mnt/clouddrive/repo",
            "/etc/alpine-vault/restic.key",
            Some("/var/cache/av".to_string()),
        );
        assert_eq!(repo_cached.check("5%").unwrap(), "no errors\n");

        let repo_default = ResticRepo::new(
            &mock,
            "/var/backups/repo",
            "/etc/alpine-vault/restic.key",
            None,
        );
        assert_eq!(repo_default.check("").unwrap(), "no errors\n");

        let repo_nocache = ResticRepo::new(
            &mock,
            "/var/backups/repo",
            "/etc/alpine-vault/restic.key",
            Some("/var/cache/av".to_string()),
        )
        .with_no_cache(true);
        assert_eq!(repo_nocache.check("5%").unwrap(), "no errors\n");

        let calls = mock.calls();
        assert_eq!(calls.len(), 3);
        for call in &calls {
            assert!(
                call.env_removes.contains(&"RESTIC_PASSWORD".to_string()),
                "must strip inherited RESTIC_PASSWORD: {:?}",
                call.env_removes
            );
            assert!(
                call.env_removes
                    .contains(&"RESTIC_PASSWORD_COMMAND".to_string()),
                "must strip inherited RESTIC_PASSWORD_COMMAND: {:?}",
                call.env_removes
            );
        }
        assert!(calls[0].args.contains(&"--with-cache".to_string()));
        assert!(calls[1].args.contains(&"--with-cache".to_string()));
        assert!(
            !calls[2].args.contains(&"--with-cache".to_string()),
            "--with-cache must NOT be combined with --no-cache"
        );
    }

    #[test]
    fn test_find_paths_sets_max_stdout_bytes_cap() {
        let mock = MockRunner::new();
        mock.push_response(
            "restic find --json --snapshot abc123 -- manifest.json",
            CommandOutput::ok("[]\n"),
        );
        let repo = ResticRepo::new(&mock, "/var/backups/repo", "/etc/alpine-vault/restic.key", None);
        assert!(repo.find_paths("abc123", "manifest.json").unwrap().is_empty());
        let calls = mock.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].max_stdout_bytes, Some(16 * 1024 * 1024));
    }

    #[test]
    fn test_check_fresh_places_tmpdir_inside_configured_cache_dir_instead_of_ram_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let cache_dir = dir.path().join("ssd-cache");
        let cache_dir_str = cache_dir.to_string_lossy().into_owned();

        let mock = MockRunner::new();
        mock.push_response(
            format!("restic --cache-dir {cache_dir_str} check --read-data-subset=5%"),
            CommandOutput::ok("no errors\n"),
        );

        let repo = ResticRepo::new(
            &mock,
            "/mnt/clouddrive/repo",
            "/etc/alpine-vault/restic.key",
            Some(cache_dir_str.clone()),
        );
        assert_eq!(repo.check_fresh("5%").unwrap(), "no errors\n");

        let calls = mock.calls();
        assert_eq!(calls.len(), 1);
        assert!(!calls[0].args.contains(&"--with-cache".to_string()));
        let tmpdir_env = calls[0]
            .envs
            .iter()
            .find(|(k, _)| k == "TMPDIR")
            .map(|(_, v)| v.as_str())
            .expect("check_fresh with cache_dir must set TMPDIR inside cache_dir to avoid RAM /tmp ENOSPC");
        assert!(
            tmpdir_env.starts_with(&cache_dir_str),
            "TMPDIR '{tmpdir_env}' must live under cache_dir '{cache_dir_str}'"
        );
        // Temporary check subdir must be cleaned up automatically after check_fresh returns
        assert!(
            !Path::new(tmpdir_env).exists() || tmpdir_env == cache_dir_str,
            "temporary check TMPDIR subdir should be cleaned up on return: {tmpdir_env}"
        );

        // C1 + H1 + L1: Restic emits {"message_type":"error"} JSON to stderr; parse_backup_json_output
        // must extract error_paths from stderr, cap partial_warning length, and strip RESTIC_REPOSITORY_FILE.
        assert!(calls[0]
            .env_removes
            .contains(&"RESTIC_REPOSITORY_FILE".to_string()));
        let huge_stderr = format!(
            "{}\n{}",
            "noise-line-".repeat(1000),
            r#"{"message_type":"error","during":"archival","item":"/Users/admin/Documents","error":"operation not permitted"}"#
        );
        let (sid, total, errs) = parse_backup_json_output(
            r#"{"message_type":"summary","total_files_processed":7,"snapshot_id":"stderrsnap99"}"#,
            &huge_stderr,
        );
        assert_eq!(sid, "stderrsnap99");
        assert_eq!(total, Some(7));
        assert_eq!(errs, vec!["/Users/admin/Documents".to_string()]);
        let truncated = truncate_stderr_snippet(&huge_stderr, 4096);
        assert!(truncated.len() < 4300);
        assert!(truncated.contains("/Users/admin/Documents"));
    }

    #[test]
    fn test_round5_escape_restic_pattern_stale_check_sweep_resolve_info_and_multi_find() {
        // H7: escape_restic_pattern escapes Restic glob metacharacters while keeping normal chars
        assert_eq!(
            escape_restic_pattern("/Users/alice/Docs/[2025]/a*b?c\\d"),
            r"/Users/alice/Docs/\[2025]/a\*b\?c\\d"
        );
        assert_eq!(
            escape_restic_pattern("/var/backups/alpine-vault/meta"),
            "/var/backups/alpine-vault/meta"
        );

        // M18 / B8: sweep_stale_check_tmpdirs cleans leftover dirs for THIS repo only,
        // preserving concurrent multi-config verify tmpdirs for other repos.
        let dir = tempfile::tempdir().unwrap();
        let prefix_a = check_tmpdir_prefix_for_repo("/var/backups/repo-a");
        let prefix_b = check_tmpdir_prefix_for_repo("/var/backups/repo-b");
        assert_ne!(prefix_a, prefix_b);
        let stale_a = dir.path().join(format!("{prefix_a}old123"));
        let active_b = dir.path().join(format!("{prefix_b}live456"));
        let keep = dir.path().join("keep-dir");
        std::fs::create_dir_all(&stale_a).unwrap();
        std::fs::create_dir_all(&active_b).unwrap();
        std::fs::create_dir_all(&keep).unwrap();
        std::fs::write(stale_a.join("leftover"), b"x").unwrap();
        sweep_stale_check_tmpdirs(dir.path(), &prefix_a);
        assert!(!stale_a.exists(), "stale check tmpdir for repo-a must be swept");
        assert!(
            active_b.exists(),
            "active check tmpdir for concurrent repo-b must be preserved"
        );
        assert!(keep.exists(), "unrelated dir must be preserved");

        // L4 + L3: resolve_snapshot_info returns ID + SnapshotInfo in 1 call, and find_paths_multi
        // passes both patterns in a single `restic find` call.
        let mock = MockRunner::new();
        mock.push_response(
            "restic snapshots --json",
            CommandOutput::ok(
                r#"[{"id":"snap9999aaaa","short_id":"snap9999","time":"2026-12-23T00:00:00Z","hostname":"h1","paths":["/"],"tags":["meta_dir:/opt/meta"]}]"#,
            ),
        );
        mock.push_response(
            "restic find --json --snapshot snap9999aaaa -- manifest.json system.json",
            CommandOutput::ok(
                r#"[{"hits":2,"snapshot":"snap9999aaaa","matches":[{"path":"/opt/meta/manifest.json"},{"path":"/opt/meta/system.json"}]}]"#,
            ),
        );
        let repo = ResticRepo::new(&mock, "/repo", "/key", None);
        let (id, info) = repo.resolve_snapshot_info("latest", None).unwrap();
        assert_eq!(id, "snap9999aaaa");
        assert_eq!(
            snapshot_info_meta_dir_tag(info.as_ref().unwrap()).as_deref(),
            Some("/opt/meta")
        );
        let found = repo
            .find_paths_multi(&id, &["manifest.json", "system.json"])
            .unwrap();
        assert_eq!(
            found,
            vec![
                "/opt/meta/manifest.json".to_string(),
                "/opt/meta/system.json".to_string()
            ]
        );

        // Round-7 H1: BackupRequest.iexcludes emits `--iexclude` flags
        let iex_mock = MockRunner::new();
        iex_mock.push_response(
            "restic",
            CommandOutput::ok("{\"message_type\":\"summary\",\"snapshot_id\":\"iexsnap01\"}\n"),
        );
        let iex_repo = ResticRepo::new(&iex_mock, "/repo", "/key", None);
        let iex_req = BackupRequest {
            paths: vec!["/Users/Alice".into()],
            excludes: vec!["*.tmp".into()],
            iexcludes: vec!["/Users/alice/restic.key".into(), "/private/var/repo".into()],
            tags: vec![],
            host_id: None,
            one_file_system: false,
            compression: CompressionMode::Auto,
            pack_size_mib: 64,
            allow_partial_backup: false,
        };
        assert_eq!(iex_repo.backup(&iex_req).unwrap().snapshot_id, "iexsnap01");
        let args = &iex_mock.calls()[0].args;
        assert!(args.windows(2).any(|w| w == ["--exclude", "*.tmp"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["--iexclude", "/Users/alice/restic.key"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["--iexclude", "/private/var/repo"]));
    }

    #[test]
    fn test_round2_restic_0_16_backup_retries_without_group_by_flag() {
        let mock = MockRunner::new();
        mock.push_response(
            "restic",
            CommandOutput::err(1, "unknown flag: --group-by\n"),
        );
        mock.push_response(
            "restic",
            CommandOutput::ok(
                r#"{"message_type":"summary","snapshot_id":"snap016","total_files_processed":42}"#,
            ),
        );
        let repo = ResticRepo::new(&mock, "/tmp/repo", "/tmp/key", None);
        let req = BackupRequest {
            paths: vec!["/srv".to_string()],
            excludes: vec![],
            iexcludes: vec![],
            tags: vec!["alpine-vault".to_string()],
            host_id: None,
            one_file_system: false,
            compression: CompressionMode::Auto,
            pack_size_mib: 64,
            allow_partial_backup: true,
        };
        let outcome = repo
            .backup(&req)
            .expect("restic 0.16.x without backup --group-by must succeed via fallback");
        assert_eq!(outcome.snapshot_id, "snap016");
        assert_eq!(mock.calls().len(), 2);
        assert!(mock.calls()[0].args.iter().any(|a| a == "--group-by"));
        assert!(!mock.calls()[1].args.iter().any(|a| a == "--group-by"));
    }
}
