use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::config::{DbDumpConfig, DumpTiming, QuiesceConfig};
use crate::platform::TargetOs;
use crate::runner::{CommandRunner, CommandSpec};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuiescedState {
    pub stopped_docker: Vec<String>,
    pub stopped_openrc: Vec<String>,
    pub stopped_brew: Vec<String>,
    pub created_at: String,
}

impl QuiescedState {
    pub fn is_empty(&self) -> bool {
        self.stopped_docker.is_empty()
            && self.stopped_openrc.is_empty()
            && self.stopped_brew.is_empty()
    }
}

fn write_quiesced_state(state_file: &Path, state: &QuiescedState) -> Result<()> {
    let parent_dir = state_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent_dir != Path::new(".") {
        std::fs::create_dir_all(parent_dir).with_context(|| {
            format!(
                "failed to create parent directory for quiesce state file '{}'",
                state_file.display()
            )
        })?;
    }
    let json =
        serde_json::to_string_pretty(state).context("failed to serialize QuiescedState")?;
    let base_name = state_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("quiesced-services.json");

    use std::io::Write;
    let mut tmp = tempfile::Builder::new()
        .prefix(&format!(".{base_name}."))
        .suffix(".tmp")
        .tempfile_in(parent_dir)
        .with_context(|| {
            format!(
                "failed to create temporary quiesce state file in '{}'",
                parent_dir.display()
            )
        })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = tmp
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    tmp.as_file_mut()
        .write_all(json.as_bytes())
        .with_context(|| {
            format!(
                "failed to write temporary quiesce state file '{}'",
                tmp.path().display()
            )
        })?;
    tmp.as_file_mut().flush().with_context(|| {
        format!(
            "failed to flush temporary quiesce state file '{}'",
            tmp.path().display()
        )
    })?;
    tmp.as_file().sync_all().with_context(|| {
        format!(
            "failed to fsync temporary quiesce state file '{}'",
            tmp.path().display()
        )
    })?;

    tmp.persist(state_file).map_err(|err| {
        anyhow::Error::new(err.error).context(format!(
            "failed to atomically persist quiesce state file to '{}'",
            state_file.display()
        ))
    })?;
    #[cfg(unix)]
    {
        if let Ok(dir) = std::fs::File::open(parent_dir) {
            if let Err(err) = dir.sync_all() {
                tracing::warn!(
                    dir = %parent_dir.display(),
                    error = %err,
                    "failed to fsync parent directory after persisting quiesce WAL state file"
                );
            }
        }
    }
    Ok(())
}

fn restart_services(
    runner: &dyn CommandRunner,
    stopped_brew: &[String],
    stopped_openrc: &[String],
    stopped_docker: &[String],
    timeout_secs: u64,
) -> QuiescedState {
    let mut failed_brew = Vec::new();
    let mut failed_openrc = Vec::new();
    let mut failed_docker = Vec::new();

    // Strict reverse order: brew -> openrc -> docker.
    // All restart commands set `ignore_shutdown(true)` so SIGINT/SIGTERM during backup
    // cannot kill service recovery (timeout_secs still protects against hangs).
    for svc in stopped_brew.iter().rev() {
        let start = CommandSpec::new("brew")
            .args(["services", "start", svc])
            .env("HOMEBREW_NO_AUTO_UPDATE", "1")
            .timeout_secs(timeout_secs)
            .ignore_shutdown(true);
        match runner.run(&start) {
            Ok(out) if out.success() => {}
            Ok(out) => {
                tracing::error!(
                    service = %svc,
                    status = out.status_code,
                    stderr = %out.stderr.trim(),
                    "failed to restart brew service"
                );
                failed_brew.push(svc.clone());
            }
            Err(err) => {
                tracing::error!(
                    service = %svc,
                    error = %err,
                    "failed to execute brew services start"
                );
                failed_brew.push(svc.clone());
            }
        }
    }

    for svc in stopped_openrc.iter().rev() {
        let start = CommandSpec::new("rc-service")
            .args([svc, "start"])
            .timeout_secs(timeout_secs)
            .ignore_shutdown(true);
        match runner.run(&start) {
            Ok(out) if out.success() => {}
            Ok(out) => {
                tracing::error!(
                    service = %svc,
                    status = out.status_code,
                    stderr = %out.stderr.trim(),
                    "failed to restart OpenRC service"
                );
                failed_openrc.push(svc.clone());
            }
            Err(err) => {
                tracing::error!(
                    service = %svc,
                    error = %err,
                    "failed to execute rc-service start"
                );
                failed_openrc.push(svc.clone());
            }
        }
    }

    for container in stopped_docker.iter().rev() {
        let start = CommandSpec::new("docker")
            .args(["start", container])
            .timeout_secs(timeout_secs)
            .ignore_shutdown(true);
        match runner.run(&start) {
            Ok(out) if out.success() => {}
            Ok(out) => {
                tracing::error!(
                    container = %container,
                    status = out.status_code,
                    stderr = %out.stderr.trim(),
                    "failed to restart Docker container"
                );
                failed_docker.push(container.clone());
            }
            Err(err) => {
                tracing::error!(
                    container = %container,
                    error = %err,
                    "failed to execute docker start"
                );
                failed_docker.push(container.clone());
            }
        }
    }

    // Restore original stop order so any subsequent retry restarts them in reverse order again.
    failed_brew.reverse();
    failed_openrc.reverse();
    failed_docker.reverse();

    QuiescedState {
        stopped_docker: failed_docker,
        stopped_openrc: failed_openrc,
        stopped_brew: failed_brew,
        created_at: Utc::now().to_rfc3339(),
    }
}

/// Checks whether an orphaned `QuiescedState` file exists from a prior process killed by
/// `SIGKILL`/OOM/power-loss, restarts all recorded services in reverse order, removes the
/// state file on full success and returns `Ok(true)` (or `Ok(false)` when no state file exists).
/// If any service fails to restart, rewrites the state file with ONLY the still-stopped services
/// and returns `Err(...)` so `doctor` stays `[FAIL]` and future retries target only failed services.
pub fn recover_orphaned_quiesced_services(
    runner: &dyn CommandRunner,
    state_file: &Path,
    timeout_secs: u64,
) -> Result<bool> {
    let raw = match std::fs::read_to_string(state_file) {
        Ok(s) => s,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to read orphaned quiesce state file '{}'",
                    state_file.display()
                )
            });
        }
    };
    let state: QuiescedState = serde_json::from_str(&raw).with_context(|| {
        format!(
            "failed to parse orphaned quiesce state file '{}'",
            state_file.display()
        )
    })?;
    tracing::warn!(
        path = %state_file.display(),
        created_at = %state.created_at,
        docker = ?state.stopped_docker,
        openrc = ?state.stopped_openrc,
        brew = ?state.stopped_brew,
        "recovering orphaned quiesced services from previous interrupted run"
    );
    let mut remaining = restart_services(
        runner,
        &state.stopped_brew,
        &state.stopped_openrc,
        &state.stopped_docker,
        timeout_secs,
    );
    if remaining.is_empty() {
        if let Err(err) = std::fs::remove_file(state_file) {
            if err.kind() != std::io::ErrorKind::NotFound {
                return Err(err).with_context(|| {
                    format!(
                        "failed to remove recovered quiesce state file '{}'",
                        state_file.display()
                    )
                });
            }
        }
        Ok(true)
    } else {
        remaining.created_at = state.created_at;
        if let Err(err) = write_quiesced_state(state_file, &remaining) {
            tracing::error!(
                path = %state_file.display(),
                error = %err,
                "failed to rewrite quiesce state file with remaining failed services"
            );
        }
        bail!(
            "failed to restart orphaned quiesced service(s); state retained at '{}': docker={:?} openrc={:?} brew={:?}",
            state_file.display(),
            remaining.stopped_docker,
            remaining.stopped_openrc,
            remaining.stopped_brew,
        );
    }
}

fn is_macos_current_user_root(runner: &dyn CommandRunner) -> bool {
    let id_cmd = CommandSpec::new("id").arg("-u").timeout_secs(10);
    if let Ok(out) = runner.run(&id_cmd) {
        if out.success() {
            let uid = out.stdout.trim();
            if !uid.is_empty() {
                return uid == "0";
            }
        }
    }
    std::env::var("USER").as_deref() == Ok("root")
        || crate::platform::is_current_user_root() == Some(true)
}

fn macos_current_username(runner: &dyn CommandRunner) -> Option<String> {
    let whoami_cmd = CommandSpec::new("whoami").timeout_secs(10);
    if let Ok(out) = runner.run(&whoami_cmd) {
        if out.success() {
            let name = out.stdout.trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    std::env::var("USER")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Strips basic ANSI CSI escape sequences (`\x1b[...m`) from a string.
fn strip_ansi_escapes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

/// Parses `rc-status --servicelist` stdout and returns the names of services currently in
/// the `started` state (preserving output order, deduplicated).
fn parse_rc_status_started_services(stdout: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut started = Vec::new();
    for raw_line in stdout.lines() {
        let clean = strip_ansi_escapes(raw_line);
        let Some((left, right)) = clean.split_once('[') else {
            continue;
        };
        let Some((status_inner, _)) = right.split_once(']') else {
            continue;
        };
        let svc = left.trim();
        if svc.is_empty() || svc.chars().any(char::is_whitespace) {
            continue;
        }
        let status_word = status_inner.split_whitespace().next().unwrap_or("");
        if status_word.eq_ignore_ascii_case("started") && seen.insert(svc.to_string()) {
            started.push(svc.to_string());
        }
    }
    started
}

/// Returns `true` only for explicit OpenRC non-running status codes from `openrc-run.sh`
/// (`3` stopped, `16` inactive, `32` crashed) when the service exists; rejects active/transitional
/// codes (`0` started, `4` stopping, `8` starting), exit code `1` (e.g. permission denied or
/// broken init script), and missing services so a database is never silently left running or mid-flush.
fn is_openrc_safely_inactive_status(
    status_code: i32,
    stderr: &str,
    init_script_missing: bool,
) -> bool {
    if init_script_missing || stderr.to_ascii_lowercase().contains("does not exist") {
        return false;
    }
    matches!(status_code, 3 | 16 | 32)
}

fn query_openrc_started_services_inner(
    runner: &dyn CommandRunner,
    ignore_shutdown: bool,
) -> Option<Vec<String>> {
    let cmd = CommandSpec::new("rc-status")
        .arg("--servicelist")
        .env("EINFO_COLOR", "NO")
        .timeout_secs(15)
        .ignore_shutdown(ignore_shutdown);
    let out = runner.run(&cmd).ok()?;
    if !out.success() {
        return None;
    }
    Some(parse_rc_status_started_services(&out.stdout))
}

fn query_openrc_started_services(runner: &dyn CommandRunner) -> Option<Vec<String>> {
    query_openrc_started_services_inner(runner, false)
}

/// Deduplicates entries while preserving their original order and skipping empty values.
fn dedup_preserving_order(items: &[String]) -> Vec<String> {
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct BrewServiceEntry {
    status: String,
    user: Option<String>,
}

/// Parses `brew services list` stdout into a map of `service_name -> BrewServiceEntry`
/// capturing both `Status` (2nd column) and optional `User` (3rd column, skipping any numeric
/// exit-code token in `error <exit_code>` output from modern Homebrew).
fn parse_brew_services_entries(stdout: &str) -> HashMap<String, BrewServiceEntry> {
    let mut entries = HashMap::new();
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        let (Some(name), Some(status)) = (parts.next(), parts.next()) else {
            continue;
        };
        if name == "Name" && status == "Status" {
            continue;
        }
        let mut next_tok = parts.next();
        if status == "error"
            && next_tok.is_some_and(|tok| {
                let digits = tok.strip_prefix('-').unwrap_or(tok);
                !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
            })
        {
            next_tok = parts.next();
        }
        let user = next_tok
            .filter(|tok| !tok.starts_with('/') && !tok.starts_with("~/"))
            .map(ToString::to_string);
        entries.insert(
            name.to_string(),
            BrewServiceEntry {
                status: status.to_string(),
                user,
            },
        );
    }
    entries
}

fn wait_for_brew_service_stopped(
    runner: &dyn CommandRunner,
    svc: &str,
    timeout_secs: u64,
) -> Result<()> {
    // Honor full `timeout_secs` (never clamp to 60s) and ignore shutdown while waiting for an
    // already-initiated `brew services stop` to finish flushing, preventing `ServiceGuard::drop`
    // from racing `brew services start` while the DB is still mid-shutdown (H6).
    let wait_secs = timeout_secs.max(5);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(wait_secs);
    let poll_interval = if cfg!(test) {
        std::time::Duration::from_millis(5)
    } else {
        std::time::Duration::from_millis(500)
    };
    loop {
        let check_cmd = CommandSpec::new("brew")
            .args(["services", "list"])
            .env("HOMEBREW_NO_COLOR", "1")
            .env("HOMEBREW_NO_AUTO_UPDATE", "1")
            .timeout_secs(timeout_secs)
            .ignore_shutdown(true);
        let out = runner
            .run(&check_cmd)
            .with_context(|| format!("failed to poll `brew services list` after stopping '{svc}'"))?;
        if !out.success() {
            bail!(
                "`brew services list` failed while confirming '{svc}' stopped (exit {}): {}",
                out.status_code,
                out.stderr.trim()
            );
        }
        let entries = parse_brew_services_entries(&out.stdout);
        let still_active = entries
            .get(svc)
            .is_some_and(|e| e.status == "started" || e.status == "scheduled");
        if !still_active {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            bail!(
                "Homebrew service '{svc}' is still reported as active after `brew services stop` ({wait_secs}s timeout); refusing to snapshot while service may still be flushing data"
            );
        }
        std::thread::sleep(poll_interval);
    }
}

/// Parses `brew services list` stdout into a map of `service_name -> status`.
#[cfg(test)]
fn parse_brew_services_list(stdout: &str) -> HashMap<String, String> {
    parse_brew_services_entries(stdout)
        .into_iter()
        .map(|(k, v)| (k, v.status))
        .collect()
}

/// RAII guard that stops configured Docker containers, OpenRC services (Linux/Alpine),
/// and Homebrew services (macOS) before backup, and guarantees restarting every stopped
/// service in strict reverse order when dropped (including on mid-quiesce errors).
pub struct ServiceGuard<'a> {
    runner: &'a dyn CommandRunner,
    command_timeout_secs: u64,
    stopped_docker: Vec<String>,
    stopped_openrc: Vec<String>,
    stopped_brew: Vec<String>,
    state_file: Option<PathBuf>,
}

impl<'a> ServiceGuard<'a> {
    pub fn quiesce(
        runner: &'a dyn CommandRunner,
        cfg: &QuiesceConfig,
        os: TargetOs,
    ) -> Result<Self> {
        Self::quiesce_with_state_file(runner, cfg, os, None)
    }

    pub fn quiesce_with_state_file(
        runner: &'a dyn CommandRunner,
        cfg: &QuiesceConfig,
        os: TargetOs,
        state_file: Option<PathBuf>,
    ) -> Result<Self> {
        Self::quiesce_with_state_file_and_cleanup(runner, cfg, os, state_file, || {})
    }

    /// Same as [`Self::quiesce_with_state_file`], additionally invoking `on_rollback_before_restart`
    /// if quiesce fails mid-way BEFORE `ServiceGuard::drop` restarts already-stopped services.
    /// Allows callers to reclaim large temporary archives/dumps first to avoid an ENOSPC restart
    /// deadlock (M2).
    pub fn quiesce_with_state_file_and_cleanup<F>(
        runner: &'a dyn CommandRunner,
        cfg: &QuiesceConfig,
        os: TargetOs,
        state_file: Option<PathBuf>,
        mut on_rollback_before_restart: F,
    ) -> Result<Self>
    where
        F: FnMut(),
    {
        let timeout = cfg.command_timeout_secs;
        // Initialize guard FIRST so any mid-quiesce error automatically runs Drop
        // and restarts everything already stopped.
        let mut guard = Self {
            runner,
            command_timeout_secs: timeout,
            stopped_docker: Vec::new(),
            stopped_openrc: Vec::new(),
            stopped_brew: Vec::new(),
            state_file,
        };

        let quiesce_res: Result<()> = (|| {

        // 1. Docker containers
        let docker_stop_timeout = cfg.docker_stop_timeout_secs.to_string();
        for container in dedup_preserving_order(&cfg.stop_docker_containers) {
            if container.starts_with('-') {
                bail!(
                    "invalid container name '{container}' in quiesce.stop_docker_containers: must not start with '-'"
                );
            }
            let inspect = CommandSpec::new("docker")
                .args(["inspect", "-f", "{{.State.Running}}", &container])
                .timeout_secs(timeout);
            let inspect_out = runner.run(&inspect).with_context(|| {
                format!("failed to execute docker inspect for container '{container}'")
            })?;
            if !inspect_out.success() {
                bail!(
                    "configured container '{container}' in quiesce.stop_docker_containers was not found or docker inspect failed (exit {}): {}",
                    inspect_out.status_code,
                    inspect_out.stderr.trim()
                );
            }
            if inspect_out.stdout.trim() == "true" {
                if crate::lock::is_shutdown_requested() {
                    bail!("quiesce interrupted by termination signal before stopping Docker container '{container}'");
                }
                // WAL pre-write BEFORE calling stop so SIGKILL/OOM/power-loss during the
                // stop wait window already has the service recorded for crash recovery.
                // If WAL persistence fails (e.g. ENOSPC), pop and fail fast BEFORE stopping.
                guard.stopped_docker.push(container.clone());
                if let Err(err) = guard.persist_state() {
                    guard.stopped_docker.pop();
                    return Err(err).with_context(|| {
                        format!(
                            "failed to persist quiesce WAL before stopping Docker container '{container}'; refusing to stop service without crash-recovery WAL"
                        )
                    });
                }

                // Finish in-flight `docker stop` with ignore_shutdown(true) so SIGINT/SIGTERM mid-stop
                // cannot race `ServiceGuard::drop` calling `docker start` on a still-shutting-down container (H6).
                let stop_runner_timeout =
                    timeout.max(cfg.docker_stop_timeout_secs.saturating_add(30));
                let stop = CommandSpec::new("docker")
                    .args(["stop", "-t", &docker_stop_timeout, &container])
                    .timeout_secs(stop_runner_timeout)
                    .ignore_shutdown(true);
                let stop_out = runner.run(&stop).with_context(|| {
                    format!("failed to execute docker stop for container '{container}'")
                })?;
                if !stop_out.success() {
                    bail!(
                        "docker stop '{container}' failed (exit {}): {}",
                        stop_out.status_code,
                        stop_out.stderr.trim()
                    );
                }
                if crate::lock::is_shutdown_requested() {
                    bail!("quiesce interrupted by termination signal after stopping Docker container '{container}'");
                }
            }
        }

        // 2. OpenRC services (Alpine / Linux)
        if os.is_linux() {
            let openrc_services = dedup_preserving_order(&cfg.stop_openrc_services);
            if !openrc_services.is_empty() {
                if os == TargetOs::Linux && !runner.which("rc-service") {
                    bail!(
                        "OpenRC ('rc-service') is unavailable on this non-Alpine Linux host, but quiesce.stop_openrc_services is configured ({openrc_services:?}); clear stop_openrc_services or run on an OpenRC host"
                    );
                }

                let before_started = query_openrc_started_services(runner).unwrap_or_default();
                let record_cascaded_openrc = |guard: &mut ServiceGuard<'a>| {
                    if before_started.is_empty() || guard.stopped_openrc.is_empty() {
                        return;
                    }
                    // Always pass ignore_shutdown=true so SIGINT/SIGTERM mid-quiesce never drops
                    // cascade-stopped OpenRC dependents from restart recovery (H7).
                    if let Some(after_started) = query_openrc_started_services_inner(runner, true) {
                        let after_set: HashSet<String> = after_started.into_iter().collect();
                        let already: HashSet<String> =
                            guard.stopped_openrc.iter().cloned().collect();
                        let mut cascaded: Vec<String> = Vec::new();
                        for svc in &before_started {
                            if !after_set.contains(svc) && !already.contains(svc) {
                                tracing::info!(
                                    service = %svc,
                                    "detected OpenRC service cascade-stopped by dependency; recording for restart"
                                );
                                cascaded.push(svc.clone());
                            }
                        }
                        if !cascaded.is_empty() {
                            // Prepend cascaded upper-layer dependents to the FRONT of `stopped_openrc`
                            // so `ServiceGuard::drop` (which iterates in reverse order) starts base
                            // dependencies FIRST and cascaded dependents AFTER.
                            cascaded.append(&mut guard.stopped_openrc);
                            guard.stopped_openrc = cascaded;
                            if let Err(err) = guard.persist_state() {
                                tracing::error!(
                                    error = %err,
                                    "failed to persist cascaded OpenRC services to quiesce WAL (in-memory guard will still restart them)"
                                );
                            }
                        }
                    }
                };

                for svc in openrc_services {
                    if svc.starts_with('-') {
                        record_cascaded_openrc(&mut guard);
                        bail!(
                            "invalid OpenRC service name '{svc}' in quiesce.stop_openrc_services: must not start with '-'"
                        );
                    }
                    let status = CommandSpec::new("rc-service")
                        .args([&svc, "status"])
                        .timeout_secs(timeout);
                    let status_out = match runner.run(&status) {
                        Ok(out) => out,
                        Err(err) => {
                            record_cascaded_openrc(&mut guard);
                            return Err(err).with_context(|| {
                                format!("failed to execute rc-service status for '{svc}'")
                            });
                        }
                    };
                    // OpenRC `openrc-run.sh` status exit codes:
                    //   0  = started
                    //   3  = stopped
                    //   4  = stopping (mid-shutdown; refuse to snapshot while flushing)
                    //   8  = starting (treat as active and stop so it cannot finish starting mid-backup)
                    //   16 = inactive
                    //   32 = crashed
                    if status_out.success() || status_out.status_code == 8 {
                        if status_out.status_code == 8 {
                            tracing::info!(
                                service = %svc,
                                "OpenRC service is currently starting (exit 8); treating as active and stopping"
                            );
                        }
                        if crate::lock::is_shutdown_requested() {
                            record_cascaded_openrc(&mut guard);
                            bail!("quiesce interrupted by termination signal before stopping OpenRC service '{svc}'");
                        }
                        // WAL pre-write BEFORE calling stop; fail fast BEFORE stopping if WAL write fails.
                        guard.stopped_openrc.push(svc.clone());
                        if let Err(err) = guard.persist_state() {
                            guard.stopped_openrc.pop();
                            record_cascaded_openrc(&mut guard);
                            return Err(err).with_context(|| {
                                format!(
                                    "failed to persist quiesce WAL before stopping OpenRC service '{svc}'; refusing to stop service without crash-recovery WAL"
                                )
                            });
                        }

                        let stop = CommandSpec::new("rc-service")
                            .args([&svc, "stop"])
                            .timeout_secs(timeout)
                            .ignore_shutdown(true);
                        let stop_out = match runner.run(&stop) {
                            Ok(out) => out,
                            Err(err) => {
                                record_cascaded_openrc(&mut guard);
                                return Err(err).with_context(|| {
                                    format!("failed to execute rc-service stop for '{svc}'")
                                });
                            }
                        };
                        if !stop_out.success() {
                            record_cascaded_openrc(&mut guard);
                            bail!(
                                "rc-service '{svc}' stop failed (exit {}): {}",
                                stop_out.status_code,
                                stop_out.stderr.trim()
                            );
                        }
                        // Immediately detect and persist any cascade-stopped dependents to the WAL
                        // after EACH service stop so SIGKILL/OOM during a subsequent stop never
                        // loses track of dependents stopped by an earlier service.
                        record_cascaded_openrc(&mut guard);
                        if crate::lock::is_shutdown_requested() {
                            bail!("quiesce interrupted by termination signal after stopping OpenRC service '{svc}'");
                        }
                    } else {
                        let init_dir = Path::new("/etc/init.d");
                        let missing_init_script =
                            init_dir.is_dir() && !init_dir.join(&svc).exists();
                        if !is_openrc_safely_inactive_status(
                            status_out.status_code,
                            &status_out.stderr,
                            missing_init_script,
                        ) {
                            record_cascaded_openrc(&mut guard);
                            bail!(
                                "configured OpenRC service '{svc}' in quiesce.stop_openrc_services does not exist or status check failed (exit {}): {}",
                                status_out.status_code,
                                status_out.stderr.trim()
                            );
                        }
                        if status_out.status_code != 3 {
                            tracing::warn!(
                                service = %svc,
                                status_code = status_out.status_code,
                                stderr = %status_out.stderr.trim(),
                                "OpenRC service is not running (e.g. inactive/crashed); skipping stop"
                            );
                        }
                        // OpenRC exit code 3 (stopped), 16 (inactive), or 32 (crashed) skips cleanly.
                    }
                }
            }
        }

        // 3. Homebrew services (macOS)
        if os == TargetOs::MacOs {
            let brew_services = dedup_preserving_order(&cfg.stop_brew_services);
            if !brew_services.is_empty() {
                let list_cmd = CommandSpec::new("brew")
                    .args(["services", "list"])
                    .env("HOMEBREW_NO_COLOR", "1")
                    .env("HOMEBREW_NO_AUTO_UPDATE", "1")
                    .timeout_secs(timeout);
                let list_out = runner
                    .run(&list_cmd)
                    .context("failed to execute `brew services list`")?;
                if !list_out.success() {
                    bail!(
                        "brew services list failed (exit {}): {}",
                        list_out.status_code,
                        list_out.stderr.trim()
                    );
                }

                let entries = parse_brew_services_entries(&list_out.stdout);
                let mut cached_current_user: Option<Option<String>> = None;
                let mut cached_is_root: Option<bool> = None;
                for svc in brew_services {
                    if svc.starts_with('-') {
                        bail!(
                            "invalid Homebrew service name '{svc}' in quiesce.stop_brew_services: must not start with '-'"
                        );
                    }
                    match entries.get(&svc) {
                        Some(entry) if entry.status == "started" || entry.status == "scheduled" => {
                            if let Some(ref owner) = entry.user {
                                let current_user = cached_current_user
                                    .get_or_insert_with(|| macos_current_username(runner))
                                    .as_deref();
                                if current_user != Some(owner.as_str()) {
                                    let is_root = *cached_is_root
                                        .get_or_insert_with(|| is_macos_current_user_root(runner));
                                    if !is_root {
                                        let who = current_user.unwrap_or("<unknown>");
                                        bail!(
                                            "Homebrew service '{svc}' is owned by '{owner}' and cannot be stopped by '{who}' (remove from stop_brew_services or run as '{owner}' / with root privileges)"
                                        );
                                    } else if owner != "root" {
                                        tracing::warn!(
                                            service = %svc,
                                            owner = %owner,
                                            "running `brew services stop` as root for non-root user-owned service may fail under modern Homebrew; prefer running LaunchAgent as that user"
                                        );
                                    }
                                }
                            }
                            if crate::lock::is_shutdown_requested() {
                                bail!("quiesce interrupted by termination signal before stopping Homebrew service '{svc}'");
                            }
                            // WAL pre-write BEFORE calling stop; fail fast BEFORE stopping if WAL write fails.
                            guard.stopped_brew.push(svc.clone());
                            if let Err(err) = guard.persist_state() {
                                guard.stopped_brew.pop();
                                return Err(err).with_context(|| {
                                    format!(
                                        "failed to persist quiesce WAL before stopping Homebrew service '{svc}'; refusing to stop service without crash-recovery WAL"
                                    )
                                });
                            }

                            let stop = CommandSpec::new("brew")
                                .args(["services", "stop", &svc])
                                .env("HOMEBREW_NO_AUTO_UPDATE", "1")
                                .timeout_secs(timeout)
                                .ignore_shutdown(true);
                            let stop_out = runner.run(&stop).with_context(|| {
                                format!("failed to execute `brew services stop {svc}`")
                            })?;
                            if !stop_out.success() {
                                bail!(
                                    "brew services stop '{svc}' failed (exit {}): {}",
                                    stop_out.status_code,
                                    stop_out.stderr.trim()
                                );
                            }
                            wait_for_brew_service_stopped(runner, &svc, timeout)?;
                            if crate::lock::is_shutdown_requested() {
                                bail!("quiesce interrupted by termination signal after stopping Homebrew service '{svc}'");
                            }
                        }
                        Some(entry) if entry.status == "unknown" => {
                            bail!(
                                "Homebrew service '{svc}' reported status 'unknown' in `brew services list` (cannot confirm whether service is stopped; if running under a system LaunchDaemon without GUI domain access, switch to a user LaunchAgent)"
                            );
                        }
                        Some(entry) if entry.status == "error" => {
                            bail!(
                                "Homebrew service '{svc}' reported status 'error' in `brew services list` (plist may remain loaded in launchd and crash-loop/respawn during backup; stop or fix the service with `brew services stop {svc}` before retrying)"
                            );
                        }
                        Some(_entry) => {
                            // Service exists in `brew services list` but is not started (e.g. "none"/"stopped").
                        }
                        None => {
                            bail!(
                                "configured Homebrew service '{svc}' in quiesce.stop_brew_services was not found in `brew services list` output (check service name spelling)"
                            );
                        }
                    }
                }
            }
        }

        Ok(())
        })();

        if let Err(err) = quiesce_res {
            // M2: Free temporary disk space BEFORE `guard` drops and restarts already-stopped services.
            on_rollback_before_restart();
            return Err(err);
        }

        Ok(guard)
    }

    fn persist_state(&self) -> Result<()> {
        let Some(ref path) = self.state_file else {
            return Ok(());
        };
        let state = QuiescedState {
            stopped_docker: self.stopped_docker.clone(),
            stopped_openrc: self.stopped_openrc.clone(),
            stopped_brew: self.stopped_brew.clone(),
            created_at: Utc::now().to_rfc3339(),
        };
        write_quiesced_state(path, &state)
    }

    fn restart_and_update_state(&mut self) -> QuiescedState {
        let remaining = restart_services(
            self.runner,
            &self.stopped_brew,
            &self.stopped_openrc,
            &self.stopped_docker,
            self.command_timeout_secs,
        );
        self.stopped_brew.clear();
        self.stopped_openrc.clear();
        self.stopped_docker.clear();

        if let Some(ref path) = self.state_file {
            if remaining.is_empty() {
                if path.exists() {
                    if let Err(err) = std::fs::remove_file(path) {
                        tracing::warn!(
                            path = %path.display(),
                            error = %err,
                            "failed to remove quiesced service state file after restarting services"
                        );
                    }
                }
            } else {
                tracing::error!(
                    path = %path.display(),
                    docker = ?remaining.stopped_docker,
                    openrc = ?remaining.stopped_openrc,
                    brew = ?remaining.stopped_brew,
                    "failed to restart one or more quiesced services; retaining state file for 'alpine-vault recover-services'"
                );
                if let Err(err) = write_quiesced_state(path, &remaining) {
                    tracing::error!(
                        path = %path.display(),
                        error = %err,
                        "failed to update quiesced service state file with remaining failed services"
                    );
                }
            }
        }
        remaining
    }

    /// Explicitly restarts all quiesced services in strict reverse order, updates/removes the WAL
    /// state file, disarms `Drop`, and returns `Err(...)` directly in-memory if any service failed
    /// to restart (even if writing the WAL file failed with ENOSPC).
    pub fn resume(mut self) -> Result<()> {
        let remaining = self.restart_and_update_state();
        if remaining.is_empty() {
            Ok(())
        } else {
            let state_hint = self
                .state_file
                .as_ref()
                .map(|p| format!(" (retained state at '{}')", p.display()))
                .unwrap_or_default();
            bail!(
                "one or more quiesced services failed to restart after backup{state_hint}: docker={:?} openrc={:?} brew={:?}; run 'alpine-vault recover-services' or restart them immediately!",
                remaining.stopped_docker,
                remaining.stopped_openrc,
                remaining.stopped_brew
            );
        }
    }

    pub fn stopped_docker(&self) -> &[String] {
        &self.stopped_docker
    }

    pub fn stopped_openrc(&self) -> &[String] {
        &self.stopped_openrc
    }

    pub fn stopped_brew(&self) -> &[String] {
        &self.stopped_brew
    }
}

impl Drop for ServiceGuard<'_> {
    fn drop(&mut self) {
        if self.stopped_brew.is_empty()
            && self.stopped_openrc.is_empty()
            && self.stopped_docker.is_empty()
        {
            return;
        }
        let _ = self.restart_and_update_state();
    }
}

/// Detects an empty gzip-compressed stream (RFC 1952 magic `1f 8b`, length 20..=128 bytes,
/// trailing 4-byte little-endian `ISIZE == 0`) produced when an upstream command in a shell
/// pipeline like `mysqldump ... | gzip` fails silently under POSIX `sh` without `pipefail`.
fn is_empty_gzip_stream(path: &Path, len: u64) -> bool {
    if !(20..=128).contains(&len) {
        return false;
    }
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    if bytes.len() < 20 || bytes[0] != 0x1f || bytes[1] != 0x8b {
        return false;
    }
    let isize_bytes = &bytes[bytes.len() - 4..];
    u32::from_le_bytes([
        isize_bytes[0],
        isize_bytes[1],
        isize_bytes[2],
        isize_bytes[3],
    ]) == 0
}

fn validate_dump_filename(filename: &str) -> Result<&str> {
    let trimmed = filename.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        bail!(
            "unsafe db dump output_filename '{filename}': must be a plain filename without '..', '/', or '\\'"
        );
    }
    Ok(trimmed)
}

fn build_db_dump_shell_spec(
    runner: &dyn CommandRunner,
    dump: &DbDumpConfig,
    timeout_secs: u64,
) -> Result<CommandSpec> {
    if crate::config::contains_shell_pipe(&dump.command) {
        if runner.which("bash") {
            return Ok(CommandSpec::new("bash")
                .args(["-o", "pipefail", "-ec", &dump.command])
                .timeout_secs(timeout_secs));
        }
        let sh_supports_pipefail = runner
            .run(
                &CommandSpec::new("sh")
                    .args(["-o", "pipefail", "-c", "true"])
                    .timeout_secs(10),
            )
            .map(|o| o.success())
            .unwrap_or(false);
        if sh_supports_pipefail {
            return Ok(CommandSpec::new("sh")
                .args(["-o", "pipefail", "-ec", &dump.command])
                .timeout_secs(timeout_secs));
        }
        if !dump.command.contains("pipefail") {
            bail!(
                "db dump '{}' uses a shell pipeline '|' without 'pipefail', and neither `bash` nor `sh -o pipefail` is available; \
                 refusing to execute because upstream dump errors would silently produce truncated backups \
                 (install bash or omit '| gzip' since Restic already compresses with Zstd)",
                dump.name
            );
        }
    }

    Ok(CommandSpec::new("sh")
        .args(["-ec", &dump.command])
        .timeout_secs(timeout_secs))
}

/// Runs configured logical database dumps matching `timing` and streams each stdout
/// directly to `out_dir/<output_filename>` via `CommandRunner::run_to_file`.
pub fn run_db_dumps(
    runner: &dyn CommandRunner,
    dumps: &[DbDumpConfig],
    timing: DumpTiming,
    out_dir: &Path,
    timeout_secs: u64,
) -> Result<Vec<String>> {
    let matching: Vec<&DbDumpConfig> = dumps.iter().filter(|d| d.when == timing).collect();
    if matching.is_empty() {
        return Ok(Vec::new());
    }

    // Validate filenames once before executing any commands.
    let mut validated: Vec<(&DbDumpConfig, &str)> = Vec::with_capacity(matching.len());
    for dump in matching {
        let filename = validate_dump_filename(&dump.output_filename)
            .with_context(|| format!("invalid output_filename for db dump '{}'", dump.name))?;
        validated.push((dump, filename));
    }

    std::fs::create_dir_all(out_dir)
        .with_context(|| format!("failed to create db dumps directory '{}'", out_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = std::fs::set_permissions(out_dir, std::fs::Permissions::from_mode(0o700))
        {
            tracing::warn!(
                dir = %out_dir.display(),
                error = %err,
                "failed to tighten db dumps directory permissions to 0700"
            );
        }
    }

    let mut created = Vec::with_capacity(validated.len());
    for (dump, filename) in validated {
        if crate::lock::is_shutdown_requested() {
            bail!("db dump '{}' interrupted by termination signal", dump.name);
        }
        let target = out_dir.join(filename);
        let tmp_target = out_dir.join(format!(".{filename}.tmp"));
        let spec = build_db_dump_shell_spec(runner, dump, timeout_secs)?;

        let output = match runner.run_to_file(&spec, &tmp_target) {
            Ok(out) => out,
            Err(err) => {
                let _ = std::fs::remove_file(&tmp_target);
                return Err(err)
                    .with_context(|| format!("failed to execute db dump '{}'", dump.name));
            }
        };

        if !output.success() {
            let _ = std::fs::remove_file(&tmp_target);
            bail!(
                "db dump '{}' failed (exit {}): {}",
                dump.name,
                output.status_code,
                output.stderr.trim()
            );
        }

        let dump_len = match std::fs::metadata(&tmp_target) {
            Ok(meta) => meta.len(),
            Err(err) => {
                let _ = std::fs::remove_file(&tmp_target);
                return Err(err).with_context(|| {
                    format!(
                        "failed to inspect temporary db dump output for '{}' at '{}'",
                        dump.name,
                        tmp_target.display()
                    )
                });
            }
        };
        if dump_len == 0 {
            let _ = std::fs::remove_file(&tmp_target);
            bail!(
                "db_dump '{}' produced an empty (0-byte) output file '{}'",
                dump.name,
                filename
            );
        }
        if is_empty_gzip_stream(&tmp_target, dump_len) {
            let _ = std::fs::remove_file(&tmp_target);
            bail!(
                "db_dump '{}' produced an empty gzip stream (0 uncompressed bytes in '{}', likely an upstream pipeline failure without pipefail)",
                dump.name,
                filename
            );
        }

        if let Err(err) = std::fs::rename(&tmp_target, &target) {
            let _ = std::fs::remove_file(&tmp_target);
            return Err(err).with_context(|| {
                format!(
                    "failed to finalize db dump '{}' output at '{}'",
                    dump.name,
                    target.display()
                )
            });
        }

        created.push(filename.to_string());
    }

    Ok(created)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{CommandOutput, MockRunner};

    fn format_calls(calls: &[CommandSpec]) -> Vec<String> {
        calls
            .iter()
            .map(|c| {
                if c.args.is_empty() {
                    c.program.clone()
                } else {
                    format!("{} {}", c.program, c.args.join(" "))
                }
            })
            .collect()
    }

    #[test]
    fn test_service_guard_restores_in_reverse_order_and_skips_already_stopped_alpine() {
        let mock = MockRunner::new();
        mock.push_response(
            "docker inspect -f {{.State.Running}} redis",
            CommandOutput::ok("true\n"),
        );
        mock.push_response(
            "docker inspect -f {{.State.Running}} stopped_app",
            CommandOutput::ok("false\n"),
        );
        mock.push_response(
            "docker inspect -f {{.State.Running}} postgres",
            CommandOutput::ok("true\n"),
        );

        mock.push_response("rc-service nginx status", CommandOutput::ok(" * status: started\n"));
        mock.push_response("rc-service cron status", CommandOutput::err(3, " * status: stopped\n"));
        mock.push_response("rc-service mariadb status", CommandOutput::ok(" * status: started\n"));

        let cfg = QuiesceConfig {
            stop_docker_containers: vec![
                "redis".into(),
                "stopped_app".into(),
                "postgres".into(),
                "redis".into(), // duplicate should be ignored
            ],
            stop_openrc_services: vec![
                "nginx".into(),
                "cron".into(),
                "mariadb".into(),
                "nginx".into(), // duplicate should be ignored
            ],
            stop_brew_services: vec!["postgresql@16".into()], // ignored on Alpine
            ..Default::default()
        };

        {
            let guard = ServiceGuard::quiesce(&mock, &cfg, TargetOs::Alpine).unwrap();
            assert_eq!(guard.stopped_docker(), &["redis", "postgres"]);
            assert_eq!(guard.stopped_openrc(), &["nginx", "mariadb"]);
            assert!(guard.stopped_brew().is_empty());
        }

        let raw_calls = mock.calls();
        assert!(
            raw_calls.iter().all(|c| {
                if c.program == "rc-status" {
                    c.timeout_secs == Some(15)
                } else {
                    c.timeout_secs == Some(cfg.command_timeout_secs)
                }
            }),
            "all quiesce and restore commands should carry expected timeouts"
        );
        // In-flight stop and restart commands both set ignore_shutdown(true) so SIGINT/SIGTERM
        // cannot interrupt a mid-stop shutdown or abort service recovery; inspect/status probes do not.
        for c in &raw_calls {
            let is_start_or_stop = c.args.iter().any(|a| a == "start" || a == "stop");
            assert_eq!(
                c.ignore_shutdown, is_start_or_stop,
                "unexpected ignore_shutdown={} for {} {:?}",
                c.ignore_shutdown, c.program, c.args
            );
        }
        let calls = format_calls(&raw_calls);
        assert_eq!(
            calls,
            vec![
                "docker inspect -f {{.State.Running}} redis",
                "docker stop -t 60 redis",
                "docker inspect -f {{.State.Running}} stopped_app",
                "docker inspect -f {{.State.Running}} postgres",
                "docker stop -t 60 postgres",
                "rc-status --servicelist",
                "rc-service nginx status",
                "rc-service nginx stop",
                "rc-service cron status",
                "rc-service mariadb status",
                "rc-service mariadb stop",
                // Drop restores in strict reverse order: openrc rev -> docker rev
                "rc-service mariadb start",
                "rc-service nginx start",
                "docker start postgres",
                "docker start redis",
            ]
        );
    }

    #[test]
    fn test_service_guard_errors_when_configured_container_missing_and_rolls_back() {
        let mock = MockRunner::new();
        mock.push_response(
            "docker inspect -f {{.State.Running}} redis",
            CommandOutput::ok("true\n"),
        );
        mock.push_response(
            "docker inspect -f {{.State.Running}} missing_container",
            CommandOutput::err(1, "Error: No such object: missing_container"),
        );

        let cfg = QuiesceConfig {
            stop_docker_containers: vec![
                "redis".into(),
                "missing_container".into(),
                "postgres".into(),
            ],
            ..Default::default()
        };

        let err = ServiceGuard::quiesce(&mock, &cfg, TargetOs::Alpine)
            .err()
            .expect("missing configured container should fail quiesce")
            .to_string();
        assert!(
            err.contains("missing_container"),
            "error should name missing container: {err}"
        );
        assert!(
            err.contains("quiesce.stop_docker_containers"),
            "error should point to config key: {err}"
        );
        assert!(
            err.contains("No such object"),
            "error should preserve docker stderr: {err}"
        );

        let calls = format_calls(&mock.calls());
        assert_eq!(
            calls,
            vec![
                "docker inspect -f {{.State.Running}} redis",
                "docker stop -t 60 redis",
                "docker inspect -f {{.State.Running}} missing_container",
                // Automatic rollback via Drop restarts redis and never inspects postgres
                "docker start redis",
            ]
        );
    }

    #[test]
    fn test_service_guard_rolls_back_on_error_mid_quiesce() {
        let mock = MockRunner::new();
        mock.push_response(
            "docker inspect -f {{.State.Running}} app1",
            CommandOutput::ok("true\n"),
        );
        mock.push_response(
            "docker inspect -f {{.State.Running}} app2",
            CommandOutput::ok("true\n"),
        );
        mock.push_response("rc-service nginx status", CommandOutput::ok("started"));
        mock.push_response("rc-service mariadb status", CommandOutput::ok("started"));
        mock.push_response(
            "rc-service mariadb stop",
            CommandOutput::err(1, "failed to stop mariadb"),
        );

        let cfg = QuiesceConfig {
            stop_docker_containers: vec!["app1".into(), "app2".into()],
            stop_openrc_services: vec!["nginx".into(), "mariadb".into()],
            ..Default::default()
        };

        let res = ServiceGuard::quiesce(&mock, &cfg, TargetOs::Alpine);
        assert!(res.is_err());
        let err_msg = res.err().unwrap().to_string();
        assert!(err_msg.contains("mariadb"));
        assert!(err_msg.contains("failed to stop mariadb"));

        let calls = format_calls(&mock.calls());
        assert_eq!(
            calls,
            vec![
                "docker inspect -f {{.State.Running}} app1",
                "docker stop -t 60 app1",
                "docker inspect -f {{.State.Running}} app2",
                "docker stop -t 60 app2",
                "rc-status --servicelist",
                "rc-service nginx status",
                "rc-service nginx stop",
                "rc-service mariadb status",
                "rc-service mariadb stop",
                // WAL pre-write keeps mariadb in guard on stop failure so Drop recovers it too
                "rc-service mariadb start",
                "rc-service nginx start",
                "docker start app2",
                "docker start app1",
            ]
        );
    }

    #[test]
    fn test_service_guard_macos_brew_services_and_docker() {
        let mock = MockRunner::new();
        mock.push_response(
            "docker inspect -f {{.State.Running}} web",
            CommandOutput::ok("true\n"),
        );
        mock.push_response(
            "brew services list",
            CommandOutput::ok(
                "Name          Status  User  File\n\
                 postgresql@16 started admin ~/Library/LaunchAgents/homebrew.mxcl.postgresql@16.plist\n\
                 redis         none\n\
                 nginx         started admin ~/Library/LaunchAgents/homebrew.mxcl.nginx.plist\n",
            ),
        );
        mock.push_response("whoami", CommandOutput::ok("admin\n"));

        let cfg = QuiesceConfig {
            stop_docker_containers: vec!["web".into()],
            stop_openrc_services: vec!["ignored-openrc".into()],
            stop_brew_services: vec![
                "postgresql@16".into(),
                "redis".into(),
                "nginx".into(),
                "postgresql@16".into(),
            ],
            ..Default::default()
        };

        {
            let guard = ServiceGuard::quiesce(&mock, &cfg, TargetOs::MacOs).unwrap();
            assert_eq!(guard.stopped_docker(), &["web"]);
            assert!(guard.stopped_openrc().is_empty());
            assert_eq!(guard.stopped_brew(), &["postgresql@16", "nginx"]);
        }

        let raw_calls = mock.calls();
        let brew_calls: Vec<_> = raw_calls.iter().filter(|c| c.program == "brew").collect();
        assert_eq!(brew_calls.len(), 7);
        for brew_call in &brew_calls {
            assert!(
                brew_call
                    .envs
                    .contains(&("HOMEBREW_NO_AUTO_UPDATE".to_string(), "1".to_string())),
                "brew call {:?} must set HOMEBREW_NO_AUTO_UPDATE=1",
                brew_call.args
            );
        }
        let brew_list_call = brew_calls
            .iter()
            .find(|c| c.args == ["services", "list"])
            .expect("brew services list call should exist");
        assert!(brew_list_call
            .envs
            .contains(&("HOMEBREW_NO_COLOR".to_string(), "1".to_string())));

        let calls = format_calls(&raw_calls);
        assert_eq!(
            calls,
            vec![
                "docker inspect -f {{.State.Running}} web",
                "docker stop -t 60 web",
                "brew services list",
                "whoami",
                "brew services stop postgresql@16",
                "brew services list",
                "brew services stop nginx",
                "brew services list",
                // Reverse restore: brew rev -> docker rev
                "brew services start nginx",
                "brew services start postgresql@16",
                "docker start web",
            ]
        );
    }

    #[test]
    fn test_parse_brew_services_list() {
        let sample = "\n\
            Name          Status  User  File\n\
            postgresql@16 started admin ~/Library/LaunchAgents/homebrew.mxcl.postgresql@16.plist\n\
            redis         none\n\
            nginx         error   root  /Library/LaunchDaemons/homebrew.mxcl.nginx.plist\n\
            Name          started admin /tmp/service-literally-named-Name.plist\n\
            lonely_column_only\n";

        let parsed = parse_brew_services_list(sample);
        assert_eq!(parsed.get("postgresql@16").map(String::as_str), Some("started"));
        assert_eq!(parsed.get("redis").map(String::as_str), Some("none"));
        assert_eq!(parsed.get("nginx").map(String::as_str), Some("error"));
        assert_eq!(parsed.get("Name").map(String::as_str), Some("started"));
        assert!(!parsed.contains_key("lonely_column_only"));
    }

    #[test]
    fn test_run_db_dumps_filters_by_timing_and_writes_files() {
        let mock = MockRunner::new();
        mock.push_response(
            "sh -ec pg_dumpall -U postgres",
            CommandOutput::ok("-- postgres dump\nCREATE TABLE t(id int);\n"),
        );
        mock.push_response(
            "sh -ec sqlite3 /data/app.db .dump",
            CommandOutput::ok("BEGIN TRANSACTION;\nCOMMIT;\n"),
        );

        let dumps = vec![
            DbDumpConfig {
                name: "pg".into(),
                command: "pg_dumpall -U postgres".into(),
                output_filename: "pg.sql".into(),
                when: DumpTiming::BeforeStop,
            },
            DbDumpConfig {
                name: "sqlite".into(),
                command: "sqlite3 /data/app.db .dump".into(),
                output_filename: "sqlite.sql".into(),
                when: DumpTiming::WhileStopped,
            },
        ];

        let dir = tempfile::tempdir().unwrap();
        let out_dir = dir.path().join("db_dumps");

        // Run BeforeStop only
        let before_files =
            run_db_dumps(&mock, &dumps, DumpTiming::BeforeStop, &out_dir, 120).unwrap();
        assert_eq!(before_files, vec!["pg.sql"]);
        assert_eq!(
            std::fs::read_to_string(out_dir.join("pg.sql")).unwrap(),
            "-- postgres dump\nCREATE TABLE t(id int);\n"
        );
        assert!(!out_dir.join("sqlite.sql").exists());
        assert_eq!(mock.calls()[0].timeout_secs, Some(120));
        assert_eq!(mock.calls()[0].args, vec!["-ec", "pg_dumpall -U postgres"]);

        // Run WhileStopped only
        let while_files =
            run_db_dumps(&mock, &dumps, DumpTiming::WhileStopped, &out_dir, 120).unwrap();
        assert_eq!(while_files, vec!["sqlite.sql"]);
        assert_eq!(
            std::fs::read_to_string(out_dir.join("sqlite.sql")).unwrap(),
            "BEGIN TRANSACTION;\nCOMMIT;\n"
        );

        // Empty timing match returns empty vec without invoking runner
        let empty_files = run_db_dumps(
            &mock,
            &[],
            DumpTiming::BeforeStop,
            &dir.path().join("unused"),
            120,
        )
        .unwrap();
        assert!(empty_files.is_empty());
        assert!(!dir.path().join("unused").exists());

        // Failed dump returns descriptive error with name and stderr
        let err_mock = MockRunner::new();
        err_mock.push_response(
            "sh -ec mysqldump --all-databases",
            CommandOutput::err(2, "access denied for user"),
        );
        let failing_dump = vec![DbDumpConfig {
            name: "mysql-main".into(),
            command: "mysqldump --all-databases".into(),
            output_filename: "mysql.sql".into(),
            when: DumpTiming::BeforeStop,
        }];
        let err = run_db_dumps(&err_mock, &failing_dump, DumpTiming::BeforeStop, &out_dir, 120)
            .unwrap_err()
            .to_string();
        assert!(err.contains("mysql-main"));
        assert!(err.contains("access denied for user"));
        assert!(!out_dir.join("mysql.sql").exists());
        assert!(!out_dir.join(".mysql.sql.tmp").exists());

        // Unsafe filename rejected as defense-in-depth
        for bad_name in ["../escape.sql", "sub/file.sql", r"sub\file.sql", "."] {
            let bad_dump = vec![DbDumpConfig {
                name: "evil".into(),
                command: "echo hi".into(),
                output_filename: bad_name.into(),
                when: DumpTiming::BeforeStop,
            }];
            assert!(
                run_db_dumps(&mock, &bad_dump, DumpTiming::BeforeStop, &out_dir, 120).is_err()
            );
        }
    }

    #[test]
    fn test_service_guard_propagates_spawn_error_and_rolls_back() {
        struct SpawnFailOpenRcRunner {
            inner: MockRunner,
        }
        impl CommandRunner for SpawnFailOpenRcRunner {
            fn run(&self, spec: &CommandSpec) -> Result<CommandOutput> {
                if spec.program == "rc-service" {
                    anyhow::bail!("failed to spawn rc-service: permission denied");
                }
                self.inner.run(spec)
            }
        }

        let inner = MockRunner::new();
        inner.push_response(
            "docker inspect -f {{.State.Running}} db",
            CommandOutput::ok("true\n"),
        );
        let runner = SpawnFailOpenRcRunner {
            inner: inner.clone(),
        };

        let cfg = QuiesceConfig {
            stop_docker_containers: vec!["db".into()],
            stop_openrc_services: vec!["mariadb".into()],
            ..Default::default()
        };

        let err = ServiceGuard::quiesce(&runner, &cfg, TargetOs::Alpine)
            .err()
            .expect("spawn error should propagate")
            .to_string();
        assert!(err.contains("mariadb"));

        // Docker container stopped before spawn error must be rolled back via Drop.
        assert_eq!(
            format_calls(&inner.calls()),
            vec![
                "docker inspect -f {{.State.Running}} db",
                "docker stop -t 60 db",
                "rc-status --servicelist",
                "docker start db",
            ]
        );
    }

    #[test]
    fn test_service_guard_errors_on_missing_openrc_and_missing_brew_services_and_rolls_back() {
        // 1. Missing OpenRC service (exit 1 / "does not exist") bails and rolls back previously stopped service
        let mock_alpine = MockRunner::new();
        mock_alpine.push_response("rc-service nginx status", CommandOutput::ok(" * status: started\n"));
        mock_alpine.push_response(
            "rc-service typo_db status",
            CommandOutput::err(1, " * service 'typo_db' does not exist\n"),
        );
        let alpine_cfg = QuiesceConfig {
            stop_openrc_services: vec!["nginx".into(), "typo_db".into()],
            ..Default::default()
        };
        let err = ServiceGuard::quiesce(&mock_alpine, &alpine_cfg, TargetOs::Alpine)
            .err()
            .expect("missing OpenRC service must fail")
            .to_string();
        assert!(err.contains("typo_db"), "error should name typo_db: {err}");
        assert!(err.contains("stop_openrc_services"));
        assert_eq!(
            format_calls(&mock_alpine.calls()),
            vec![
                "rc-status --servicelist",
                "rc-service nginx status",
                "rc-service nginx stop",
                "rc-service typo_db status",
                "rc-service nginx start",
            ]
        );

        // 2. Missing Brew service (absent from `brew services list`) bails and rolls back previously stopped brew service
        let mock_mac = MockRunner::new();
        mock_mac.push_response(
            "brew services list",
            CommandOutput::ok(
                "Name          Status  User  File\n\
                 postgresql@16 started admin ~/Library/LaunchAgents/pg.plist\n",
            ),
        );
        mock_mac.push_response("whoami", CommandOutput::ok("admin\n"));
        let mac_cfg = QuiesceConfig {
            stop_brew_services: vec!["postgresql@16".into(), "typo-redis".into()],
            ..Default::default()
        };
        let mac_err = ServiceGuard::quiesce(&mock_mac, &mac_cfg, TargetOs::MacOs)
            .err()
            .expect("missing brew service must fail")
            .to_string();
        assert!(
            mac_err.contains("typo-redis"),
            "error should name missing brew service: {mac_err}"
        );
        assert!(mac_err.contains("stop_brew_services"));
        assert_eq!(
            format_calls(&mock_mac.calls()),
            vec![
                "brew services list",
                "whoami",
                "brew services stop postgresql@16",
                "brew services list",
                "brew services start postgresql@16",
            ]
        );
    }

    #[test]
    fn test_run_db_dumps_rejects_zero_byte_output() {
        let mock = MockRunner::new();
        mock.push_response("sh -ec empty_dump", CommandOutput::ok(""));

        let dumps = vec![DbDumpConfig {
            name: "empty-pg".into(),
            command: "empty_dump".into(),
            output_filename: "empty.sql".into(),
            when: DumpTiming::BeforeStop,
        }];

        let dir = tempfile::tempdir().unwrap();
        let out_dir = dir.path().join("db_dumps");
        let err = run_db_dumps(&mock, &dumps, DumpTiming::BeforeStop, &out_dir, 60)
            .expect_err("0-byte db dump must be rejected")
            .to_string();
        assert!(err.contains("empty-pg"), "unexpected error: {err}");
        assert!(err.contains("0-byte"), "unexpected error: {err}");
        assert!(err.contains("empty.sql"), "unexpected error: {err}");
        assert!(!out_dir.join("empty.sql").exists());
        assert!(!out_dir.join(".empty.sql.tmp").exists());
    }

    #[test]
    fn test_service_guard_macos_detects_root_brew_service_and_rolls_back() {
        let entries = parse_brew_services_entries(
            "Name          Status  User  File\n\
             postgresql@16 started admin ~/Library/LaunchAgents/pg.plist\n\
             nginx         started root  /Library/LaunchDaemons/nginx.plist\n\
             redis         none\n",
        );
        assert_eq!(
            entries.get("postgresql@16"),
            Some(&BrewServiceEntry {
                status: "started".to_string(),
                user: Some("admin".to_string()),
            })
        );
        assert_eq!(
            entries.get("nginx"),
            Some(&BrewServiceEntry {
                status: "started".to_string(),
                user: Some("root".to_string()),
            })
        );
        assert_eq!(
            entries.get("redis"),
            Some(&BrewServiceEntry {
                status: "none".to_string(),
                user: None,
            })
        );

        // When `whoami` reports `admin` and `id -u` reports non-root (501), attempting to quiesce
        // a root-owned Brew service must fail fast with an actionable message and roll back.
        let mock = MockRunner::new();
        mock.push_response(
            "brew services list",
            CommandOutput::ok(
                "Name          Status  User  File\n\
                 postgresql@16 started admin ~/Library/LaunchAgents/pg.plist\n\
                 nginx         started root  /Library/LaunchDaemons/nginx.plist\n",
            ),
        );
        mock.push_response("whoami", CommandOutput::ok("admin\n"));
        mock.push_response("id -u", CommandOutput::ok("501\n"));
        let cfg = QuiesceConfig {
            stop_brew_services: vec!["postgresql@16".into(), "nginx".into()],
            ..Default::default()
        };
        let err = ServiceGuard::quiesce(&mock, &cfg, TargetOs::MacOs)
            .err()
            .expect("root-owned brew service must fail for non-root user")
            .to_string();
        assert!(err.contains("nginx"));
        assert!(err.contains("owned by 'root'"));
        assert!(err.contains("cannot be stopped by 'admin'"));
        assert_eq!(
            format_calls(&mock.calls()),
            vec![
                "brew services list",
                "whoami",
                "brew services stop postgresql@16",
                "brew services list",
                "id -u",
                "brew services start postgresql@16",
            ]
        );

        // When `id -u` reports root (0), stopping a Brew service owned by another user is permitted.
        let root_mock = MockRunner::new();
        root_mock.push_response(
            "brew services list",
            CommandOutput::ok(
                "Name          Status  User  File\n\
                 nginx         started bob   /Users/bob/Library/LaunchAgents/nginx.plist\n",
            ),
        );
        root_mock.push_response("whoami", CommandOutput::ok("root\n"));
        root_mock.push_response("id -u", CommandOutput::ok("0\n"));
        let root_cfg = QuiesceConfig {
            stop_brew_services: vec!["nginx".into()],
            ..Default::default()
        };
        {
            let guard = ServiceGuard::quiesce(&root_mock, &root_cfg, TargetOs::MacOs)
                .expect("root user via id -u == 0 should be allowed to stop other user's brew service");
            assert_eq!(guard.stopped_brew(), &["nginx"]);
        }
        assert_eq!(
            format_calls(&root_mock.calls()),
            vec![
                "brew services list",
                "whoami",
                "id -u",
                "brew services stop nginx",
                "brew services list",
                "brew services start nginx",
            ]
        );
    }

    #[test]
    fn test_quiesce_state_persistence_and_orphan_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let state_file = dir.path().join("quiesced-services-test.json");

        // 1. ServiceGuard::quiesce_with_state_file writes QuiescedState while stopped
        //    and removes it upon Drop.
        let mock = MockRunner::new();
        mock.push_response(
            "docker inspect -f {{.State.Running}} db",
            CommandOutput::ok("true\n"),
        );
        mock.push_response(
            "rc-service nginx status",
            CommandOutput::ok(" * status: started\n"),
        );
        let cfg = QuiesceConfig {
            stop_docker_containers: vec!["db".into()],
            stop_openrc_services: vec!["nginx".into()],
            ..Default::default()
        };
        {
            let _guard = ServiceGuard::quiesce_with_state_file(
                &mock,
                &cfg,
                TargetOs::Alpine,
                Some(state_file.clone()),
            )
            .expect("quiesce with state file should succeed");
            assert!(state_file.is_file(), "state file must exist while services are quiesced");
            let saved: QuiescedState =
                serde_json::from_str(&std::fs::read_to_string(&state_file).unwrap()).unwrap();
            assert_eq!(saved.stopped_docker, vec!["db"]);
            assert_eq!(saved.stopped_openrc, vec!["nginx"]);
            assert!(saved.stopped_brew.is_empty());
            assert!(!saved.created_at.is_empty());
        }
        assert!(
            !state_file.exists(),
            "state file must be removed after ServiceGuard drop restarts services"
        );

        // 2. recover_orphaned_quiesced_services returns Ok(false) when no state file exists.
        let noop_mock = MockRunner::new();
        assert!(!recover_orphaned_quiesced_services(&noop_mock, &state_file, 60).unwrap());
        assert!(noop_mock.calls().is_empty());

        // 3. Simulated SIGKILL crash leaving QuiescedState on disk: recovery restarts in
        //    strict reverse order (brew rev -> openrc rev -> docker rev) with ignore_shutdown=true
        //    and removes the state file.
        let orphan_state = QuiescedState {
            stopped_docker: vec!["redis".into(), "postgres".into()],
            stopped_openrc: vec!["nginx".into(), "mariadb".into()],
            stopped_brew: vec!["postgresql@16".into()],
            created_at: "2026-12-20T03:00:00Z".into(),
        };
        write_quiesced_state(&state_file, &orphan_state).unwrap();
        assert!(state_file.is_file());

        let rec_mock = MockRunner::new();
        assert!(recover_orphaned_quiesced_services(&rec_mock, &state_file, 90).unwrap());
        assert!(!state_file.exists(), "state file must be removed after recovery");

        let raw_calls = rec_mock.calls();
        assert!(raw_calls.iter().all(|c| c.ignore_shutdown && c.timeout_secs == Some(90)));
        assert_eq!(
            format_calls(&raw_calls),
            vec![
                "brew services start postgresql@16",
                "rc-service mariadb start",
                "rc-service nginx start",
                "docker start postgres",
                "docker start redis",
            ]
        );
    }

    #[test]
    fn test_quiesce_partial_restart_failure_retains_only_failed_services_until_retry_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let state_file = dir.path().join("quiesced-partial-fail.json");

        // 1. ServiceGuard::drop: `nginx` restarts cleanly, `db` fails to restart -> state file is
        //    RETAINED containing ONLY `db`.
        let drop_mock = MockRunner::new();
        drop_mock.push_response(
            "docker inspect -f {{.State.Running}} db",
            CommandOutput::ok("true\n"),
        );
        drop_mock.push_response(
            "rc-service nginx status",
            CommandOutput::ok(" * status: started\n"),
        );
        drop_mock.push_response(
            "docker start db",
            CommandOutput::err(1, "docker daemon not ready"),
        );
        let cfg = QuiesceConfig {
            stop_docker_containers: vec!["db".into()],
            stop_openrc_services: vec!["nginx".into()],
            ..Default::default()
        };
        {
            let _guard = ServiceGuard::quiesce_with_state_file(
                &drop_mock,
                &cfg,
                TargetOs::Alpine,
                Some(state_file.clone()),
            )
            .unwrap();
        }
        assert!(
            state_file.is_file(),
            "state file must NOT be deleted when a service fails to restart"
        );
        let retained_after_drop: QuiescedState =
            serde_json::from_str(&std::fs::read_to_string(&state_file).unwrap()).unwrap();
        assert_eq!(retained_after_drop.stopped_docker, vec!["db"]);
        assert!(retained_after_drop.stopped_openrc.is_empty());
        assert!(retained_after_drop.stopped_brew.is_empty());

        // 2. recover_orphaned_quiesced_services with partial failure: `nginx` succeeds, `postgres`
        //    fails -> returns Err and rewrites state file containing ONLY `postgres`!
        let partial_state = QuiescedState {
            stopped_docker: vec!["redis".into(), "postgres".into()],
            stopped_openrc: vec!["nginx".into()],
            stopped_brew: vec![],
            created_at: "2026-12-21T03:00:00Z".into(),
        };
        write_quiesced_state(&state_file, &partial_state).unwrap();

        let rec_fail_mock = MockRunner::new();
        rec_fail_mock.push_response("rc-service nginx start", CommandOutput::ok("started\n"));
        rec_fail_mock.push_response(
            "docker start postgres",
            CommandOutput::err(1, "cannot connect to docker daemon"),
        );
        rec_fail_mock.push_response("docker start redis", CommandOutput::ok("redis\n"));

        let err = recover_orphaned_quiesced_services(&rec_fail_mock, &state_file, 60)
            .expect_err("partial restart failure must return Err");
        assert!(
            err.to_string().contains("failed to restart orphaned quiesced service(s)"),
            "unexpected error: {err}"
        );
        assert!(err.to_string().contains("postgres"));
        assert!(state_file.is_file(), "state file must be retained on failure");

        let remaining: QuiescedState =
            serde_json::from_str(&std::fs::read_to_string(&state_file).unwrap()).unwrap();
        assert_eq!(remaining.stopped_docker, vec!["postgres"]);
        assert!(remaining.stopped_openrc.is_empty());
        assert!(remaining.stopped_brew.is_empty());
        assert_eq!(remaining.created_at, "2026-12-21T03:00:00Z");

        // 3. Subsequent retry restarts ONLY `postgres` and removes the state file!
        let retry_mock = MockRunner::new();
        retry_mock.push_response("docker start postgres", CommandOutput::ok("postgres\n"));
        assert!(recover_orphaned_quiesced_services(&retry_mock, &state_file, 60).unwrap());
        assert!(
            !state_file.exists(),
            "state file must be removed once all remaining services restart cleanly"
        );
        assert_eq!(
            format_calls(&retry_mock.calls()),
            vec!["docker start postgres"]
        );
    }

    #[test]
    fn test_quiesce_wal_pre_write_records_service_before_stop_executes() {
        use std::sync::{Arc, Mutex};

        struct WalObservingRunner {
            inner: MockRunner,
            state_file: PathBuf,
            observed_on_stop: Arc<Mutex<Vec<(String, QuiescedState)>>>,
        }

        impl CommandRunner for WalObservingRunner {
            fn run(&self, spec: &CommandSpec) -> Result<CommandOutput> {
                let is_stop = (spec.program == "docker" && spec.args.first().map(String::as_str) == Some("stop"))
                    || (spec.program == "rc-service" && spec.args.get(1).map(String::as_str) == Some("stop"))
                    || (spec.program == "brew" && spec.args.get(1).map(String::as_str) == Some("stop"));
                if is_stop {
                    let raw = std::fs::read_to_string(&self.state_file).unwrap_or_else(|e| {
                        panic!(
                            "WAL state file must ALREADY exist on disk BEFORE {} {:?} runs: {e}",
                            spec.program, spec.args
                        )
                    });
                    let state: QuiescedState = serde_json::from_str(&raw).unwrap();
                    self.observed_on_stop
                        .lock()
                        .unwrap()
                        .push((format!("{} {}", spec.program, spec.args.join(" ")), state));
                }
                self.inner.run(spec)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let state_file = dir.path().join("wal-quiesced.json");

        let inner = MockRunner::new();
        inner.push_response(
            "docker inspect -f {{.State.Running}} db",
            CommandOutput::ok("true\n"),
        );
        inner.push_response(
            "rc-service nginx status",
            CommandOutput::ok(" * status: started\n"),
        );
        let observed = Arc::new(Mutex::new(Vec::new()));
        let runner = WalObservingRunner {
            inner: inner.clone(),
            state_file: state_file.clone(),
            observed_on_stop: Arc::clone(&observed),
        };

        let cfg = QuiesceConfig {
            stop_docker_containers: vec!["db".into()],
            stop_openrc_services: vec!["nginx".into()],
            ..Default::default()
        };
        {
            let _guard = ServiceGuard::quiesce_with_state_file(
                &runner,
                &cfg,
                TargetOs::Alpine,
                Some(state_file.clone()),
            )
            .unwrap();
        }

        let snapshots = observed.lock().unwrap();
        assert_eq!(snapshots.len(), 2);
        assert_eq!(snapshots[0].0, "docker stop -t 60 db");
        assert_eq!(snapshots[0].1.stopped_docker, vec!["db"]);
        assert!(snapshots[0].1.stopped_openrc.is_empty());

        assert_eq!(snapshots[1].0, "rc-service nginx stop");
        assert_eq!(snapshots[1].1.stopped_docker, vec!["db"]);
        assert_eq!(snapshots[1].1.stopped_openrc, vec!["nginx"]);
    }

    #[test]
    fn test_openrc_exit_16_cascaded_dependent_services_and_non_alpine_linux_check() {
        let dir = tempfile::tempdir().unwrap();
        let state_file = dir.path().join("openrc-cascade.json");

        // 1. OpenRC exit 8 (`starting`) is treated as active and stopped;
        //    `rc-status --servicelist` before/after detects cascade-stopped `php-fpm83`,
        //    records it into guard & WAL, and restarts it in Drop.
        let mock = MockRunner::new();
        mock.push_response(
            "rc-status --servicelist",
            CommandOutput::ok(
                " acpid                                    [  started  ]\n\
                 postgresql                               [  started  ]\n\
                 php-fpm83                                [  started  ]\n\
                 redis                                    [  starting ]\n\
                 crond                                    [  stopped  ]\n",
            ),
        );
        mock.push_response(
            "rc-service postgresql status",
            CommandOutput::ok(" * status: started\n"),
        );
        mock.push_response(
            "rc-service redis status",
            CommandOutput::err(8, " * status: starting\n"),
        );
        // After stopping postgresql, php-fpm83 was cascade-stopped by OpenRC.
        mock.push_response(
            "rc-status --servicelist",
            CommandOutput::ok(
                " acpid                                    [  started  ]\n\
                 postgresql                               [  stopped  ]\n\
                 php-fpm83                                [  stopped  ]\n\
                 redis                                    [  starting ]\n\
                 crond                                    [  stopped  ]\n",
            ),
        );
        // After stopping redis, no additional services were cascade-stopped.
        mock.push_response(
            "rc-status --servicelist",
            CommandOutput::ok(
                " acpid                                    [  started  ]\n\
                 postgresql                               [  stopped  ]\n\
                 php-fpm83                                [  stopped  ]\n\
                 redis                                    [  stopped  ]\n\
                 crond                                    [  stopped  ]\n",
            ),
        );

        let cfg = QuiesceConfig {
            stop_openrc_services: vec!["postgresql".into(), "redis".into()],
            ..Default::default()
        };
        {
            let guard = ServiceGuard::quiesce_with_state_file(
                &mock,
                &cfg,
                TargetOs::Alpine,
                Some(state_file.clone()),
            )
            .expect("OpenRC quiesce with exit-16 and cascade should succeed");
            assert_eq!(
                guard.stopped_openrc(),
                &["php-fpm83", "postgresql", "redis"]
            );
            let saved: QuiescedState =
                serde_json::from_str(&std::fs::read_to_string(&state_file).unwrap()).unwrap();
            assert_eq!(
                saved.stopped_openrc,
                vec!["php-fpm83", "postgresql", "redis"]
            );
        }

        assert_eq!(
            format_calls(&mock.calls()),
            vec![
                "rc-status --servicelist",
                "rc-service postgresql status",
                "rc-service postgresql stop",
                "rc-status --servicelist",
                "rc-service redis status",
                "rc-service redis stop",
                "rc-status --servicelist",
                // Drop restarts base services FIRST and cascaded upper-layer dependent AFTER
                "rc-service redis start",
                "rc-service postgresql start",
                "rc-service php-fpm83 start",
            ]
        );

        // 2. Non-Alpine TargetOs::Linux without `rc-service` bails clearly.
        let linux_mock = MockRunner::new();
        linux_mock.allow_bin("docker"); // rc-service is NOT available
        let err = ServiceGuard::quiesce(&linux_mock, &cfg, TargetOs::Linux)
            .err()
            .expect("non-Alpine Linux without rc-service must fail")
            .to_string();
        assert!(
            err.contains("rc-service") && err.contains("non-Alpine Linux"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_macos_brew_rejects_any_other_non_matching_owner_for_non_root() {
        let mock = MockRunner::new();
        mock.push_response(
            "brew services list",
            CommandOutput::ok(
                "Name   Status  User  File\n\
                 redis  started alice ~/Library/LaunchAgents/redis.plist\n\
                 mysql  started bob   /Users/bob/Library/LaunchAgents/mysql.plist\n",
            ),
        );
        mock.push_response("whoami", CommandOutput::ok("alice\n"));
        mock.push_response("id -u", CommandOutput::ok("501\n"));

        let cfg = QuiesceConfig {
            stop_brew_services: vec!["redis".into(), "mysql".into()],
            ..Default::default()
        };
        let err = ServiceGuard::quiesce(&mock, &cfg, TargetOs::MacOs)
            .err()
            .expect("brew service owned by bob must fail for non-root alice")
            .to_string();
        assert!(err.contains("mysql"), "error should mention mysql: {err}");
        assert!(
            err.contains("owned by 'bob'") && err.contains("cannot be stopped by 'alice'"),
            "unexpected error: {err}"
        );
        assert_eq!(
            format_calls(&mock.calls()),
            vec![
                "brew services list",
                "whoami",
                "brew services stop redis",
                "brew services list",
                "id -u",
                "brew services start redis",
            ]
        );
    }

    #[test]
    fn test_openrc_cascaded_dependent_restarts_after_base_dependency() {
        let dir = tempfile::tempdir().unwrap();
        let state_file = dir.path().join("openrc-cascade-order.json");

        let mock = MockRunner::new();
        mock.push_response(
            "rc-status --servicelist",
            CommandOutput::ok(
                " postgresql                               [  started  ]\n\
                 webapp-dep                               [  started  ]\n",
            ),
        );
        mock.push_response(
            "rc-service postgresql status",
            CommandOutput::ok(" * status: started\n"),
        );
        mock.push_response(
            "rc-status --servicelist",
            CommandOutput::ok(
                " postgresql                               [  stopped  ]\n\
                 webapp-dep                               [  stopped  ]\n",
            ),
        );

        let cfg = QuiesceConfig {
            stop_openrc_services: vec!["postgresql".into()],
            ..Default::default()
        };
        {
            let guard = ServiceGuard::quiesce_with_state_file(
                &mock,
                &cfg,
                TargetOs::Alpine,
                Some(state_file.clone()),
            )
            .expect("quiesce should succeed");
            assert_eq!(guard.stopped_openrc(), &["webapp-dep", "postgresql"]);
        }

        let calls = format_calls(&mock.calls());
        let pg_start_idx = calls
            .iter()
            .position(|c| c == "rc-service postgresql start")
            .expect("postgresql must be restarted");
        let webapp_start_idx = calls
            .iter()
            .position(|c| c == "rc-service webapp-dep start")
            .expect("cascaded webapp-dep must be restarted");
        assert!(
            pg_start_idx < webapp_start_idx,
            "base dependency `rc-service postgresql start` must run BEFORE cascaded `rc-service webapp-dep start`; calls={calls:?}"
        );
    }

    #[test]
    fn test_parse_brew_services_error_code_and_empty_gzip_dump_and_leading_dash_rejection() {
        // 1. Modern Homebrew `error <exit_code> <user> <file>` must skip numeric exit code
        let sample = "\
Name          Status    User  File
nginx         error 256 root  /Library/LaunchDaemons/homebrew.mxcl.nginx.plist
postgresql@16 started   alice ~/Library/LaunchAgents/homebrew.mxcl.postgresql@16.plist
redis         none
";
        let entries = parse_brew_services_entries(sample);
        assert_eq!(
            entries.get("nginx"),
            Some(&BrewServiceEntry {
                status: "error".to_string(),
                user: Some("root".to_string()),
            })
        );
        assert_eq!(
            entries.get("postgresql@16"),
            Some(&BrewServiceEntry {
                status: "started".to_string(),
                user: Some("alice".to_string()),
            })
        );

        // 2. Empty gzip stream (20 bytes, RFC 1952 magic 1f 8b + ISIZE=0) is rejected by run_db_dumps
        struct EmptyGzipRunner;
        impl CommandRunner for EmptyGzipRunner {
            fn run(&self, _spec: &CommandSpec) -> Result<CommandOutput> {
                Ok(CommandOutput::ok(""))
            }
            fn run_to_file(&self, _spec: &CommandSpec, stdout_path: &Path) -> Result<CommandOutput> {
                // Valid 20-byte empty gzip stream (`printf '' | gzip`)
                let empty_gz: [u8; 20] = [
                    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x03, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                ];
                std::fs::write(stdout_path, empty_gz)?;
                Ok(CommandOutput::ok(""))
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let out_dir = dir.path().join("db_dumps");
        let dumps = vec![DbDumpConfig {
            name: "mysql-gz".into(),
            command: "mysqldump --all-databases | gzip".into(),
            output_filename: "mysql.sql.gz".into(),
            when: DumpTiming::BeforeStop,
        }];
        let err = run_db_dumps(&EmptyGzipRunner, &dumps, DumpTiming::BeforeStop, &out_dir, 60)
            .expect_err("empty gzip stream must be rejected")
            .to_string();
        assert!(err.contains("empty gzip stream"), "unexpected error: {err}");
        assert!(!out_dir.join("mysql.sql.gz").exists());

        // 3. Leading '-' service/container names rejected as defense-in-depth
        let mock = MockRunner::new();
        let bad_docker = QuiesceConfig {
            stop_docker_containers: vec!["-bad".into()],
            ..Default::default()
        };
        assert!(ServiceGuard::quiesce(&mock, &bad_docker, TargetOs::Alpine).is_err());

        // 4. ServiceGuard::resume() fails directly in-memory when a service fails to restart
        //    (even when state_file is None, e.g. if ENOSPC prevented writing the WAL)
        let resume_mock = MockRunner::new();
        resume_mock.push_response(
            "docker inspect -f {{.State.Running}} db",
            CommandOutput::ok("true\n"),
        );
        resume_mock.push_response(
            "docker start db",
            CommandOutput::err(1, "ENOSPC: no space left on device"),
        );
        let resume_cfg = QuiesceConfig {
            stop_docker_containers: vec!["db".into()],
            ..Default::default()
        };
        let guard = ServiceGuard::quiesce(&resume_mock, &resume_cfg, TargetOs::Alpine).unwrap();
        let resume_err = guard
            .resume()
            .expect_err("resume() must fail in-memory when docker start fails")
            .to_string();
        assert!(resume_err.contains("db"), "unexpected error: {resume_err}");

        // 5. WAL persistence failure aborts BEFORE stopping the service
        let blocker_dir = tempfile::tempdir().unwrap();
        let blocker_file = blocker_dir.path().join("not-a-dir");
        std::fs::write(&blocker_file, b"file").unwrap();
        let bad_wal = blocker_file.join("quiesced.json");
        let wal_mock = MockRunner::new();
        wal_mock.push_response(
            "docker inspect -f {{.State.Running}} db",
            CommandOutput::ok("true\n"),
        );
        let wal_err = ServiceGuard::quiesce_with_state_file(
            &wal_mock,
            &resume_cfg,
            TargetOs::Alpine,
            Some(bad_wal),
        )
        .err()
        .expect("unwritable WAL must fail fast before stopping service")
        .to_string();
        assert!(
            wal_err.contains("refusing to stop service without crash-recovery WAL"),
            "unexpected WAL error: {wal_err}"
        );
        assert!(
            !wal_mock
                .calls()
                .iter()
                .any(|c| c.program == "docker" && c.args.first().map(String::as_str) == Some("stop")),
            "docker stop must NOT be called when WAL pre-write fails"
        );
    }

    #[test]
    fn test_openrc_status_error_fails_loudly_and_cascaded_wal_persists_per_stop() {
        use std::sync::{Arc, Mutex};

        // 1. OpenRC status exit code 1 (permission denied / script error), 4 (stopping), and
        //    8 (starting) MUST NOT be treated as safely inactive.
        assert!(!is_openrc_safely_inactive_status(
            1,
            "rc-service: permission denied",
            false
        ));
        assert!(!is_openrc_safely_inactive_status(4, " * status: stopping", false));
        assert!(!is_openrc_safely_inactive_status(8, " * status: starting", false));
        assert!(is_openrc_safely_inactive_status(3, " * status: stopped", false));
        assert!(is_openrc_safely_inactive_status(16, " * status: inactive", false));
        assert!(is_openrc_safely_inactive_status(32, " * status: crashed", false));
        assert!(!is_openrc_safely_inactive_status(3, " * status: stopped", true));
        let perm_mock = MockRunner::new();
        perm_mock.push_response(
            "rc-service postgresql status",
            CommandOutput::err(1, "rc-service: permission denied"),
        );
        let perm_cfg = QuiesceConfig {
            stop_openrc_services: vec!["postgresql".into()],
            ..Default::default()
        };
        let err = ServiceGuard::quiesce(&perm_mock, &perm_cfg, TargetOs::Alpine)
            .err()
            .expect("OpenRC status exit 1 (permission denied) must fail instead of skipping stop")
            .to_string();
        assert!(
            err.contains("postgresql") && err.contains("status check failed"),
            "unexpected error: {err}"
        );

        // 1b. OpenRC exit 4 (stopping) fails safely instead of silently snapshotting mid-flush
        let stopping_mock = MockRunner::new();
        stopping_mock.push_response(
            "rc-service postgresql status",
            CommandOutput::err(4, " * status: stopping\n"),
        );
        assert!(ServiceGuard::quiesce(&stopping_mock, &perm_cfg, TargetOs::Alpine).is_err());

        // 2. OpenRC exit 32 (crashed), exit 16 (inactive), and exit 3 (stopped) skip cleanly without error
        let inactive_mock = MockRunner::new();
        inactive_mock.push_response(
            "rc-service crashed_svc status",
            CommandOutput::err(32, " * status: crashed\n"),
        );
        inactive_mock.push_response(
            "rc-service inactive_svc status",
            CommandOutput::err(16, " * status: inactive\n"),
        );
        inactive_mock.push_response(
            "rc-service stopped_svc status",
            CommandOutput::err(3, " * status: stopped\n"),
        );
        let inactive_cfg = QuiesceConfig {
            stop_openrc_services: vec![
                "crashed_svc".into(),
                "inactive_svc".into(),
                "stopped_svc".into(),
            ],
            ..Default::default()
        };
        let guard = ServiceGuard::quiesce(&inactive_mock, &inactive_cfg, TargetOs::Alpine)
            .expect("exit 32 (crashed), exit 16 (inactive), and exit 3 (stopped) should skip cleanly");
        assert!(guard.stopped_openrc().is_empty());
        drop(guard);

        // 3. Cascaded OpenRC service (`php-fpm83`) MUST be written to WAL right after
        //    `rc-service postgresql stop`, BEFORE `rc-service redis stop` executes!
        let dir = tempfile::tempdir().unwrap();
        let state_file = dir.path().join("openrc-per-stop-wal.json");
        let observed_wal_before_redis_stop: Arc<Mutex<Option<QuiescedState>>> =
            Arc::new(Mutex::new(None));

        struct PerStopWalObserver {
            inner: MockRunner,
            state_file: PathBuf,
            observed: Arc<Mutex<Option<QuiescedState>>>,
        }
        impl CommandRunner for PerStopWalObserver {
            fn run(&self, spec: &CommandSpec) -> Result<CommandOutput> {
                if spec.program == "rc-service" && spec.args == ["redis", "stop"] {
                    if let Ok(raw) = std::fs::read_to_string(&self.state_file) {
                        if let Ok(st) = serde_json::from_str::<QuiescedState>(&raw) {
                            *self.observed.lock().unwrap() = Some(st);
                        }
                    }
                }
                self.inner.run(spec)
            }
        }

        let inner = MockRunner::new();
        inner.push_response(
            "rc-status --servicelist",
            CommandOutput::ok(
                " postgresql [ started ]\n php-fpm83 [ started ]\n redis [ started ]\n",
            ),
        );
        inner.push_response(
            "rc-service postgresql status",
            CommandOutput::ok(" * status: started\n"),
        );
        // After postgresql stops, php-fpm83 was cascade-stopped
        inner.push_response(
            "rc-status --servicelist",
            CommandOutput::ok(
                " postgresql [ stopped ]\n php-fpm83 [ stopped ]\n redis [ started ]\n",
            ),
        );
        inner.push_response(
            "rc-service redis status",
            CommandOutput::ok(" * status: started\n"),
        );
        inner.push_response(
            "rc-status --servicelist",
            CommandOutput::ok(
                " postgresql [ stopped ]\n php-fpm83 [ stopped ]\n redis [ stopped ]\n",
            ),
        );

        let observer = PerStopWalObserver {
            inner,
            state_file: state_file.clone(),
            observed: Arc::clone(&observed_wal_before_redis_stop),
        };
        let cfg = QuiesceConfig {
            stop_openrc_services: vec!["postgresql".into(), "redis".into()],
            ..Default::default()
        };
        let _guard = ServiceGuard::quiesce_with_state_file(
            &observer,
            &cfg,
            TargetOs::Alpine,
            Some(state_file),
        )
        .expect("quiesce should succeed");

        let wal_snap = observed_wal_before_redis_stop
            .lock()
            .unwrap()
            .clone()
            .expect("WAL should exist before redis stop");
        assert!(
            wal_snap.stopped_openrc.contains(&"php-fpm83".to_string()),
            "cascade-stopped php-fpm83 must already be in WAL BEFORE redis stop runs: {:?}",
            wal_snap.stopped_openrc
        );
    }

    #[test]
    fn test_run_db_dumps_enforces_pipefail_on_shell_pipelines() {
        let dir = tempfile::tempdir().unwrap();
        let out_dir = dir.path().join("db_dumps");
        let pipe_dump = vec![DbDumpConfig {
            name: "pg-pipe".into(),
            command: "pg_dumpall -U postgres | zstd".into(),
            output_filename: "pg.sql.zst".into(),
            when: DumpTiming::BeforeStop,
        }];

        // 1. When `bash` is available -> uses `bash -o pipefail -ec <cmd>`
        let mock_bash = MockRunner::new();
        mock_bash.allow_bin("bash");
        mock_bash.push_response(
            "bash -o pipefail -ec pg_dumpall -U postgres | zstd",
            CommandOutput::ok("compressed-sql-payload"),
        );
        let created = run_db_dumps(&mock_bash, &pipe_dump, DumpTiming::BeforeStop, &out_dir, 90)
            .expect("bash pipefail dump should succeed");
        assert_eq!(created, vec!["pg.sql.zst".to_string()]);
        let bash_calls = mock_bash.calls();
        assert_eq!(bash_calls.len(), 1);
        assert_eq!(bash_calls[0].program, "bash");
        assert_eq!(
            bash_calls[0].args,
            vec!["-o", "pipefail", "-ec", "pg_dumpall -U postgres | zstd"]
        );

        // 2. When `bash` is NOT available, probes `sh -o pipefail -c true` and uses `sh -o pipefail -ec <cmd>`
        let mock_sh_pf = MockRunner::new();
        mock_sh_pf.allow_bin("sh");
        mock_sh_pf.push_response("sh -o pipefail -c true", CommandOutput::ok(""));
        mock_sh_pf.push_response(
            "sh -o pipefail -ec pg_dumpall -U postgres | zstd",
            CommandOutput::ok("compressed-sql-payload-2"),
        );
        run_db_dumps(&mock_sh_pf, &pipe_dump, DumpTiming::BeforeStop, &out_dir, 90)
            .expect("sh -o pipefail dump should succeed");
        let sh_calls = mock_sh_pf.calls();
        assert_eq!(sh_calls.len(), 2);
        assert_eq!(sh_calls[0].args, vec!["-o", "pipefail", "-c", "true"]);
        assert_eq!(
            sh_calls[1].args,
            vec!["-o", "pipefail", "-ec", "pg_dumpall -U postgres | zstd"]
        );

        // 3. When neither `bash` nor `sh -o pipefail` is available -> refuses to run piped dump
        let mock_no_pf = MockRunner::new();
        mock_no_pf.allow_bin("sh");
        mock_no_pf.push_response(
            "sh -o pipefail -c true",
            CommandOutput::err(2, "sh: illegal option -o pipefail"),
        );
        let err = run_db_dumps(&mock_no_pf, &pipe_dump, DumpTiming::BeforeStop, &out_dir, 90)
            .expect_err("piped dump without pipefail support must fail")
            .to_string();
        assert!(err.contains("pipefail"), "unexpected error: {err}");

        // 4. Logical OR (`||`) is NOT a pipeline -> uses plain `sh -ec` without probing pipefail
        let or_dump = vec![DbDumpConfig {
            name: "sqlite-or".into(),
            command: "sqlite3 a.db .dump || sqlite3 b.db .dump".into(),
            output_filename: "or.sql".into(),
            when: DumpTiming::BeforeStop,
        }];
        let mock_or = MockRunner::new();
        mock_or.allow_bin("sh");
        mock_or.push_response(
            "sh -ec sqlite3 a.db .dump || sqlite3 b.db .dump",
            CommandOutput::ok("BEGIN TRANSACTION;\n"),
        );
        run_db_dumps(&mock_or, &or_dump, DumpTiming::BeforeStop, &out_dir, 90)
            .expect("logical OR command should run with sh -ec");
        assert_eq!(mock_or.calls().len(), 1);
        assert_eq!(mock_or.calls()[0].program, "sh");
        assert_eq!(mock_or.calls()[0].args[0], "-ec");
    }

    #[test]
    fn test_brew_services_stop_waits_for_exit_and_rejects_unknown_status() {
        // 1. After `brew services stop postgresql@16`, polls `brew services list` until no longer `started`
        let mock = MockRunner::new();
        mock.push_response(
            "brew services list",
            CommandOutput::ok(
                "Name          Status  User  File\n\
                 postgresql@16 started alice ~/Library/LaunchAgents/pg.plist\n",
            ),
        );
        mock.push_response("whoami", CommandOutput::ok("alice\n"));
        // First post-stop poll: still shutting down (`started`)
        mock.push_response(
            "brew services list",
            CommandOutput::ok(
                "Name          Status  User  File\n\
                 postgresql@16 started alice ~/Library/LaunchAgents/pg.plist\n",
            ),
        );
        // Second post-stop poll: stopped (`none`)
        mock.push_response(
            "brew services list",
            CommandOutput::ok(
                "Name          Status  User  File\n\
                 postgresql@16 none\n",
            ),
        );

        let cfg = QuiesceConfig {
            stop_brew_services: vec!["postgresql@16".into()],
            ..Default::default()
        };
        {
            let guard = ServiceGuard::quiesce(&mock, &cfg, TargetOs::MacOs)
                .expect("should wait until postgresql@16 finishes stopping");
            assert_eq!(guard.stopped_brew(), &["postgresql@16"]);
        }
        let list_calls = mock
            .calls()
            .into_iter()
            .filter(|c| c.program == "brew" && c.args == ["services", "list"])
            .count();
        assert_eq!(
            list_calls, 3,
            "expected initial list + 2 post-stop polls until stopped, got {list_calls}"
        );

        // 2. `status == "unknown"` must fail loudly instead of silently skipping stop
        let unknown_mock = MockRunner::new();
        unknown_mock.push_response(
            "brew services list",
            CommandOutput::ok(
                "Name          Status  User  File\n\
                 postgresql@16 unknown alice ~/Library/LaunchAgents/pg.plist\n",
            ),
        );
        let err = ServiceGuard::quiesce(&unknown_mock, &cfg, TargetOs::MacOs)
            .err()
            .expect("brew service with 'unknown' status must fail loudly")
            .to_string();
        assert!(
            err.contains("unknown") && err.contains("postgresql@16"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_round5_quiesce_runs_pre_rollback_cleanup_before_restarting_stopped_services() {
        let dir = tempfile::tempdir().unwrap();
        let temp_archive = dir.path().join("huge.tar");
        std::fs::write(&temp_archive, b"archive-bytes").unwrap();

        let mock = MockRunner::new();
        mock.push_response(
            "docker inspect -f {{.State.Running}} db1",
            CommandOutput::ok("true\n"),
        );
        mock.push_response("docker stop -t 30 db1", CommandOutput::ok("db1\n"));
        mock.push_response(
            "docker inspect -f {{.State.Running}} db2",
            CommandOutput::err(1, "Error: No such object: db2"),
        );

        let cfg = QuiesceConfig {
            stop_docker_containers: vec!["db1".into(), "db2".into()],
            ..Default::default()
        };
        let archive_clone = temp_archive.clone();
        let saw_cleanup_before_start = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_c = std::sync::Arc::clone(&saw_cleanup_before_start);
        let mock_ref = &mock;
        let err = ServiceGuard::quiesce_with_state_file_and_cleanup(
            mock_ref,
            &cfg,
            TargetOs::Other,
            None,
            move || {
                // At cleanup time, `docker start db1` must NOT have been invoked yet!
                let started_already = mock_ref
                    .calls()
                    .iter()
                    .any(|c| c.program == "docker" && c.args.first().map(String::as_str) == Some("start"));
                assert!(
                    !started_already,
                    "pre-rollback cleanup must execute BEFORE ServiceGuard restarts stopped services"
                );
                let _ = std::fs::remove_file(&archive_clone);
                saw_c.store(true, std::sync::atomic::Ordering::SeqCst);
            },
        )
        .err()
        .expect("missing db2 must fail quiesce");
        assert!(err.to_string().contains("db2"));
        assert!(saw_cleanup_before_start.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!temp_archive.exists(), "temporary archive must be cleaned before restart");
        assert!(
            mock.calls()
                .iter()
                .any(|c| c.program == "docker" && c.args == ["start", "db1"]),
            "db1 must still be restarted after pre-rollback cleanup"
        );
    }

    #[test]
    fn test_round1_brew_error_status_fails_fast_and_negative_exit_code_parses_user() {
        // A4: negative signal exit code after `error` must not be misparsed as user
        let list_out = "\
Name          Status    User  File
postgresql@16 error -15 alice ~/Library/LaunchAgents/homebrew.mxcl.postgresql@16.plist
redis         none
";
        let entries = parse_brew_services_entries(list_out);
        assert_eq!(
            entries.get("postgresql@16"),
            Some(&BrewServiceEntry {
                status: "error".to_string(),
                user: Some("alice".to_string()),
            })
        );

        // A4: ServiceGuard must bail on `error` status (launchd KeepAlive crash-loop risk)
        let mock = MockRunner::new();
        mock.push_response("brew services list", CommandOutput::ok(list_out));
        let cfg = QuiesceConfig {
            stop_openrc_services: vec![],
            stop_brew_services: vec!["postgresql@16".to_string()],
            stop_docker_containers: vec![],
            command_timeout_secs: 30,
            dump_timeout_secs: 60,
            docker_stop_timeout_secs: 30,
            volume_export_timeout_secs: 0,
            db_dumps: vec![],
        };
        let err = ServiceGuard::quiesce(&mock, &cfg, TargetOs::MacOs)
            .err()
            .expect("brew service in error state must fail fast");
        assert!(
            err.to_string().contains("status 'error'") && err.to_string().contains("crash-loop"),
            "unexpected error: {err}"
        );
    }
}
