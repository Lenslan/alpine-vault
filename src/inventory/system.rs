use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{BackupMode, Config, ExportVolumesMode};
use crate::inventory::docker_compose::{
    generate_compose_from_inspect_with_networks, is_anonymous_docker_volume,
};
use crate::platform::{normalize_posix_path, TargetOs};
use crate::runner::{CommandRunner, CommandSpec};

const PROBE_TIMEOUT_SECS: u64 = 30;
const DOCKER_ROOT_PROBE_TIMEOUT_SECS: u64 = 15;
const BREW_BUNDLE_TIMEOUT_SECS: u64 = 180;
const DOCKER_INSPECT_BATCH_SIZE: usize = 100;
const META_DIR_MARKER: &str = ".alpine-vault-meta";

fn default_docker_root_dir() -> String {
    "/var/lib/docker".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootloaderInfo {
    pub firmware: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SystemInfo {
    pub source_os: TargetOs,
    pub hostname: String,
    pub arch: String,
    pub os_release: String,
    pub kernel: String,
    pub bootloader: Option<BootloaderInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostServicesInventory {
    pub openrc_services: Vec<String>,
    #[serde(default)]
    pub local_d_scripts: Vec<String>,
    pub brew_services: Vec<String>,
    pub launchd_plists: Vec<String>,
    pub crontabs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LaunchdServiceEntry {
    pub path: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub schema_version: u32,
    pub created_at: String,
    pub source_os: TargetOs,
    pub arch: String,
    pub backup_mode: BackupMode,
    pub include_paths: Vec<String>,
    pub docker_available: bool,
    pub container_count: usize,
    pub named_volumes: Vec<String>,
    pub bind_mount_sources: Vec<String>,
    pub compose_file_paths: Vec<String>,
    pub has_brewfile: bool,
    pub db_dumps: Vec<String>,
    #[serde(default = "default_docker_root_dir")]
    pub docker_root_dir: String,
    #[serde(default)]
    pub excluded_docker_volumes: Vec<String>,
    #[serde(default)]
    pub running_volume_containers: BTreeMap<String, Vec<String>>,
}

fn run_stdout_opt(runner: &dyn CommandRunner, spec: &CommandSpec) -> Option<String> {
    match runner.run(spec) {
        Ok(out) if out.success() => Some(out.stdout),
        Ok(out) => {
            tracing::debug!(
                program = %spec.program,
                code = out.status_code,
                stderr = %out.stderr.trim(),
                "probe command exited non-zero"
            );
            None
        }
        Err(err) => {
            tracing::debug!(program = %spec.program, error = %err, "probe command failed to run");
            None
        }
    }
}

fn write_json_pretty<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let serialized = serde_json::to_string_pretty(value)
        .with_context(|| format!("failed to serialize JSON for '{}'", path.display()))?;
    write_secret_file(path, &serialized)
}

#[cfg(unix)]
fn set_unix_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(err) = fs::set_permissions(path, fs::Permissions::from_mode(mode)) {
        tracing::warn!(
            path = %path.display(),
            mode = format_args!("{mode:04o}"),
            error = %err,
            "failed to set Unix permissions on metadata path"
        );
    }
}

#[cfg(not(unix))]
fn set_unix_mode(_path: &Path, _mode: u32) {}

/// Returns `true` if `dir` contains a valid alpine-vault `manifest.json` + `system.json` pair
/// (preventing unrelated directories such as PWA/Node apps with a `manifest.json` from being wiped).
pub(crate) fn is_verified_alpine_vault_meta_dir(dir: &Path) -> bool {
    if dir.join(META_DIR_MARKER).is_file() {
        return true;
    }
    let manifest_path = dir.join("manifest.json");
    let system_path = dir.join("system.json");
    if !manifest_path.is_file() || !system_path.is_file() {
        return false;
    }
    let Ok(raw) = fs::read_to_string(&manifest_path) else {
        return false;
    };
    serde_json::from_str::<Manifest>(&raw).is_ok_and(|m| m.schema_version >= 1)
}

/// Verifies that `meta_dir` is either empty (ignoring ext2/3/4 `lost+found`) or already owned
/// by alpine-vault (contains `.alpine-vault-meta`, or a valid `manifest.json` + `system.json`
/// pair) before wiping its contents.
fn ensure_safe_to_clean_meta_dir(dir: &Path) -> Result<()> {
    let mut has_user_entry = false;
    for entry_res in fs::read_dir(dir)
        .with_context(|| format!("failed to inspect metadata directory '{}'", dir.display()))?
    {
        let entry = entry_res?;
        if entry.file_name().to_str() == Some("lost+found") {
            continue;
        }
        has_user_entry = true;
        break;
    }
    if !has_user_entry {
        return Ok(());
    }
    if is_verified_alpine_vault_meta_dir(dir) {
        return Ok(());
    }
    anyhow::bail!(
        "refusing to clean non-empty metadata directory '{}' because it does not contain '{}' or a valid alpine-vault 'manifest.json' + 'system.json' pair; \
         point repository.meta_dir to a dedicated empty directory to prevent accidental data loss",
        dir.display(),
        META_DIR_MARKER
    );
}

fn clean_dir_contents(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir)
        .with_context(|| format!("failed to read directory '{}'", dir.display()))?
    {
        let entry = entry?;
        if matches!(
            entry.file_name().to_str(),
            Some(META_DIR_MARKER) | Some("lost+found")
        ) {
            continue;
        }
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            fs::remove_dir_all(&path).with_context(|| {
                format!(
                    "failed to remove stale metadata subdirectory '{}'",
                    path.display()
                )
            })?;
        } else {
            fs::remove_file(&path).with_context(|| {
                format!("failed to remove stale metadata file '{}'", path.display())
            })?;
        }
    }
    Ok(())
}

/// Writes a sensitive metadata file with mode `0600` right at creation time on Unix
/// so there is never a world-readable window.
fn write_secret_file(path: &Path, content: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("failed to create secret file '{}'", path.display()))?;
        file.write_all(content.as_bytes())
            .with_context(|| format!("failed to write '{}'", path.display()))?;
        set_unix_mode(path, 0o600);
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content).with_context(|| format!("failed to write '{}'", path.display()))
    }
}

fn is_docker_missing_container_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("no such object")
        || lower.contains("no such container")
        || lower.contains("not found")
}

/// Returns true iff `stderr` has at least one non-empty line and EVERY non-empty line indicates a
/// missing/vanished container (preventing a real daemon/permission error in the same batch from
/// being swallowed alongside a vanished container — B5).
fn all_docker_stderr_lines_are_missing_container(stderr: &str) -> bool {
    let mut saw_line = false;
    for line in stderr.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        saw_line = true;
        if !is_docker_missing_container_error(trimmed) {
            return false;
        }
    }
    saw_line
}

fn inspect_docker_containers_batch(runner: &dyn CommandRunner, ids: &[String]) -> Result<Vec<Value>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let inspect_spec = CommandSpec::new("docker")
        .arg("inspect")
        .args(ids.iter().cloned())
        .timeout_secs(PROBE_TIMEOUT_SECS);
    match runner.run(&inspect_spec) {
        Ok(out) if out.success() => serde_json::from_str::<Vec<Value>>(out.stdout.trim())
            .context("failed to parse `docker inspect` JSON array output"),
        Ok(out) => {
            if let Ok(arr) = serde_json::from_str::<Vec<Value>>(out.stdout.trim()) {
                if !arr.is_empty() && all_docker_stderr_lines_are_missing_container(&out.stderr) {
                    tracing::warn!(
                        exit_code = out.status_code,
                        surviving = arr.len(),
                        requested = ids.len(),
                        stderr = %out.stderr.trim(),
                        "docker inspect exited non-zero (container likely vanished mid-batch); using surviving containers from stdout"
                    );
                    return Ok(arr);
                }
            }
            tracing::warn!(
                exit_code = out.status_code,
                stderr = %out.stderr.trim(),
                "batch docker inspect failed without usable stdout; falling back to per-container inspect"
            );
            let mut surviving: Vec<Value> = Vec::new();
            for id in ids {
                let single_spec = CommandSpec::new("docker")
                    .args(["inspect", id])
                    .timeout_secs(PROBE_TIMEOUT_SECS);
                match runner.run(&single_spec) {
                    Ok(single_out) if single_out.success() => {
                        let entries = serde_json::from_str::<Vec<Value>>(single_out.stdout.trim())
                            .with_context(|| {
                                format!("failed to parse `docker inspect {id}` JSON output")
                            })?;
                        surviving.extend(entries);
                    }
                    Ok(single_out) if is_docker_missing_container_error(&single_out.stderr) => {
                        tracing::warn!(
                            container_id = %id,
                            exit_code = single_out.status_code,
                            stderr = %single_out.stderr.trim(),
                            "container vanished between `docker ps` and `docker inspect`; skipping"
                        );
                    }
                    Ok(single_out) => {
                        anyhow::bail!(
                            "`docker inspect {id}` failed with non-vanished error (exit {}): {}; \
                             refusing to proceed with an incomplete Docker inventory",
                            single_out.status_code,
                            single_out.stderr.trim()
                        );
                    }
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!("individual `docker inspect {id}` failed to execute")
                        });
                    }
                }
            }
            Ok(surviving)
        }
        Err(err) => Err(err).context("batch `docker inspect` failed to execute"),
    }
}

/// Runs `docker inspect` across all container IDs (chunked in batches of `DOCKER_INSPECT_BATCH_SIZE`
/// to avoid `ARG_MAX` and single-call timeouts on hosts with hundreds of historical containers),
/// resilient to a container vanishing between `docker ps -aq` and `docker inspect` while still
/// surfacing daemon/permission/JSON errors loudly.
fn inspect_docker_containers(runner: &dyn CommandRunner, ids: &[String]) -> Result<Option<String>> {
    if ids.is_empty() {
        return Ok(None);
    }
    if ids.len() <= DOCKER_INSPECT_BATCH_SIZE {
        // Fast single-batch path preserves exact raw stdout when the batch succeeds.
        let inspect_spec = CommandSpec::new("docker")
            .arg("inspect")
            .args(ids.iter().cloned())
            .timeout_secs(PROBE_TIMEOUT_SECS);
        match runner.run(&inspect_spec) {
            Ok(out) if out.success() => return Ok(Some(out.stdout)),
            Ok(out) => {
                if let Ok(arr) = serde_json::from_str::<Vec<Value>>(out.stdout.trim()) {
                    if !arr.is_empty() && all_docker_stderr_lines_are_missing_container(&out.stderr)
                    {
                        tracing::warn!(
                            exit_code = out.status_code,
                            surviving = arr.len(),
                            requested = ids.len(),
                            stderr = %out.stderr.trim(),
                            "docker inspect exited non-zero (container likely vanished mid-batch); using surviving containers from stdout"
                        );
                        return Ok(Some(out.stdout));
                    }
                }
                tracing::warn!(
                    exit_code = out.status_code,
                    stderr = %out.stderr.trim(),
                    "batch docker inspect failed without usable stdout; falling back to per-container inspect"
                );
                let mut surviving: Vec<Value> = Vec::new();
                for id in ids {
                    let single_spec = CommandSpec::new("docker")
                        .args(["inspect", id])
                        .timeout_secs(PROBE_TIMEOUT_SECS);
                    match runner.run(&single_spec) {
                        Ok(single_out) if single_out.success() => {
                            let entries =
                                serde_json::from_str::<Vec<Value>>(single_out.stdout.trim())
                                    .with_context(|| {
                                        format!("failed to parse `docker inspect {id}` JSON output")
                                    })?;
                            surviving.extend(entries);
                        }
                        Ok(single_out) if is_docker_missing_container_error(&single_out.stderr) => {
                            tracing::warn!(
                                container_id = %id,
                                exit_code = single_out.status_code,
                                stderr = %single_out.stderr.trim(),
                                "container vanished between `docker ps` and `docker inspect`; skipping"
                            );
                        }
                        Ok(single_out) => {
                            anyhow::bail!(
                                "`docker inspect {id}` failed with non-vanished error (exit {}): {}; \
                                 refusing to proceed with an incomplete Docker inventory",
                                single_out.status_code,
                                single_out.stderr.trim()
                            );
                        }
                        Err(err) => {
                            return Err(err).with_context(|| {
                                format!("individual `docker inspect {id}` failed to execute")
                            });
                        }
                    }
                }
                return Ok((!surviving.is_empty())
                    .then(|| serde_json::to_string_pretty(&surviving).ok())
                    .flatten());
            }
            Err(err) => return Err(err).context("`docker inspect` failed to execute"),
        }
    }

    let mut all_entries = Vec::new();
    for chunk in ids.chunks(DOCKER_INSPECT_BATCH_SIZE) {
        all_entries.extend(inspect_docker_containers_batch(runner, chunk)?);
    }
    if all_entries.is_empty() {
        Ok(None)
    } else {
        // Use compact JSON for multi-batch (>100 containers) inspect output to reduce peak RAM and disk usage.
        Ok(serde_json::to_string(&all_entries).ok())
    }
}

fn inspect_docker_networks_batch(runner: &dyn CommandRunner, names: &[String]) -> Vec<Value> {
    if names.is_empty() {
        return Vec::new();
    }
    let inspect_spec = CommandSpec::new("docker")
        .args(["network", "inspect"])
        .args(names.iter().cloned())
        .timeout_secs(PROBE_TIMEOUT_SECS);
    match runner.run(&inspect_spec) {
        Ok(out) if out.success() => {
            serde_json::from_str::<Vec<Value>>(out.stdout.trim()).unwrap_or_default()
        }
        Ok(out) => {
            if let Ok(arr) = serde_json::from_str::<Vec<Value>>(out.stdout.trim()) {
                if !arr.is_empty() {
                    tracing::warn!(
                        exit_code = out.status_code,
                        surviving = arr.len(),
                        requested = names.len(),
                        stderr = %out.stderr.trim(),
                        "docker network inspect exited non-zero (network likely vanished mid-batch); using surviving networks from stdout"
                    );
                    return arr;
                }
            }
            tracing::warn!(
                exit_code = out.status_code,
                stderr = %out.stderr.trim(),
                "batch docker network inspect failed without usable stdout; falling back to per-network inspect"
            );
            let mut surviving: Vec<Value> = Vec::new();
            for name in names {
                let single_spec = CommandSpec::new("docker")
                    .args(["network", "inspect", name])
                    .timeout_secs(PROBE_TIMEOUT_SECS);
                match runner.run(&single_spec) {
                    Ok(single_out) if single_out.success() => {
                        match serde_json::from_str::<Vec<Value>>(single_out.stdout.trim()) {
                            Ok(entries) => surviving.extend(entries),
                            Err(err) => {
                                tracing::warn!(
                                    network = %name,
                                    error = %err,
                                    "failed to parse individual docker network inspect JSON; skipping network"
                                );
                            }
                        }
                    }
                    Ok(single_out) => {
                        tracing::warn!(
                            network = %name,
                            exit_code = single_out.status_code,
                            stderr = %single_out.stderr.trim(),
                            "network vanished or failed individual docker network inspect; skipping"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            network = %name,
                            error = %err,
                            "individual docker network inspect failed to execute; skipping"
                        );
                    }
                }
            }
            surviving
        }
        Err(err) => {
            tracing::warn!(error = %err, "docker network inspect command failed to run");
            Vec::new()
        }
    }
}

/// Runs `docker network inspect` across custom network names (chunked in batches of
/// `DOCKER_INSPECT_BATCH_SIZE`), resilient to a transient network vanishing between
/// `docker network ls` and `docker network inspect`.
fn inspect_docker_networks(runner: &dyn CommandRunner, names: &[String]) -> Option<String> {
    if names.is_empty() {
        return None;
    }
    if names.len() <= DOCKER_INSPECT_BATCH_SIZE {
        let inspect_spec = CommandSpec::new("docker")
            .args(["network", "inspect"])
            .args(names.iter().cloned())
            .timeout_secs(PROBE_TIMEOUT_SECS);
        match runner.run(&inspect_spec) {
            Ok(out) if out.success() => return Some(out.stdout),
            Ok(out) => {
                if let Ok(arr) = serde_json::from_str::<Vec<Value>>(out.stdout.trim()) {
                    if !arr.is_empty() {
                        tracing::warn!(
                            exit_code = out.status_code,
                            surviving = arr.len(),
                            requested = names.len(),
                            stderr = %out.stderr.trim(),
                            "docker network inspect exited non-zero (network likely vanished mid-batch); using surviving networks from stdout"
                        );
                        return Some(out.stdout);
                    }
                }
                tracing::warn!(
                    exit_code = out.status_code,
                    stderr = %out.stderr.trim(),
                    "batch docker network inspect failed without usable stdout; falling back to per-network inspect"
                );
                let mut surviving: Vec<Value> = Vec::new();
                for name in names {
                    let single_spec = CommandSpec::new("docker")
                        .args(["network", "inspect", name])
                        .timeout_secs(PROBE_TIMEOUT_SECS);
                    match runner.run(&single_spec) {
                        Ok(single_out) if single_out.success() => {
                            match serde_json::from_str::<Vec<Value>>(single_out.stdout.trim()) {
                                Ok(entries) => surviving.extend(entries),
                                Err(err) => {
                                    tracing::warn!(
                                        network = %name,
                                        error = %err,
                                        "failed to parse individual docker network inspect JSON; skipping network"
                                    );
                                }
                            }
                        }
                        Ok(single_out) => {
                            tracing::warn!(
                                network = %name,
                                exit_code = single_out.status_code,
                                stderr = %single_out.stderr.trim(),
                                "network vanished or failed individual docker network inspect; skipping"
                            );
                        }
                        Err(err) => {
                            tracing::warn!(
                                network = %name,
                                error = %err,
                                "individual docker network inspect failed to execute; skipping"
                            );
                        }
                    }
                }
                return (!surviving.is_empty())
                    .then(|| serde_json::to_string_pretty(&surviving).ok())
                    .flatten();
            }
            Err(err) => {
                tracing::warn!(error = %err, "docker network inspect command failed to run");
                return None;
            }
        }
    }

    let mut all_entries = Vec::new();
    for chunk in names.chunks(DOCKER_INSPECT_BATCH_SIZE) {
        all_entries.extend(inspect_docker_networks_batch(runner, chunk));
    }
    if all_entries.is_empty() {
        None
    } else {
        serde_json::to_string_pretty(&all_entries).ok()
    }
}

fn parse_json_lines(raw: &str) -> Vec<Value> {
    let mut items = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(v) => items.push(v),
            Err(err) => {
                tracing::debug!(line = trimmed, error = %err, "skipping non-JSON line");
            }
        }
    }
    items
}

fn parse_openrc_services(rc_update_output: &str) -> Vec<String> {
    let mut services = BTreeSet::new();
    for line in rc_update_output.lines() {
        if let Some((left, _right)) = line.split_once('|') {
            let name = left.trim();
            if !name.is_empty() {
                services.insert(name.to_string());
            }
        }
    }
    services.into_iter().collect()
}

fn parse_brew_services(brew_list_output: &str) -> Vec<String> {
    let mut services = BTreeSet::new();
    for line in brew_list_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(name) = trimmed.split_whitespace().next() {
            if name.eq_ignore_ascii_case("name") {
                continue;
            }
            services.insert(name.to_string());
        }
    }
    services.into_iter().collect()
}

fn probe_linux_bootloader_at(root: &Path) -> BootloaderInfo {
    let firmware = if root.join("sys/firmware/efi").exists() {
        "uefi"
    } else {
        "bios"
    }
    .to_string();

    let kind = if root.join("boot/grub/grub.cfg").exists()
        || root.join("etc/default/grub").exists()
        || root.join("boot/efi/EFI/alpine/grubx64.efi").exists()
        || root.join("boot/efi/EFI/alpine/grubaa64.efi").exists()
    {
        "grub"
    } else if root.join("boot/extlinux.conf").exists()
        || root.join("etc/update-extlinux.conf").exists()
    {
        "extlinux"
    } else {
        "unknown"
    }
    .to_string();

    BootloaderInfo { firmware, kind }
}

fn probe_linux_bootloader() -> BootloaderInfo {
    probe_linux_bootloader_at(Path::new("/"))
}

fn collect_local_d_scripts_from(dir: &Path) -> Vec<String> {
    let mut scripts = BTreeSet::new();
    if let Ok(read_dir) = fs::read_dir(dir) {
        for entry in read_dir.flatten() {
            let path = entry.path();
            if path.is_file() {
                scripts.insert(path.to_string_lossy().to_string());
            }
        }
    }
    scripts.into_iter().collect()
}

fn collect_linux_crontabs_from(runner: &dyn CommandRunner, crontabs_dir: &Path) -> Vec<String> {
    let mut entries = BTreeSet::new();

    if let Ok(read_dir) = fs::read_dir(crontabs_dir) {
        for entry in read_dir.flatten() {
            let path = entry.path();
            if path.is_file() {
                if let Ok(content) = fs::read_to_string(&path) {
                    let user = path
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default();
                    for line in content.lines() {
                        let t = line.trim();
                        if !t.is_empty() && !t.starts_with('#') {
                            entries.insert(format!("{user}: {t}"));
                        }
                    }
                }
            }
        }
    }

    if entries.is_empty() {
        if let Some(stdout) = run_stdout_opt(
            runner,
            &CommandSpec::new("crontab")
                .arg("-l")
                .timeout_secs(PROBE_TIMEOUT_SECS),
        ) {
            for line in stdout.lines() {
                let t = line.trim();
                if !t.is_empty() && !t.starts_with('#') {
                    entries.insert(t.to_string());
                }
            }
        }
    }

    entries.into_iter().collect()
}

fn parse_plist_label(content: &str) -> Option<String> {
    let key_tag = "<key>Label</key>";
    let idx = content.find(key_tag)?;
    let after_key = content[idx + key_tag.len()..].trim_start();
    let after_open = after_key.strip_prefix("<string>")?;
    let end = after_open.find("</string>")?;
    let label = after_open[..end].trim();
    (!label.is_empty()).then(|| label.to_string())
}

fn extract_plist_label(path: &Path) -> String {
    if let Ok(content) = fs::read_to_string(path) {
        if let Some(label) = parse_plist_label(&content) {
            return label;
        }
    }
    path.file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default()
}

fn collect_launchd_services_from(search_dirs: &[PathBuf]) -> Vec<LaunchdServiceEntry> {
    let mut paths = BTreeSet::new();
    for dir in search_dirs {
        if let Ok(read_dir) = fs::read_dir(dir) {
            for entry in read_dir.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some("plist") {
                    paths.insert(p);
                }
            }
        }
    }
    paths
        .into_iter()
        .map(|p| LaunchdServiceEntry {
            label: extract_plist_label(&p),
            path: p.to_string_lossy().to_string(),
        })
        .collect()
}

fn collect_macos_launchd_services() -> Vec<LaunchdServiceEntry> {
    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            search_dirs.push(PathBuf::from(home).join("Library/LaunchAgents"));
        }
    }
    search_dirs.push(PathBuf::from("/Library/LaunchAgents"));
    search_dirs.push(PathBuf::from("/Library/LaunchDaemons"));
    collect_launchd_services_from(&search_dirs)
}

struct InventorySecretsGuard<'a> {
    meta_dir: &'a Path,
    docker_dir: &'a Path,
    armed: bool,
}

impl<'a> InventorySecretsGuard<'a> {
    fn new(meta_dir: &'a Path, docker_dir: &'a Path, enabled: bool) -> Self {
        Self {
            meta_dir,
            docker_dir,
            armed: enabled,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for InventorySecretsGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        for name in ["containers-inspect.json", "docker-compose.generated.yml"] {
            let p = self.docker_dir.join(name);
            if p.exists() {
                let _ = fs::remove_file(&p);
            }
        }
        let db_dumps_dir = self.meta_dir.join("db_dumps");
        if db_dumps_dir.exists() {
            let _ = fs::remove_dir_all(&db_dumps_dir);
        }
    }
}

/// Collects host OS, package/service, and Docker inventory into `meta_dir` and returns the
/// top-level `Manifest` (also persisted as `meta_dir/manifest.json`).
pub fn collect_inventory(
    runner: &dyn CommandRunner,
    cfg: &Config,
    os: TargetOs,
    meta_dir: &Path,
) -> Result<Manifest> {
    // P1-4a: Keep `meta_dir` itself intact (never `remove_dir_all(meta_dir)`) so dedicated
    // mountpoints never fail with EBUSY; verify it is empty or already an alpine-vault meta_dir
    // before cleaning so a misconfigured `meta_dir` can never wipe unrelated user files.
    fs::create_dir_all(meta_dir).with_context(|| {
        format!(
            "failed to create metadata directory '{}'",
            meta_dir.display()
        )
    })?;
    ensure_safe_to_clean_meta_dir(meta_dir)?;
    set_unix_mode(meta_dir, 0o700);
    // Write ownership marker BEFORE cleaning so a crash mid-cleanup never leaves a non-empty
    // `meta_dir` without a marker (which would brick future scheduled backups).
    fs::write(meta_dir.join(META_DIR_MARKER), b"alpine-vault-meta-v1\n").with_context(|| {
        format!(
            "failed to write metadata directory marker in '{}'",
            meta_dir.display()
        )
    })?;
    clean_dir_contents(meta_dir).with_context(|| {
        format!(
            "failed to clean existing metadata directory contents '{}'",
            meta_dir.display()
        )
    })?;

    let docker_dir = meta_dir.join("docker");
    fs::create_dir_all(&docker_dir).with_context(|| {
        format!(
            "failed to create metadata directories under '{}'",
            meta_dir.display()
        )
    })?;
    set_unix_mode(&docker_dir, 0o700);
    let mut secrets_guard = InventorySecretsGuard::new(
        meta_dir,
        &docker_dir,
        cfg.backup.cleanup_sensitive_meta_after_backup,
    );

    let db_dumps_dir = meta_dir.join("db_dumps");
    fs::create_dir_all(&db_dumps_dir).with_context(|| {
        format!(
            "failed to create db_dumps directory under '{}'",
            meta_dir.display()
        )
    })?;
    set_unix_mode(&db_dumps_dir, 0o700);

    let hostname = run_stdout_opt(
        runner,
        &CommandSpec::new("hostname").timeout_secs(PROBE_TIMEOUT_SECS),
    )
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| "unknown".to_string());
    let arch = run_stdout_opt(
        runner,
        &CommandSpec::new("uname")
            .arg("-m")
            .timeout_secs(PROBE_TIMEOUT_SECS),
    )
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| "unknown".to_string());
    let kernel = run_stdout_opt(
        runner,
        &CommandSpec::new("uname")
            .arg("-r")
            .timeout_secs(PROBE_TIMEOUT_SECS),
    )
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| "unknown".to_string());

    let mut host_services = HostServicesInventory::default();
    let mut has_brewfile = false;
    let os_release: String;
    let bootloader: Option<BootloaderInfo>;

    match os {
        TargetOs::Alpine | TargetOs::Linux => {
            os_release = fs::read_to_string("/etc/alpine-release")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    fs::read_to_string("/etc/os-release").ok().and_then(|raw| {
                        raw.lines().find_map(|line| {
                            line.trim()
                                .strip_prefix("PRETTY_NAME=")
                                .map(|v| v.trim().trim_matches('"').trim_matches('\'').to_string())
                                .filter(|v| !v.is_empty())
                        })
                    })
                })
                .or_else(|| {
                    run_stdout_opt(
                        runner,
                        &CommandSpec::new("uname")
                            .arg("-s")
                            .timeout_secs(PROBE_TIMEOUT_SECS),
                    )
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                })
                .unwrap_or_else(|| os.as_str().to_string());

            if let Some(apk_pkgs) = run_stdout_opt(
                runner,
                &CommandSpec::new("apk")
                    .args(["info", "-v"])
                    .timeout_secs(PROBE_TIMEOUT_SECS),
            ) {
                fs::write(meta_dir.join("apk-packages.txt"), apk_pkgs)
                    .context("failed to write apk-packages.txt")?;
            }

            if let Ok(world) = fs::read_to_string("/etc/apk/world") {
                fs::write(meta_dir.join("apk-world.txt"), world)
                    .context("failed to write apk-world.txt")?;
            }

            let rc_status = run_stdout_opt(
                runner,
                &CommandSpec::new("rc-status")
                    .arg("-a")
                    .timeout_secs(PROBE_TIMEOUT_SECS),
            )
            .unwrap_or_default();
            let rc_update = run_stdout_opt(
                runner,
                &CommandSpec::new("rc-update")
                    .arg("show")
                    .timeout_secs(PROBE_TIMEOUT_SECS),
            )
            .unwrap_or_default();
            host_services.openrc_services = parse_openrc_services(&rc_update);
            write_json_pretty(
                &meta_dir.join("openrc-services.json"),
                &json!({
                    "services": host_services.openrc_services,
                    "rc_status": rc_status,
                    "rc_update": rc_update,
                }),
            )?;

            let blkid = run_stdout_opt(
                runner,
                &CommandSpec::new("blkid").timeout_secs(PROBE_TIMEOUT_SECS),
            )
            .unwrap_or_default();
            let fstab = fs::read_to_string("/etc/fstab").unwrap_or_default();
            let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
            let bl = probe_linux_bootloader();
            write_json_pretty(
                &meta_dir.join("disks.json"),
                &json!({
                    "blkid": blkid,
                    "fstab": fstab,
                    "mounts": mounts,
                    "bootloader": &bl,
                }),
            )?;

            bootloader = Some(bl);
            host_services.local_d_scripts = collect_local_d_scripts_from(Path::new("/etc/local.d"));
            host_services.crontabs =
                collect_linux_crontabs_from(runner, Path::new("/etc/crontabs"));
        }
        TargetOs::MacOs => {
            os_release = run_stdout_opt(
                runner,
                &CommandSpec::new("sw_vers").timeout_secs(PROBE_TIMEOUT_SECS),
            )
            .map(|s| {
                s.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .collect::<Vec<_>>()
                    .join("; ")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "macos".to_string());

            bootloader = None;

            let brewfile_path = meta_dir.join("Brewfile");
            let file_arg = format!("--file={}", brewfile_path.display());
            let brew_dump_ok = run_stdout_opt(
                runner,
                &CommandSpec::new("brew")
                    .env("HOMEBREW_NO_AUTO_UPDATE", "1")
                    .args(["bundle", "dump", "--force", &file_arg])
                    .timeout_secs(BREW_BUNDLE_TIMEOUT_SECS),
            )
            .is_some();
            has_brewfile = brew_dump_ok && brewfile_path.exists();
            if !has_brewfile {
                tracing::warn!(
                    path = %brewfile_path.display(),
                    "failed to dump Homebrew Brewfile (brew unavailable or `brew bundle dump` exited non-zero)"
                );
            }

            let brew_services_raw = run_stdout_opt(
                runner,
                &CommandSpec::new("brew")
                    .env("HOMEBREW_NO_AUTO_UPDATE", "1")
                    .args(["services", "list"])
                    .timeout_secs(PROBE_TIMEOUT_SECS),
            )
            .unwrap_or_default();
            host_services.brew_services = parse_brew_services(&brew_services_raw);
            write_json_pretty(
                &meta_dir.join("brew-services.json"),
                &json!({
                    "services": host_services.brew_services,
                    "raw": brew_services_raw,
                }),
            )?;

            let launchd_entries = collect_macos_launchd_services();
            write_json_pretty(&meta_dir.join("launchd-services.json"), &launchd_entries)?;
            host_services.launchd_plists = launchd_entries.into_iter().map(|e| e.path).collect();

            if let Some(cron) = run_stdout_opt(
                runner,
                &CommandSpec::new("crontab")
                    .arg("-l")
                    .timeout_secs(PROBE_TIMEOUT_SECS),
            ) {
                host_services.crontabs = cron
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .map(ToString::to_string)
                    .collect();
            }
        }
        TargetOs::Other => {
            os_release = run_stdout_opt(
                runner,
                &CommandSpec::new("uname")
                    .arg("-s")
                    .timeout_secs(PROBE_TIMEOUT_SECS),
            )
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "other".to_string());
            bootloader = None;
        }
    }

    // Docker collection (common to both OSes)
    let docker_available = run_stdout_opt(
        runner,
        &CommandSpec::new("docker")
            .arg("info")
            .timeout_secs(PROBE_TIMEOUT_SECS),
    )
    .is_some();

    let docker_explicitly_required = cfg.backup.export_docker_volumes == ExportVolumesMode::Always
        || cfg.backup.auto_include_docker_binds
        || !cfg.quiesce.stop_docker_containers.is_empty();
    if !docker_available && docker_explicitly_required {
        anyhow::bail!(
            "Docker daemon is unreachable (`docker info` failed), but Docker is explicitly required by configuration \
             (export_docker_volumes = 'always', auto_include_docker_binds = true, or quiesce.stop_docker_containers is non-empty); \
             refusing to continue with a backup missing Docker containers and volumes"
        );
    }

    let mut container_count = 0usize;
    let mut named_volumes_set: BTreeSet<String> = BTreeSet::new();
    let mut bind_mount_sources: Vec<String> = Vec::new();
    let mut compose_file_paths: Vec<String> = Vec::new();
    let mut docker_root_dir = default_docker_root_dir();
    let mut excluded_docker_volumes: Vec<String> = Vec::new();
    let mut running_volume_containers: BTreeMap<String, Vec<String>> = BTreeMap::new();

    if docker_available {
        // Probe real Docker data-root (e.g. `/data/docker` when customized in daemon.json).
        if let Some(root_out) = run_stdout_opt(
            runner,
            &CommandSpec::new("docker")
                .args(["info", "--format", "{{.DockerRootDir}}"])
                .timeout_secs(DOCKER_ROOT_PROBE_TIMEOUT_SECS),
        ) {
            let trimmed = normalize_posix_path(root_out.trim());
            if !trimmed.is_empty() && trimmed.starts_with('/') {
                docker_root_dir = trimmed;
            }
        }

        // Collect networks first so custom network driver/internal/IPAM metadata can be
        // embedded into `docker-compose.generated.yml`.
        let mut networks_inspect_json: Option<String> = None;
        if let Some(net_out) = run_stdout_opt(
            runner,
            &CommandSpec::new("docker")
                .args(["network", "ls", "--format", "{{json .}}"])
                .timeout_secs(PROBE_TIMEOUT_SECS),
        ) {
            let net_entries = parse_json_lines(&net_out);
            let custom_net_names: Vec<String> = net_entries
                .iter()
                .filter_map(|entry| entry.get("Name").and_then(Value::as_str))
                .map(str::trim)
                .filter(|name| {
                    !name.is_empty() && !matches!(*name, "bridge" | "default" | "host" | "none")
                })
                .map(ToString::to_string)
                .collect();
            if !custom_net_names.is_empty() {
                networks_inspect_json = inspect_docker_networks(runner, &custom_net_names);
            }
            write_json_pretty(&docker_dir.join("networks.json"), &net_entries)?;
        }

        let ps_out = runner
            .run(
                &CommandSpec::new("docker")
                    .args(["ps", "-aq"])
                    .timeout_secs(PROBE_TIMEOUT_SECS),
            )
            .context("failed to execute `docker ps -aq` during inventory collection")?;
        if !ps_out.success() {
            anyhow::bail!(
                "`docker ps -aq` failed during inventory collection (exit {}): {}; \
                 refusing to continue with an incomplete Docker container/volume manifest",
                ps_out.status_code,
                ps_out.stderr.trim()
            );
        }
        let ids: Vec<String> = ps_out
            .stdout
            .split_whitespace()
            .map(ToString::to_string)
            .collect();
        if let Some(inspect_json) = inspect_docker_containers(runner, &ids)? {
            write_secret_file(&docker_dir.join("containers-inspect.json"), &inspect_json)
                .context("failed to write containers-inspect.json")?;

            let generated = generate_compose_from_inspect_with_networks(
                &inspect_json,
                networks_inspect_json.as_deref(),
            )
            .context("failed to generate compose inventory from docker inspect")?;

            write_secret_file(
                &docker_dir.join("docker-compose.generated.yml"),
                &generated.compose_yaml,
            )
            .context("failed to write docker-compose.generated.yml")?;

            write_json_pretty(
                &docker_dir.join("compose-files-index.json"),
                &generated.compose_file_paths,
            )?;

            container_count = generated.container_count;
            named_volumes_set.extend(generated.named_volumes);
            bind_mount_sources = generated.bind_mount_sources;
            compose_file_paths = generated.compose_file_paths;
            running_volume_containers = generated.running_volume_containers;
        }

        let vol_out = runner
            .run(
                &CommandSpec::new("docker")
                    .args(["volume", "ls", "--format", "{{json .}}"])
                    .timeout_secs(PROBE_TIMEOUT_SECS),
            )
            .context("failed to execute `docker volume ls` during inventory collection")?;
        if !vol_out.success() {
            anyhow::bail!(
                "`docker volume ls` failed during inventory collection (exit {}): {}; \
                 refusing to continue with an incomplete Docker named volume list",
                vol_out.status_code,
                vol_out.stderr.trim()
            );
        }
        let vol_entries = parse_json_lines(&vol_out.stdout);
        for entry in &vol_entries {
            if let Some(name) = entry.get("Name").and_then(Value::as_str) {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    if !cfg.backup.include_anonymous_docker_volumes
                        && is_anonymous_docker_volume(trimmed)
                        && !named_volumes_set.contains(trimmed)
                    {
                        tracing::debug!(
                            volume = trimmed,
                            "skipping unmounted anonymous 64-hex Docker volume"
                        );
                        continue;
                    }
                    named_volumes_set.insert(trimmed.to_string());
                }
            }
        }
        write_json_pretty(&docker_dir.join("volumes.json"), &vol_entries)?;

        // Remove volumes listed in `cfg.backup.exclude_docker_volumes` from `named_volumes`
        // and record them in `excluded_docker_volumes` instead.
        let excluded_cfg: BTreeSet<String> = cfg
            .backup
            .exclude_docker_volumes
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        for ex in excluded_cfg {
            if named_volumes_set.remove(&ex) {
                excluded_docker_volumes.push(ex);
            }
        }
    }

    let system_info = SystemInfo {
        source_os: os,
        hostname,
        arch: arch.clone(),
        os_release,
        kernel,
        bootloader,
    };
    write_json_pretty(&meta_dir.join("system.json"), &system_info)?;
    write_json_pretty(&meta_dir.join("host-services.json"), &host_services)?;

    let manifest = Manifest {
        schema_version: 1,
        created_at: Utc::now().to_rfc3339(),
        source_os: os,
        arch,
        backup_mode: cfg.backup.mode,
        include_paths: cfg.backup.include_paths.clone(),
        docker_available,
        container_count,
        named_volumes: named_volumes_set.into_iter().collect(),
        bind_mount_sources,
        compose_file_paths,
        has_brewfile,
        db_dumps: Vec::new(),
        docker_root_dir,
        excluded_docker_volumes,
        running_volume_containers,
    };
    write_json_pretty(&meta_dir.join("manifest.json"), &manifest)?;
    secrets_guard.disarm();

    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_and_validate_str;
    use crate::runner::{CommandOutput, MockRunner};
    use tempfile::tempdir;

    fn sample_alpine_config() -> Config {
        let toml = r#"
[backup]
mode = "full-system"

[repository]
local_repo = "/var/backups/repo"
meta_dir = "/var/backups/meta"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = false
"#;
        parse_and_validate_str(toml, TargetOs::Alpine, false)
            .0
            .expect("valid alpine config")
    }

    fn sample_macos_config() -> Config {
        let toml = r#"
[backup]
mode = "directories"
include_paths = ["/Users/admin/Projects", "/Users/admin/Documents"]

[repository]
local_repo = "/Users/admin/Backups/repo"
meta_dir = "/Users/admin/Backups/meta"
password_file = "/Users/admin/.config/alpine-vault/restic.key"

[cloud]
enabled = false
"#;
        parse_and_validate_str(toml, TargetOs::MacOs, false)
            .0
            .expect("valid macos config")
    }

    fn sample_inspect_json() -> &'static str {
        r#"[
          {
            "Name": "/web-app",
            "Config": {
              "Image": "nginx:alpine",
              "Env": ["ENV=prod"],
              "Labels": {
                "com.docker.compose.project.config_files": "/srv/web/docker-compose.yml"
              }
            },
            "HostConfig": {
              "RestartPolicy": { "Name": "always", "MaximumRetryCount": 0 },
              "PortBindings": {
                "80/tcp": [{ "HostIp": "0.0.0.0", "HostPort": "8080" }]
              },
              "NetworkMode": "web_net"
            },
            "Mounts": [
              { "Type": "bind", "Source": "/srv/web/html", "Destination": "/usr/share/nginx/html", "RW": true },
              { "Type": "volume", "Name": "web_data", "Source": "/var/lib/docker/volumes/web_data/_data", "Destination": "/data", "RW": true }
            ],
            "NetworkSettings": {
              "Networks": { "web_net": {} }
            }
          }
        ]"#
    }

    /// Wrapper around `MockRunner` that also materializes `--file=<path>` when `brew bundle dump`
    /// is invoked, matching real Homebrew behavior.
    struct BrewMockRunner {
        inner: MockRunner,
    }

    impl CommandRunner for BrewMockRunner {
        fn run(&self, spec: &CommandSpec) -> Result<CommandOutput> {
            let out = self.inner.run(spec)?;
            if spec.program == "brew"
                && spec.args.first().map(String::as_str) == Some("bundle")
                && out.success()
            {
                for arg in &spec.args {
                    if let Some(path) = arg.strip_prefix("--file=") {
                        fs::write(path, "brew \"restic\"\nbrew \"jq\"\n")?;
                    }
                }
            }
            Ok(out)
        }
    }

    #[test]
    fn test_collect_inventory_alpine_with_docker() {
        let dir = tempdir().expect("create tempdir");
        let meta_dir = dir.path().join("meta");
        // Seed a stale file alongside an alpine-vault marker to verify `collect_inventory` cleans `meta_dir`.
        fs::create_dir_all(&meta_dir).unwrap();
        fs::write(meta_dir.join(META_DIR_MARKER), "alpine-vault-meta-v1\n").unwrap();
        fs::write(meta_dir.join("stale.txt"), "old").unwrap();

        let mock = MockRunner::new();
        mock.push_response("hostname", CommandOutput::ok("alpine-node-01\n"));
        mock.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        mock.push_response("uname -r", CommandOutput::ok("6.6.32-0-lts\n"));
        mock.push_response("uname -s", CommandOutput::ok("Linux\n"));
        mock.push_response(
            "apk info -v",
            CommandOutput::ok("alpine-base-3.20.0-r0\ndocker-26.1.3-r0\n"),
        );
        mock.push_response(
            "rc-status -a",
            CommandOutput::ok("Runlevel: default\n docker [ started ]\n sshd [ started ]\n"),
        );
        mock.push_response(
            "rc-update show",
            CommandOutput::ok("               docker | default\n                 sshd | default\n"),
        );
        mock.push_response(
            "blkid",
            CommandOutput::ok("/dev/sda1: UUID=\"1234\" TYPE=\"ext4\"\n"),
        );
        mock.push_response(
            "crontab -l",
            CommandOutput::ok("# comment\n0 3 * * * /usr/local/bin/alpine-vault backup\n"),
        );
        mock.push_response("docker info", CommandOutput::ok("Server Version: 26.1.3\n"));
        mock.push_response("docker ps -aq", CommandOutput::ok("abc123\n"));
        mock.push_response("docker inspect abc123", CommandOutput::ok(sample_inspect_json()));
        mock.push_response(
            "docker volume ls --format {{json .}}",
            CommandOutput::ok(
                "{\"Driver\":\"local\",\"Name\":\"web_data\"}\n{\"Driver\":\"local\",\"Name\":\"orphan_vol\"}\n",
            ),
        );
        mock.push_response(
            "docker network ls --format {{json .}}",
            CommandOutput::ok("{\"Driver\":\"bridge\",\"Name\":\"web_net\"}\n"),
        );

        let cfg = sample_alpine_config();
        let manifest =
            collect_inventory(&mock, &cfg, TargetOs::Alpine, &meta_dir).expect("collect inventory");

        assert!(!meta_dir.join("stale.txt").exists());
        assert_eq!(manifest.schema_version, 1);
        assert_eq!(manifest.source_os, TargetOs::Alpine);
        assert_eq!(manifest.arch, "x86_64");
        assert_eq!(manifest.backup_mode, BackupMode::FullSystem);
        assert!(manifest.docker_available);
        assert_eq!(manifest.container_count, 1);
        // Includes both mounted `web_data` and unmounted `orphan_vol`.
        assert_eq!(
            manifest.named_volumes,
            vec!["orphan_vol".to_string(), "web_data".to_string()]
        );
        assert_eq!(
            manifest.bind_mount_sources,
            vec!["/srv/web/html".to_string()]
        );
        assert_eq!(
            manifest.compose_file_paths,
            vec!["/srv/web/docker-compose.yml".to_string()]
        );
        assert!(!manifest.has_brewfile);

        // Verify expected metadata artifacts exist on disk.
        assert!(meta_dir.join("apk-packages.txt").exists());
        assert!(meta_dir.join("openrc-services.json").exists());
        assert!(meta_dir.join("disks.json").exists());
        assert!(meta_dir.join("system.json").exists());
        assert!(meta_dir.join("host-services.json").exists());
        assert!(meta_dir.join("manifest.json").exists());
        assert!(meta_dir.join("docker/containers-inspect.json").exists());
        assert!(meta_dir.join("docker/docker-compose.generated.yml").exists());
        assert!(meta_dir.join("docker/compose-files-index.json").exists());
        assert!(meta_dir.join("docker/volumes.json").exists());
        assert!(meta_dir.join("docker/networks.json").exists());

        let sys: SystemInfo =
            serde_json::from_str(&fs::read_to_string(meta_dir.join("system.json")).unwrap())
                .unwrap();
        assert_eq!(sys.hostname, "alpine-node-01");
        assert_eq!(sys.kernel, "6.6.32-0-lts");
        assert!(sys.bootloader.is_some());

        let services: HostServicesInventory = serde_json::from_str(
            &fs::read_to_string(meta_dir.join("host-services.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(services.openrc_services, vec!["docker", "sshd"]);
        assert!(services
            .crontabs
            .iter()
            .any(|c| c.contains("alpine-vault backup")));

        let disks: Value =
            serde_json::from_str(&fs::read_to_string(meta_dir.join("disks.json")).unwrap())
                .unwrap();
        assert!(disks.get("mounts").is_some());
        assert!(disks.get("bootloader").and_then(|b| b.get("firmware")).is_some());
        assert!(disks.get("bootloader").and_then(|b| b.get("kind")).is_some());
    }

    #[test]
    fn test_collect_inventory_macos_with_brewfile_and_docker() {
        let dir = tempdir().expect("create tempdir");
        let meta_dir = dir.path().join("meta");

        let mock = MockRunner::new();
        mock.push_response("hostname", CommandOutput::ok("macbook-pro.local\n"));
        mock.push_response("uname -m", CommandOutput::ok("arm64\n"));
        mock.push_response("uname -r", CommandOutput::ok("24.1.0\n"));
        mock.push_response(
            "sw_vers",
            CommandOutput::ok("ProductName:\tmacOS\nProductVersion:\t15.1\nBuildVersion:\t24B83\n"),
        );
        mock.push_response(
            "brew services list",
            CommandOutput::ok(
                "Name          Status  User  File\npostgresql@16 started admin ~/Library/LaunchAgents/pg.plist\nredis         started admin ~/Library/LaunchAgents/redis.plist\n",
            ),
        );
        mock.push_response("crontab -l", CommandOutput::ok("15 2 * * * echo backup\n"));
        mock.push_response("docker info", CommandOutput::ok("Server Version: 27.0.3\n"));
        mock.push_response("docker ps -aq", CommandOutput::ok("def456\n"));
        mock.push_response("docker inspect def456", CommandOutput::ok(sample_inspect_json()));
        mock.push_response(
            "docker volume ls --format {{json .}}",
            CommandOutput::ok("{\"Driver\":\"local\",\"Name\":\"web_data\"}\n"),
        );
        mock.push_response(
            "docker network ls --format {{json .}}",
            CommandOutput::ok("{\"Driver\":\"bridge\",\"Name\":\"web_net\"}\n"),
        );

        let runner = BrewMockRunner { inner: mock };
        let cfg = sample_macos_config();
        let manifest = collect_inventory(&runner, &cfg, TargetOs::MacOs, &meta_dir)
            .expect("collect macos inventory");

        assert_eq!(manifest.schema_version, 1);
        assert_eq!(manifest.source_os, TargetOs::MacOs);
        assert_eq!(manifest.arch, "arm64");
        assert_eq!(manifest.backup_mode, BackupMode::Directories);
        assert_eq!(
            manifest.include_paths,
            vec![
                "/Users/admin/Projects".to_string(),
                "/Users/admin/Documents".to_string()
            ]
        );
        assert!(manifest.has_brewfile);
        assert!(meta_dir.join("Brewfile").exists());
        assert!(meta_dir.join("brew-services.json").exists());
        assert!(meta_dir.join("launchd-services.json").exists());
        assert!(manifest.docker_available);
        assert_eq!(manifest.container_count, 1);

        let sys: SystemInfo =
            serde_json::from_str(&fs::read_to_string(meta_dir.join("system.json")).unwrap())
                .unwrap();
        assert_eq!(sys.bootloader, None);
        assert!(sys.os_release.contains("macOS"));
        assert!(sys.os_release.contains("15.1"));

        let services: HostServicesInventory = serde_json::from_str(
            &fs::read_to_string(meta_dir.join("host-services.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(services.brew_services, vec!["postgresql@16", "redis"]);
        assert_eq!(services.crontabs, vec!["15 2 * * * echo backup"]);

        // Verify HOMEBREW_NO_AUTO_UPDATE=1 is passed to both brew calls
        let brew_calls: Vec<_> = runner
            .inner
            .calls()
            .into_iter()
            .filter(|c| c.program == "brew")
            .collect();
        assert_eq!(brew_calls.len(), 2);
        for call in &brew_calls {
            assert!(
                call.envs
                    .contains(&("HOMEBREW_NO_AUTO_UPDATE".to_string(), "1".to_string())),
                "expected HOMEBREW_NO_AUTO_UPDATE=1 on brew call {:?}",
                call.args
            );
        }
    }

    #[test]
    fn test_collect_inventory_succeeds_without_docker() {
        let dir = tempdir().expect("create tempdir");
        let meta_dir = dir.path().join("meta");

        let mock = MockRunner::new();
        mock.push_response("hostname", CommandOutput::ok("minimal-alpine\n"));
        mock.push_response("uname -m", CommandOutput::ok("aarch64\n"));
        mock.push_response("uname -r", CommandOutput::ok("6.6.32-0-virt\n"));
        mock.push_response("docker info", CommandOutput::err(1, "Cannot connect to Docker daemon"));

        let cfg = sample_alpine_config();
        let manifest = collect_inventory(&mock, &cfg, TargetOs::Alpine, &meta_dir)
            .expect("collect without docker should succeed");

        assert_eq!(manifest.schema_version, 1);
        assert!(!manifest.docker_available);
        assert_eq!(manifest.container_count, 0);
        assert!(manifest.named_volumes.is_empty());
        assert!(manifest.bind_mount_sources.is_empty());
        assert!(manifest.compose_file_paths.is_empty());
        assert!(meta_dir.join("manifest.json").exists());
        assert!(meta_dir.join("system.json").exists());
        assert!(!meta_dir.join("docker/containers-inspect.json").exists());
    }

    #[test]
    fn test_launchd_plist_label_extraction_and_local_d_and_crontab_dedup() {
        let dir = tempdir().expect("create tempdir");

        // 1. launchd plist scanning & label parsing (XML label + stem fallback)
        let agents_dir = dir.path().join("LaunchAgents");
        fs::create_dir_all(&agents_dir).unwrap();
        let xml_plist = agents_dir.join("com.example.backup.plist");
        fs::write(
            &xml_plist,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.example.alpine-vault</string>
</dict>
</plist>"#,
        )
        .unwrap();
        let bin_plist = agents_dir.join("com.example.binary.plist");
        fs::write(&bin_plist, b"bplist00\x00\x01\x02").unwrap();
        // Non-plist file should be ignored
        fs::write(agents_dir.join("README.txt"), "ignore").unwrap();

        let entries = collect_launchd_services_from(&[agents_dir]);
        assert_eq!(entries.len(), 2);
        let xml_entry = entries
            .iter()
            .find(|e| e.path.ends_with("com.example.backup.plist"))
            .unwrap();
        assert_eq!(xml_entry.label, "com.example.alpine-vault");
        let bin_entry = entries
            .iter()
            .find(|e| e.path.ends_with("com.example.binary.plist"))
            .unwrap();
        assert_eq!(bin_entry.label, "com.example.binary");

        // 2. /etc/local.d script collection
        let local_d = dir.path().join("local.d");
        fs::create_dir_all(&local_d).unwrap();
        fs::write(local_d.join("10-firewall.start"), "#!/bin/sh\n").unwrap();
        fs::write(local_d.join("20-mount.start"), "#!/bin/sh\n").unwrap();
        let scripts = collect_local_d_scripts_from(&local_d);
        assert_eq!(scripts.len(), 2);
        assert!(scripts[0].ends_with("10-firewall.start"));
        assert!(scripts[1].ends_with("20-mount.start"));

        // 3. Crontab fallback avoids duplicate root crontabs when /etc/crontabs has entries
        let crontabs_dir = dir.path().join("crontabs");
        fs::create_dir_all(&crontabs_dir).unwrap();
        fs::write(crontabs_dir.join("root"), "0 3 * * * /usr/bin/backup\n").unwrap();
        let mock_with_files = MockRunner::new();
        mock_with_files.push_response(
            "crontab -l",
            CommandOutput::ok("0 3 * * * /usr/bin/backup\n"),
        );
        let crons = collect_linux_crontabs_from(&mock_with_files, &crontabs_dir);
        assert_eq!(crons, vec!["root: 0 3 * * * /usr/bin/backup"]);
        // Must not invoke `crontab -l` when `/etc/crontabs` already yielded entries.
        assert!(mock_with_files.calls().is_empty());

        // When `/etc/crontabs` is empty/missing, falls back to `crontab -l`.
        let empty_dir = dir.path().join("empty_crontabs");
        let mock_fallback = MockRunner::new();
        mock_fallback.push_response(
            "crontab -l",
            CommandOutput::ok("0 4 * * * /usr/bin/fallback\n"),
        );
        let fallback_crons = collect_linux_crontabs_from(&mock_fallback, &empty_dir);
        assert_eq!(fallback_crons, vec!["0 4 * * * /usr/bin/fallback"]);
        assert_eq!(mock_fallback.calls().len(), 1);
    }

    #[test]
    fn test_collect_inventory_skips_unmounted_anonymous_docker_volumes_by_default() {
        let anon_id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let vol_json = format!(
            "{{\"Driver\":\"local\",\"Name\":\"pg_data\"}}\n{{\"Driver\":\"local\",\"Name\":\"{anon_id}\"}}\n"
        );

        let make_mock = || {
            let mock = MockRunner::new();
            mock.push_response("hostname", CommandOutput::ok("node1\n"));
            mock.push_response("uname -m", CommandOutput::ok("x86_64\n"));
            mock.push_response("uname -r", CommandOutput::ok("6.6.0\n"));
            mock.push_response("docker info", CommandOutput::ok("Server Version: 26.1\n"));
            mock.push_response("docker ps -aq", CommandOutput::ok(""));
            mock.push_response(
                "docker volume ls --format {{json .}}",
                CommandOutput::ok(vol_json.clone()),
            );
            mock.push_response("docker network ls --format {{json .}}", CommandOutput::ok(""));
            mock
        };

        // Default (include_anonymous_docker_volumes = false) skips the 64-hex anonymous volume
        let dir1 = tempdir().unwrap();
        let cfg_default = sample_alpine_config();
        assert!(!cfg_default.backup.include_anonymous_docker_volumes);
        let m1 = collect_inventory(&make_mock(), &cfg_default, TargetOs::Alpine, &dir1.path().join("meta")).unwrap();
        assert_eq!(m1.named_volumes, vec!["pg_data".to_string()]);

        // Opt-in (include_anonymous_docker_volumes = true) includes the 64-hex anonymous volume
        let dir2 = tempdir().unwrap();
        let mut cfg_inc = sample_alpine_config();
        cfg_inc.backup.include_anonymous_docker_volumes = true;
        let m2 = collect_inventory(&make_mock(), &cfg_inc, TargetOs::Alpine, &dir2.path().join("meta")).unwrap();
        assert_eq!(m2.named_volumes, vec![anon_id.to_string(), "pg_data".to_string()]);
    }

    #[test]
    fn test_collect_inventory_handles_vanished_container_race_and_probe_timeouts() {
        // 1. Batch `docker inspect` exits non-zero but still prints surviving container JSON to stdout
        let dir1 = tempdir().unwrap();
        let meta1 = dir1.path().join("meta");
        let mock1 = MockRunner::new();
        mock1.push_response("hostname", CommandOutput::ok("node1\n"));
        mock1.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        mock1.push_response("uname -r", CommandOutput::ok("6.6.0\n"));
        mock1.push_response("docker info", CommandOutput::ok("Server Version: 26.1\n"));
        mock1.push_response("docker network ls --format {{json .}}", CommandOutput::ok(""));
        mock1.push_response("docker ps -aq", CommandOutput::ok("alive1 vanished2\n"));
        mock1.push_response(
            "docker inspect alive1 vanished2",
            CommandOutput {
                status_code: 1,
                stdout: sample_inspect_json().to_string(),
                stderr: "Error: No such object: vanished2".to_string(),
            },
        );
        let cfg = sample_alpine_config();
        let m1 = collect_inventory(&mock1, &cfg, TargetOs::Alpine, &meta1).unwrap();
        assert_eq!(m1.container_count, 1);
        assert!(meta1.join("docker/containers-inspect.json").exists());
        assert!(meta1.join("docker/docker-compose.generated.yml").exists());
        // All probe calls carry explicit timeouts (15s for DockerRootDir, 30s for others)
        for call in mock1.calls() {
            let expected_timeout = if call.program == "docker"
                && call.args == ["info", "--format", "{{.DockerRootDir}}"]
            {
                Some(DOCKER_ROOT_PROBE_TIMEOUT_SECS)
            } else {
                Some(PROBE_TIMEOUT_SECS)
            };
            assert_eq!(
                call.timeout_secs, expected_timeout,
                "probe {} {:?} unexpected timeout",
                call.program, call.args
            );
        }

        // 2. Batch `docker inspect` exits non-zero with empty stdout -> falls back to per-container inspect
        let dir2 = tempdir().unwrap();
        let meta2 = dir2.path().join("meta");
        let mock2 = MockRunner::new();
        mock2.push_response("hostname", CommandOutput::ok("node2\n"));
        mock2.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        mock2.push_response("uname -r", CommandOutput::ok("6.6.0\n"));
        mock2.push_response("docker info", CommandOutput::ok("Server Version: 26.1\n"));
        mock2.push_response("docker network ls --format {{json .}}", CommandOutput::ok(""));
        mock2.push_response("docker ps -aq", CommandOutput::ok("alive1 vanished2\n"));
        mock2.push_response(
            "docker inspect alive1 vanished2",
            CommandOutput::err(1, "Error: No such object: vanished2"),
        );
        mock2.push_response("docker inspect alive1", CommandOutput::ok(sample_inspect_json()));
        mock2.push_response(
            "docker inspect vanished2",
            CommandOutput::err(1, "Error: No such object: vanished2"),
        );
        let m2 = collect_inventory(&mock2, &cfg, TargetOs::Alpine, &meta2).unwrap();
        assert_eq!(m2.container_count, 1);
        assert!(meta2.join("docker/containers-inspect.json").exists());
        assert!(mock2
            .calls()
            .iter()
            .any(|c| c.program == "docker" && c.args == ["inspect", "alive1"]));
        assert!(mock2
            .calls()
            .iter()
            .any(|c| c.program == "docker" && c.args == ["inspect", "vanished2"]));
    }

    #[test]
    fn test_probe_linux_bootloader_at_detects_aarch64_grub_efi() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("sys/firmware/efi")).unwrap();
        fs::create_dir_all(root.join("boot/efi/EFI/alpine")).unwrap();
        fs::write(root.join("boot/efi/EFI/alpine/grubaa64.efi"), b"efi").unwrap();

        let info = probe_linux_bootloader_at(root);
        assert_eq!(info.firmware, "uefi");
        assert_eq!(info.kind, "grub");
    }

    #[test]
    fn test_collect_inventory_probes_docker_root_excludes_volumes_and_records_running_containers() {
        let dir = tempdir().unwrap();
        let meta_dir = dir.path().join("meta");

        let inspect_running = r#"[
          {
            "Name": "/pg-live",
            "State": { "Running": true, "Status": "running" },
            "Config": { "Image": "postgres:16-alpine" },
            "HostConfig": { "NetworkMode": "bridge" },
            "Mounts": [
              { "Type": "volume", "Name": "pg_data", "Source": "/data/docker/volumes/pg_data/_data", "Destination": "/var/lib/postgresql/data", "RW": true },
              { "Type": "volume", "Name": "scratch_cache", "Source": "/data/docker/volumes/scratch_cache/_data", "Destination": "/cache", "RW": true }
            ],
            "NetworkSettings": { "Networks": {} }
          }
        ]"#;

        let mock = MockRunner::new();
        mock.push_response("hostname", CommandOutput::ok("node-custom\n"));
        mock.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        mock.push_response("uname -r", CommandOutput::ok("6.6.0\n"));
        mock.push_response("docker info", CommandOutput::ok("Server Version: 26.1\n"));
        mock.push_response(
            "docker info --format {{.DockerRootDir}}",
            CommandOutput::ok("/data/docker/\n"),
        );
        mock.push_response("docker ps -aq", CommandOutput::ok("cid1\n"));
        mock.push_response("docker inspect cid1", CommandOutput::ok(inspect_running));
        mock.push_response(
            "docker volume ls --format {{json .}}",
            CommandOutput::ok(
                "{\"Driver\":\"local\",\"Name\":\"pg_data\"}\n{\"Driver\":\"local\",\"Name\":\"scratch_cache\"}\n",
            ),
        );
        mock.push_response("docker network ls --format {{json .}}", CommandOutput::ok(""));

        let mut cfg = sample_alpine_config();
        cfg.backup.exclude_docker_volumes = vec!["scratch_cache".to_string()];

        let manifest = collect_inventory(&mock, &cfg, TargetOs::Alpine, &meta_dir).unwrap();
        assert_eq!(manifest.docker_root_dir, "/data/docker");
        assert_eq!(manifest.named_volumes, vec!["pg_data".to_string()]);
        assert_eq!(
            manifest.excluded_docker_volumes,
            vec!["scratch_cache".to_string()]
        );
        assert_eq!(
            manifest.running_volume_containers.get("pg_data"),
            Some(&vec!["pg-live".to_string()])
        );
    }

    #[test]
    fn test_inspect_docker_networks_falls_back_per_network_when_transient_network_vanishes() {
        let surviving_net_json = r#"[
          {
            "Name": "web_net",
            "Driver": "bridge",
            "Internal": true,
            "IPAM": {
              "Config": [
                { "Subnet": "10.88.0.0/24", "Gateway": "10.88.0.1" }
              ]
            }
          }
        ]"#;

        // 1. Batch exits non-zero but still prints surviving network JSON -> uses stdout directly
        let mock_partial = MockRunner::new();
        mock_partial.push_response(
            "docker network inspect web_net transient_net",
            CommandOutput {
                status_code: 1,
                stdout: surviving_net_json.to_string(),
                stderr: "Error: No such network: transient_net".to_string(),
            },
        );
        let res1 = inspect_docker_networks(
            &mock_partial,
            &["web_net".to_string(), "transient_net".to_string()],
        )
        .expect("partial batch stdout should be reused");
        let parsed1: Vec<Value> = serde_json::from_str(&res1).unwrap();
        assert_eq!(parsed1.len(), 1);
        assert_eq!(parsed1[0]["Name"], "web_net");
        assert_eq!(mock_partial.calls().len(), 1);

        // 2. Batch exits non-zero with empty/unparseable stdout -> falls back to per-network inspect
        let dir = tempdir().unwrap();
        let meta_dir = dir.path().join("meta");
        let mock_fallback = MockRunner::new();
        mock_fallback.push_response("hostname", CommandOutput::ok("node-net\n"));
        mock_fallback.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        mock_fallback.push_response("uname -r", CommandOutput::ok("6.6.0\n"));
        mock_fallback.push_response("docker info", CommandOutput::ok("Server Version: 26.1\n"));
        mock_fallback.push_response(
            "docker network ls --format {{json .}}",
            CommandOutput::ok(
                "{\"Driver\":\"bridge\",\"Name\":\"web_net\"}\n{\"Driver\":\"bridge\",\"Name\":\"transient_net\"}\n",
            ),
        );
        mock_fallback.push_response(
            "docker network inspect web_net transient_net",
            CommandOutput::err(1, "Error: No such network: transient_net"),
        );
        mock_fallback.push_response(
            "docker network inspect web_net",
            CommandOutput::ok(surviving_net_json),
        );
        mock_fallback.push_response(
            "docker network inspect transient_net",
            CommandOutput::err(1, "Error: No such network: transient_net"),
        );
        mock_fallback.push_response("docker ps -aq", CommandOutput::ok("abc123\n"));
        mock_fallback.push_response("docker inspect abc123", CommandOutput::ok(sample_inspect_json()));
        mock_fallback.push_response("docker volume ls --format {{json .}}", CommandOutput::ok(""));

        let cfg = sample_alpine_config();
        let manifest = collect_inventory(&mock_fallback, &cfg, TargetOs::Alpine, &meta_dir)
            .expect("collect inventory should survive vanished transient network");
        assert_eq!(manifest.container_count, 1);

        // Verify surviving network's internal/IPAM metadata made it into docker-compose.generated.yml
        let compose_yaml =
            fs::read_to_string(meta_dir.join("docker/docker-compose.generated.yml")).unwrap();
        assert!(
            compose_yaml.contains("internal: true") && compose_yaml.contains("10.88.0.0/24"),
            "surviving network metadata must be preserved in generated compose YAML:\n{compose_yaml}"
        );
        assert!(mock_fallback
            .calls()
            .iter()
            .any(|c| c.program == "docker" && c.args == ["network", "inspect", "web_net"]));
        assert!(mock_fallback
            .calls()
            .iter()
            .any(|c| c.program == "docker" && c.args == ["network", "inspect", "transient_net"]));
    }

    #[test]
    fn test_collect_inventory_refuses_to_wipe_unrelated_non_empty_meta_dir_and_batches_inspect() {
        // 1. Unrelated non-empty meta_dir without marker must be refused without deleting user files
        let dir = tempdir().unwrap();
        let meta_dir = dir.path().join("unrelated_dir");
        fs::create_dir_all(&meta_dir).unwrap();
        let user_file = meta_dir.join("precious-user-data.db");
        fs::write(&user_file, b"do-not-delete").unwrap();

        let mock = MockRunner::new();
        let cfg = sample_alpine_config();
        let err = collect_inventory(&mock, &cfg, TargetOs::Alpine, &meta_dir)
            .expect_err("unrelated non-empty meta_dir must be refused")
            .to_string();
        assert!(
            err.contains("refusing to clean non-empty metadata directory"),
            "unexpected error: {err}"
        );
        assert!(
            user_file.is_file(),
            "user file inside misconfigured meta_dir must remain untouched"
        );

        // 1b. clean_dir_contents preserves `.alpine-vault-meta` so mid-clean crash never bricks future runs
        let clean_dir = dir.path().join("clean_preserve");
        fs::create_dir_all(&clean_dir).unwrap();
        fs::write(clean_dir.join(META_DIR_MARKER), b"marker").unwrap();
        fs::write(clean_dir.join("old.json"), b"old").unwrap();
        clean_dir_contents(&clean_dir).unwrap();
        assert!(clean_dir.join(META_DIR_MARKER).is_file());
        assert!(!clean_dir.join("old.json").exists());

        // 2. inspect_docker_containers batches > 100 IDs into multiple docker inspect calls
        let batch_mock = MockRunner::new();
        let ids: Vec<String> = (0..105).map(|i| format!("cid{i:03}")).collect();
        batch_mock.push_response("docker", CommandOutput::ok(sample_inspect_json()));
        batch_mock.push_response("docker", CommandOutput::ok("[]"));
        let res = inspect_docker_containers(&batch_mock, &ids).unwrap();
        assert!(res.is_some());
        let calls = batch_mock.calls();
        assert_eq!(calls.len(), 2, "105 containers should be split into 2 batches (100 + 5)");
        assert_eq!(calls[0].args.len(), 101); // "inspect" + 100 IDs
        assert_eq!(calls[1].args.len(), 6);   // "inspect" + 5 IDs
    }

    #[test]
    fn test_ensure_safe_to_clean_meta_dir_rejects_unrelated_pwa_manifest_json() {
        let dir = tempdir().unwrap();
        let pwa_dir = dir.path().join("webapp");
        fs::create_dir_all(&pwa_dir).unwrap();
        // A PWA/Node project has `manifest.json` (without `.alpine-vault-meta` or valid alpine-vault `Manifest` + `system.json`)
        fs::write(
            pwa_dir.join("manifest.json"),
            r#"{"name":"My Web App","short_name":"App","start_url":"/"}"#,
        )
        .unwrap();
        let app_code = pwa_dir.join("index.html");
        fs::write(&app_code, b"<html>precious</html>").unwrap();

        let mock = MockRunner::new();
        let cfg = sample_alpine_config();
        let err = collect_inventory(&mock, &cfg, TargetOs::Alpine, &pwa_dir)
            .expect_err("directory with only unrelated manifest.json must NOT be wiped")
            .to_string();
        assert!(
            err.contains("refusing to clean non-empty metadata directory"),
            "unexpected error: {err}"
        );
        assert!(app_code.is_file(), "unrelated app files must remain intact");

        // Even if both `manifest.json` and `system.json` exist, invalid Manifest JSON must still be refused
        fs::write(pwa_dir.join("system.json"), r#"{"unrelated":true}"#).unwrap();
        assert!(collect_inventory(&mock, &cfg, TargetOs::Alpine, &pwa_dir).is_err());
        assert!(app_code.is_file());
    }

    #[test]
    fn test_collect_inventory_fails_loudly_when_docker_ps_or_volume_ls_fails_after_docker_info() {
        let cfg = sample_alpine_config();

        // 1. docker info succeeds, but `docker ps -aq` fails -> MUST return Err, not silently empty
        let dir1 = tempdir().unwrap();
        let mock1 = MockRunner::new();
        mock1.push_response("hostname", CommandOutput::ok("node1\n"));
        mock1.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        mock1.push_response("uname -r", CommandOutput::ok("6.6.0\n"));
        mock1.push_response("docker info", CommandOutput::ok("Server Version: 26.1\n"));
        mock1.push_response("docker ps -aq", CommandOutput::err(1, "daemon timeout"));
        let err1 = collect_inventory(&mock1, &cfg, TargetOs::Alpine, &dir1.path().join("meta"))
            .expect_err("docker ps -aq failure must fail inventory instead of silently dropping containers")
            .to_string();
        assert!(err1.contains("docker ps"), "unexpected error: {err1}");

        // 2. docker info & docker ps succeed, but `docker volume ls` fails -> MUST return Err
        let dir2 = tempdir().unwrap();
        let mock2 = MockRunner::new();
        mock2.push_response("hostname", CommandOutput::ok("node2\n"));
        mock2.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        mock2.push_response("uname -r", CommandOutput::ok("6.6.0\n"));
        mock2.push_response("docker info", CommandOutput::ok("Server Version: 26.1\n"));
        mock2.push_response("docker ps -aq", CommandOutput::ok(""));
        mock2.push_response(
            "docker volume ls --format {{json .}}",
            CommandOutput::err(1, "volume driver error"),
        );
        let err2 = collect_inventory(&mock2, &cfg, TargetOs::Alpine, &dir2.path().join("meta"))
            .expect_err("docker volume ls failure must fail inventory instead of silently dropping volumes")
            .to_string();
        assert!(err2.contains("docker volume ls"), "unexpected error: {err2}");

        // 3. inspect_docker_networks batches > 100 custom networks
        let net_mock = MockRunner::new();
        let nets: Vec<String> = (0..105).map(|i| format!("net_{i:03}")).collect();
        net_mock.push_response("docker", CommandOutput::ok("[]"));
        net_mock.push_response("docker", CommandOutput::ok("[]"));
        let _ = inspect_docker_networks(&net_mock, &nets);
        assert_eq!(
            net_mock.calls().len(),
            2,
            "105 custom networks should be chunked into 2 inspect batches"
        );
    }

    #[test]
    fn test_collect_inventory_fails_when_docker_required_but_daemon_unreachable() {
        let make_failing_docker_mock = || {
            let m = MockRunner::new();
            m.push_response("hostname", CommandOutput::ok("node1\n"));
            m.push_response("uname -m", CommandOutput::ok("x86_64\n"));
            m.push_response("uname -r", CommandOutput::ok("6.6.0\n"));
            m.push_response("docker info", CommandOutput::err(1, "Cannot connect to Docker daemon"));
            m
        };

        // 1. export_docker_volumes = "always" -> MUST fail
        let mut cfg_always = sample_alpine_config();
        cfg_always.backup.export_docker_volumes = ExportVolumesMode::Always;
        let d1 = tempdir().unwrap();
        let err1 = collect_inventory(&make_failing_docker_mock(), &cfg_always, TargetOs::Alpine, d1.path())
            .expect_err("unreachable Docker with export_docker_volumes=always must fail")
            .to_string();
        assert!(err1.contains("Docker daemon is unreachable"), "unexpected: {err1}");

        // 2. auto_include_docker_binds = true -> MUST fail
        let mut cfg_binds = sample_alpine_config();
        cfg_binds.backup.auto_include_docker_binds = true;
        let d2 = tempdir().unwrap();
        let err2 = collect_inventory(&make_failing_docker_mock(), &cfg_binds, TargetOs::Alpine, d2.path())
            .expect_err("unreachable Docker with auto_include_docker_binds=true must fail")
            .to_string();
        assert!(err2.contains("Docker daemon is unreachable"), "unexpected: {err2}");

        // 3. stop_docker_containers non-empty -> MUST fail
        let mut cfg_stop = sample_alpine_config();
        cfg_stop.quiesce.stop_docker_containers = vec!["postgres".to_string()];
        let d3 = tempdir().unwrap();
        let err3 = collect_inventory(&make_failing_docker_mock(), &cfg_stop, TargetOs::Alpine, d3.path())
            .expect_err("unreachable Docker with stop_docker_containers must fail")
            .to_string();
        assert!(err3.contains("Docker daemon is unreachable"), "unexpected: {err3}");

        // 4. Optional Docker (auto, no binds, no stop_docker_containers) -> succeeds with docker_available=false
        let cfg_opt = sample_alpine_config();
        let d4 = tempdir().unwrap();
        let manifest = collect_inventory(&make_failing_docker_mock(), &cfg_opt, TargetOs::Alpine, d4.path())
            .expect("optional Docker should succeed when daemon unreachable");
        assert!(!manifest.docker_available);

        // 5. Mid-Stage 2 failure (e.g. `docker volume ls` fails AFTER `containers-inspect.json` and
        //    `docker-compose.generated.yml` were written) scrubs plaintext secrets when cleanup is enabled
        let d5 = tempdir().unwrap();
        let m5 = MockRunner::new();
        m5.push_response("hostname", CommandOutput::ok("node1\n"));
        m5.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        m5.push_response("uname -r", CommandOutput::ok("6.6.0\n"));
        m5.push_response("docker info", CommandOutput::ok("Server Version: 26.1\n"));
        m5.push_response(
            "docker info --format {{.DockerRootDir}}",
            CommandOutput::ok("/var/lib/docker\n"),
        );
        m5.push_response(
            "docker network ls --format {{json .}}",
            CommandOutput::ok(""),
        );
        m5.push_response("docker ps -aq", CommandOutput::ok("cid1\n"));
        m5.push_response("docker inspect cid1", CommandOutput::ok(sample_inspect_json()));
        m5.push_response(
            "docker volume ls --format {{json .}}",
            CommandOutput::err(1, "daemon timeout"),
        );
        let mut cfg_scrub = sample_alpine_config();
        cfg_scrub.backup.cleanup_sensitive_meta_after_backup = true;
        let err5 = collect_inventory(&m5, &cfg_scrub, TargetOs::Alpine, d5.path())
            .expect_err("docker volume ls failure must return Err")
            .to_string();
        assert!(err5.contains("docker volume ls"));
        assert!(
            !d5.path().join("docker/containers-inspect.json").exists(),
            "plaintext containers-inspect.json must be scrubbed on mid-Stage 2 failure"
        );
        assert!(
            !d5.path().join("docker/docker-compose.generated.yml").exists(),
            "plaintext docker-compose.generated.yml must be scrubbed on mid-Stage 2 failure"
        );
        assert!(
            !d5.path().join("db_dumps").exists(),
            "empty db_dumps dir must also be cleaned on mid-Stage 2 failure to avoid doctor false-positive"
        );
    }

    #[test]
    fn test_round1_batch_docker_inspect_rejects_mixed_vanished_and_daemon_error() {
        // B5: If stderr has both a vanished container AND a real daemon/permission error,
        // batch inspect must NOT accept partial stdout; it must fall back per-container and bail.
        assert!(all_docker_stderr_lines_are_missing_container(
            "Error: No such object: tmp1\nError: No such container: tmp2\n"
        ));
        assert!(!all_docker_stderr_lines_are_missing_container(
            "Error: No such object: tmp1\nError response from daemon: overlay2 I/O error\n"
        ));

        let mock = MockRunner::new();
        mock.push_response(
            "docker inspect c1 c2 c3",
            CommandOutput {
                status_code: 1,
                stdout: sample_inspect_json().to_string(),
                stderr: "Error: No such object: c2\nError response from daemon: storage driver error\n"
                    .to_string(),
            },
        );
        mock.push_response("docker inspect c1", CommandOutput::ok(sample_inspect_json()));
        mock.push_response(
            "docker inspect c2",
            CommandOutput::err(1, "Error: No such object: c2"),
        );
        mock.push_response(
            "docker inspect c3",
            CommandOutput::err(1, "Error response from daemon: storage driver error"),
        );

        let err = inspect_docker_containers(
            &mock,
            &["c1".to_string(), "c2".to_string(), "c3".to_string()],
        )
        .expect_err("mixed vanished + daemon error must fail instead of silently omitting c3");
        assert!(err.to_string().contains("non-vanished error"));
    }
}
