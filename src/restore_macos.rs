use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_yaml::Value;
use tracing::{info, warn};
use walkdir::WalkDir;

use crate::config::BackupMode;
use crate::inventory::docker_compose::{
    sanitize_archive_stem, validate_docker_bind_host_dir, validate_docker_helper_image,
    validate_docker_volume_name,
};
use crate::inventory::{HostServicesInventory, Manifest};
use crate::platform::{normalize_posix_path, path_is_same_or_under, TargetOs};
use crate::repo::{
    escape_restic_pattern, is_fatal_restic_repo_error, snapshot_info_meta_dir_tag, ResticRepo,
    ResticRuntimeTuning,
};
use crate::runner::{CommandRunner, CommandSpec};

const DEFAULT_META_DIR: &str = "/var/backups/alpine-vault/meta";
const DEFAULT_HELPER_IMAGE: &str = "alpine:latest";

#[derive(Debug, Clone)]
pub struct MacOsRestoreOptions {
    pub repo: String,
    pub password_file: String,
    pub dest: PathBuf,
    pub snapshot: String,
    pub host: Option<String>,
    pub meta_dir: Option<String>,
    pub cache_dir: Option<String>,
    pub cleanup_archives: bool,
    pub force_amd64: bool,
    pub no_start: bool,
    pub dry_run: bool,
    pub helper_image: String,
    pub overwrite_volumes: bool,
    pub volume_timeout_secs: u64,
    pub extra_includes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct MacOsRestoreSummary {
    pub source_os: TargetOs,
    pub dest: PathBuf,
    pub extracted_paths: Vec<String>,
    pub imported_volumes: Vec<String>,
    pub compose_path: Option<PathBuf>,
    pub compose_warnings: Vec<String>,
    pub containers_started: bool,
    pub report_path: PathBuf,
    pub dry_run: bool,
}

fn path_to_posix_clean(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let trimmed = raw.trim();
    if trimmed == "/" {
        "/".to_string()
    } else {
        trimmed.trim_end_matches('/').to_string()
    }
}

fn is_docker_socket_path(src: &str) -> bool {
    let norm = normalize_posix_path(src);
    let lower = norm.to_ascii_lowercase();
    lower == "/var/run/docker.sock"
        || lower == "/run/docker.sock"
        || lower == "/run/host-services/docker.sock"
        || lower == "/run/guest-services/docker.sock"
        || lower.ends_with("/.docker/run/docker.sock")
        || lower.ends_with("/.orbstack/run/docker.sock")
        || lower.ends_with("/.rd/docker.sock")
        || (lower.contains("/.colima/") && lower.ends_with("/docker.sock"))
}

fn is_linux_dev_path(src: &str) -> bool {
    let norm = normalize_posix_path(src);
    norm == "/dev" || norm.starts_with("/dev/")
}

fn escape_compose_dollar_literal(s: &str) -> String {
    s.replace('$', "$$")
}

/// Escapes any unescaped `$` in an existing Compose YAML string while preserving already-escaped `$$`.
fn escape_unescaped_compose_dollars(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '$' {
            if chars.peek() == Some(&'$') {
                chars.next();
            }
            out.push_str("$$");
        } else {
            out.push(ch);
        }
    }
    out
}

fn join_fs_root_and_bind(fs_root_posix: &str, bind_src: &str) -> String {
    let norm_src = normalize_posix_path(bind_src);
    if fs_root_posix == "/" {
        norm_src
    } else {
        format!("{fs_root_posix}{norm_src}")
    }
}

fn has_linux_incompatible_compose_warnings(warnings: &[String]) -> bool {
    warnings.iter().any(|w| {
        w.contains("mounts Linux host devices")
            || w.contains("bind-mounts Linux device path")
            || w.contains("Linux physical-NIC driver")
            || w.contains("macvlan")
            || w.contains("ipvlan")
    })
}

fn is_linux_bind_propagation_opt(opt: &str) -> bool {
    matches!(
        opt.trim().to_ascii_lowercase().as_str(),
        "shared" | "rshared" | "slave" | "rslave" | "private" | "rprivate"
    )
}

fn is_known_docker_bind_mount_opt(opt: &str) -> bool {
    matches!(
        opt.trim().to_ascii_lowercase().as_str(),
        "ro" | "rw"
            | "z"
            | "cached"
            | "delegated"
            | "consistent"
            | "nocopy"
            | "shared"
            | "rshared"
            | "slave"
            | "rslave"
            | "private"
            | "rprivate"
    )
}

/// Strips Linux bind-mount propagation tokens (`shared`, `rshared`, `slave`, `rslave`, `private`,
/// `rprivate`) from the `<dst>[:<opts>]` tail of a short-syntax volume string so macOS Docker
/// Desktop (VirtioFS / gRPC-FUSE) does not reject `docker compose up -d`.
/// Uses `rsplit_once(':')` and verifies all trailing tokens are known Docker bind options so
/// container destination paths containing `:` are never corrupted (C4).
fn strip_short_syntax_bind_propagation(rest: &str) -> (String, Vec<String>) {
    let Some((dst, raw_opts)) = rest.rsplit_once(':') else {
        return (rest.to_string(), Vec::new());
    };
    let tokens: Vec<&str> = raw_opts
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() || !tokens.iter().all(|t| is_known_docker_bind_mount_opt(t)) {
        return (rest.to_string(), Vec::new());
    }
    let mut kept = Vec::new();
    let mut stripped = Vec::new();
    for t in tokens {
        if is_linux_bind_propagation_opt(t) {
            stripped.push(t.to_string());
        } else {
            kept.push(t);
        }
    }
    if stripped.is_empty() {
        return (rest.to_string(), Vec::new());
    }
    if kept.is_empty() {
        (dst.to_string(), stripped)
    } else {
        (format!("{dst}:{}", kept.join(",")), stripped)
    }
}

fn should_inject_platform(existing: Option<&Value>) -> bool {
    match existing {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.trim().is_empty(),
        _ => false,
    }
}

/// Remaps a generated `docker-compose.yml` for macOS Docker Desktop/OrbStack:
/// - Rewrites short-syntax (`src:dst[:mode]`) and long-syntax (`{ type: bind, source, target }`)
///   absolute host bind mounts to `<fs_root><original_path>` (keeping Docker socket paths untouched)
///   and escapes `$` -> `$$` so Docker Compose does not interpolate literal dollar signs in paths.
/// - Converts any top-level `volumes:` entry listed in `excluded_volumes` from `external: true`
///   to a Compose-managed empty named volume (`{ name: <vol> }`) so `docker compose up -d` succeeds.
/// - Emits warnings for `/dev/...` bind mounts, Linux host `devices`, and `network_mode: host`.
/// - Optionally injects `platform: linux/amd64` when `platform` is absent, null, or empty.
/// - Preserves all other YAML fields losslessly via `serde_yaml::Value`.
pub fn remap_compose_for_macos(
    compose_yaml: &str,
    fs_root: &Path,
    inject_amd64: bool,
    excluded_volumes: &[String],
) -> Result<(String, Vec<String>)> {
    let mut doc: Value = serde_yaml::from_str(compose_yaml)
        .context("failed to parse docker-compose YAML for macOS remapping")?;
    let mut warnings = Vec::new();
    let fs_root_posix = path_to_posix_clean(fs_root);
    let fs_root_escaped = escape_compose_dollar_literal(&fs_root_posix);

    let services_key = Value::String("services".to_string());
    let volumes_key = Value::String("volumes".to_string());
    let devices_key = Value::String("devices".to_string());
    let network_mode_key = Value::String("network_mode".to_string());
    let platform_key = Value::String("platform".to_string());
    let type_key = Value::String("type".to_string());
    let source_key = Value::String("source".to_string());
    let bind_key = Value::String("bind".to_string());
    let propagation_key = Value::String("propagation".to_string());

    if let Some(services) = doc.as_mapping_mut().and_then(|m| m.get_mut(&services_key)) {
        if let Some(services_map) = services.as_mapping_mut() {
            for (svc_key, svc_val) in services_map.iter_mut() {
                let svc_name = svc_key.as_str().unwrap_or("<unnamed>").to_string();
                let Some(svc_map) = svc_val.as_mapping_mut() else {
                    continue;
                };

                // Remap short-syntax and long-syntax volume entries
                if let Some(Value::Sequence(vols)) = svc_map.get_mut(&volumes_key) {
                    for entry in vols.iter_mut() {
                        if let Some(raw) = entry.as_str() {
                            let Some((src, rest)) = raw.split_once(':') else {
                                continue;
                            };
                            if !src.starts_with('/') {
                                continue;
                            }
                            if is_docker_socket_path(src) {
                                // M9 / R3-C2: Normalize ANY Linux or macOS user/runtime-specific
                                // Docker socket path (`/run/docker.sock`, `~/.orbstack/run/docker.sock`,
                                // `~/.docker/run/docker.sock`, `~/.colima/.../docker.sock`,
                                // `~/.rd/docker.sock`, `/run/host-services/docker.sock`) to
                                // `/var/run/docker.sock` (resolved uniformly inside the Docker VM)
                                // and strip Linux-only bind propagation suffixes.
                                let (clean_rest, stripped_props) =
                                    strip_short_syntax_bind_propagation(rest);
                                let norm_src = normalize_posix_path(src);
                                let normalized_sock = if norm_src != "/var/run/docker.sock" {
                                    "/var/run/docker.sock"
                                } else {
                                    src
                                };
                                let sock_changed = normalized_sock != src;
                                let new_val = (sock_changed || !stripped_props.is_empty())
                                    .then(|| format!("{normalized_sock}:{clean_rest}"));
                                let warn_msg = if sock_changed {
                                    format!(
                                        "service '{svc_name}' normalized Docker socket '{src}' -> '/var/run/docker.sock' for macOS Docker host"
                                    )
                                } else {
                                    format!(
                                        "service '{svc_name}' mounts Docker socket '{src}' (kept unchanged for macOS Docker host)"
                                    )
                                };
                                if let Some(v) = new_val {
                                    *entry = Value::String(v);
                                }
                                warnings.push(warn_msg);
                            } else {
                                if is_linux_dev_path(src) {
                                    warnings.push(format!(
                                        "service '{svc_name}' bind-mounts Linux device path '{src}' in volumes, which may not exist on macOS Docker VM"
                                    ));
                                }
                                let (clean_rest, stripped_props) =
                                    strip_short_syntax_bind_propagation(rest);
                                for prop in stripped_props {
                                    if !matches!(
                                        prop.to_ascii_lowercase().as_str(),
                                        "rprivate" | "private"
                                    ) {
                                        warnings.push(format!(
                                            "service '{svc_name}' bind mount '{src}' stripped Linux mount propagation '{prop}' (unsupported on macOS Docker Desktop)"
                                        ));
                                    }
                                }
                                let safe_src = escape_unescaped_compose_dollars(src);
                                let remapped_src =
                                    join_fs_root_and_bind(&fs_root_escaped, &safe_src);
                                *entry = Value::String(format!("{remapped_src}:{clean_rest}"));
                            }
                        } else if let Some(vol_map) = entry.as_mapping_mut() {
                            let is_bind = vol_map
                                .get(&type_key)
                                .and_then(Value::as_str)
                                .is_none_or(|t| t.trim() == "bind");
                            if !is_bind {
                                continue;
                            }
                            let Some(src) = vol_map
                                .get(&source_key)
                                .and_then(Value::as_str)
                                .map(ToString::to_string)
                            else {
                                continue;
                            };
                            if !src.starts_with('/') {
                                continue;
                            }
                            if is_docker_socket_path(&src) {
                                // M9: Normalize `/run/docker.sock` -> `/var/run/docker.sock` and
                                // strip Linux bind propagation on long-syntax Docker socket mounts.
                                let norm_src = normalize_posix_path(&src);
                                let mut remove_empty_bind = false;
                                if let Some(bind_map) =
                                    vol_map.get_mut(&bind_key).and_then(Value::as_mapping_mut)
                                {
                                    if let Some(prop_val) = bind_map.get(&propagation_key) {
                                        if prop_val
                                            .as_str()
                                            .map(str::trim)
                                            .is_some_and(is_linux_bind_propagation_opt)
                                        {
                                            bind_map.remove(&propagation_key);
                                            remove_empty_bind = bind_map.is_empty();
                                        }
                                    }
                                }
                                if remove_empty_bind {
                                    vol_map.remove(&bind_key);
                                }
                                if norm_src != "/var/run/docker.sock" {
                                    vol_map.insert(
                                        source_key.clone(),
                                        Value::String("/var/run/docker.sock".to_string()),
                                    );
                                    warnings.push(format!(
                                        "service '{svc_name}' normalized Docker socket '{src}' -> '/var/run/docker.sock' for macOS Docker host"
                                    ));
                                } else {
                                    warnings.push(format!(
                                        "service '{svc_name}' mounts Docker socket '{src}' (kept unchanged for macOS Docker host)"
                                    ));
                                }
                            } else {
                                if is_linux_dev_path(&src) {
                                    warnings.push(format!(
                                        "service '{svc_name}' bind-mounts Linux device path '{src}' in volumes, which may not exist on macOS Docker VM"
                                    ));
                                }
                                let mut remove_empty_bind = false;
                                if let Some(bind_map) =
                                    vol_map.get_mut(&bind_key).and_then(Value::as_mapping_mut)
                                {
                                    if let Some(prop_val) = bind_map.get(&propagation_key) {
                                        if let Some(prop) = prop_val.as_str().map(str::trim) {
                                            if is_linux_bind_propagation_opt(prop) {
                                                let prop_owned = prop.to_string();
                                                bind_map.remove(&propagation_key);
                                                if !matches!(
                                                    prop_owned.to_ascii_lowercase().as_str(),
                                                    "rprivate" | "private"
                                                ) {
                                                    warnings.push(format!(
                                                        "service '{svc_name}' bind mount '{src}' stripped Linux mount propagation '{prop_owned}' (unsupported on macOS Docker Desktop)"
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                    if bind_map.is_empty() {
                                        remove_empty_bind = true;
                                    }
                                }
                                if remove_empty_bind {
                                    vol_map.remove(&bind_key);
                                }
                                let safe_src = escape_unescaped_compose_dollars(&src);
                                let remapped_src =
                                    join_fs_root_and_bind(&fs_root_escaped, &safe_src);
                                vol_map.insert(source_key.clone(), Value::String(remapped_src));
                            }
                        }
                    }
                }

                // Warn on Linux host devices
                if let Some(Value::Sequence(devs)) = svc_map.get(&devices_key) {
                    if !devs.is_empty() {
                        let dev_list: Vec<String> = devs
                            .iter()
                            .filter_map(|v| v.as_str().map(ToString::to_string))
                            .collect();
                        let desc = if dev_list.is_empty() {
                            format!("{} device(s)", devs.len())
                        } else {
                            dev_list.join(", ")
                        };
                        warnings.push(format!(
                            "service '{svc_name}' mounts Linux host devices ({desc}), which may not exist on macOS Docker VM"
                        ));
                    }
                }

                // Warn on network_mode: host
                if svc_map
                    .get(&network_mode_key)
                    .and_then(Value::as_str)
                    .is_some_and(|m| m.trim() == "host")
                {
                    warnings.push(format!(
                        "service '{svc_name}' uses network_mode: host, which behaves differently on macOS Docker Desktop/OrbStack"
                    ));
                }

                // Optionally inject platform: linux/amd64 when absent, null, or empty
                if inject_amd64 && should_inject_platform(svc_map.get(&platform_key)) {
                    svc_map.insert(
                        platform_key.clone(),
                        Value::String("linux/amd64".to_string()),
                    );
                }
            }
        }
    }

    // Convert excluded Docker volumes from `external: true` to Compose-managed empty volumes
    // so `docker compose up -d` creates them automatically instead of failing with volume-not-found.
    let excluded_set: HashSet<&str> = excluded_volumes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if !excluded_set.is_empty() {
        if let Some(top_volumes) = doc
            .as_mapping_mut()
            .and_then(|m| m.get_mut(&volumes_key))
            .and_then(Value::as_mapping_mut)
        {
            let name_key = Value::String("name".to_string());
            let mut converted_excluded = Vec::new();
            for (vol_key, vol_val) in top_volumes.iter_mut() {
                let Some(vol_name) = vol_key.as_str() else {
                    continue;
                };
                if excluded_set.contains(vol_name.trim()) {
                    let mut managed = serde_yaml::Mapping::new();
                    managed.insert(name_key.clone(), Value::String(vol_name.to_string()));
                    *vol_val = Value::Mapping(managed);
                    converted_excluded.push(vol_name.to_string());
                }
            }
            if !converted_excluded.is_empty() {
                warnings.push(format!(
                    "excluded Docker volume(s) [{}] were converted from `external: true` to Compose-managed empty volumes so `docker compose up -d` creates them automatically",
                    converted_excluded.join(", ")
                ));
            }
        }
    }

    // Warn on macvlan/ipvlan networks that bind directly to Linux physical NICs
    let networks_key = Value::String("networks".to_string());
    let driver_key = Value::String("driver".to_string());
    if let Some(networks_map) = doc
        .as_mapping()
        .and_then(|m| m.get(&networks_key))
        .and_then(Value::as_mapping)
    {
        for (net_key, net_val) in networks_map {
            let net_name = net_key.as_str().unwrap_or("<unnamed>");
            if let Some(driver) = net_val
                .as_mapping()
                .and_then(|m| m.get(&driver_key))
                .and_then(Value::as_str)
                .map(str::trim)
            {
                if driver.eq_ignore_ascii_case("macvlan") || driver.eq_ignore_ascii_case("ipvlan") {
                    warnings.push(format!(
                        "network '{net_name}' uses Linux physical-NIC driver '{driver}', which does not work inside macOS Docker Desktop/OrbStack; switch to 'bridge' or adjust network configuration manually"
                    ));
                }
            }
        }
    }

    let remapped = serde_yaml::to_string(&doc)
        .context("failed to serialize remapped macOS docker-compose YAML")?;
    Ok((remapped, warnings))
}

fn strip_apk_constraint(raw: &str) -> &str {
    let trimmed = raw.trim();
    match trimmed.find(['=', '>', '<', '~', '@']) {
        Some(idx) => trimmed[..idx].trim(),
        None => trimmed,
    }
}

/// Maps common Alpine `/etc/apk/world` package names (ignoring version constraints) to
/// Homebrew formulae, deduplicated and sorted alphabetically.
pub fn map_apk_to_brew(apk_world: &str) -> Vec<String> {
    let mut formulae = BTreeSet::new();

    for line in apk_world.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let pkg = strip_apk_constraint(trimmed);
        if pkg.is_empty() {
            continue;
        }

        let mapped = match pkg {
            "nginx" => Some("nginx"),
            "mariadb" | "mysql" => Some("mariadb"),
            p if p == "postgresql"
                || (p.starts_with("postgresql")
                    && p["postgresql".len()..].chars().all(|c| c.is_ascii_digit())) =>
            {
                Some("postgresql")
            }
            "redis" => Some("redis"),
            "git" => Some("git"),
            "python3" => Some("python3"),
            "nodejs" => Some("node"),
            "go" => Some("go"),
            "caddy" => Some("caddy"),
            "sqlite" => Some("sqlite"),
            "tmux" => Some("tmux"),
            "curl" => Some("curl"),
            "wget" => Some("wget"),
            "jq" => Some("jq"),
            "htop" => Some("htop"),
            "rsync" => Some("rsync"),
            "ffmpeg" => Some("ffmpeg"),
            "docker" => Some("docker"),
            "vim" => Some("vim"),
            "neovim" => Some("neovim"),
            "openssh" => Some("openssh"),
            "restic" => Some("restic"),
            _ => None,
        };

        if let Some(formula) = mapped {
            formulae.insert(formula.to_string());
        }
    }

    formulae.into_iter().collect()
}

fn normalize_arch(arch: &str) -> &str {
    match arch.trim().to_ascii_lowercase().as_str() {
        "aarch64" | "arm64" => "arm64",
        "x86_64" | "amd64" => "x86_64",
        _ => arch.trim(),
    }
}

fn is_cross_arch(snapshot_arch: &str, host_arch: &str) -> bool {
    let snap = snapshot_arch.trim();
    let host = host_arch.trim();
    if snap.is_empty() || host.is_empty() || snap.eq_ignore_ascii_case("unknown") {
        return false;
    }
    !normalize_arch(snap).eq_ignore_ascii_case(normalize_arch(host))
}

fn is_bare_hex_image_id(s: &str) -> bool {
    (s.len() == 12 || s.len() == 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn looks_like_local_build_image(service_name: &str, image: &str) -> bool {
    let trimmed = image.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("sha256:")
        || lower.starts_with("localhost/")
        || lower.starts_with("localhost:")
        || lower.starts_with("127.0.0.1/")
        || lower.starts_with("127.0.0.1:")
    {
        return true;
    }

    // Strip @digest and :tag from the repository reference
    let without_digest = lower.split('@').next().unwrap_or(&lower);
    let has_slash = without_digest.contains('/');
    if has_slash {
        return false;
    }

    let repo_name = without_digest.split(':').next().unwrap_or(without_digest);
    if is_bare_hex_image_id(repo_name) {
        return true;
    }

    if repo_name == "local"
        || repo_name.starts_with("local-")
        || repo_name.starts_with("local_")
        || repo_name.contains("-local")
        || repo_name.contains("_local")
        || repo_name.contains("_app")
        || repo_name.ends_with("-app")
        || repo_name.contains('_')
    {
        return true;
    }

    let svc_lower = service_name.trim().to_ascii_lowercase();
    if !svc_lower.is_empty() {
        let dash_suffix = format!("-{svc_lower}");
        let under_suffix = format!("_{svc_lower}");
        if (repo_name.ends_with(&dash_suffix) && repo_name.len() > dash_suffix.len())
            || (repo_name.ends_with(&under_suffix) && repo_name.len() > under_suffix.len())
        {
            return true;
        }
    }

    false
}

/// Inspects `services.<name>.image` entries in a Docker Compose YAML file and returns
/// `(service_name, image)` pairs that appear to be locally built or unpullable from a
/// public registry (e.g., `sha256:...`, `localhost/...`, `<project>-<service>`, `*_local`, `*_app`).
pub fn detect_local_build_images(compose_yaml: &str) -> Vec<(String, String)> {
    let Ok(doc) = serde_yaml::from_str::<Value>(compose_yaml) else {
        return Vec::new();
    };
    let services_key = Value::String("services".to_string());
    let image_key = Value::String("image".to_string());

    let mut flagged = Vec::new();
    if let Some(services_map) = doc
        .as_mapping()
        .and_then(|m| m.get(&services_key))
        .and_then(Value::as_mapping)
    {
        for (svc_key, svc_val) in services_map {
            let Some(svc_name) = svc_key.as_str() else {
                continue;
            };
            let Some(image) = svc_val
                .as_mapping()
                .and_then(|m| m.get(&image_key))
                .and_then(Value::as_str)
            else {
                continue;
            };
            if looks_like_local_build_image(svc_name, image) {
                flagged.push((svc_name.to_string(), image.to_string()));
            }
        }
    }

    flagged
}

/// Generates `MIGRATION_REPORT.md` adapted automatically to `manifest.source_os`
/// (Alpine/Linux migration checklist vs macOS Homebrew one-click restore).
#[allow(clippy::too_many_arguments)]
pub fn generate_migration_report(
    manifest: &Manifest,
    dest: &Path,
    compose_warnings: &[String],
    imported_volumes: &[String],
    apk_world: Option<&str>,
    host_services_json: Option<&str>,
    host_arch: Option<&str>,
    local_build_images: &[(String, String)],
) -> String {
    let dest_str = path_to_posix_clean(dest);
    let fs_root = format!("{dest_str}/fs");
    let meta_root = format!("{dest_str}/meta");
    let compose_path = format!("{dest_str}/docker-compose.macos.yml");
    let db_dumps_dir = format!("{meta_root}/db_dumps");

    let host_services: Option<HostServicesInventory> = host_services_json
        .and_then(|raw| serde_json::from_str::<HostServicesInventory>(raw).ok());

    let mut md = String::new();
    let _ = writeln!(md, "# Alpine Vault Migration Report\n");

    // 1. Source OS & Architecture
    let _ = writeln!(md, "## Source OS & Architecture\n");
    let _ = writeln!(md, "- **Source OS**: `{}`", manifest.source_os.as_str());
    let _ = writeln!(md, "- **Source Architecture**: `{}`", manifest.arch);
    if let Some(h_arch) = host_arch.map(str::trim).filter(|s| !s.is_empty()) {
        let _ = writeln!(md, "- **Target Host Architecture**: `{h_arch}`");
    }
    let _ = writeln!(md, "- **Backup Mode**: `{:?}`", manifest.backup_mode);
    let _ = writeln!(md, "- **Snapshot Created At**: `{}`", manifest.created_at);
    let _ = writeln!(md, "- **Schema Version**: `{}`\n", manifest.schema_version);

    // Prominent cross-architecture database warning when snapshot arch differs from target host arch
    if let Some(h_arch) = host_arch.map(str::trim).filter(|s| !s.is_empty()) {
        if is_cross_arch(&manifest.arch, h_arch) {
            let _ = writeln!(md, "## Cross-Architecture Database Warning\n");
            let _ = writeln!(
                md,
                "> **WARNING**: This snapshot was captured on `{}` and is being restored onto `{h_arch}`.",
                manifest.arch
            );
            let _ = writeln!(
                md,
                "> **DO NOT** mount `{}` PostgreSQL or MariaDB/MySQL physical binary volumes directly on native `{h_arch}` database images: glibc collation and binary alignment differences can corrupt indexes or prevent startup.",
                manifest.arch
            );
            let _ = writeln!(md, ">");
            let _ = writeln!(
                md,
                "> **Recommended recovery**: Initialize fresh `{h_arch}` database containers with empty volumes and import logical SQL dumps from `{db_dumps_dir}/*.sql`.\n"
            );
        }
    }

    // 2. Restored Files Root
    let _ = writeln!(md, "## Restored Files Root\n");
    let _ = writeln!(md, "- **Restored Filesystem Root**: `{fs_root}`");
    let _ = writeln!(md, "- **Restored Metadata Directory**: `{meta_root}`\n");

    if manifest.source_os.is_linux() {
        let _ = writeln!(md, "### macOS APFS Case-Insensitivity & Linux Extraction Note\n");
        let _ = writeln!(
            md,
            "- **APFS Case-Insensitivity**: macOS APFS is case-insensitive by default. Linux directories (such as `/etc`, `/srv`, `/opt`, `/var/www`, or `/home`) containing files that differ only in letter case can overwrite each other on a case-insensitive APFS volume. If your workload depends on case-sensitive Linux filenames, restore into a case-sensitive APFS volume."
        );
        let _ = writeln!(
            md,
            "- **Non-Root `/etc` Safety**: Root-only shadow files (`/etc/shadow`, `/etc/gshadow`, `/etc/shadow-`, `/etc/gshadow-`) were excluded during selective extraction so non-root restores on macOS complete without permission errors.\n"
        );
    }

    // 3. Extracted Paths & Bind-Mount Mapping
    let _ = writeln!(md, "## Extracted Paths & Bind-Mount Mapping\n");
    if manifest.include_paths.is_empty() && manifest.bind_mount_sources.is_empty() {
        let _ = writeln!(
            md,
            "_No explicit include paths or Docker bind mounts recorded._\n"
        );
    } else {
        if !manifest.include_paths.is_empty() {
            let _ = writeln!(md, "### Backup Include Paths\n");
            for p in &manifest.include_paths {
                let mapped = join_fs_root_and_bind(&fs_root, p);
                let _ = writeln!(md, "- `{p}` -> `{mapped}`");
            }
            let _ = writeln!(md);
        }
        if !manifest.bind_mount_sources.is_empty() {
            let _ = writeln!(md, "### Docker Bind-Mount Mapping\n");
            for p in &manifest.bind_mount_sources {
                let mapped = join_fs_root_and_bind(&fs_root, p);
                let _ = writeln!(md, "- `{p}` -> `{mapped}`");
            }
            let _ = writeln!(md);
        }
    }
    if !manifest.compose_file_paths.is_empty() {
        let _ = writeln!(md, "### Original Compose File References\n");
        let _ = writeln!(
            md,
            "> **Reminder**: `docker-compose.macos.yml` was reconstructed from runtime `docker inspect` state and may omit `build:`, `depends_on:`, `healthcheck:`, or comments from your original Compose project. Review the original Compose file(s) restored under `{fs_root}` alongside the generated compose file:\n"
        );
        for p in &manifest.compose_file_paths {
            let mapped = join_fs_root_and_bind(&fs_root, p);
            let _ = writeln!(md, "- `{p}` -> `{mapped}`");
        }
        let _ = writeln!(md);
    }

    // 4. Docker Containers & Imported Volumes
    let _ = writeln!(md, "## Docker Containers & Imported Volumes\n");
    let _ = writeln!(
        md,
        "- **Docker Available at Backup**: `{}`",
        manifest.docker_available
    );
    let _ = writeln!(md, "- **Captured Containers**: `{}`", manifest.container_count);
    let _ = writeln!(md, "- **Remapped Compose File**: `{compose_path}`");
    let _ = writeln!(
        md,
        "- **Start / Inspect Command**: `docker compose -f \"{compose_path}\" up -d`\n"
    );

    if !imported_volumes.is_empty() {
        let _ = writeln!(md, "### Imported Docker Named Volumes\n");
        for vol in imported_volumes {
            let _ = writeln!(md, "- `{vol}`");
        }
        let _ = writeln!(md);
    } else if !manifest.named_volumes.is_empty() {
        let _ = writeln!(
            md,
            "### Named Volumes Recorded in Manifest (Not Yet Imported)\n"
        );
        for vol in &manifest.named_volumes {
            let _ = writeln!(md, "- `{vol}`");
        }
        let _ = writeln!(md);
    }

    if !local_build_images.is_empty() {
        let _ = writeln!(md, "### Locally Built / Unpullable Container Images\n");
        let _ = writeln!(
            md,
            "The following service image(s) look locally built and may fail with `pull access denied` during `docker compose up -d`. Rebuild them with `docker compose build` from the original project directory before starting:\n"
        );
        for (svc, img) in local_build_images {
            let _ = writeln!(md, "- Service `{svc}`: `{img}`");
        }
        if !manifest.compose_file_paths.is_empty() {
            let _ = writeln!(md, "\nOriginal compose file(s) to rebuild from:");
            for p in &manifest.compose_file_paths {
                let mapped = join_fs_root_and_bind(&fs_root, p);
                let _ = writeln!(md, "- `{p}` (restored under `{mapped}`)");
            }
        }
        let _ = writeln!(md);
    }

    if !compose_warnings.is_empty() {
        let _ = writeln!(md, "### Compose Compatibility Warnings\n");
        for w in compose_warnings {
            let _ = writeln!(md, "- {w}");
        }
        let _ = writeln!(md);
    }

    // 5. Database Logical Dumps
    let _ = writeln!(md, "## Database Logical Dumps\n");
    let _ = writeln!(md, "- **Dump Directory**: `{db_dumps_dir}`\n");
    if manifest.db_dumps.is_empty() {
        let _ = writeln!(md, "_No logical database dumps recorded in this snapshot._\n");
    } else {
        for dump in &manifest.db_dumps {
            let _ = writeln!(md, "- `{db_dumps_dir}/{dump}`");
        }
        let _ = writeln!(md);
        let _ = writeln!(md, "Restore hints:");
        let _ = writeln!(md, "```sh");
        let _ = writeln!(md, "# MySQL / MariaDB");
        let _ = writeln!(
            md,
            "mysql -u <user> -p <database> < \"{db_dumps_dir}/<dump>.sql\""
        );
        let _ = writeln!(md, "# PostgreSQL");
        let _ = writeln!(
            md,
            "psql -U <user> -d <database> -f \"{db_dumps_dir}/<dump>.sql\""
        );
        let _ = writeln!(md, "# SQLite");
        let _ = writeln!(
            md,
            "sqlite3 <target.db> < \"{db_dumps_dir}/<dump>.sql\""
        );
        let _ = writeln!(md, "```\n");
    }

    // 6. Platform-specific section
    if manifest.source_os == TargetOs::MacOs {
        let _ = writeln!(md, "## Homebrew One-Click Restore\n");
        if manifest.has_brewfile {
            let _ = writeln!(
                md,
                "Reinstall all captured Homebrew formulae, casks, and taps with one command:\n"
            );
            let _ = writeln!(md, "```sh");
            let _ = writeln!(md, "brew bundle --file=\"{meta_root}/Brewfile\"");
            let _ = writeln!(md, "```\n");
        } else {
            let _ = writeln!(md, "_No `Brewfile` was present in this macOS snapshot._\n");
        }

        if let Some(ref hs) = host_services {
            if !hs.brew_services.is_empty() {
                let _ = writeln!(md, "### Original Homebrew Services\n");
                let _ = writeln!(md, "```sh");
                for svc in &hs.brew_services {
                    let _ = writeln!(md, "brew services start {svc}");
                }
                let _ = writeln!(md, "```\n");
            }
            if !hs.launchd_plists.is_empty() {
                let _ = writeln!(md, "### launchd Service Plists\n");
                for plist in &hs.launchd_plists {
                    let _ = writeln!(md, "- `{plist}`");
                }
                let _ = writeln!(md);
            }
            if !hs.crontabs.is_empty() {
                let _ = writeln!(md, "### Crontabs\n");
                for cron in &hs.crontabs {
                    let _ = writeln!(md, "- `{cron}`");
                }
                let _ = writeln!(md);
            }
        }
    } else {
        let _ = writeln!(md, "## Alpine Native Services & Packages Migration\n");
        let _ = writeln!(md, "- **`/etc` Config Reference Path**: `{fs_root}/etc`\n");

        if let Some(ref hs) = host_services {
            if !hs.openrc_services.is_empty() {
                let _ = writeln!(md, "### OpenRC Services\n");
                for svc in &hs.openrc_services {
                    let _ = writeln!(md, "- `{svc}`");
                }
                let _ = writeln!(md);
            }
            if !hs.crontabs.is_empty() {
                let _ = writeln!(md, "### Crontabs\n");
                for cron in &hs.crontabs {
                    let _ = writeln!(md, "- `{cron}`");
                }
                let _ = writeln!(md);
            }
            if !hs.local_d_scripts.is_empty() {
                let _ = writeln!(md, "### `/etc/local.d` Startup Scripts\n");
                for script in &hs.local_d_scripts {
                    let _ = writeln!(md, "- `{script}`");
                }
                let _ = writeln!(md);
            }
        }

        let mapped_pkgs = apk_world.map(map_apk_to_brew).unwrap_or_default();
        let _ = writeln!(
            md,
            "### Recommended Homebrew Packages (from `apk-world.txt`)\n"
        );
        if mapped_pkgs.is_empty() {
            let _ = writeln!(md, "_No mapped Alpine packages detected._\n");
        } else {
            let _ = writeln!(md, "```sh");
            let _ = writeln!(md, "brew install {}", mapped_pkgs.join(" "));
            let _ = writeln!(md, "```\n");
        }
    }

    // 7. Post-Migration Security Cleanup Reminder
    let _ = writeln!(md, "## Post-Migration Security Cleanup\n");
    let _ = writeln!(
        md,
        "> **Security Notice**: `{meta_root}/db_dumps/` (plaintext SQL dumps), `{meta_root}/docker/containers-inspect.json`, and `{compose_path}` may contain database credentials, API keys, and container environment secrets. Once you have verified your restored services, remove any unneeded plaintext artifacts:\n"
    );
    let _ = writeln!(md, "```sh");
    let _ = writeln!(
        md,
        "rm -rf \"{meta_root}/db_dumps\" \"{meta_root}/docker/containers-inspect.json\""
    );
    let _ = writeln!(md, "```\n");

    md
}

/// Safely joins an absolute snapshot POSIX path strictly inside `base`, rejecting relative paths
/// or `.` / `..` traversal components so snapshot metadata can never escape `base` (C2).
fn join_snapshot_rel_path(base: &Path, snapshot_posix_path: &str) -> Result<PathBuf> {
    let raw = snapshot_posix_path.trim();
    if !raw.starts_with('/') {
        bail!(
            "snapshot path '{snapshot_posix_path}' must be an absolute POSIX path starting with '/'"
        );
    }
    let norm = normalize_posix_path(raw);
    if !norm.starts_with('/') {
        bail!("normalized snapshot path '{norm}' is not absolute");
    }
    let trimmed = norm.trim_start_matches('/');
    let mut out = base.to_path_buf();
    for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
        if seg == "." || seg == ".." {
            bail!("unsafe traversal segment '{seg}' in snapshot path '{snapshot_posix_path}'");
        }
        out.push(seg);
    }
    Ok(out)
}

/// Resolves an absolute snapshot POSIX path strictly confined inside `root`, remapping any
/// absolute symlink inside `root` onto `root` and rejecting escaping relative symlinks or loops (C3).
fn resolve_path_confined_under_root(root: &Path, snapshot_posix_path: &str) -> Result<PathBuf> {
    let raw = snapshot_posix_path.trim();
    if !raw.starts_with('/') {
        bail!(
            "snapshot path '{snapshot_posix_path}' must be an absolute POSIX path starting with '/'"
        );
    }
    let norm = normalize_posix_path(raw);
    let mut pending: std::collections::VecDeque<String> = norm
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    let mut resolved_parts: Vec<String> = Vec::new();
    let mut symlink_hops = 0usize;
    const MAX_SYMLINK_HOPS: usize = 40;

    while let Some(seg) = pending.pop_front() {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if resolved_parts.pop().is_none() {
                bail!(
                    "symlink or path '{snapshot_posix_path}' escapes restore root '{}'",
                    root.display()
                );
            }
            continue;
        }
        let mut candidate = root.to_path_buf();
        for p in &resolved_parts {
            candidate.push(p);
        }
        candidate.push(&seg);

        if let Ok(meta) = fs::symlink_metadata(&candidate) {
            if meta.file_type().is_symlink() {
                symlink_hops += 1;
                if symlink_hops > MAX_SYMLINK_HOPS {
                    bail!(
                        "too many symlink levels resolving '{snapshot_posix_path}' under '{}'",
                        root.display()
                    );
                }
                let link_target = fs::read_link(&candidate).with_context(|| {
                    format!("failed to read symlink '{}'", candidate.display())
                })?;
                let target_str = link_target.to_string_lossy().replace('\\', "/");
                let mut new_segs: Vec<String> = Vec::new();
                if target_str.starts_with('/') {
                    resolved_parts.clear();
                    let norm_target = normalize_posix_path(&target_str);
                    for s in norm_target
                        .trim_start_matches('/')
                        .split('/')
                        .filter(|s| !s.is_empty())
                    {
                        new_segs.push(s.to_string());
                    }
                } else {
                    for s in target_str.split('/').filter(|s| !s.is_empty()) {
                        new_segs.push(s.to_string());
                    }
                }
                for s in new_segs.into_iter().rev() {
                    pending.push_front(s);
                }
                continue;
            }
        }
        resolved_parts.push(seg);
    }

    let mut final_path = root.to_path_buf();
    for p in resolved_parts {
        final_path.push(p);
    }
    Ok(final_path)
}

fn small_metadata_includes(meta_dir_posix: &str) -> Vec<String> {
    let base = normalize_posix_path(meta_dir_posix);
    let prefix = if base == "/" { "" } else { base.as_str() };
    // H7: Escape Restic glob metacharacters (`\`, `*`, `?`, `[`) in literal snapshot paths.
    vec![
        escape_restic_pattern(&format!("{prefix}/manifest.json")),
        escape_restic_pattern(&format!("{prefix}/system.json")),
        escape_restic_pattern(&format!("{prefix}/host-services.json")),
        escape_restic_pattern(&format!("{prefix}/apk-world.txt")),
        escape_restic_pattern(&format!("{prefix}/docker/docker-compose.generated.yml")),
    ]
}

/// Returns all non-root metadata directories containing BOTH `<dir>/manifest.json` AND
/// `<dir>/system.json`, prioritizing `DEFAULT_META_DIR` first (L3).
fn find_all_meta_dirs_from_paths(paths: &[String]) -> Vec<String> {
    let mut manifest_dirs = BTreeSet::new();
    let mut system_dirs = BTreeSet::new();

    for raw in paths {
        let p = normalize_posix_path(raw);
        if let Some(dir) = p.strip_suffix("/manifest.json") {
            if !dir.is_empty() && dir != "/" {
                manifest_dirs.insert(dir.to_string());
            }
        } else if let Some(dir) = p.strip_suffix("/system.json") {
            if !dir.is_empty() && dir != "/" {
                system_dirs.insert(dir.to_string());
            }
        }
    }

    let mut out = Vec::new();
    if manifest_dirs.contains(DEFAULT_META_DIR) && system_dirs.contains(DEFAULT_META_DIR) {
        out.push(DEFAULT_META_DIR.to_string());
    }
    for dir in manifest_dirs.intersection(&system_dirs) {
        if dir != DEFAULT_META_DIR {
            out.push(dir.clone());
        }
    }
    out
}

/// Finds a non-root metadata directory inside `restic ls` output that contains BOTH
/// `<dir>/manifest.json` AND `<dir>/system.json`, preventing false matches on unrelated
/// `manifest.json` files (such as `node_modules/.../manifest.json`).
pub fn find_meta_dir_from_paths(paths: &[String]) -> Option<String> {
    find_all_meta_dirs_from_paths(paths).into_iter().next()
}

fn locate_staged_meta_root(stage: &Path, meta_dir_posix: &str) -> Option<PathBuf> {
    let nested = join_snapshot_rel_path(stage, meta_dir_posix).ok()?;
    let candidate = if nested.join("manifest.json").is_file() {
        Some(nested)
    } else if stage.join("manifest.json").is_file() {
        Some(stage.to_path_buf())
    } else {
        None
    }?;
    // L3: Validate that candidate `manifest.json` matches alpine-vault's Manifest schema before
    // accepting it, so an unrelated project directory containing both manifest.json + system.json
    // does not abort discovery prematurely.
    let raw = fs::read_to_string(candidate.join("manifest.json")).ok()?;
    if serde_json::from_str::<Manifest>(&raw).is_ok() {
        Some(candidate)
    } else {
        warn!(
            meta_dir = %meta_dir_posix,
            "staged manifest.json did not match alpine-vault Manifest schema; skipping candidate"
        );
        None
    }
}

fn try_stage_small_metadata_candidate(
    repo: &ResticRepo<'_>,
    snapshot: &str,
    candidate: &str,
    stage: &Path,
    tried: &mut HashSet<String>,
) -> Result<Option<(String, PathBuf)>> {
    let trimmed = candidate.trim();
    if !trimmed.starts_with('/') {
        return Ok(None);
    }
    let norm = normalize_posix_path(trimmed);
    if norm.is_empty() || norm == "/" || !tried.insert(norm.clone()) {
        return Ok(None);
    }
    let includes = small_metadata_includes(&norm);
    match repo.restore(snapshot, stage, &includes) {
        Ok(()) => {
            if let Some(root) = locate_staged_meta_root(stage, &norm) {
                return Ok(Some((norm, root)));
            }
        }
        Err(err) if is_fatal_restic_repo_error(&err) => {
            return Err(err);
        }
        Err(_) => {}
    }
    Ok(None)
}

/// Fast-path stages ONLY the small metadata files without extracting multi-GB `volume_archives`,
/// checking in priority order:
/// 1. Explicit `opts.meta_dir`
/// 2. Snapshot tag `meta_dir:<path>` (O(1), reused from initial snapshot resolution when available)
/// 3. Default `DEFAULT_META_DIR`
/// 4. Single multi-pattern `restic find` for `manifest.json` + `system.json`
/// 5. Final fallback: `restic ls` + `find_all_meta_dirs_from_paths`
#[cfg(test)]
fn stage_small_metadata(
    repo: &ResticRepo<'_>,
    snapshot: &str,
    host: Option<&str>,
    explicit_meta_dir: Option<&str>,
    stage: &Path,
) -> Result<(String, PathBuf)> {
    stage_small_metadata_with_tag(repo, snapshot, host, explicit_meta_dir, stage, None, false)
}

fn stage_small_metadata_with_tag(
    repo: &ResticRepo<'_>,
    snapshot: &str,
    host: Option<&str>,
    explicit_meta_dir: Option<&str>,
    stage: &Path,
    cached_meta_dir_tag: Option<&str>,
    tag_already_resolved: bool,
) -> Result<(String, PathBuf)> {
    let mut tried = HashSet::new();

    // 1. Explicit --meta-dir
    if let Some(explicit) = explicit_meta_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(found) =
            try_stage_small_metadata_candidate(repo, snapshot, explicit, stage, &mut tried)?
        {
            return Ok(found);
        }
    }

    // 2. O(1) snapshot tag `meta_dir:<path>` (L4: reuses tag from initial resolve when available)
    let tagged = if tag_already_resolved {
        cached_meta_dir_tag.map(ToString::to_string)
    } else {
        repo.snapshot_meta_dir_tag_checked(snapshot, host)?
    };
    if let Some(tagged) = tagged {
        if let Some(found) =
            try_stage_small_metadata_candidate(repo, snapshot, &tagged, stage, &mut tried)?
        {
            return Ok(found);
        }
    }

    // 3. Default metadata directory
    if let Some(found) = try_stage_small_metadata_candidate(
        repo,
        snapshot,
        DEFAULT_META_DIR,
        stage,
        &mut tried,
    )? {
        return Ok(found);
    }

    // 4. Prefer `restic find` on `system.json` first (far rarer than `manifest.json` which appears
    //    in every PWA/Node/Chrome directory and can overflow the 16 MiB JSON cap — C14), falling
    //    back to multi-pattern `manifest.json` + `system.json`.
    let mut find_candidates: Vec<String> = Vec::new();
    match repo.find_paths_multi(snapshot, &["system.json"]) {
        Ok(matches) => {
            for p in &matches {
                let norm = normalize_posix_path(p);
                if let Some(dir) = norm.strip_suffix("/system.json") {
                    if !dir.is_empty() && !find_candidates.iter().any(|d| d == dir) {
                        find_candidates.push(dir.to_string());
                    }
                }
            }
        }
        Err(err) if is_fatal_restic_repo_error(&err) => return Err(err),
        Err(_) => {}
    }
    if find_candidates.is_empty() {
        let mut found_paths = Vec::new();
        match repo.find_paths_multi(snapshot, &["manifest.json", "system.json"]) {
            Ok(matches) => found_paths.extend(matches),
            Err(err) if is_fatal_restic_repo_error(&err) => return Err(err),
            Err(_) => {}
        }
        find_candidates = find_all_meta_dirs_from_paths(&found_paths);
    }
    for candidate in find_candidates {
        if let Some(found) =
            try_stage_small_metadata_candidate(repo, snapshot, &candidate, stage, &mut tried)?
        {
            return Ok(found);
        }
    }

    // 5. Final fallback: O(1) streaming `restic ls` filtered to metadata marker suffixes requiring BOTH manifest.json and system.json.
    let paths = repo
        .ls_meta_marker_paths(snapshot)
        .context("failed to list snapshot paths while locating alpine-vault metadata")?;
    for candidate in find_all_meta_dirs_from_paths(&paths) {
        if let Some(found) =
            try_stage_small_metadata_candidate(repo, snapshot, &candidate, stage, &mut tried)?
        {
            return Ok(found);
        }
    }

    bail!(
        "could not find a metadata directory containing both `manifest.json` and `system.json` \
         in snapshot '{snapshot}' (checked explicit meta_dir, snapshot tags, default '{}', `restic find`, and `restic ls`)",
        DEFAULT_META_DIR
    )
}

fn normalize_docker_volumes_dir(docker_root_dir: &str) -> String {
    let trimmed = docker_root_dir.trim();
    let base = if trimmed.is_empty() {
        "/var/lib/docker".to_string()
    } else {
        let norm = normalize_posix_path(trimmed);
        if norm.is_empty() {
            "/var/lib/docker".to_string()
        } else {
            norm
        }
    };
    if base == "/" {
        "/volumes".to_string()
    } else {
        format!("{base}/volumes")
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)
        .with_context(|| format!("failed to create directory '{}'", dst.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o700));
    }
    let mut dir_perms: Vec<(PathBuf, fs::Permissions)> = Vec::new();
    for entry in WalkDir::new(src) {
        let entry = entry.with_context(|| format!("failed walking '{}'", src.display()))?;
        let rel = entry
            .path()
            .strip_prefix(src)
            .with_context(|| format!("failed stripping prefix '{}'", src.display()))?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let target = dst.join(rel);
        if entry.file_type().is_symlink() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create parent directory '{}'", parent.display())
                })?;
            }
            #[cfg(unix)]
            {
                let link_target = fs::read_link(entry.path()).with_context(|| {
                    format!("failed to read symlink '{}'", entry.path().display())
                })?;
                std::os::unix::fs::symlink(&link_target, &target).with_context(|| {
                    format!(
                        "failed to recreate symlink '{}' -> '{}'",
                        target.display(),
                        link_target.display()
                    )
                })?;
            }
            #[cfg(not(unix))]
            {
                warn!(
                    path = %entry.path().display(),
                    "skipping symlink during non-Unix directory copy"
                );
            }
        } else if entry.file_type().is_dir() {
            fs::create_dir_all(&target)
                .with_context(|| format!("failed to create directory '{}'", target.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o700));
            }
            if let Ok(meta) = entry.metadata() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let owner_dir_mode = (meta.permissions().mode() & 0o700) | 0o700;
                    dir_perms.push((target, fs::Permissions::from_mode(owner_dir_mode)));
                }
                #[cfg(not(unix))]
                {
                    dir_perms.push((target, meta.permissions()));
                }
            }
        } else if entry.file_type().is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create parent directory '{}'", parent.display())
                })?;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                let owner_mode = entry
                    .metadata()
                    .map(|m| (m.permissions().mode() & 0o700) | 0o600)
                    .unwrap_or(0o600);
                let mut src_file = fs::File::open(entry.path()).with_context(|| {
                    format!("failed to open '{}' for copying", entry.path().display())
                })?;
                let mut dst_file = fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(owner_mode)
                    .open(&target)
                    .with_context(|| format!("failed to create '{}'", target.display()))?;
                std::io::copy(&mut src_file, &mut dst_file).with_context(|| {
                    format!(
                        "failed to copy '{}' to '{}'",
                        entry.path().display(),
                        target.display()
                    )
                })?;
                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(owner_mode));
            }
            #[cfg(not(unix))]
            {
                fs::copy(entry.path(), &target).with_context(|| {
                    format!(
                        "failed to copy '{}' to '{}'",
                        entry.path().display(),
                        target.display()
                    )
                })?;
                if let Ok(meta) = entry.metadata() {
                    let _ = fs::set_permissions(&target, meta.permissions());
                }
            }
        }
    }
    for (dir_path, perms) in dir_perms.into_iter().rev() {
        let _ = fs::set_permissions(&dir_path, perms);
    }
    Ok(())
}

fn write_file_mode_0600(path: &Path, content: &str) -> Result<()> {
    // M11: Refuse symlinks and write via an exclusive 0600 tempfile in the parent directory +
    // atomic `persist`, eliminating symlink-truncation TOCTOU races on `docker-compose.macos.yml`
    // and `MIGRATION_REPORT.md`.
    if let Ok(sym) = fs::symlink_metadata(path) {
        if sym.file_type().is_symlink() {
            bail!(
                "refusing to write '{}' because destination is a symbolic link",
                path.display()
            );
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::Builder::new()
        .prefix(".alpine-vault-out-")
        .suffix(".tmp")
        .tempfile_in(parent)
        .with_context(|| {
            format!(
                "failed to create temporary file in '{}' for '{}'",
                parent.display(),
                path.display()
            )
        })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to set 0600 permissions on '{}'", path.display()))?;
    }
    use std::io::Write as _;
    tmp.write_all(content.as_bytes())
        .with_context(|| format!("failed to write '{}'", path.display()))?;
    tmp.as_file()
        .flush()
        .with_context(|| format!("failed to flush '{}'", path.display()))?;
    tmp.persist(path).map_err(|err| {
        anyhow::Error::new(err.error)
            .context(format!("failed to persist '{}'", path.display()))
    })?;
    Ok(())
}

/// Pre-validates that `<dest>/meta` (if already present) is either empty or an existing
/// `alpine-vault` metadata directory so we fail fast BEFORE multi-GB Restic downloads (M10).
fn validate_meta_dest_eligible(dst: &Path) -> Result<()> {
    match fs::symlink_metadata(dst) {
        Ok(sym) if sym.file_type().is_symlink() => {
            bail!(
                "refusing to overwrite symbolic link '{}' when placing restored metadata",
                dst.display()
            );
        }
        Ok(sym) if !sym.is_dir() => {
            bail!(
                "refusing to overwrite non-directory path '{}' when placing restored metadata",
                dst.display()
            );
        }
        Ok(_) => {
            let is_non_empty = fs::read_dir(dst)
                .with_context(|| format!("failed to inspect existing directory '{}'", dst.display()))?
                .next()
                .is_some();
            if is_non_empty && !crate::inventory::system::is_verified_alpine_vault_meta_dir(dst) {
                bail!(
                    "refusing to delete existing non-empty directory '{}' that does not contain '.alpine-vault-meta' or a valid alpine-vault manifest.json + system.json pair; \
                     choose an empty --dest directory or remove '{}' manually",
                    dst.display(),
                    dst.display()
                );
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(anyhow::Error::new(err)
                .context(format!("failed to inspect destination '{}'", dst.display())));
        }
    }
    Ok(())
}

/// Validates that `<dest>` and `<dest>/fs` are not symlinks or non-directories, and refuses to
/// silently merge restored files into a pre-existing non-empty `<dest>/fs` belonging to an
/// unrelated directory tree (C9).
fn validate_restore_dest_and_fs_eligible(dest: &Path, fs_root: &Path, meta_dest: &Path) -> Result<()> {
    for (path, label) in [(dest, "--dest"), (fs_root, "<dest>/fs")] {
        match fs::symlink_metadata(path) {
            Ok(sym) if sym.file_type().is_symlink() => {
                bail!(
                    "refusing to restore into symbolic link '{}' ({label})",
                    path.display()
                );
            }
            Ok(sym) if !sym.is_dir() => {
                bail!(
                    "refusing to restore into non-directory path '{}' ({label})",
                    path.display()
                );
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(anyhow::Error::new(err)
                    .context(format!("failed to inspect {label} path '{}'", path.display())));
            }
        }
    }

    if fs_root.is_dir() {
        let fs_non_empty = fs::read_dir(fs_root)
            .with_context(|| format!("failed to inspect existing directory '{}'", fs_root.display()))?
            .next()
            .is_some();
        let is_prior_restore = crate::inventory::system::is_verified_alpine_vault_meta_dir(meta_dest)
            || dest.join("MIGRATION_REPORT.md").is_file();
        if fs_non_empty && !is_prior_restore {
            bail!(
                "refusing to extract into existing non-empty directory '{}' that does not belong to a prior alpine-vault restore; \
                 choose an empty --dest directory or remove '{}' manually",
                fs_root.display(),
                fs_root.display()
            );
        }
    }
    Ok(())
}

/// Recursively tightens permissions on restored sensitive metadata subtrees (`db_dumps/`,
/// `docker/`) to `0700` (dirs) and `0600` (files), skipping symlinks so the O(1) `fs::rename`
/// fast path in `move_dir_into_place` never leaves plaintext secrets readable by group/other (C12).
#[cfg(unix)]
fn tighten_restored_meta_permissions(meta_dest: &Path) {
    use std::os::unix::fs::PermissionsExt;
    for rel in ["db_dumps", "docker"] {
        let root = meta_dest.join(rel);
        let Ok(root_sym) = fs::symlink_metadata(&root) else {
            continue;
        };
        if root_sym.file_type().is_symlink() || !root_sym.is_dir() {
            continue;
        }
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let path = entry.path();
                let Ok(sym) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if sym.file_type().is_symlink() {
                    continue;
                }
                if sym.is_dir() {
                    stack.push(path);
                } else if sym.is_file() {
                    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
                }
            }
        }
    }
}

fn is_under_macos_docker_default_share_root(dest: &Path) -> bool {
    let norm = path_to_posix_clean(dest).to_ascii_lowercase();
    for root in ["/users", "/volumes", "/tmp", "/private", "/var/folders"] {
        if norm == root || norm.starts_with(&format!("{root}/")) {
            return true;
        }
    }
    false
}

fn move_dir_into_place(src: &Path, dst: &Path) -> Result<()> {
    validate_meta_dest_eligible(dst)?;
    if dst.exists() {
        fs::remove_dir_all(dst).with_context(|| {
            format!(
                "failed to clean existing destination metadata directory '{}'",
                dst.display()
            )
        })?;
    }
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    copy_dir_recursive(src, dst)
}

fn is_dangerous_bind_mount_source(path: &str) -> bool {
    let norm = normalize_posix_path(path);
    norm == "/"
        || norm == "/proc"
        || norm.starts_with("/proc/")
        || norm == "/sys"
        || norm.starts_with("/sys/")
        || norm == "/dev"
        || norm.starts_with("/dev/")
        || norm == "/run"
        || norm.starts_with("/run/")
        || norm == "/tmp"
        || norm.starts_with("/tmp/")
}

pub fn build_selective_includes(manifest: &Manifest, extra_includes: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut push_unique = |raw: &str| {
        let norm = normalize_posix_path(raw);
        if !norm.is_empty() && seen.insert(norm.clone()) {
            out.push(norm);
        }
    };

    for p in &manifest.bind_mount_sources {
        if is_dangerous_bind_mount_source(p) {
            warn!(
                path = %p,
                "skipping dangerous Linux root/virtual bind mount source during macOS selective restore"
            );
            continue;
        }
        push_unique(p);
    }
    for p in &manifest.include_paths {
        push_unique(p);
    }
    for p in extra_includes {
        push_unique(p);
    }
    if manifest.source_os.is_linux() {
        if manifest.backup_mode == BackupMode::FullSystem {
            push_unique("/srv");
            push_unique("/opt");
            push_unique("/var/www");
            push_unique("/home");
        }
        let docker_volumes_dir = normalize_docker_volumes_dir(&manifest.docker_root_dir);
        push_unique(&docker_volumes_dir);
        push_unique("/etc");
    }

    out
}

#[derive(Debug, Default)]
struct VolumeImportResult {
    docker_ready: bool,
    imported: Vec<String>,
    fs_fallback_volumes: Vec<String>,
    empty_volumes: Vec<String>,
}

const LARGE_VOLUME_SPACE_PROBE_THRESHOLD_BYTES: u64 = 64 * 1024 * 1024;

/// Returns `true` when Docker VM free space (`vm_avail_bytes`) is insufficient to hold a second
/// staged copy of a `.tar` archive (`< tar_len * 1.15`), in which case `--overwrite-volumes`
/// verifies archive integrity via `tar -tf -` first and then wipes `/dst` before direct extraction
/// instead of hitting a deterministic 2x `Docker.raw` ENOSPC.
fn should_use_direct_overwrite_for_space(vm_avail_bytes: Option<u64>, tar_len: u64) -> bool {
    let Some(avail) = vm_avail_bytes else {
        return false;
    };
    let required = tar_len.saturating_add(tar_len.saturating_mul(15) / 100);
    avail < required
}

/// Returns `true` when even after wiping `/dst` (reclaiming `existing_vol_bytes`), Docker VM free
/// space is still below `required_bytes * 1.05`, so wiping `/dst` would destroy existing data
/// before hitting `ENOSPC` mid-extraction (C11).
fn direct_overwrite_would_exceed_vm_space(
    vm_avail_bytes: Option<u64>,
    existing_vol_bytes: Option<u64>,
    required_bytes: u64,
) -> bool {
    let (Some(avail), Some(existing)) = (vm_avail_bytes, existing_vol_bytes) else {
        return false;
    };
    let effective_avail = avail.saturating_add(existing);
    let min_needed = required_bytes.saturating_add(required_bytes.saturating_mul(5) / 100);
    effective_avail < min_needed
}

fn parse_df_pk_avail_bytes(stdout: &str) -> Option<u64> {
    let data_line = stdout.lines().skip(1).find(|l| !l.trim().is_empty())?;
    let avail_kib = data_line.split_whitespace().nth(3)?.parse::<u64>().ok()?;
    Some(avail_kib.saturating_mul(1024))
}

fn parse_du_sk_bytes(line: &str) -> Option<u64> {
    let kib = line.split_whitespace().next()?.parse::<u64>().ok()?;
    Some(kib.saturating_mul(1024))
}

/// Probes Docker VM free space via O(1) `df -Pk /dst` inside a named helper container (cleaned up
/// on error/timeout — R2-C4).
fn probe_docker_volume_avail_bytes(
    runner: &dyn CommandRunner,
    vol: &str,
    helper: &str,
    probe_name: &str,
) -> Option<u64> {
    let dst_mount = format!("{vol}:/dst:ro");
    let res = runner.run(
        &CommandSpec::new("docker")
            .args([
                "run",
                "--rm",
                "--user",
                "0:0",
                "--name",
                probe_name,
                "--entrypoint",
                "",
                "-v",
                &dst_mount,
                helper,
                "df",
                "-Pk",
                "/dst",
            ])
            .timeout_secs(20),
    );
    let out = match res {
        Ok(out) if out.success() => out,
        _ => {
            cleanup_import_container(runner, probe_name);
            return None;
        }
    };
    parse_df_pk_avail_bytes(&out.stdout)
}

/// Probes the existing Docker volume's occupied bytes via `du -sk /dst` ONLY when `df -Pk`
/// indicates tight VM space, using a generous timeout and named container cleanup so 50 GB+
/// multi-hundred-thousand-file volumes never fail `df` or leak orphan containers (R2-C4).
fn probe_docker_volume_used_bytes(
    runner: &dyn CommandRunner,
    vol: &str,
    helper: &str,
    probe_name: &str,
    timeout_secs: u64,
) -> Option<u64> {
    let dst_mount = format!("{vol}:/dst:ro");
    let res = runner.run(
        &CommandSpec::new("docker")
            .args([
                "run",
                "--rm",
                "--user",
                "0:0",
                "--name",
                probe_name,
                "--entrypoint",
                "",
                "-v",
                &dst_mount,
                helper,
                "du",
                "-sk",
                "/dst",
            ])
            .timeout_secs(timeout_secs),
    );
    let out = match res {
        Ok(out) if out.success() => out,
        _ => {
            cleanup_import_container(runner, probe_name);
            return None;
        }
    };
    out.stdout
        .lines()
        .find(|l| !l.trim().is_empty())
        .and_then(parse_du_sk_bytes)
}

fn is_remote_restic_repo_uri(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.contains("://") {
        return true;
    }
    if let Some((scheme, _)) = trimmed.split_once(':') {
        if scheme.len() >= 2
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return true;
        }
    }
    false
}

/// Refuses `--dest` if it equals, wraps, or resides inside local `--repo`, `--password-file`, or
/// `--cache-dir` so `restore-macos` can never `chmod 0700` or pollute the backup repository (R2-C1).
fn validate_macos_dest_not_overlapping_inputs(
    dest: &Path,
    repo: &str,
    password_file: &str,
    cache_dir: Option<&str>,
) -> Result<()> {
    let dest_str = dest.to_string_lossy();
    let dest_norm = path_to_posix_clean(dest);
    let dest_canon = crate::config::canonicalize_best_effort(&dest_str);

    let check_overlap = |raw: &str, label: &str| -> Result<()> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        // Resolve relative input paths (e.g. `--cache-dir restore/cache`) against cwd so
        // non-existent relative paths still compare cleanly against resolved absolute `--dest`.
        let resolved_abs = if Path::new(trimmed).is_relative() {
            std::env::current_dir()
                .map(|cwd| cwd.join(trimmed))
                .unwrap_or_else(|_| PathBuf::from(trimmed))
        } else {
            PathBuf::from(trimmed)
        };
        let resolved_str = resolved_abs.to_string_lossy();
        let norm = path_to_posix_clean(&resolved_abs);
        let canon = crate::config::canonicalize_best_effort(&resolved_str);
        let overlaps = (!norm.is_empty()
            && (crate::config::paths_overlap_for_os(&dest_norm, &norm, TargetOs::MacOs)
                || (!dest_canon.is_empty()
                    && crate::config::paths_overlap_for_os(&dest_canon, &norm, TargetOs::MacOs))))
            || (!canon.is_empty()
                && (crate::config::paths_overlap_for_os(&dest_norm, &canon, TargetOs::MacOs)
                    || (!dest_canon.is_empty()
                        && crate::config::paths_overlap_for_os(
                            &dest_canon,
                            &canon,
                            TargetOs::MacOs,
                        ))));
        if overlaps {
            bail!(
                "refusing restore destination '{}': path overlaps {label} '{}'; choose a separate --dest directory",
                dest.display(),
                trimmed
            );
        }
        Ok(())
    };

    if !is_remote_restic_repo_uri(repo) {
        check_overlap(repo, "--repo")?;
    }
    check_overlap(password_file, "--password-file")?;
    if let Some(cd) = cache_dir {
        check_overlap(cd, "--cache-dir")?;
    }
    Ok(())
}

fn cleanup_import_container(runner: &dyn CommandRunner, container_name: &str) {
    let _ = runner.run(
        &CommandSpec::new("docker")
            .args(["rm", "-f", container_name])
            .ignore_shutdown(true)
            .timeout_secs(15),
    );
}

fn cleanup_newly_created_volume(runner: &dyn CommandRunner, vol: &str) {
    let _ = runner.run(
        &CommandSpec::new("docker")
            .args(["volume", "rm", vol])
            .ignore_shutdown(true)
            .timeout_secs(15),
    );
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn import_named_volumes(
    runner: &dyn CommandRunner,
    volumes: &[String],
    meta_dest: &Path,
    fs_root: &Path,
    docker_root_dir: &str,
    helper_image: &str,
    overwrite_volumes: bool,
) -> Result<VolumeImportResult> {
    import_named_volumes_with_options(
        runner,
        volumes,
        meta_dest,
        fs_root,
        docker_root_dir,
        helper_image,
        overwrite_volumes,
        false,
        None,
    )
}

/// Result of Pass-1 Docker daemon + volume conflict/in-use preflight (shared between early
/// fail-fast preflight and Pass-2 volume import so `docker info` / `docker volume inspect` are
/// never invoked twice — M10).
struct VolumePreflightState {
    docker_ready: bool,
    validated_vols: Vec<String>,
    existing_vols: HashSet<String>,
}

/// Checks whether `docker volume inspect` stderr indicates the volume genuinely does not exist
/// (as opposed to daemon errors, timeouts, or permission denied — H6).
fn is_docker_missing_volume_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("no such volume") || lower.contains("not found")
}

/// Runs Pass 1 validation of Docker daemon availability, volume names, existing-volume conflicts
/// (when `!overwrite_volumes`), and running-container attachment (when `overwrite_volumes`).
fn preflight_docker_volumes(
    runner: &dyn CommandRunner,
    volumes: &[String],
    overwrite_volumes: bool,
) -> Result<VolumePreflightState> {
    if volumes.is_empty() {
        return Ok(VolumePreflightState {
            docker_ready: true,
            validated_vols: Vec::new(),
            existing_vols: HashSet::new(),
        });
    }

    let docker_ready = runner
        .run(&CommandSpec::new("docker").arg("info").timeout_secs(30))
        .map(|o| o.success())
        .unwrap_or(false);
    if !docker_ready {
        warn!("Docker daemon is not available; skipping named volume imports");
        return Ok(VolumePreflightState {
            docker_ready: false,
            validated_vols: Vec::new(),
            existing_vols: HashSet::new(),
        });
    }

    let mut validated_vols: Vec<String> = Vec::new();
    for raw_vol in volumes {
        let vol = raw_vol.trim();
        if vol.is_empty() {
            continue;
        }
        validate_docker_volume_name(vol)?;
        validated_vols.push(vol.to_string());
    }
    if validated_vols.is_empty() {
        return Ok(VolumePreflightState {
            docker_ready: true,
            validated_vols,
            existing_vols: HashSet::new(),
        });
    }

    let mut existing_vols: HashSet<String> = HashSet::new();
    let mut conflicts: Vec<&str> = Vec::new();
    for vol in &validated_vols {
        // H6: Propagate runner errors and non-missing daemon failures (timeouts, permission
        // denied, daemon restart) instead of silently collapsing them to `volume_exists = false`.
        let inspect_out = runner
            .run(
                &CommandSpec::new("docker")
                    .args(["volume", "inspect", vol.as_str()])
                    .timeout_secs(30),
            )
            .with_context(|| format!("failed to execute `docker volume inspect {vol}`"))?;
        let volume_exists = if inspect_out.success() {
            true
        } else if is_docker_missing_volume_error(&inspect_out.stderr) {
            false
        } else {
            bail!(
                "`docker volume inspect {vol}` failed unexpectedly (exit {}): {}",
                inspect_out.status_code,
                inspect_out.stderr.trim()
            );
        };
        if volume_exists {
            existing_vols.insert(vol.clone());
            if !overwrite_volumes {
                conflicts.push(vol.as_str());
            } else {
                let filter_arg = format!("volume={vol}");
                let ps_out = runner
                    .run(
                        &CommandSpec::new("docker")
                            .args(["ps", "-q", "--filter", &filter_arg])
                            .timeout_secs(30),
                    )
                    .with_context(|| {
                        format!("failed to check running containers using Docker volume '{vol}'")
                    })?;
                if !ps_out.success() {
                    bail!(
                        "failed to check running containers using Docker volume '{vol}' (exit {}): {}",
                        ps_out.status_code,
                        ps_out.stderr.trim()
                    );
                }
                let attached: Vec<&str> = ps_out
                    .stdout
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if !attached.is_empty() {
                    bail!(
                        "Docker volume '{vol}' is currently in use by running container(s) ({}); \
                         refusing to overwrite an in-use Docker volume while containers are attached to it",
                        attached.join(", ")
                    );
                }
            }
        }
    }
    if !conflicts.is_empty() {
        if conflicts.len() == 1 {
            bail!(
                "Docker volume '{}' already exists; refusing to mix restored data into an existing \
                 volume (re-run with --overwrite-volumes to wipe and replace it)",
                conflicts[0]
            );
        }
        bail!(
            "Docker volumes already exist ({}); refusing to mix restored data into existing \
             volumes before modifying any volume (re-run with --overwrite-volumes to wipe and replace them)",
            conflicts.join(", ")
        );
    }

    Ok(VolumePreflightState {
        docker_ready: true,
        validated_vols,
        existing_vols,
    })
}

/// Computes the recursive byte size of a restored `_data` directory (bounded by `symlink_metadata`
/// so symlinks are never followed out of tree) for Docker VM free-space comparison (H10).
fn recursive_dir_size_bytes(root: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
fn import_named_volumes_with_options(
    runner: &dyn CommandRunner,
    volumes: &[String],
    meta_dest: &Path,
    fs_root: &Path,
    docker_root_dir: &str,
    helper_image: &str,
    overwrite_volumes: bool,
    cleanup_archives: bool,
    volume_timeout_secs: Option<u64>,
) -> Result<VolumeImportResult> {
    let preflight = preflight_docker_volumes(runner, volumes, overwrite_volumes)?;
    import_named_volumes_with_preflight(
        runner,
        preflight,
        meta_dest,
        fs_root,
        docker_root_dir,
        helper_image,
        overwrite_volumes,
        cleanup_archives,
        volume_timeout_secs,
    )
}

#[allow(clippy::too_many_arguments)]
fn import_named_volumes_with_preflight(
    runner: &dyn CommandRunner,
    preflight: VolumePreflightState,
    meta_dest: &Path,
    fs_root: &Path,
    docker_root_dir: &str,
    helper_image: &str,
    overwrite_volumes: bool,
    cleanup_archives: bool,
    volume_timeout_secs: Option<u64>,
) -> Result<VolumeImportResult> {
    if !preflight.docker_ready || preflight.validated_vols.is_empty() {
        return Ok(VolumeImportResult {
            docker_ready: preflight.docker_ready,
            ..Default::default()
        });
    }
    let validated_vols = preflight.validated_vols;
    let existing_vols = preflight.existing_vols;

    let helper = {
        let trimmed = helper_image.trim();
        if trimmed.is_empty() {
            DEFAULT_HELPER_IMAGE
        } else {
            validate_docker_helper_image(trimmed)?;
            trimmed
        }
    };

    // Pre-pull helper_image BEFORE creating any Docker volume so pull errors don't leave empty
    // volumes behind and progress streams cleanly to stderr.
    let helper_present = runner
        .run(
            &CommandSpec::new("docker")
                .args(["image", "inspect", helper])
                .timeout_secs(15),
        )
        .map(|o| o.success())
        .unwrap_or(false);
    if !helper_present {
        info!(helper_image = %helper, "pulling Docker helper image before volume import");
        let pull_out = runner
            .run(
                &CommandSpec::new("docker")
                    .args(["pull", helper])
                    .stream_stderr(true)
                    .timeout_secs(600),
            )
            .with_context(|| format!("failed to execute `docker pull {helper}`"))?;
        if !pull_out.success() {
            bail!(
                "failed to pull Docker helper image '{helper}' (exit {}): {}",
                pull_out.status_code,
                pull_out.stderr.trim()
            );
        }
    }

    let docker_volumes_dir = normalize_docker_volumes_dir(docker_root_dir);
    // H4: Confine `{meta_dest}/docker/volume_archives` under `meta_dest` so symlinks inside a
    // restored snapshot cannot read or delete host files outside `--dest`.
    let archive_dir = resolve_path_confined_under_root(meta_dest, "/docker/volume_archives")?;
    let mut result = VolumeImportResult {
        docker_ready: true,
        ..Default::default()
    };
    let pid = std::process::id();

    // Pass 2: create missing volumes and import data.
    for (idx, vol_owned) in validated_vols.iter().enumerate() {
        let vol = vol_owned.as_str();
        let volume_exists = existing_vols.contains(vol);
        let newly_created = !volume_exists;

        let safe_vol = sanitize_archive_stem(vol);
        let tar_name = format!("{safe_vol}.tar");
        let tar_path = archive_dir.join(&tar_name);
        let host_vol_data = resolve_path_confined_under_root(
            fs_root,
            &format!("{docker_volumes_dir}/{vol}/_data"),
        )?;
        let container_name = format!("alpine-vault-vol-imp-{pid}-{idx}");

        // H4: Require `tar_path` to be a regular non-symlink file confined inside `archive_dir`.
        let has_tar_archive = match fs::symlink_metadata(&tar_path) {
            Ok(m) if m.file_type().is_symlink() => {
                bail!(
                    "refusing to import Docker volume archive '{}' because it is a symbolic link",
                    tar_path.display()
                );
            }
            Ok(m) => m.is_file(),
            Err(_) => false,
        };
        let fallback_src_dir = if !has_tar_archive && host_vol_data.is_dir() {
            let canon_fs_root = fs::canonicalize(fs_root).unwrap_or_else(|_| fs_root.to_path_buf());
            let src_data =
                fs::canonicalize(&host_vol_data).unwrap_or_else(|_| host_vol_data.clone());
            if !src_data.starts_with(&canon_fs_root) {
                bail!(
                    "restored volume _data path '{}' resolves outside restore filesystem root '{}'",
                    src_data.display(),
                    canon_fs_root.display()
                );
            }
            let src_data_str = src_data.to_string_lossy().into_owned();
            validate_docker_bind_host_dir(&src_data_str, "restored volume _data directory")?;
            Some(src_data_str)
        } else {
            None
        };

        if newly_created {
            let create_out = runner
                .run(
                    &CommandSpec::new("docker")
                        .args(["volume", "create", vol])
                        .timeout_secs(30),
                )
                .with_context(|| format!("failed to execute `docker volume create {vol}`"))?;
            if !create_out.success() {
                bail!(
                    "docker volume create '{vol}' failed (exit {}): {}",
                    create_out.status_code,
                    create_out.stderr.trim()
                );
            }
        }

        if has_tar_archive {
            let dst_mount = format!("{vol}:/dst");
            let tar_len = fs::metadata(&tar_path).map(|m| m.len()).unwrap_or(0);
            let use_direct_overwrite = if volume_exists
                && overwrite_volumes
                && tar_len >= LARGE_VOLUME_SPACE_PROBE_THRESHOLD_BYTES
            {
                let df_probe = format!("alpine-vault-vol-df-{pid}-{idx}");
                let vm_avail = probe_docker_volume_avail_bytes(runner, vol, helper, &df_probe);
                let tight = should_use_direct_overwrite_for_space(vm_avail, tar_len);
                if tight {
                    let du_probe = format!("alpine-vault-vol-du-{pid}-{idx}");
                    let du_timeout = volume_timeout_secs.unwrap_or(300).max(60);
                    let existing_vol_bytes = probe_docker_volume_used_bytes(
                        runner, vol, helper, &du_probe, du_timeout,
                    );
                    if direct_overwrite_would_exceed_vm_space(
                        vm_avail,
                        existing_vol_bytes,
                        tar_len,
                    ) {
                        bail!(
                            "insufficient Docker VM disk space to overwrite volume '{vol}' \
                             (archive={tar_len} bytes, vm_avail={} bytes, existing_vol={} bytes); \
                             refusing to wipe existing volume before guaranteed ENOSPC (free space in Docker Desktop/OrbStack VM and retry)",
                            vm_avail.unwrap_or(0),
                            existing_vol_bytes.unwrap_or(0)
                        );
                    }
                    warn!(
                        volume = %vol,
                        tar_bytes = tar_len,
                        vm_avail_bytes = vm_avail.unwrap_or(0),
                        "Docker VM free space is below 1.15x archive size; verifying tar archive first and extracting directly instead of 2x staging"
                    );
                }
                tight
            } else {
                false
            };

            if volume_exists && overwrite_volumes && use_direct_overwrite {
                let verify_container = format!("alpine-vault-vol-chk-{pid}-{idx}");
                let mut verify_spec = CommandSpec::new("docker")
                    .args([
                        "run",
                        "-i",
                        "--rm",
                        "--user",
                        "0:0",
                        "--name",
                        &verify_container,
                        "--entrypoint",
                        "",
                        helper,
                        "sh",
                        "-c",
                        "tar -tf - >/dev/null",
                    ])
                    .max_stdout_bytes(64 * 1024);
                if let Some(secs) = volume_timeout_secs.filter(|&s| s > 0) {
                    verify_spec = verify_spec.timeout_secs(secs);
                }
                let verify_out = match runner.run_from_file(&verify_spec, &tar_path) {
                    Ok(out) => out,
                    Err(err) => {
                        cleanup_import_container(runner, &verify_container);
                        return Err(err).with_context(|| {
                            format!(
                                "docker volume tar import failed for '{vol}': failed to verify archive '{tar_name}' before wiping existing volume"
                            )
                        });
                    }
                };
                if !verify_out.success() {
                    cleanup_import_container(runner, &verify_container);
                    bail!(
                        "docker volume tar import failed for '{vol}': archive '{tar_name}' failed pre-overwrite verification (`tar -tf`, exit {}); existing volume was NOT wiped: {}",
                        verify_out.status_code,
                        verify_out.stderr.trim()
                    );
                }
            }
            let mut spec = if volume_exists && overwrite_volumes && use_direct_overwrite {
                // Archive integrity was already verified via `tar -tf -` above; wipe `/dst` and
                // extract directly to avoid requiring 2x volume space inside Docker Desktop's VM disk.
                let cmd_str = "set -eu; \
                    TAR_OWNER=\"\"; if tar --help 2>&1 | grep -q -- --numeric-owner; then TAR_OWNER=\"--numeric-owner\"; fi; \
                    find /dst -maxdepth 1 ! -path /dst -exec rm -rf -- {} +; \
                    exec tar $TAR_OWNER -xpf - -C /dst";
                CommandSpec::new("docker").args([
                    "run",
                    "-i",
                    "--rm",
                    "--user",
                    "0:0",
                    "--name",
                    &container_name,
                    "--entrypoint",
                    "",
                    "-v",
                    &dst_mount,
                    helper,
                    "sh",
                    "-c",
                    cmd_str,
                ])
            } else if volume_exists && overwrite_volumes {
                // Single-pass staged extraction into a unique per-invocation stage directory (C11)
                // so archive contents can never collide with `$STAGE`: if `tar -xpf -` fails
                // (corrupted archive or ENOSPC), `$STAGE` is removed and `/dst` stays untouched.
                let stage_dir = format!("/dst/.alpine-vault-import-stage-{pid}-{idx}");
                let cmd_str = format!(
                    "set -eu; STAGE={stage_dir}; \
                    rm -rf -- \"$STAGE\"; mkdir -p -- \"$STAGE\"; \
                    TAR_OWNER=\"\"; if tar --help 2>&1 | grep -q -- --numeric-owner; then TAR_OWNER=\"--numeric-owner\"; fi; \
                    if ! tar $TAR_OWNER -xpf - -C \"$STAGE\"; then rm -rf -- \"$STAGE\"; exit 1; fi; \
                    ORIG_UID_GID=\"$(stat -c '%u:%g' \"$STAGE\")\"; \
                    ORIG_MODE=\"$(stat -c '%a' \"$STAGE\")\"; \
                    chmod u+rwx -- \"$STAGE\"; \
                    find /dst -maxdepth 1 ! -path /dst ! -path \"$STAGE\" -exec rm -rf -- {{}} +; \
                    find \"$STAGE\" -maxdepth 1 ! -path \"$STAGE\" -exec mv -- {{}} /dst/ \\;; \
                    chown \"$ORIG_UID_GID\" /dst; \
                    chmod \"$ORIG_MODE\" /dst; \
                    rmdir -- \"$STAGE\""
                );
                CommandSpec::new("docker").args([
                    "run",
                    "-i",
                    "--rm",
                    "--user",
                    "0:0",
                    "--name",
                    &container_name,
                    "--entrypoint",
                    "",
                    "-v",
                    &dst_mount,
                    helper,
                    "sh",
                    "-c",
                    &cmd_str,
                ])
            } else {
                let cmd_str = "set -eu; \
                    TAR_OWNER=\"\"; if tar --help 2>&1 | grep -q -- --numeric-owner; then TAR_OWNER=\"--numeric-owner\"; fi; \
                    exec tar $TAR_OWNER -xpf - -C /dst";
                CommandSpec::new("docker").args([
                    "run",
                    "-i",
                    "--rm",
                    "--user",
                    "0:0",
                    "--name",
                    &container_name,
                    "--entrypoint",
                    "",
                    "-v",
                    &dst_mount,
                    helper,
                    "sh",
                    "-c",
                    cmd_str,
                ])
            };
            if let Some(secs) = volume_timeout_secs.filter(|&s| s > 0) {
                spec = spec.timeout_secs(secs);
            }
            let out = match runner.run_from_file(&spec, &tar_path) {
                Ok(out) => out,
                Err(err) => {
                    cleanup_import_container(runner, &container_name);
                    if newly_created {
                        cleanup_newly_created_volume(runner, vol);
                    }
                    return Err(err).with_context(|| {
                        format!("failed to import volume archive '{tar_name}' into '{vol}'")
                    });
                }
            };
            if !out.success() {
                cleanup_import_container(runner, &container_name);
                if newly_created {
                    cleanup_newly_created_volume(runner, vol);
                }
                bail!(
                    "docker volume tar import failed for '{vol}' (exit {}): {}",
                    out.status_code,
                    out.stderr.trim()
                );
            }
            if cleanup_archives {
                if let Err(err) = fs::remove_file(&tar_path) {
                    warn!(
                        path = %tar_path.display(),
                        error = %err,
                        "failed to remove imported Docker volume archive immediately (--cleanup-archives)"
                    );
                }
            }
            result.imported.push(vol.to_string());
        } else if let Some(src_data_str) = fallback_src_dir {
            // H10 / R2-C6 / R2-C4: Compute `_data` size lazily ONLY when overwriting an existing
            // volume so fresh restores never pay a full APFS tree walk per volume.
            let use_direct_overwrite = if volume_exists && overwrite_volumes {
                let dir_len = recursive_dir_size_bytes(&host_vol_data);
                if dir_len >= LARGE_VOLUME_SPACE_PROBE_THRESHOLD_BYTES {
                    let df_probe = format!("alpine-vault-vol-df-{pid}-{idx}");
                    let vm_avail = probe_docker_volume_avail_bytes(runner, vol, helper, &df_probe);
                    let tight = should_use_direct_overwrite_for_space(vm_avail, dir_len);
                    if tight {
                        let du_probe = format!("alpine-vault-vol-du-{pid}-{idx}");
                        let du_timeout = volume_timeout_secs.unwrap_or(300).max(60);
                        let existing_vol_bytes = probe_docker_volume_used_bytes(
                            runner, vol, helper, &du_probe, du_timeout,
                        );
                        if direct_overwrite_would_exceed_vm_space(
                            vm_avail,
                            existing_vol_bytes,
                            dir_len,
                        ) {
                            bail!(
                                "insufficient Docker VM disk space to overwrite volume '{vol}' \
                                 (data={dir_len} bytes, vm_avail={} bytes, existing_vol={} bytes); \
                                 refusing to wipe existing volume before guaranteed ENOSPC (free space in Docker Desktop/OrbStack VM and retry)",
                                vm_avail.unwrap_or(0),
                                existing_vol_bytes.unwrap_or(0)
                            );
                        }
                        warn!(
                            volume = %vol,
                            data_bytes = dir_len,
                            vm_avail_bytes = vm_avail.unwrap_or(0),
                            "Docker VM free space is below 1.15x _data directory size; copying directly instead of 2x staging"
                        );
                    }
                    tight
                } else {
                    false
                }
            } else {
                false
            };

            let copy_cmd = if volume_exists && overwrite_volumes && use_direct_overwrite {
                "set -eu; \
                 find /dst -maxdepth 1 ! -path /dst -exec rm -rf -- {} +; \
                 cp -a /src/. /dst/"
                    .to_string()
            } else if volume_exists && overwrite_volumes {
                let stage_dir = format!("/dst/.alpine-vault-import-stage-{pid}-{idx}");
                format!(
                    "set -eu; STAGE={stage_dir}; \
                     rm -rf -- \"$STAGE\"; mkdir -p -- \"$STAGE\"; \
                     if ! cp -a /src/. \"$STAGE\"/; then rm -rf -- \"$STAGE\"; exit 1; fi; \
                     ORIG_UID_GID=\"$(stat -c '%u:%g' \"$STAGE\")\"; \
                     ORIG_MODE=\"$(stat -c '%a' \"$STAGE\")\"; \
                     chmod u+rwx -- \"$STAGE\"; \
                     find /dst -maxdepth 1 ! -path /dst ! -path \"$STAGE\" -exec rm -rf -- {{}} +; \
                     find \"$STAGE\" -maxdepth 1 ! -path \"$STAGE\" -exec mv -- {{}} /dst/ \\;; \
                     chown \"$ORIG_UID_GID\" /dst; \
                     chmod \"$ORIG_MODE\" /dst; \
                     rmdir -- \"$STAGE\""
                )
            } else {
                "cp -a /src/. /dst/".to_string()
            };
            let mut spec = CommandSpec::new("docker").args([
                "run",
                "--rm",
                "--user",
                "0:0",
                "--name",
                &container_name,
                "--entrypoint",
                "",
                "-v",
                &format!("{vol}:/dst"),
                "-v",
                &format!("{src_data_str}:/src:ro"),
                helper,
                "sh",
                "-c",
                &copy_cmd,
            ]);
            if let Some(secs) = volume_timeout_secs.filter(|&s| s > 0) {
                spec = spec.timeout_secs(secs);
            }
            let out = match runner.run(&spec) {
                Ok(out) => out,
                Err(err) => {
                    cleanup_import_container(runner, &container_name);
                    if newly_created {
                        cleanup_newly_created_volume(runner, vol);
                    }
                    return Err(err).with_context(|| {
                        format!("failed to copy volume data into '{vol}'")
                    });
                }
            };
            if !out.success() {
                cleanup_import_container(runner, &container_name);
                if newly_created {
                    cleanup_newly_created_volume(runner, vol);
                }
                bail!(
                    "docker volume directory import failed for '{vol}' (exit {}): {}",
                    out.status_code,
                    out.stderr.trim()
                );
            }
            result.imported.push(vol.to_string());
            result.fs_fallback_volumes.push(vol.to_string());
        } else {
            warn!(
                volume = %vol,
                archive = %tar_path.display(),
                fallback_dir = %host_vol_data.display(),
                "created empty Docker volume; neither tar archive nor restored _data directory was found"
            );
            result.empty_volumes.push(vol.to_string());
        }
    }

    Ok(result)
}

/// Rejects dangerous macOS restore destination roots (`/`, system/virtual directories, or `$HOME`
/// itself) so a typo like `--dest /` or `--dest ~` cannot pollute or chmod system/home roots.
pub fn validate_macos_restore_dest_path(dest: &Path, home_dir: Option<&str>) -> Result<()> {
    let raw_str = dest.to_string_lossy();
    let stripped = raw_str.strip_prefix(r"\\?\").unwrap_or(&raw_str);
    // M8: Reject literal `:` in `--dest` (excluding Windows drive letter `C:` prefix) because
    // short-syntax Docker Compose bind mounts (`<dest>/fs/...:/target`) split on `:`.
    let colon_check_slice = if stripped.len() >= 2
        && stripped.as_bytes()[0].is_ascii_alphabetic()
        && stripped.as_bytes()[1] == b':'
    {
        &stripped[2..]
    } else {
        stripped
    };
    if colon_check_slice.contains(':') {
        bail!(
            "refusing restore destination '{}': path contains ':' which breaks Docker Compose bind-mount syntax; choose a path without ':'",
            dest.display()
        );
    }
    let norm = normalize_posix_path(stripped);
    let canon = crate::config::canonicalize_best_effort(stripped);
    let norm_home_lower = home_dir
        .map(normalize_posix_path)
        .filter(|h| !h.is_empty() && h != "/")
        .map(|h| h.to_ascii_lowercase());

    for candidate in [norm.as_str(), canon.as_str()] {
        let candidate_lower = candidate.to_ascii_lowercase();
        if candidate_lower.is_empty() || candidate_lower == "/" {
            bail!(
                "refusing to restore onto root filesystem '/'; specify a dedicated destination directory such as '~/alpine-restore'"
            );
        }
        for forbidden_tree in [
            "/proc",
            "/sys",
            "/dev",
            "/run",
            "/system",
            "/etc",
            "/usr",
            "/bin",
            "/sbin",
            "/private/etc",
        ] {
            if path_is_same_or_under(&candidate_lower, forbidden_tree) {
                bail!(
                    "refusing to restore into system directory '{}' (under '{forbidden_tree}'); specify a dedicated destination directory such as '~/alpine-restore'",
                    dest.display()
                );
            }
        }
        if matches!(
            candidate_lower.as_str(),
            "/library"
                | "/applications"
                | "/var"
                | "/private"
                | "/private/var"
                | "/volumes"
                | "/users"
                | "/tmp"
                | "/private/tmp"
        ) {
            bail!(
                "refusing to restore directly into shared directory '{}'; specify a dedicated subdirectory such as '~/alpine-restore'",
                dest.display()
            );
        }
        if let Some(ref home_lower) = norm_home_lower {
            if candidate_lower == home_lower.as_str() {
                bail!(
                    "refusing to restore directly into home directory '{}'; specify a dedicated subdirectory such as '{}/alpine-restore'",
                    dest.display(),
                    home_dir.unwrap_or("~").trim_end_matches('/')
                );
            }
        }
    }

    Ok(())
}

/// Restores either an Alpine/Linux snapshot or a macOS snapshot onto macOS, selectively
/// extracting data paths, importing Docker named volumes, remapping `docker-compose.yml`,
/// and generating `MIGRATION_REPORT.md`.
pub fn run_restore_macos(
    runner: &dyn CommandRunner,
    opts: &MacOsRestoreOptions,
) -> Result<MacOsRestoreSummary> {
    run_restore_macos_with_tuning(runner, opts, &ResticRuntimeTuning::default())
}

/// Same as [`run_restore_macos`], forwarding Go runtime tuning (`GOGC`, `GOMEMLIMIT`,
/// `GOMAXPROCS`) to `restic`.
pub fn run_restore_macos_with_tuning(
    runner: &dyn CommandRunner,
    opts: &MacOsRestoreOptions,
    tuning: &ResticRuntimeTuning,
) -> Result<MacOsRestoreSummary> {
    let _ = crate::lock::ShutdownFlag::install_signal_handler();
    let _caffeinate_guard = crate::backup::MacOsCaffeinateGuard::acquire(opts.dry_run);

    if !runner.which("restic") {
        bail!("restic binary not found in PATH");
    }
    crate::config::validate_restore_password_file(&opts.password_file)?;
    if !opts.helper_image.trim().is_empty() {
        validate_docker_helper_image(&opts.helper_image)?;
    }

    // Resolve `--dest` to an absolute path so remapped bind mounts in docker-compose.macos.yml
    // are always valid absolute paths regardless of working directory.
    let dest = if opts.dest.is_relative() {
        std::env::current_dir()
            .context("failed to determine current working directory to resolve relative --dest")?
            .join(&opts.dest)
    } else {
        opts.dest.clone()
    };
    let current_home = std::env::var("HOME").ok();
    validate_macos_restore_dest_path(&dest, current_home.as_deref())?;
    validate_macos_dest_not_overlapping_inputs(
        &dest,
        &opts.repo,
        &opts.password_file,
        opts.cache_dir.as_deref(),
    )?;

    let mut repo = ResticRepo::new(
        runner,
        &opts.repo,
        &opts.password_file,
        opts.cache_dir.clone(),
    )
    .with_no_lock(true)
    .with_tuning(tuning);
    // C14: Avoid populating `~/Library/Caches/restic` during `--dry-run` when `--cache-dir` is unset.
    if opts.dry_run && opts.cache_dir.is_none() {
        repo = repo.with_no_cache(true);
    }
    // L4: When resolving `"latest"`, capture the matched SnapshotInfo in one `restic snapshots`
    // call so `meta_dir:` tag discovery reuses it without a second `restic snapshots --json` call.
    let (effective_snapshot, cached_meta_dir_tag, tag_already_resolved) =
        if opts.snapshot.trim().eq_ignore_ascii_case("latest") {
            let (id, info) = repo.resolve_snapshot_info(&opts.snapshot, opts.host.as_deref())?;
            let tag = info.as_ref().and_then(snapshot_info_meta_dir_tag);
            (id, tag, true)
        } else {
            (opts.snapshot.trim().to_string(), None, false)
        };

    // Stage ONLY small metadata files into a temporary directory so `--dry-run` neither pollutes
    // `dest` nor extracts multi-GB `volume_archives` into `/tmp`.
    let small_stage = tempfile::tempdir()
        .context("failed to create temporary metadata staging directory")?;
    let (meta_dir_in_snap, staged_meta_root) = stage_small_metadata_with_tag(
        &repo,
        &effective_snapshot,
        opts.host.as_deref(),
        opts.meta_dir.as_deref(),
        small_stage.path(),
        cached_meta_dir_tag.as_deref(),
        tag_already_resolved,
    )?;

    let manifest_raw = fs::read_to_string(staged_meta_root.join("manifest.json"))
        .context("failed to read staged manifest.json")?;
    let manifest: Manifest =
        serde_json::from_str(&manifest_raw).context("failed to parse manifest.json")?;

    let snap_arch_lower = manifest.arch.trim().to_ascii_lowercase();
    if opts.force_amd64 && !matches!(snap_arch_lower.as_str(), "x86_64" | "amd64" | "") {
        bail!(
            "--force-amd64 is only valid when migrating from an x86_64/amd64 snapshot (snapshot arch is '{}'); \
             do not force amd64 images onto non-x86_64 physical database volumes",
            manifest.arch
        );
    }

    let apk_world = fs::read_to_string(staged_meta_root.join("apk-world.txt")).ok();
    let host_services_json = fs::read_to_string(staged_meta_root.join("host-services.json")).ok();
    let compose_src =
        fs::read_to_string(staged_meta_root.join("docker").join("docker-compose.generated.yml"))
            .ok();

    let includes = build_selective_includes(&manifest, &opts.extra_includes);

    // Detect cross-architecture migration (e.g. Alpine x86_64 -> Apple Silicon arm64).
    let host_arch = runner
        .run(&CommandSpec::new("uname").arg("-m").timeout_secs(30))
        .ok()
        .filter(|o| o.success())
        .map(|o| o.stdout.trim().to_string())
        .unwrap_or_default();

    let cross_arch = is_cross_arch(&manifest.arch, &host_arch);
    let allow_cross_arch_auto_start =
        cross_arch && opts.force_amd64 && matches!(snap_arch_lower.as_str(), "x86_64" | "amd64");
    let skip_start_for_cross_arch = cross_arch && !allow_cross_arch_auto_start;

    let mut compose_warnings = Vec::new();
    if cross_arch {
        if allow_cross_arch_auto_start {
            if compose_src.is_some() {
                compose_warnings.push(format!(
                    "cross-architecture migration ({} -> {}): injected `platform: linux/amd64` into compose services",
                    manifest.arch, host_arch
                ));
            }
        } else {
            compose_warnings.push(format!(
                "cross-architecture migration detected without --force-amd64: skipped automatic 'docker compose up -d' \
                 to prevent {host_arch} database images from corrupting {} physical data volumes; review MIGRATION_REPORT.md \
                 and either re-run with --force-amd64 or initialize databases from meta/db_dumps/*.sql",
                manifest.arch
            ));
        }
    }

    let local_build_images = compose_src
        .as_deref()
        .map(detect_local_build_images)
        .unwrap_or_default();
    for (svc, img) in &local_build_images {
        compose_warnings.push(format!(
            "service '{svc}' uses locally built image '{img}' which may require `docker compose build`"
        ));
    }

    let fs_root = dest.join("fs");
    let meta_dest = dest.join("meta");
    let report_path = dest.join("MIGRATION_REPORT.md");

    let remapped_compose = if let Some(ref raw_yaml) = compose_src {
        let (yaml, mut warnings) = remap_compose_for_macos(
            raw_yaml,
            &fs_root,
            opts.force_amd64,
            &manifest.excluded_docker_volumes,
        )?;
        compose_warnings.append(&mut warnings);
        Some(yaml)
    } else {
        None
    };

    let has_linux_incompatible_compose = has_linux_incompatible_compose_warnings(&compose_warnings);
    let skip_start_for_linux_incompat = has_linux_incompatible_compose && !opts.no_start;
    if skip_start_for_linux_incompat {
        compose_warnings.push(
            "skipped automatic 'docker compose up -d' because docker-compose.macos.yml contains \
             Linux-only host `devices:` or `macvlan`/`ipvlan` network drivers; edit \
             docker-compose.macos.yml before running `docker compose up -d`"
                .to_string(),
        );
    }

    let planned_compose_path = remapped_compose
        .as_ref()
        .map(|_| dest.join("docker-compose.macos.yml"));

    // M10 / C9: Validate `<dest>`, `<dest>/fs`, and `<dest>/meta` eligibility BEFORE `--dry-run`
    // returns or multi-GB downloads start.
    validate_restore_dest_and_fs_eligible(&dest, &fs_root, &meta_dest)?;
    validate_meta_dest_eligible(&meta_dest)?;

    // C4: Warn when `--dest` is outside macOS Docker Desktop's default File Sharing roots if
    // Docker compose services with bind mounts will be generated.
    if planned_compose_path.is_some()
        && cfg!(target_os = "macos")
        && !is_under_macos_docker_default_share_root(&dest)
    {
        compose_warnings.push(format!(
            "--dest '{}' is outside macOS Docker Desktop default File Sharing roots (/Users, /Volumes, /tmp, /private, /var/folders); add it in Docker Desktop -> Settings -> Resources -> File Sharing before running `docker compose up -d`",
            dest.display()
        ));
    }

    if opts.dry_run {
        info!(
            snapshot = %effective_snapshot,
            source_os = %manifest.source_os.as_str(),
            dest = %dest.display(),
            includes = ?includes,
            "dry-run macOS restore plan prepared; destination and Docker were not modified"
        );
        return Ok(MacOsRestoreSummary {
            source_os: manifest.source_os,
            dest,
            extracted_paths: includes,
            imported_volumes: Vec::new(),
            compose_path: planned_compose_path,
            compose_warnings,
            containers_started: false,
            report_path,
            dry_run: true,
        });
    }

    // M10: Run Pass-1 Docker volume conflict / in-use container preflight BEFORE creating `<dest>`
    // or downloading multi-GB `restic restore` payloads.
    let vol_preflight =
        preflight_docker_volumes(runner, &manifest.named_volumes, opts.overwrite_volumes)?;

    drop(small_stage);

    fs::create_dir_all(&fs_root)
        .with_context(|| format!("failed to create '{}'", fs_root.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // M11: Tighten `<dest>` itself to `0700` (in addition to `<dest>/fs` and `<dest>/meta`)
        // so `docker-compose.macos.yml` / `MIGRATION_REPORT.md` / staging dirs are never readable
        // by other local users.
        for dir_to_lock in [&dest, &fs_root] {
            if let Err(err) = fs::set_permissions(dir_to_lock, fs::Permissions::from_mode(0o700)) {
                warn!(
                    path = %dir_to_lock.display(),
                    error = %err,
                    "failed to set 0700 permissions on restore directory"
                );
            }
        }
    }

    // C14: Check available disk space on `--dest` BEFORE extracting multi-GB `meta/` (including
    // `docker/volume_archives/*.tar`) rather than after.
    match crate::lock::available_space_gib(&dest) {
        Ok(avail_gib) => {
            if avail_gib < 2 {
                warn!(
                    dest = %dest.display(),
                    available_gib = avail_gib,
                    "low free disk space on macOS restore destination (< 2 GiB)"
                );
            } else {
                info!(
                    dest = %dest.display(),
                    available_gib = avail_gib,
                    "verified available disk space on macOS restore destination"
                );
            }
        }
        Err(err) => {
            warn!(
                dest = %dest.display(),
                error = %err,
                "could not determine available disk space on macOS restore destination"
            );
        }
    }

    // Extract full meta_dir (including Brewfile, db_dumps, volume_archives) into a staging
    // directory inside `dest` (same filesystem) and move into `<dest>/meta` via O(1) rename.
    let full_meta_stage = tempfile::tempdir_in(&dest).with_context(|| {
        format!(
            "failed to create metadata staging directory inside '{}'",
            dest.display()
        )
    })?;
    let escaped_meta_include = escape_restic_pattern(&meta_dir_in_snap);
    repo.restore(
        &effective_snapshot,
        full_meta_stage.path(),
        std::slice::from_ref(&escaped_meta_include),
    )
    .with_context(|| {
        format!(
            "failed to restore full metadata directory '{meta_dir_in_snap}' from snapshot '{effective_snapshot}'"
        )
    })?;

    let full_meta_root = locate_staged_meta_root(full_meta_stage.path(), &meta_dir_in_snap)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "manifest.json missing after full restore of metadata directory '{meta_dir_in_snap}'"
            )
        })?;
    move_dir_into_place(&full_meta_root, &meta_dest)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&meta_dest, fs::Permissions::from_mode(0o700)) {
            warn!(
                path = %meta_dest.display(),
                error = %err,
                "failed to set 0700 permissions on restored metadata directory"
            );
        }
        // C12: Recursively tighten permissions on `db_dumps/` and `docker/` even when
        // `move_dir_into_place` took the O(1) `fs::rename` fast path.
        tighten_restored_meta_permissions(&meta_dest);
    }
    drop(full_meta_stage);

    // Eliminate unnecessary/duplicate volume downloads (including unmounted anonymous 64-hex volumes):
    // - If `manifest.named_volumes` is empty or every named volume already has a restored `.tar`
    //   archive under `<dest>/meta/docker/volume_archives/`, skip restoring `{docker_root}/volumes`.
    // - Otherwise, strip the whole `{docker_root}/volumes` directory and restore ONLY
    //   `{docker_root}/volumes/{missing_vol}` for each named volume missing its `.tar` archive.
    let docker_volumes_dir = normalize_docker_volumes_dir(&manifest.docker_root_dir);
    let mut effective_includes = includes;
    let non_empty_volumes: Vec<&str> = manifest
        .named_volumes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    // H4: Confine `archive_dir` inside `meta_dest` and reject symlinks before checking/removing.
    let archive_dir = resolve_path_confined_under_root(&meta_dest, "/docker/volume_archives")?;
    if non_empty_volumes.is_empty() {
        let before_len = effective_includes.len();
        effective_includes.retain(|p| p != &docker_volumes_dir);
        if effective_includes.len() < before_len {
            info!(
                docker_volumes_dir = %docker_volumes_dir,
                "no Docker named volumes recorded in manifest; skipping Docker volumes directory extraction"
            );
        }
    } else {
        let mut missing_tar_volumes: Vec<&str> = Vec::new();
        for &vol in &non_empty_volumes {
            let safe_vol = sanitize_archive_stem(vol);
            let candidate_tar = archive_dir.join(format!("{safe_vol}.tar"));
            let is_regular_tar = fs::symlink_metadata(&candidate_tar)
                .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink());
            if !is_regular_tar {
                missing_tar_volumes.push(vol);
            }
        }

        if missing_tar_volumes.is_empty() {
            let before_len = effective_includes.len();
            effective_includes.retain(|p| p != &docker_volumes_dir);
            if effective_includes.len() < before_len {
                info!(
                    volume_count = non_empty_volumes.len(),
                    docker_volumes_dir = %docker_volumes_dir,
                    "all Docker named volumes are covered by meta/docker/volume_archives/*.tar; \
                     skipping duplicate Docker volumes directory extraction"
                );
            }
        } else {
            let before_len = effective_includes.len();
            effective_includes.retain(|p| p != &docker_volumes_dir);
            if effective_includes.len() < before_len {
                for vol in &missing_tar_volumes {
                    if validate_docker_volume_name(vol).is_ok() {
                        let sub_path = format!("{docker_volumes_dir}/{vol}");
                        if !effective_includes.contains(&sub_path) {
                            effective_includes.push(sub_path);
                        }
                    }
                }
                info!(
                    missing_tar_count = missing_tar_volumes.len(),
                    total_volumes = non_empty_volumes.len(),
                    docker_volumes_dir = %docker_volumes_dir,
                    "narrowed Docker volumes extraction to only named volume(s) missing `.tar` archives"
                );
            }
        }
    }

    if !effective_includes.is_empty() {
        let mut excludes: Vec<String> = if manifest.source_os.is_linux() {
            vec![
                "/etc/shadow".to_string(),
                "/etc/gshadow".to_string(),
                "/etc/shadow-".to_string(),
                "/etc/gshadow-".to_string(),
            ]
        } else {
            Vec::new()
        };
        // H14d: Exclude `meta_dir_in_snap` from the `<dest>/fs` pass (already restored into
        // `<dest>/meta`) unless explicitly requested in `--include`, avoiding 2x download/storage
        // and leftover uncleaned plaintext `db_dumps`/`containers-inspect.json`.
        let norm_meta_in_snap = normalize_posix_path(&meta_dir_in_snap);
        let explicitly_requested_meta = opts
            .extra_includes
            .iter()
            .any(|p| path_is_same_or_under(&norm_meta_in_snap, p));
        if !norm_meta_in_snap.is_empty()
            && norm_meta_in_snap != "/"
            && !explicitly_requested_meta
            && !excludes.contains(&norm_meta_in_snap)
        {
            excludes.push(norm_meta_in_snap);
        }

        // H7: Escape Restic glob metacharacters (`\`, `*`, `?`, `[`) in literal paths so
        // directories like `/Users/alice/Documents/[2025]` match literally.
        let escaped_includes: Vec<String> = effective_includes
            .iter()
            .map(|p| escape_restic_pattern(p))
            .collect();
        let escaped_excludes: Vec<String> = excludes
            .iter()
            .map(|p| escape_restic_pattern(p))
            .collect();

        let restore_res = repo.restore_with_excludes(
            &effective_snapshot,
            &fs_root,
            &escaped_includes,
            &escaped_excludes,
        );
        // M13: Re-apply 0700 to `<dest>/fs` AFTER `restic restore` (which resets the target dir's
        // permissions back to the backed-up `/` directory's 0755 mode in post-order).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(err) = fs::set_permissions(&fs_root, fs::Permissions::from_mode(0o700)) {
                warn!(
                    path = %fs_root.display(),
                    error = %err,
                    "failed to re-apply 0700 permissions on restored filesystem directory"
                );
            }
        }
        if let Err(err) = restore_res {
            let restore_err = err.context(format!(
                "failed to selectively restore {} path(s) into '{}'",
                effective_includes.len(),
                fs_root.display()
            ));
            compose_warnings.push(format!(
                "selective filesystem restore failed before volume import/startup: {restore_err:#}"
            ));
            let report_md = generate_migration_report(
                &manifest,
                &dest,
                &compose_warnings,
                &[],
                apk_world.as_deref(),
                host_services_json.as_deref(),
                (!host_arch.is_empty()).then_some(host_arch.as_str()),
                &local_build_images,
            );
            if let Err(write_err) = write_file_mode_0600(&report_path, &report_md) {
                warn!(
                    path = %report_path.display(),
                    error = %write_err,
                    "failed to write best-effort MIGRATION_REPORT.md after selective restore failure"
                );
            }
            return Err(restore_err);
        }
    }

    let vol_timeout = (opts.volume_timeout_secs > 0).then_some(opts.volume_timeout_secs);
    let vol_import = match import_named_volumes_with_preflight(
        runner,
        vol_preflight,
        &meta_dest,
        &fs_root,
        &manifest.docker_root_dir,
        &opts.helper_image,
        opts.overwrite_volumes,
        opts.cleanup_archives,
        vol_timeout,
    ) {
        Ok(res) => res,
        Err(vol_err) => {
            // C10: Write best-effort compose file & MIGRATION_REPORT.md even when volume import
            // fails partway so operators have full diagnostics and db_dumps instructions.
            compose_warnings.push(format!(
                "Docker named volume import failed before startup: {vol_err:#}"
            ));
            if let (Some(ref compose_path), Some(ref yaml)) =
                (&planned_compose_path, &remapped_compose)
            {
                let _ = write_file_mode_0600(compose_path, yaml);
            }
            let report_md = generate_migration_report(
                &manifest,
                &dest,
                &compose_warnings,
                &[],
                apk_world.as_deref(),
                host_services_json.as_deref(),
                (!host_arch.is_empty()).then_some(host_arch.as_str()),
                &local_build_images,
            );
            if let Err(write_err) = write_file_mode_0600(&report_path, &report_md) {
                warn!(
                    path = %report_path.display(),
                    error = %write_err,
                    "failed to write best-effort MIGRATION_REPORT.md after volume import failure"
                );
            }
            return Err(vol_err);
        }
    };
    let docker_ready = if !manifest.named_volumes.is_empty() {
        vol_import.docker_ready
    } else if planned_compose_path.is_some()
        && !opts.no_start
        && !skip_start_for_cross_arch
        && !skip_start_for_linux_incompat
    {
        runner
            .run(&CommandSpec::new("docker").arg("info").timeout_secs(30))
            .map(|o| o.success())
            .unwrap_or(false)
    } else {
        true
    };

    let imported_volumes = vol_import.imported;
    let has_empty_volumes = !vol_import.empty_volumes.is_empty();
    if has_empty_volumes {
        // C10: Surface volumes that had neither a `.tar` archive nor restored `_data` dir in
        // MIGRATION_REPORT.md and skip automatic `docker compose up -d` so databases do not
        // initialize blank data into empty volumes.
        compose_warnings.push(format!(
            "Docker named volume(s) {} were created EMPTY because neither a `.tar` archive nor a restored `_data` directory was found in the snapshot; \
             skipping automatic `docker compose up -d` so containers do not initialize blank databases (restore data or SQL dumps from meta/db_dumps/ before starting)",
            vol_import.empty_volumes.join(", ")
        ));
    }
    // H4: Only delete `archive_dir` when it is a real non-symlink directory confined under `meta_dest`.
    if opts.cleanup_archives
        && docker_ready
        && fs::symlink_metadata(&archive_dir)
            .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
    {
        fs::remove_dir_all(&archive_dir).with_context(|| {
            format!(
                "failed to remove restored Docker volume archives directory '{}'",
                archive_dir.display()
            )
        })?;
        info!(
            path = %archive_dir.display(),
            "removed restored Docker volume archives after successful import (--cleanup-archives)"
        );
    }

    if !vol_import.fs_fallback_volumes.is_empty() {
        compose_warnings.push(format!(
            "volume(s) {} fell back to restored Alpine `_data` directories instead of tar archives: \
             macOS non-root extraction does not preserve Linux UID/GID ownership (database or non-root containers \
             may fail with permission errors); configure `export_docker_volumes = \"always\"` on Alpine for future macOS migrations",
            vol_import.fs_fallback_volumes.join(", ")
        ));
    }

    if !docker_ready {
        compose_warnings.push(
            "Docker daemon is not running; skipped named volume import and 'docker compose up -d' (files and MIGRATION_REPORT.md were restored cleanly)".to_string(),
        );
    }

    if let (Some(ref compose_path), Some(ref yaml)) = (&planned_compose_path, &remapped_compose) {
        write_file_mode_0600(compose_path, yaml).with_context(|| {
            format!(
                "failed to write remapped compose file '{}'",
                compose_path.display()
            )
        })?;
    }

    // Write MIGRATION_REPORT.md BEFORE running `docker compose up -d` so operators always have
    // the full migration guide even if container startup fails.
    let report_md = generate_migration_report(
        &manifest,
        &dest,
        &compose_warnings,
        &imported_volumes,
        apk_world.as_deref(),
        host_services_json.as_deref(),
        (!host_arch.is_empty()).then_some(host_arch.as_str()),
        &local_build_images,
    );
    write_file_mode_0600(&report_path, &report_md)
        .with_context(|| format!("failed to write '{}'", report_path.display()))?;

    let mut containers_started = false;
    if let Some(ref compose_path) = planned_compose_path {
        if !opts.no_start
            && !skip_start_for_cross_arch
            && !skip_start_for_linux_incompat
            && !has_empty_volumes
            && docker_ready
        {
            let compose_str = compose_path.to_string_lossy().into_owned();
            let spec = CommandSpec::new("docker")
                .args(["compose", "-f", &compose_str, "up", "-d"])
                .stream_stderr(true)
                .timeout_secs(600);
            let out = runner.run(&spec).with_context(|| {
                format!("failed to execute `docker compose -f {compose_str} up -d`")
            })?;
            if !out.success() {
                bail!(
                    "docker compose up -d failed (exit {}): {}",
                    out.status_code,
                    out.stderr.trim()
                );
            }
            containers_started = true;
        }
    }

    Ok(MacOsRestoreSummary {
        source_os: manifest.source_os,
        dest,
        extracted_paths: effective_includes,
        imported_volumes,
        compose_path: planned_compose_path,
        compose_warnings,
        containers_started,
        report_path,
        dry_run: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{CommandOutput, MockRunner};

    #[test]
    fn test_remap_compose_for_macos_rewrites_binds_keeps_docker_sock_and_sets_platform() {
        let input = r#"
services:
  web:
    image: nginx:1.27-alpine
    restart: unless-stopped
    environment:
      - TZ=UTC
    volumes:
      - /srv/web/html:/usr/share/nginx/html:ro
      - /var/run/docker.sock:/var/run/docker.sock
      - /dev/bus/usb:/dev/bus/usb
      - web_data:/data
      - type: bind
        source: /etc/nginx/certs
        target: /certs
        read_only: true
      - type: bind
        source: /var/run/docker.sock
        target: /var/run/docker.sock
      - type: volume
        source: web_data
        target: /vol
    devices:
      - /dev/dri:/dev/dri:rwm
    network_mode: host
    labels:
      com.example.keep: "yes"
  pinned:
    image: redis:7-alpine
    platform: linux/arm64
    volumes:
      - /run/docker.sock:/run/docker.sock:ro
      - /opt/redis/conf:/usr/local/etc/redis
  empty_platform:
    image: alpine:3.20
    platform: ""
  null_platform:
    image: busybox:latest
    platform: null
volumes:
  web_data:
    external: true
"#;

        let fs_root = Path::new("/Users/alice/alpine-restore/fs");
        let (remapped, warnings) =
            remap_compose_for_macos(input, fs_root, true, &[]).expect("remap compose");

        let parsed: Value = serde_yaml::from_str(&remapped).expect("parse remapped yaml");
        let web = &parsed["services"]["web"];
        let web_vols = web["volumes"].as_sequence().unwrap();

        assert_eq!(
            web_vols[0].as_str(),
            Some("/Users/alice/alpine-restore/fs/srv/web/html:/usr/share/nginx/html:ro")
        );
        assert_eq!(
            web_vols[1].as_str(),
            Some("/var/run/docker.sock:/var/run/docker.sock")
        );
        assert_eq!(
            web_vols[2].as_str(),
            Some("/Users/alice/alpine-restore/fs/dev/bus/usb:/dev/bus/usb")
        );
        assert_eq!(web_vols[3].as_str(), Some("web_data:/data"));
        // Long-syntax bind mount rewritten; long-syntax docker.sock kept; long-syntax volume untouched
        assert_eq!(
            web_vols[4]["source"].as_str(),
            Some("/Users/alice/alpine-restore/fs/etc/nginx/certs")
        );
        assert_eq!(
            web_vols[5]["source"].as_str(),
            Some("/var/run/docker.sock")
        );
        assert_eq!(web_vols[6]["source"].as_str(), Some("web_data"));

        assert_eq!(web["platform"].as_str(), Some("linux/amd64"));
        assert_eq!(web["labels"]["com.example.keep"].as_str(), Some("yes"));
        assert_eq!(
            parsed["volumes"]["web_data"]["external"].as_bool(),
            Some(true)
        );

        // Existing non-empty platform is preserved, while empty/null platform gets linux/amd64
        let pinned = &parsed["services"]["pinned"];
        assert_eq!(pinned["platform"].as_str(), Some("linux/arm64"));
        assert_eq!(
            parsed["services"]["empty_platform"]["platform"].as_str(),
            Some("linux/amd64")
        );
        assert_eq!(
            parsed["services"]["null_platform"]["platform"].as_str(),
            Some("linux/amd64")
        );

        assert!(warnings.iter().any(|w| w.contains("/dev/dri")));
        assert!(warnings.iter().any(|w| w.contains("/dev/bus/usb")));
        assert!(warnings.iter().any(|w| w.contains("network_mode: host")));
        assert!(warnings.iter().any(|w| w.contains("/var/run/docker.sock")));
    }

    #[test]
    fn test_find_meta_dir_from_paths_rejects_unrelated_manifest_json() {
        let paths = vec![
            "/manifest.json".to_string(),
            "/system.json".to_string(),
            "/srv/web/node_modules/foo/manifest.json".to_string(),
            "/Users/alice/app/public/manifest.json".to_string(),
            "/var/backups/custom/meta/manifest.json".to_string(),
            "/var/backups/custom/meta/system.json".to_string(),
        ];

        assert_eq!(
            find_meta_dir_from_paths(&paths).as_deref(),
            Some("/var/backups/custom/meta")
        );

        // Unrelated manifest.json without sibling system.json must never match
        let only_unrelated = vec![
            "/srv/web/node_modules/foo/manifest.json".to_string(),
            "/Users/alice/app/public/manifest.json".to_string(),
        ];
        assert_eq!(find_meta_dir_from_paths(&only_unrelated), None);
    }

    #[test]
    fn test_map_apk_to_brew_maps_common_packages() {
        let world = "\
# Alpine world packages
alpine-base
nginx>=1.26.0
mysql=10.11.8-r0
mariadb
postgresql16>=16.2
postgresql15
nodejs~20
python3
redis
openssh
restic
unknown-alpine-pkg
git@community
";

        let mapped = map_apk_to_brew(world);
        assert_eq!(
            mapped,
            vec![
                "git",
                "mariadb",
                "nginx",
                "node",
                "openssh",
                "postgresql",
                "python3",
                "redis",
                "restic",
            ]
        );
    }

    #[test]
    fn test_generate_migration_report_alpine_source_and_macos_source() {
        let dest = Path::new("/Users/alice/restore");

        // 1. Alpine source report
        let alpine_manifest = Manifest {
            schema_version: 1,
            created_at: "2026-12-18T02:00:00Z".into(),
            source_os: TargetOs::Alpine,
            arch: "x86_64".into(),
            backup_mode: BackupMode::FullSystem,
            include_paths: vec![],
            docker_available: true,
            container_count: 2,
            named_volumes: vec!["pg_data".into()],
            bind_mount_sources: vec!["/srv/app".into()],
            compose_file_paths: vec!["/srv/app/docker-compose.yml".into()],
            has_brewfile: false,
            db_dumps: vec!["app_pg.sql".into()],
            docker_root_dir: "/var/lib/docker".into(),
            excluded_docker_volumes: vec![],
            running_volume_containers: std::collections::BTreeMap::new(),
        };
        let alpine_services = serde_json::to_string(&HostServicesInventory {
            openrc_services: vec!["docker".into(), "nginx".into()],
            local_d_scripts: vec!["/etc/local.d/10-fw.start".into()],
            brew_services: vec![],
            launchd_plists: vec![],
            crontabs: vec!["root: 0 3 * * * /usr/local/bin/alpine-vault backup".into()],
        })
        .unwrap();

        let alpine_report = generate_migration_report(
            &alpine_manifest,
            dest,
            &["service 'web' uses network_mode: host".into()],
            &["pg_data".into()],
            Some("nginx>=1.26\nnodejs\npostgresql16\n"),
            Some(&alpine_services),
            Some("arm64"),
            &[],
        );

        assert!(alpine_report.contains("Alpine Native Services & Packages Migration"));
        assert!(!alpine_report.contains("Homebrew One-Click Restore"));
        assert!(alpine_report.contains("APFS"));
        assert!(alpine_report.contains("Cross-Architecture Database Warning"));
        assert!(alpine_report.contains("/Users/alice/restore/fs/etc"));
        assert!(alpine_report.contains("/srv/app` -> `/Users/alice/restore/fs/srv/app"));
        assert!(alpine_report.contains("brew install nginx node postgresql"));
        assert!(alpine_report.contains("`docker`"));
        assert!(alpine_report.contains("/etc/local.d/10-fw.start"));
        assert!(alpine_report.contains("app_pg.sql"));
        assert!(alpine_report.contains("psql -U"));
        assert!(alpine_report.contains("network_mode: host"));

        // 2. macOS source report
        let macos_manifest = Manifest {
            schema_version: 1,
            created_at: "2026-12-18T03:00:00Z".into(),
            source_os: TargetOs::MacOs,
            arch: "arm64".into(),
            backup_mode: BackupMode::Directories,
            include_paths: vec!["/Users/alice/Projects".into()],
            docker_available: true,
            container_count: 1,
            named_volumes: vec!["redis_data".into()],
            bind_mount_sources: vec![],
            compose_file_paths: vec![],
            has_brewfile: true,
            db_dumps: vec![],
            docker_root_dir: "/var/lib/docker".into(),
            excluded_docker_volumes: vec![],
            running_volume_containers: std::collections::BTreeMap::new(),
        };
        let macos_services = serde_json::to_string(&HostServicesInventory {
            openrc_services: vec![],
            local_d_scripts: vec![],
            brew_services: vec!["postgresql@16".into(), "redis".into()],
            launchd_plists: vec!["/Users/alice/Library/LaunchAgents/com.app.plist".into()],
            crontabs: vec![],
        })
        .unwrap();

        let macos_report = generate_migration_report(
            &macos_manifest,
            dest,
            &[],
            &["redis_data".into()],
            None,
            Some(&macos_services),
            Some("arm64"),
            &[],
        );

        assert!(macos_report.contains("Homebrew One-Click Restore"));
        assert!(!macos_report.contains("Alpine Native Services & Packages Migration"));
        assert!(!macos_report.contains("Cross-Architecture Database Warning"));
        assert!(macos_report.contains("brew bundle --file=\"/Users/alice/restore/meta/Brewfile\""));
        assert!(macos_report.contains("brew services start postgresql@16"));
        assert!(macos_report.contains("brew services start redis"));
        assert!(macos_report.contains("com.app.plist"));
    }

    struct MacOsRestoreMockRunner {
        inner: MockRunner,
        manifest: Manifest,
        meta_dir_posix: String,
        compose_yaml: Option<String>,
        tar_volumes: Vec<String>,
        fs_fallback_volumes: Vec<String>,
    }

    impl CommandRunner for MacOsRestoreMockRunner {
        fn run(&self, spec: &CommandSpec) -> Result<CommandOutput> {
            let out = self.inner.run(spec)?;
            if spec.program == "restic"
                && spec.args.iter().any(|a| a == "restore")
                && out.success()
            {
                if let Some(pos) = spec.args.iter().position(|a| a == "--target") {
                    if let Some(target_dir) = spec.args.get(pos + 1) {
                        let target_path = Path::new(target_dir);
                        let expected_manifest_inc = format!("{}/manifest.json", self.meta_dir_posix);
                        let is_small_meta_restore =
                            spec.args.iter().any(|a| a == &expected_manifest_inc);
                        let is_full_meta_restore = spec
                            .args
                            .windows(2)
                            .any(|w| w[0] == "--include" && w[1] == self.meta_dir_posix);

                        if is_small_meta_restore || is_full_meta_restore {
                            let meta_root =
                                join_snapshot_rel_path(target_path, &self.meta_dir_posix)?;
                            fs::create_dir_all(meta_root.join("docker"))?;
                            fs::write(
                                meta_root.join("manifest.json"),
                                serde_json::to_string_pretty(&self.manifest)?,
                            )?;
                            fs::write(meta_root.join("apk-world.txt"), "nginx\nredis\n")?;
                            if let Some(ref yaml) = self.compose_yaml {
                                fs::write(
                                    meta_root.join("docker/docker-compose.generated.yml"),
                                    yaml,
                                )?;
                            }
                            // Only full meta restore materializes large volume archives
                            if is_full_meta_restore {
                                fs::create_dir_all(meta_root.join("docker/volume_archives"))?;
                                for vol in &self.tar_volumes {
                                    fs::write(
                                        meta_root
                                            .join("docker/volume_archives")
                                            .join(format!("{vol}.tar")),
                                        b"fake-tar",
                                    )?;
                                }
                            }
                        } else if !spec.args.iter().any(|a| a.ends_with("/manifest.json")) {
                            for vol in &self.fs_fallback_volumes {
                                fs::create_dir_all(
                                    target_path
                                        .join("var/lib/docker/volumes")
                                        .join(vol)
                                        .join("_data"),
                                )?;
                            }
                        }
                    }
                }
            }
            Ok(out)
        }

        fn which(&self, program: &str) -> bool {
            self.inner.which(program)
        }
    }

    #[test]
    fn test_run_restore_macos_dry_run_relative_dest_and_full_flow_writes_report_before_compose_up()
    {
        let dir = tempfile::tempdir().unwrap();
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret").unwrap();

        let manifest = Manifest {
            schema_version: 1,
            created_at: "2026-12-18T02:00:00Z".into(),
            source_os: TargetOs::Alpine,
            arch: "x86_64".into(),
            backup_mode: BackupMode::FullSystem,
            include_paths: vec!["/opt/custom".into()],
            docker_available: true,
            container_count: 1,
            named_volumes: vec!["tar_vol".into(), "fs_vol".into()],
            bind_mount_sources: vec!["/srv/web".into()],
            compose_file_paths: vec![],
            has_brewfile: false,
            db_dumps: vec![],
            docker_root_dir: "/var/lib/docker".into(),
            excluded_docker_volumes: vec![],
            running_volume_containers: std::collections::BTreeMap::new(),
        };

        let compose_yaml = r#"
services:
  web:
    image: nginx:alpine
    volumes:
      - /srv/web:/usr/share/nginx/html
      - tar_vol:/data1
      - fs_vol:/data2
"#;

        // 1. Dry-run with relative `--dest` resolves to absolute path without creating dest,
        //    falls back to `restic ls` safely requiring BOTH manifest.json and system.json,
        //    and only requests small metadata files (never full meta_dir).
        let rel_dest = PathBuf::from("relative_dry_restore_dir");
        let dry_inner = MockRunner::new();
        dry_inner.push_response(
            "restic --no-cache --no-lock ls -- latest",
            CommandOutput::ok(
                "/srv/node_modules/x/manifest.json\n/custom/meta/manifest.json\n/custom/meta/system.json\n/etc/hosts\n",
            ),
        );
        dry_inner.push_response("uname -m", CommandOutput::ok("arm64\n"));
        let dry_runner = MacOsRestoreMockRunner {
            inner: dry_inner.clone(),
            manifest: manifest.clone(),
            meta_dir_posix: "/custom/meta".into(),
            compose_yaml: Some(compose_yaml.into()),
            tar_volumes: vec!["tar_vol".into()],
            fs_fallback_volumes: vec!["fs_vol".into()],
        };
        let dry_summary = run_restore_macos(
            &dry_runner,
            &MacOsRestoreOptions {
                repo: "/tmp/repo".into(),
                password_file: pw_file.to_string_lossy().into_owned(),
                dest: rel_dest.clone(),
                snapshot: "latest".into(),
                host: None,
                meta_dir: None,
                cache_dir: None,
                cleanup_archives: false,
                force_amd64: true,
                no_start: false,
                dry_run: true,
                helper_image: DEFAULT_HELPER_IMAGE.into(),
                overwrite_volumes: false,
                volume_timeout_secs: 0,
                extra_includes: vec![],
            },
        )
        .unwrap();

        assert!(dry_summary.dry_run);
        assert!(dry_summary.dest.is_absolute(), "relative --dest must resolve to absolute path");
        assert!(dry_summary.dest.ends_with(&rel_dest));
        assert!(!dry_summary.dest.exists(), "dry-run must not create dest");
        assert!(!dry_summary.containers_started);
        assert!(dry_inner.calls().iter().all(|c| c.program != "docker"));
        // Verify dry-run never requested full `/custom/meta` directory (only small files)
        assert!(dry_inner
            .calls()
            .iter()
            .all(|c| !c.args.iter().any(|a| a == "/custom/meta")));

        // 2. Fast-path uses DEFAULT_META_DIR without calling `restic ls`, imports tar + _data volumes,
        //    and writes MIGRATION_REPORT.md BEFORE `docker compose up -d` (verified when compose up fails!).
        let fail_up_dest = dir.path().join("fail_up_dest");
        let fail_up_inner = MockRunner::new();
        fail_up_inner.push_response("uname -m", CommandOutput::ok("arm64\n"));
        fail_up_inner.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        fail_up_inner.push_response(
            "docker volume inspect tar_vol",
            CommandOutput::err(1, "Error: No such volume: tar_vol"),
        );
        fail_up_inner.push_response(
            "docker volume inspect fs_vol",
            CommandOutput::err(1, "Error: No such volume: fs_vol"),
        );
        fail_up_inner.push_response(
            format!(
                "docker compose -f {} up -d",
                fail_up_dest.join("docker-compose.macos.yml").display()
            ),
            CommandOutput::err(1, "port 80 already allocated"),
        );
        let fail_up_runner = MacOsRestoreMockRunner {
            inner: fail_up_inner.clone(),
            manifest: manifest.clone(),
            meta_dir_posix: DEFAULT_META_DIR.into(),
            compose_yaml: Some(compose_yaml.into()),
            tar_volumes: vec!["tar_vol".into()],
            fs_fallback_volumes: vec!["fs_vol".into()],
        };
        let err = run_restore_macos(
            &fail_up_runner,
            &MacOsRestoreOptions {
                repo: "/tmp/repo".into(),
                password_file: pw_file.to_string_lossy().into_owned(),
                dest: fail_up_dest.clone(),
                snapshot: "latest".into(),
                host: None,
                meta_dir: None,
                cache_dir: None,
                cleanup_archives: false,
                force_amd64: true,
                no_start: false,
                dry_run: false,
                helper_image: DEFAULT_HELPER_IMAGE.into(),
                overwrite_volumes: false,
                volume_timeout_secs: 0,
                extra_includes: vec![],
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("docker compose up -d failed"));
        // Even though `docker compose up -d` failed, MIGRATION_REPORT.md & compose file MUST exist!
        assert!(fail_up_dest.join("MIGRATION_REPORT.md").is_file());
        assert!(fail_up_dest.join("docker-compose.macos.yml").is_file());
        assert!(fail_up_dest.join("meta/manifest.json").is_file());
        // Fast-path must NOT invoke `restic ls`
        assert!(fail_up_inner
            .calls()
            .iter()
            .all(|c| !(c.program == "restic" && c.args.iter().any(|a| a == "ls"))));

        // 3. Successful real run verifies custom helper_image, tar import, _data fallback import,
        //    shadow file excludes for Linux source, and compose startup
        let real_dest = dir.path().join("real_dest");
        let real_inner = MockRunner::new();
        real_inner.push_response("uname -m", CommandOutput::ok("arm64\n"));
        real_inner.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        real_inner.push_response(
            "docker volume inspect tar_vol",
            CommandOutput::err(1, "Error: No such volume: tar_vol"),
        );
        real_inner.push_response(
            "docker volume inspect fs_vol",
            CommandOutput::err(1, "Error: No such volume: fs_vol"),
        );
        let real_runner = MacOsRestoreMockRunner {
            inner: real_inner.clone(),
            manifest,
            meta_dir_posix: DEFAULT_META_DIR.into(),
            compose_yaml: Some(compose_yaml.into()),
            tar_volumes: vec!["tar_vol".into()],
            fs_fallback_volumes: vec!["fs_vol".into()],
        };
        let summary = run_restore_macos(
            &real_runner,
            &MacOsRestoreOptions {
                repo: "/tmp/repo".into(),
                password_file: pw_file.to_string_lossy().into_owned(),
                dest: real_dest.clone(),
                snapshot: "latest".into(),
                host: None,
                meta_dir: None,
                cache_dir: None,
                cleanup_archives: false,
                force_amd64: true,
                no_start: false,
                dry_run: false,
                helper_image: "registry.local/alpine:3.20".into(),
                overwrite_volumes: false,
                volume_timeout_secs: 0,
                extra_includes: vec!["/data/extra".into()],
            },
        )
        .unwrap();

        assert!(!summary.dry_run);
        assert_eq!(summary.source_os, TargetOs::Alpine);
        assert_eq!(
            summary.imported_volumes,
            vec!["tar_vol".to_string(), "fs_vol".to_string()]
        );
        assert!(summary.containers_started);
        assert!(real_dest.join("docker-compose.macos.yml").is_file());
        assert!(real_dest.join("MIGRATION_REPORT.md").is_file());
        assert!(real_dest.join("meta/manifest.json").is_file());

        let calls = real_inner.calls();
        assert!(calls
            .iter()
            .filter(|c| c.program == "restic")
            .all(|c| c.args.contains(&"--no-lock".to_string())));
        assert!(calls.iter().any(|c| {
            c.program == "docker"
                && c.args.contains(&"registry.local/alpine:3.20".to_string())
                && c.args.contains(&"-i".to_string())
                && c.args
                    .iter()
                    .any(|a| a.contains("tar $TAR_OWNER -xpf - -C /dst"))
        }));
        assert!(calls.iter().any(|c| {
            c.program == "docker"
                && c.args.contains(&"registry.local/alpine:3.20".to_string())
                && c.args.contains(&"cp -a /src/. /dst/".to_string())
        }));
        assert!(calls.iter().any(|c| {
            c.program == "restic"
                && c.args.contains(&"--exclude".to_string())
                && c.args.contains(&"/etc/shadow".to_string())
        }));
        assert!(calls.iter().any(|c| {
            c.program == "docker"
                && c.args.first().map(String::as_str) == Some("compose")
                && c.stream_stderr
        }));
    }

    #[test]
    fn test_import_named_volumes_refuses_existing_without_overwrite_flag() {
        let dir = tempfile::tempdir().unwrap();
        let meta_dest = dir.path().join("meta");
        let fs_root = dir.path().join("fs");
        let archive_dir = meta_dest.join("docker/volume_archives");
        fs::create_dir_all(&archive_dir).unwrap();
        fs::write(archive_dir.join("pg_data.tar"), b"fake-tar").unwrap();

        // 1. Existing volume without --overwrite-volumes MUST fail cleanly before touching data
        let mock_refuse = MockRunner::new();
        mock_refuse.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        mock_refuse.push_response(
            "docker volume inspect pg_data",
            CommandOutput::ok("[{\"Name\":\"pg_data\"}]"),
        );

        let err = import_named_volumes(
            &mock_refuse,
            &["pg_data".to_string()],
            &meta_dest,
            &fs_root,
            "/var/lib/docker",
            "alpine:latest",
            false,
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("already exists") && msg.contains("--overwrite-volumes"),
            "unexpected error: {msg}"
        );
        // Must not run `docker run` when refusing
        assert!(mock_refuse
            .calls()
            .iter()
            .all(|c| !(c.program == "docker" && c.args.first().map(String::as_str) == Some("run"))));

        // 2. Existing volume WITH --overwrite-volumes checks `docker ps` then wipes /dst before extracting tar
        let mock_overwrite = MockRunner::new();
        mock_overwrite.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        mock_overwrite.push_response(
            "docker volume inspect pg_data",
            CommandOutput::ok("[{\"Name\":\"pg_data\"}]"),
        );
        mock_overwrite.push_response(
            "docker ps -q --filter volume=pg_data",
            CommandOutput::ok(""),
        );

        let imported = import_named_volumes(
            &mock_overwrite,
            &["pg_data".to_string()],
            &meta_dest,
            &fs_root,
            "/var/lib/docker",
            "my-mirror/alpine:3.20",
            true,
        )
        .unwrap();
        assert_eq!(imported.imported, vec!["pg_data".to_string()]);
        assert!(imported.fs_fallback_volumes.is_empty());
        let calls = mock_overwrite.calls();
        assert!(calls.iter().any(|c| {
            c.program == "docker"
                && c.args.contains(&"my-mirror/alpine:3.20".to_string())
                && c.args.contains(&"-i".to_string())
                && c.args.iter().any(|a| {
                    a.contains("tar $TAR_OWNER -xpf - -C \"$STAGE\"")
                        && a.contains("find /dst -maxdepth 1 ! -path /dst ! -path \"$STAGE\" -exec rm -rf -- {} +")
                })
        }));
    }

    #[test]
    fn test_build_selective_includes_adds_app_dirs_for_alpine_full_system_and_extra_includes() {
        let alpine_full = Manifest {
            schema_version: 1,
            created_at: "2026-12-19T02:00:00Z".into(),
            source_os: TargetOs::Alpine,
            arch: "x86_64".into(),
            backup_mode: BackupMode::FullSystem,
            include_paths: vec![],
            docker_available: true,
            container_count: 1,
            named_volumes: vec![],
            bind_mount_sources: vec!["/srv/app".into()],
            compose_file_paths: vec![],
            has_brewfile: false,
            db_dumps: vec![],
            docker_root_dir: "/var/lib/docker".into(),
            excluded_docker_volumes: vec![],
            running_volume_containers: std::collections::BTreeMap::new(),
        };

        let includes = build_selective_includes(
            &alpine_full,
            &["/var/custom".to_string(), "/srv/app/".to_string()],
        );
        for expected in [
            "/srv/app",
            "/var/custom",
            "/srv",
            "/opt",
            "/var/www",
            "/home",
            "/var/lib/docker/volumes",
            "/etc",
        ] {
            assert!(
                includes.iter().any(|p| p == expected),
                "expected '{expected}' in {includes:?}"
            );
        }
        // Duplicates normalized and removed
        assert_eq!(includes.iter().filter(|p| p.as_str() == "/srv/app").count(), 1);

        // macOS snapshot must NOT auto-add Linux full-system dirs
        let macos_manifest = Manifest {
            source_os: TargetOs::MacOs,
            backup_mode: BackupMode::Directories,
            include_paths: vec!["/Users/alice/Projects".into()],
            bind_mount_sources: vec![],
            ..alpine_full
        };
        let mac_includes =
            build_selective_includes(&macos_manifest, &["/Users/alice/Docs".to_string()]);
        assert_eq!(
            mac_includes,
            vec![
                "/Users/alice/Projects".to_string(),
                "/Users/alice/Docs".to_string()
            ]
        );
    }

    #[test]
    fn test_detect_local_build_images_and_cross_arch_db_warning_in_report() {
        let compose_yaml = r#"
services:
  web:
    image: nginx:1.27-alpine
  db:
    image: postgres:16-alpine
  api:
    image: myproj-api:latest
  worker:
    image: localhost/custom-worker:v2
  legacy:
    image: sha256:0123456789abcdef0123456789abcdef
  frontend:
    image: myapp_local:dev
  registry_ok:
    image: ghcr.io/org/service-api:1.2.3
"#;

        let local_imgs = detect_local_build_images(compose_yaml);
        assert_eq!(
            local_imgs,
            vec![
                ("api".to_string(), "myproj-api:latest".to_string()),
                (
                    "worker".to_string(),
                    "localhost/custom-worker:v2".to_string()
                ),
                (
                    "legacy".to_string(),
                    "sha256:0123456789abcdef0123456789abcdef".to_string()
                ),
                ("frontend".to_string(), "myapp_local:dev".to_string()),
            ]
        );

        let manifest = Manifest {
            schema_version: 1,
            created_at: "2026-12-19T02:00:00Z".into(),
            source_os: TargetOs::Alpine,
            arch: "x86_64".into(),
            backup_mode: BackupMode::FullSystem,
            include_paths: vec![],
            docker_available: true,
            container_count: 4,
            named_volumes: vec!["pg_data".into()],
            bind_mount_sources: vec!["/srv/myproj".into()],
            compose_file_paths: vec!["/srv/myproj/docker-compose.yml".into()],
            has_brewfile: false,
            db_dumps: vec!["pg_all.sql".into()],
            docker_root_dir: "/var/lib/docker".into(),
            excluded_docker_volumes: vec![],
            running_volume_containers: std::collections::BTreeMap::new(),
        };

        let report = generate_migration_report(
            &manifest,
            Path::new("/Users/alice/restore"),
            &[],
            &["pg_data".into()],
            None,
            None,
            Some("arm64"),
            &local_imgs,
        );

        assert!(report.contains("Cross-Architecture Database Warning"));
        assert!(report.contains("glibc collation"));
        assert!(report.contains("meta/db_dumps/*.sql"));
        assert!(report.contains("Locally Built / Unpullable Container Images"));
        assert!(report.contains("docker compose build"));
        assert!(report.contains("myproj-api:latest"));
        assert!(report.contains("/srv/myproj/docker-compose.yml"));
        assert!(report.contains("APFS"));
    }

    #[test]
    fn test_import_named_volumes_preflights_all_volumes_before_creating_any() {
        let dir = tempfile::tempdir().unwrap();
        let meta_dest = dir.path().join("meta");
        let fs_root = dir.path().join("fs");
        let archive_dir = meta_dest.join("docker/volume_archives");
        fs::create_dir_all(&archive_dir).unwrap();
        fs::write(archive_dir.join("vol_a.tar"), b"fake-tar-a").unwrap();
        fs::write(archive_dir.join("vol_b.tar"), b"fake-tar-b").unwrap();

        let mock = MockRunner::new();
        mock.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        // vol_a does NOT exist, but vol_b ALREADY exists
        mock.push_response(
            "docker volume inspect vol_a",
            CommandOutput::err(1, "Error: No such volume: vol_a"),
        );
        mock.push_response(
            "docker volume inspect vol_b",
            CommandOutput::ok("[{\"Name\":\"vol_b\"}]"),
        );

        let err = import_named_volumes(
            &mock,
            &["vol_a".to_string(), "vol_b".to_string()],
            &meta_dest,
            &fs_root,
            "/var/lib/docker",
            "alpine:latest",
            false,
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("vol_b"), "expected vol_b in error: {msg}");
        assert!(
            msg.contains("--overwrite-volumes"),
            "expected --overwrite-volumes hint in error: {msg}"
        );

        // Pre-flight MUST reject before calling `docker volume create vol_a` or any `docker run`
        let calls = mock.calls();
        assert!(
            calls.iter().all(|c| !(c.program == "docker"
                && c.args.first().map(String::as_str) == Some("volume")
                && c.args.get(1).map(String::as_str) == Some("create"))),
            "docker volume create must NEVER be called when a later volume conflicts: {calls:?}"
        );
        assert!(
            calls.iter().all(|c| !(c.program == "docker"
                && c.args.first().map(String::as_str) == Some("run"))),
            "docker run must NEVER be called when pre-flight fails: {calls:?}"
        );
    }

    #[test]
    fn test_run_restore_macos_cross_arch_without_force_amd64_skips_compose_up() {
        let dir = tempfile::tempdir().unwrap();
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret").unwrap();
        let dest = dir.path().join("cross_arch_dest");

        let manifest = Manifest {
            schema_version: 1,
            created_at: "2026-12-20T02:00:00Z".into(),
            source_os: TargetOs::Alpine,
            arch: "x86_64".into(),
            backup_mode: BackupMode::FullSystem,
            include_paths: vec![],
            docker_available: true,
            container_count: 1,
            named_volumes: vec!["pg_data".into()],
            bind_mount_sources: vec!["/srv/app".into()],
            compose_file_paths: vec!["/srv/app/docker-compose.yml".into()],
            has_brewfile: false,
            db_dumps: vec!["pg_all.sql".into()],
            docker_root_dir: "/var/lib/docker".into(),
            excluded_docker_volumes: vec![],
            running_volume_containers: std::collections::BTreeMap::new(),
        };

        let compose_yaml = r#"
services:
  db:
    image: postgres:16-alpine
    volumes:
      - pg_data:/var/lib/postgresql/data
      - /srv/app:/app
"#;

        let inner = MockRunner::new();
        inner.push_response("uname -m", CommandOutput::ok("arm64\n"));
        inner.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        inner.push_response(
            "docker volume inspect pg_data",
            CommandOutput::err(1, "Error: No such volume: pg_data"),
        );

        let runner = MacOsRestoreMockRunner {
            inner: inner.clone(),
            manifest,
            meta_dir_posix: DEFAULT_META_DIR.into(),
            compose_yaml: Some(compose_yaml.into()),
            tar_volumes: vec![],
            fs_fallback_volumes: vec!["pg_data".into()],
        };

        let summary = run_restore_macos(
            &runner,
            &MacOsRestoreOptions {
                repo: "/tmp/repo".into(),
                password_file: pw_file.to_string_lossy().into_owned(),
                dest: dest.clone(),
                snapshot: "latest".into(),
                host: None,
                meta_dir: None,
                cache_dir: None,
                cleanup_archives: false,
                force_amd64: false,
                no_start: false,
                dry_run: false,
                helper_image: DEFAULT_HELPER_IMAGE.into(),
                overwrite_volumes: false,
                volume_timeout_secs: 0,
                extra_includes: vec![],
            },
        )
        .expect("cross-arch restore without --force-amd64 should succeed safely without starting");

        assert!(!summary.containers_started);
        assert_eq!(summary.imported_volumes, vec!["pg_data".to_string()]);

        // Verify `docker compose ... up -d` was NEVER invoked
        let calls = inner.calls();
        assert!(
            calls.iter().all(|c| !(c.program == "docker"
                && c.args.first().map(String::as_str) == Some("compose"))),
            "docker compose up -d must be skipped on cross-arch without --force-amd64: {calls:?}"
        );

        // Verify prominent cross-arch skip warning AND `_data` UID/GID fallback warning
        assert!(
            summary.compose_warnings.iter().any(|w| {
                w.contains("skipped automatic 'docker compose up -d'")
                    && w.contains("--force-amd64")
                    && w.contains("meta/db_dumps/*.sql")
            }),
            "missing cross-arch skip warning: {:?}",
            summary.compose_warnings
        );
        assert!(
            summary.compose_warnings.iter().any(|w| {
                w.contains("pg_data")
                    && w.contains("UID/GID")
                    && w.contains("export_docker_volumes = \"always\"")
            }),
            "missing _data UID/GID ownership warning: {:?}",
            summary.compose_warnings
        );

        // Verify MIGRATION_REPORT.md contains both warnings and the original compose file reminder
        let report = fs::read_to_string(dest.join("MIGRATION_REPORT.md")).unwrap();
        assert!(report.contains("skipped automatic 'docker compose up -d'"));
        assert!(report.contains("export_docker_volumes = \"always\""));
        assert!(report.contains("/srv/app/docker-compose.yml"));
        assert!(report.contains("Original Compose File References"));
    }

    #[test]
    fn test_restore_macos_skips_var_lib_docker_volumes_when_tar_archives_cover_all_volumes() {
        let dir = tempfile::tempdir().unwrap();
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret").unwrap();
        let dest = dir.path().join("dedup_dest");
        let cache_dir = dir.path().join("restic-cache");

        let manifest = Manifest {
            schema_version: 1,
            created_at: "2026-12-20T02:00:00Z".into(),
            source_os: TargetOs::Alpine,
            arch: "x86_64".into(),
            backup_mode: BackupMode::FullSystem,
            include_paths: vec![],
            docker_available: true,
            container_count: 1,
            named_volumes: vec!["vol_a".into(), "vol_b".into()],
            bind_mount_sources: vec!["/srv/web".into()],
            compose_file_paths: vec![],
            has_brewfile: false,
            db_dumps: vec![],
            docker_root_dir: "/var/lib/docker".into(),
            excluded_docker_volumes: vec![],
            running_volume_containers: std::collections::BTreeMap::new(),
        };

        let inner = MockRunner::new();
        inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        inner.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        inner.push_response(
            "docker volume inspect vol_a",
            CommandOutput::err(1, "No such volume"),
        );
        inner.push_response(
            "docker volume inspect vol_b",
            CommandOutput::err(1, "No such volume"),
        );

        let runner = MacOsRestoreMockRunner {
            inner: inner.clone(),
            manifest,
            meta_dir_posix: DEFAULT_META_DIR.into(),
            compose_yaml: None,
            tar_volumes: vec!["vol_a".into(), "vol_b".into()],
            fs_fallback_volumes: vec![],
        };

        let summary = run_restore_macos(
            &runner,
            &MacOsRestoreOptions {
                repo: "/tmp/repo".into(),
                password_file: pw_file.to_string_lossy().into_owned(),
                dest: dest.clone(),
                snapshot: "latest".into(),
                host: None,
                meta_dir: None,
                cache_dir: Some(cache_dir.to_string_lossy().into_owned()),
                cleanup_archives: true,
                force_amd64: false,
                no_start: true,
                dry_run: false,
                helper_image: DEFAULT_HELPER_IMAGE.into(),
                overwrite_volumes: false,
                volume_timeout_secs: 0,
                extra_includes: vec![],
            },
        )
        .expect("restore should succeed");

        assert_eq!(
            summary.imported_volumes,
            vec!["vol_a".to_string(), "vol_b".to_string()]
        );
        assert!(
            !summary
                .extracted_paths
                .iter()
                .any(|p| p == "/var/lib/docker/volumes"),
            "extracted_paths must not include /var/lib/docker/volumes when all volumes have tar archives: {:?}",
            summary.extracted_paths
        );

        let calls = inner.calls();
        // Verify fs_root restore did NOT pass `--include /var/lib/docker/volumes`
        let fs_restore = calls
            .iter()
            .find(|c| {
                c.program == "restic"
                    && c.args.contains(&"restore".to_string())
                    && c.args.contains(&"--exclude".to_string())
            })
            .expect("expected fs_root restic restore call");
        assert!(!fs_restore
            .args
            .iter()
            .any(|a| a == "/var/lib/docker/volumes"));
        // Verify `--cache-dir` was passed to restic
        assert!(fs_restore.args.contains(&"--cache-dir".to_string()));
        // Verify `--cleanup-archives` removed `<dest>/meta/docker/volume_archives/`
        assert!(!dest.join("meta/docker/volume_archives").exists());
    }

    #[test]
    fn test_restore_macos_skips_compose_up_gracefully_when_docker_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret").unwrap();
        let dest = dir.path().join("docker_offline_dest");

        let manifest = Manifest {
            schema_version: 1,
            created_at: "2026-12-20T02:00:00Z".into(),
            source_os: TargetOs::Alpine,
            arch: "x86_64".into(),
            backup_mode: BackupMode::FullSystem,
            include_paths: vec![],
            docker_available: true,
            container_count: 1,
            named_volumes: vec!["app_data".into()],
            bind_mount_sources: vec!["/srv/app".into()],
            compose_file_paths: vec![],
            has_brewfile: false,
            db_dumps: vec![],
            docker_root_dir: "/var/lib/docker".into(),
            excluded_docker_volumes: vec![],
            running_volume_containers: std::collections::BTreeMap::new(),
        };

        let compose_yaml = "services:\n  web:\n    image: nginx:alpine\n";

        let inner = MockRunner::new();
        inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        inner.push_response(
            "docker info",
            CommandOutput::err(1, "Cannot connect to the Docker daemon"),
        );

        let runner = MacOsRestoreMockRunner {
            inner: inner.clone(),
            manifest,
            meta_dir_posix: DEFAULT_META_DIR.into(),
            compose_yaml: Some(compose_yaml.into()),
            tar_volumes: vec!["app_data".into()],
            fs_fallback_volumes: vec![],
        };

        let summary = run_restore_macos(
            &runner,
            &MacOsRestoreOptions {
                repo: "/tmp/repo".into(),
                password_file: pw_file.to_string_lossy().into_owned(),
                dest: dest.clone(),
                snapshot: "latest".into(),
                host: None,
                meta_dir: None,
                cache_dir: None,
                cleanup_archives: true,
                force_amd64: false,
                no_start: false,
                dry_run: false,
                helper_image: DEFAULT_HELPER_IMAGE.into(),
                overwrite_volumes: false,
                volume_timeout_secs: 0,
                extra_includes: vec![],
            },
        )
        .expect("restore should succeed gracefully when Docker daemon is offline");

        assert!(!summary.containers_started);
        assert!(summary.imported_volumes.is_empty());
        assert!(dest.join("MIGRATION_REPORT.md").is_file());
        assert!(dest.join("docker-compose.macos.yml").is_file());
        // Archives must be preserved when Docker was offline and import was skipped
        assert!(dest.join("meta/docker/volume_archives/app_data.tar").is_file());
        assert!(
            summary.compose_warnings.iter().any(|w| {
                w.contains("Docker daemon is not running")
                    && w.contains("skipped named volume import and 'docker compose up -d'")
            }),
            "expected offline Docker warning in {:?}",
            summary.compose_warnings
        );
        assert!(
            inner.calls().iter().all(|c| !(c.program == "docker"
                && c.args.first().map(String::as_str) == Some("compose"))),
            "docker compose must not be invoked when Docker daemon is offline"
        );
    }

    #[test]
    fn test_restore_macos_rejects_force_amd64_on_arm64_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret").unwrap();
        let dest = dir.path().join("reverse_arch_dest");

        for arm_arch in ["aarch64", "arm64"] {
            let manifest = Manifest {
                schema_version: 1,
                created_at: "2026-12-20T02:00:00Z".into(),
                source_os: TargetOs::Alpine,
                arch: arm_arch.into(),
                backup_mode: BackupMode::FullSystem,
                include_paths: vec![],
                docker_available: true,
                container_count: 1,
                named_volumes: vec!["pg_data".into()],
                bind_mount_sources: vec![],
                compose_file_paths: vec![],
                has_brewfile: false,
                db_dumps: vec![],
                docker_root_dir: "/var/lib/docker".into(),
                excluded_docker_volumes: vec![],
                running_volume_containers: std::collections::BTreeMap::new(),
            };

            let inner = MockRunner::new();
            inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
            let runner = MacOsRestoreMockRunner {
                inner,
                manifest,
                meta_dir_posix: DEFAULT_META_DIR.into(),
                compose_yaml: None,
                tar_volumes: vec![],
                fs_fallback_volumes: vec![],
            };

            let err = run_restore_macos(
                &runner,
                &MacOsRestoreOptions {
                    repo: "/tmp/repo".into(),
                    password_file: pw_file.to_string_lossy().into_owned(),
                    dest: dest.clone(),
                    snapshot: "latest".into(),
                    host: None,
                    meta_dir: None,
                    cache_dir: None,
                    cleanup_archives: false,
                    force_amd64: true,
                    no_start: false,
                    dry_run: false,
                    helper_image: DEFAULT_HELPER_IMAGE.into(),
                    overwrite_volumes: false,
                    volume_timeout_secs: 0,
                    extra_includes: vec![],
                },
            )
            .unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("--force-amd64 is only valid when migrating from an x86_64/amd64 snapshot")
                    && msg.contains(arm_arch),
                "unexpected error for arch '{arm_arch}': {msg}"
            );
        }
    }

    #[test]
    fn test_import_named_volumes_refuses_overwrite_when_volume_in_use_by_running_container() {
        let dir = tempfile::tempdir().unwrap();
        let meta_dest = dir.path().join("meta");
        let fs_root = dir.path().join("fs");
        let archive_dir = meta_dest.join("docker/volume_archives");
        fs::create_dir_all(&archive_dir).unwrap();
        fs::write(archive_dir.join("pg_data.tar"), b"fake-tar").unwrap();

        let mock = MockRunner::new();
        mock.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        mock.push_response(
            "docker volume inspect pg_data",
            CommandOutput::ok("[{\"Name\":\"pg_data\"}]"),
        );
        mock.push_response(
            "docker ps -q --filter volume=pg_data",
            CommandOutput::ok("deadbeef1234\n"),
        );

        let err = import_named_volumes(
            &mock,
            &["pg_data".to_string()],
            &meta_dest,
            &fs_root,
            "/var/lib/docker",
            "alpine:latest",
            true,
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("in use") && msg.contains("deadbeef1234"),
            "unexpected error: {msg}"
        );
        assert!(mock
            .calls()
            .iter()
            .all(|c| !(c.program == "docker" && c.args.first().map(String::as_str) == Some("run"))));

        // Also verify named container cleanup (`docker rm -f alpine-vault-vol-imp-...`) on import failure
        let mock_fail = MockRunner::new();
        mock_fail.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        mock_fail.push_response(
            "docker volume inspect pg_data",
            CommandOutput::err(1, "No such volume"),
        );
        mock_fail.push_response(
            "docker image inspect alpine:latest",
            CommandOutput::ok("[{\"Id\":\"sha256:abc\"}]"),
        );
        mock_fail.push_response("docker volume create pg_data", CommandOutput::ok("pg_data\n"));
        mock_fail.push_response("docker", CommandOutput::err(1, "tar extraction failed"));
        mock_fail.push_response("docker", CommandOutput::ok(""));
        mock_fail.push_response("docker volume rm pg_data", CommandOutput::ok("pg_data\n"));

        let fail_err = import_named_volumes(
            &mock_fail,
            &["pg_data".to_string()],
            &meta_dest,
            &fs_root,
            "/var/lib/docker",
            "alpine:latest",
            false,
        )
        .unwrap_err();
        assert!(fail_err.to_string().contains("tar import failed"));
        let fail_calls = mock_fail.calls();
        assert!(fail_calls.iter().any(|c| {
            c.program == "docker"
                && c.args.first().map(String::as_str) == Some("run")
                && c.args.iter().any(|a| a.starts_with("alpine-vault-vol-imp-"))
        }));
        assert!(fail_calls.iter().any(|c| {
            c.program == "docker"
                && c.args.first().map(String::as_str) == Some("rm")
                && c.args.get(1).map(String::as_str) == Some("-f")
                && c.args
                    .get(2)
                    .is_some_and(|a| a.starts_with("alpine-vault-vol-imp-"))
                && c.ignore_shutdown
                && c.timeout_secs == Some(15)
        }));
    }

    #[test]
    fn test_remap_compose_warns_on_macvlan_and_ipvlan_drivers() {
        let yaml = r#"
services:
  app:
    image: nginx:alpine
networks:
  lan_macvlan:
    driver: macvlan
  vlan_ip:
    driver: ipvlan
  ok_net:
    driver: bridge
"#;
        let (_remapped, warnings) =
            remap_compose_for_macos(yaml, Path::new("/Users/alice/restore/fs"), false, &[])
                .expect("remap should succeed");
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("lan_macvlan") && w.contains("macvlan")),
            "expected macvlan warning in {warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("vlan_ip") && w.contains("ipvlan")),
            "expected ipvlan warning in {warnings:?}"
        );
        assert!(
            !warnings.iter().any(|w| w.contains("ok_net")),
            "bridge network must not produce macvlan/ipvlan warning: {warnings:?}"
        );
    }

    #[test]
    fn test_build_selective_includes_uses_custom_docker_root_dir() {
        let custom_manifest = Manifest {
            schema_version: 1,
            created_at: "2026-12-21T02:00:00Z".into(),
            source_os: TargetOs::Alpine,
            arch: "x86_64".into(),
            backup_mode: BackupMode::FullSystem,
            include_paths: vec![],
            docker_available: true,
            container_count: 1,
            named_volumes: vec!["db_data".into()],
            bind_mount_sources: vec![],
            compose_file_paths: vec![],
            has_brewfile: false,
            db_dumps: vec![],
            docker_root_dir: "/mnt/data/docker/".into(),
            excluded_docker_volumes: vec![],
            running_volume_containers: std::collections::BTreeMap::new(),
        };

        let includes = build_selective_includes(&custom_manifest, &[]);
        assert!(
            includes.contains(&"/mnt/data/docker/volumes".to_string()),
            "expected custom docker volumes dir in {includes:?}"
        );
        assert!(
            !includes.contains(&"/var/lib/docker/volumes".to_string()),
            "default /var/lib/docker/volumes must not be added when custom docker_root_dir is set: {includes:?}"
        );

        // Empty docker_root_dir falls back cleanly to /var/lib/docker/volumes
        let fallback_manifest = Manifest {
            docker_root_dir: "  ".into(),
            ..custom_manifest
        };
        let fallback_includes = build_selective_includes(&fallback_manifest, &[]);
        assert!(fallback_includes.contains(&"/var/lib/docker/volumes".to_string()));
    }

    #[test]
    fn test_import_named_volumes_cleans_up_newly_created_volume_on_import_error() {
        let dir = tempfile::tempdir().unwrap();
        let meta_dest = dir.path().join("meta");
        let fs_root = dir.path().join("fs");
        let archive_dir = meta_dest.join("docker/volume_archives");
        fs::create_dir_all(&archive_dir).unwrap();
        fs::write(archive_dir.join("new_vol.tar"), b"corrupt-tar").unwrap();

        // 1. Newly created volume: helper image missing -> pre-pulled, volume created, tar fails ->
        //    newly created volume is removed via `docker volume rm new_vol` (ignore_shutdown=true).
        let mock_new = MockRunner::new();
        mock_new.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        mock_new.push_response(
            "docker volume inspect new_vol",
            CommandOutput::err(1, "No such volume"),
        );
        mock_new.push_response(
            "docker image inspect alpine:latest",
            CommandOutput::err(1, "No such image"),
        );
        mock_new.push_response("docker pull alpine:latest", CommandOutput::ok("Pulled\n"));
        mock_new.push_response("docker volume create new_vol", CommandOutput::ok("new_vol\n"));
        mock_new.push_response("docker", CommandOutput::err(1, "tar: short read"));
        mock_new.push_response("docker", CommandOutput::ok(""));
        mock_new.push_response("docker volume rm new_vol", CommandOutput::ok("new_vol\n"));

        let err = import_named_volumes(
            &mock_new,
            &["new_vol".to_string()],
            &meta_dest,
            &fs_root,
            "/var/lib/docker",
            "alpine:latest",
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("tar import failed"));

        let calls = mock_new.calls();
        // Verify helper image was inspected (15s timeout) and pulled (streaming stderr) BEFORE volume create
        let pull_idx = calls
            .iter()
            .position(|c| {
                c.program == "docker"
                    && c.args == vec!["pull", "alpine:latest"]
                    && c.stream_stderr
            })
            .expect("expected streaming docker pull for missing helper image");
        let create_idx = calls
            .iter()
            .position(|c| c.program == "docker" && c.args == vec!["volume", "create", "new_vol"])
            .expect("expected docker volume create");
        assert!(pull_idx < create_idx, "helper pull must run before creating any volume");

        assert!(
            calls.iter().any(|c| {
                c.program == "docker"
                    && c.args == vec!["volume", "rm", "new_vol"]
                    && c.ignore_shutdown
            }),
            "newly created volume must be removed on import error: {calls:?}"
        );

        // 2. Pre-existing volume with --overwrite-volumes: import failure must NOT run `docker volume rm`
        let mock_existing = MockRunner::new();
        mock_existing.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        mock_existing.push_response(
            "docker volume inspect new_vol",
            CommandOutput::ok("[{\"Name\":\"new_vol\"}]"),
        );
        mock_existing.push_response(
            "docker ps -q --filter volume=new_vol",
            CommandOutput::ok(""),
        );
        mock_existing.push_response(
            "docker image inspect alpine:latest",
            CommandOutput::ok("[{\"Id\":\"sha256:abc\"}]"),
        );
        mock_existing.push_response("docker", CommandOutput::err(1, "tar: short read"));
        mock_existing.push_response("docker", CommandOutput::ok(""));

        let err2 = import_named_volumes(
            &mock_existing,
            &["new_vol".to_string()],
            &meta_dest,
            &fs_root,
            "/var/lib/docker",
            "alpine:latest",
            true,
        )
        .unwrap_err();
        assert!(err2.to_string().contains("tar import failed"));
        assert!(
            mock_existing
                .calls()
                .iter()
                .all(|c| !(c.program == "docker"
                    && c.args.first().map(String::as_str) == Some("volume")
                    && c.args.get(1).map(String::as_str) == Some("rm"))),
            "pre-existing volume must NOT be removed on overwrite error"
        );
    }

    #[test]
    fn test_remap_compose_converts_excluded_volumes_from_external_to_managed() {
        let yaml = r#"
services:
  app:
    image: nginx:alpine
    volumes:
      - pg_data:/var/lib/postgresql/data
      - scratch_cache:/cache
volumes:
  pg_data:
    external: true
  scratch_cache:
    external: true
"#;
        let excluded = vec!["scratch_cache".to_string()];
        let (remapped, warnings) = remap_compose_for_macos(
            yaml,
            Path::new("/Users/alice/restore/fs"),
            false,
            &excluded,
        )
        .expect("remap should succeed");

        let parsed: Value = serde_yaml::from_str(&remapped).expect("parse remapped yaml");
        // Non-excluded volume keeps external: true
        assert_eq!(parsed["volumes"]["pg_data"]["external"].as_bool(), Some(true));
        // Excluded volume loses external: true and becomes Compose-managed { name: scratch_cache }
        assert!(parsed["volumes"]["scratch_cache"]["external"].is_null());
        assert_eq!(
            parsed["volumes"]["scratch_cache"]["name"].as_str(),
            Some("scratch_cache")
        );
        assert!(
            warnings.iter().any(|w| {
                w.contains("scratch_cache")
                    && w.contains("external: true")
                    && w.contains("Compose-managed empty volumes")
            }),
            "expected excluded volume conversion note in {warnings:?}"
        );
    }

    #[test]
    fn test_build_selective_includes_filters_dangerous_root_and_virtual_bind_sources() {
        let manifest = Manifest {
            schema_version: 1,
            created_at: "2026-12-22T02:00:00Z".into(),
            source_os: TargetOs::Alpine,
            arch: "x86_64".into(),
            backup_mode: BackupMode::Directories,
            include_paths: vec![],
            docker_available: true,
            container_count: 1,
            named_volumes: vec![],
            bind_mount_sources: vec![
                "/".into(),
                "/proc".into(),
                "/proc/sys".into(),
                "/sys".into(),
                "/sys/fs/cgroup".into(),
                "/dev".into(),
                "/dev/dri".into(),
                "/run".into(),
                "/tmp".into(),
                "/srv/app".into(),
                "/data/uploads".into(),
            ],
            compose_file_paths: vec![],
            has_brewfile: false,
            db_dumps: vec![],
            docker_root_dir: "/var/lib/docker".into(),
            excluded_docker_volumes: vec![],
            running_volume_containers: std::collections::BTreeMap::new(),
        };

        let includes = build_selective_includes(&manifest, &[]);
        for forbidden in [
            "/",
            "/proc",
            "/proc/sys",
            "/sys",
            "/sys/fs/cgroup",
            "/dev",
            "/dev/dri",
            "/run",
            "/tmp",
        ] {
            assert!(
                !includes.iter().any(|p| p == forbidden),
                "dangerous bind source '{forbidden}' must be filtered out: {includes:?}"
            );
        }
        assert!(includes.contains(&"/srv/app".to_string()));
        assert!(includes.contains(&"/data/uploads".to_string()));
    }

    #[test]
    fn test_remap_compose_escapes_dollar_in_remapped_dest_and_skips_compose_up_on_devices_or_macvlan()
    {
        // 1. Dollar sign escaping in remapped --dest and bind source (both short & long syntax),
        //    without double-escaping `$$` already produced by generate_compose_from_inspect.
        let yaml = r#"
services:
  web:
    image: nginx:alpine
    volumes:
      - /srv/app/$$prod:/usr/share/nginx/html:ro
      - /srv/$raw:/raw
      - type: bind
        source: /etc/certs/$tls
        target: /certs
    devices:
      - /dev/dri:/dev/dri:rwm
networks:
  lan_net:
    driver: macvlan
"#;
        let fs_root = Path::new("/Users/alice/my$restore/fs");
        let (remapped, warnings) =
            remap_compose_for_macos(yaml, fs_root, false, &[]).expect("remap should succeed");
        let parsed: Value = serde_yaml::from_str(&remapped).expect("parse remapped yaml");
        let vols = parsed["services"]["web"]["volumes"].as_sequence().unwrap();
        assert_eq!(
            vols[0].as_str(),
            Some("/Users/alice/my$$restore/fs/srv/app/$$prod:/usr/share/nginx/html:ro")
        );
        assert_eq!(
            vols[1].as_str(),
            Some("/Users/alice/my$$restore/fs/srv/$$raw:/raw")
        );
        assert_eq!(
            vols[2]["source"].as_str(),
            Some("/Users/alice/my$$restore/fs/etc/certs/$$tls")
        );
        assert!(has_linux_incompatible_compose_warnings(&warnings));

        // 2. Full run_restore_macos skips `docker compose up -d` when devices: or macvlan detected
        let dir = tempfile::tempdir().unwrap();
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret").unwrap();
        let dest = dir.path().join("incompat_dest");

        let manifest = Manifest {
            schema_version: 1,
            created_at: "2026-12-22T02:00:00Z".into(),
            source_os: TargetOs::Alpine,
            arch: "x86_64".into(),
            backup_mode: BackupMode::FullSystem,
            include_paths: vec![],
            docker_available: true,
            container_count: 1,
            named_volumes: vec![],
            bind_mount_sources: vec!["/srv/app".into()],
            compose_file_paths: vec![],
            has_brewfile: false,
            db_dumps: vec![],
            docker_root_dir: "/var/lib/docker".into(),
            excluded_docker_volumes: vec![],
            running_volume_containers: std::collections::BTreeMap::new(),
        };

        let inner = MockRunner::new();
        inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        inner.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));

        let runner = MacOsRestoreMockRunner {
            inner: inner.clone(),
            manifest,
            meta_dir_posix: DEFAULT_META_DIR.into(),
            compose_yaml: Some(yaml.into()),
            tar_volumes: vec![],
            fs_fallback_volumes: vec![],
        };

        let summary = run_restore_macos(
            &runner,
            &MacOsRestoreOptions {
                repo: "/tmp/repo".into(),
                password_file: pw_file.to_string_lossy().into_owned(),
                dest: dest.clone(),
                snapshot: "latest".into(),
                host: None,
                meta_dir: None,
                cache_dir: None,
                cleanup_archives: false,
                force_amd64: false,
                no_start: false,
                dry_run: false,
                helper_image: DEFAULT_HELPER_IMAGE.into(),
                overwrite_volumes: false,
                volume_timeout_secs: 0,
                extra_includes: vec![],
            },
        )
        .expect("restore should succeed while skipping incompatible compose up");

        assert!(!summary.containers_started);
        assert!(
            summary.compose_warnings.iter().any(|w| {
                w.contains("skipped automatic 'docker compose up -d'")
                    && w.contains("docker-compose.macos.yml")
            }),
            "expected linux-incompat skip warning: {:?}",
            summary.compose_warnings
        );
        assert!(
            inner.calls().iter().all(|c| !(c.program == "docker"
                && c.args.first().map(String::as_str) == Some("compose"))),
            "docker compose up -d must not run when devices/macvlan detected"
        );
    }

    #[test]
    fn test_move_dir_into_place_refuses_to_wipe_unrelated_non_empty_meta_dir() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("staged_meta");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("manifest.json"), "{}").unwrap();

        // 1. Existing non-empty directory WITHOUT manifest.json -> MUST refuse and preserve files!
        let unrelated_dst = dir.path().join("unrelated_meta");
        fs::create_dir_all(&unrelated_dst).unwrap();
        fs::write(unrelated_dst.join("important_user_file.txt"), "do-not-delete").unwrap();

        let err = move_dir_into_place(&src, &unrelated_dst).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("refusing to delete existing non-empty directory")
                && msg.contains("manifest.json"),
            "unexpected error: {msg}"
        );
        assert!(
            unrelated_dst.join("important_user_file.txt").is_file(),
            "unrelated user file must remain untouched"
        );

        // 2. Existing previous alpine-vault meta directory WITH `.alpine-vault-meta` marker -> allowed to replace
        let prev_meta = dir.path().join("prev_meta");
        fs::create_dir_all(&prev_meta).unwrap();
        fs::write(prev_meta.join(".alpine-vault-meta"), "alpine-vault-meta-v1\n").unwrap();
        fs::write(prev_meta.join("manifest.json"), "{\"old\":true}").unwrap();
        move_dir_into_place(&src, &prev_meta).expect("replacing previous meta dir should succeed");
        assert_eq!(
            fs::read_to_string(prev_meta.join("manifest.json")).unwrap(),
            "{}"
        );

        // 3. Also verify fail-fast on wrong password in stage_small_metadata (1 restic call!)
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "wrong").unwrap();
        let auth_mock = MockRunner::new();
        auth_mock.push_response(
            "restic",
            CommandOutput::err(1, "Fatal: wrong password or no key found"),
        );
        let auth_repo = ResticRepo::new(&auth_mock, "/tmp/repo", pw_file.to_string_lossy(), None)
            .with_no_lock(true);
        let stage = tempfile::tempdir().unwrap();
        let auth_err =
            stage_small_metadata(&auth_repo, "abc12345", None, Some("/custom/meta"), stage.path())
                .unwrap_err();
        assert!(auth_err.to_string().contains("wrong password"));
        assert_eq!(
            auth_mock.calls().len(),
            1,
            "must fail fast on wrong password without falling through to other metadata paths"
        );
    }

    #[test]
    fn test_restore_macos_includes_only_missing_volume_subdirs_when_partial_tar_archives_exist() {
        let dir = tempfile::tempdir().unwrap();
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret").unwrap();
        let dest = dir.path().join("partial_tar_dest");

        let manifest = Manifest {
            schema_version: 1,
            created_at: "2026-12-22T02:00:00Z".into(),
            source_os: TargetOs::Alpine,
            arch: "x86_64".into(),
            backup_mode: BackupMode::FullSystem,
            include_paths: vec![],
            docker_available: true,
            container_count: 2,
            named_volumes: vec!["vol_tar".into(), "vol_missing".into()],
            bind_mount_sources: vec!["/srv/app".into()],
            compose_file_paths: vec![],
            has_brewfile: false,
            db_dumps: vec![],
            docker_root_dir: "/mnt/docker".into(),
            excluded_docker_volumes: vec![],
            running_volume_containers: std::collections::BTreeMap::new(),
        };

        let inner = MockRunner::new();
        inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        inner.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        inner.push_response(
            "docker volume inspect vol_tar",
            CommandOutput::err(1, "No such volume"),
        );
        inner.push_response(
            "docker volume inspect vol_missing",
            CommandOutput::err(1, "No such volume"),
        );

        let runner = MacOsRestoreMockRunner {
            inner: inner.clone(),
            manifest,
            meta_dir_posix: DEFAULT_META_DIR.into(),
            compose_yaml: None,
            tar_volumes: vec!["vol_tar".into()],
            fs_fallback_volumes: vec![],
        };

        let summary = run_restore_macos(
            &runner,
            &MacOsRestoreOptions {
                repo: "/tmp/repo".into(),
                password_file: pw_file.to_string_lossy().into_owned(),
                dest: dest.clone(),
                snapshot: "latest".into(),
                host: None,
                meta_dir: None,
                cache_dir: None,
                cleanup_archives: false,
                force_amd64: false,
                no_start: true,
                dry_run: false,
                helper_image: DEFAULT_HELPER_IMAGE.into(),
                overwrite_volumes: false,
                volume_timeout_secs: 0,
                extra_includes: vec![],
            },
        )
        .expect("partial tar restore should succeed");

        assert!(
            !summary
                .extracted_paths
                .iter()
                .any(|p| p == "/mnt/docker/volumes"),
            "whole /mnt/docker/volumes must be stripped when partial tar archives exist: {:?}",
            summary.extracted_paths
        );
        assert!(
            summary
                .extracted_paths
                .iter()
                .any(|p| p == "/mnt/docker/volumes/vol_missing"),
            "missing volume subdir must be included granularly: {:?}",
            summary.extracted_paths
        );
        assert!(
            !summary
                .extracted_paths
                .iter()
                .any(|p| p == "/mnt/docker/volumes/vol_tar"),
            "tar-covered volume must NOT be re-extracted from volumes dir: {:?}",
            summary.extracted_paths
        );

        // Verify restic restore call received `--include /mnt/docker/volumes/vol_missing` and NOT `/mnt/docker/volumes`
        let calls = inner.calls();
        let fs_restore = calls
            .iter()
            .find(|c| {
                c.program == "restic"
                    && c.args.contains(&"restore".to_string())
                    && c.args.contains(&"--exclude".to_string())
            })
            .expect("expected fs_root restic restore call");
        assert!(!fs_restore.args.iter().any(|a| a == "/mnt/docker/volumes"));
        assert!(fs_restore
            .args
            .iter()
            .any(|a| a == "/mnt/docker/volumes/vol_missing"));
    }

    #[test]
    fn test_is_dangerous_bind_mount_source_filters_run_and_tmp_subpaths() {
        for dangerous in [
            "/",
            "/proc",
            "/proc/1/fd",
            "/sys",
            "/sys/fs/cgroup",
            "/dev",
            "/dev/null",
            "/run",
            "/run/docker.sock",
            "/run/mysqld",
            "/tmp",
            "/tmp/cache",
            "/tmp/build/out",
        ] {
            assert!(
                is_dangerous_bind_mount_source(dangerous),
                "expected '{dangerous}' to be filtered as dangerous bind mount source"
            );
        }

        for safe in [
            "/srv/app",
            "/opt/data",
            "/var/www",
            "/running/service",
            "/tmpfs_data",
            "/etc/nginx",
        ] {
            assert!(
                !is_dangerous_bind_mount_source(safe),
                "expected '{safe}' to be allowed as safe bind mount source"
            );
        }

        let manifest = Manifest {
            schema_version: 1,
            created_at: "2026-12-22T02:00:00Z".into(),
            source_os: TargetOs::Alpine,
            arch: "x86_64".into(),
            backup_mode: BackupMode::Directories,
            include_paths: vec![],
            docker_available: true,
            container_count: 1,
            named_volumes: vec![],
            bind_mount_sources: vec![
                "/run/docker.sock".into(),
                "/run/php/php-fpm.sock".into(),
                "/tmp/scratch".into(),
                "/srv/app".into(),
            ],
            compose_file_paths: vec![],
            has_brewfile: false,
            db_dumps: vec![],
            docker_root_dir: "/var/lib/docker".into(),
            excluded_docker_volumes: vec![],
            running_volume_containers: std::collections::BTreeMap::new(),
        };
        let includes = build_selective_includes(&manifest, &[]);
        assert!(!includes.iter().any(|p| p == "/run/docker.sock"));
        assert!(!includes.iter().any(|p| p == "/run/php/php-fpm.sock"));
        assert!(!includes.iter().any(|p| p == "/tmp/scratch"));
        assert!(includes.iter().any(|p| p == "/srv/app"));
    }

    #[test]
    fn test_restore_macos_writes_migration_report_even_when_selective_restore_fails() {
        let dir = tempfile::tempdir().unwrap();
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret").unwrap();
        let dest = dir.path().join("selective_fail_dest");

        let manifest = Manifest {
            schema_version: 1,
            created_at: "2026-12-22T02:00:00Z".into(),
            source_os: TargetOs::Alpine,
            arch: "x86_64".into(),
            backup_mode: BackupMode::FullSystem,
            include_paths: vec![],
            docker_available: true,
            container_count: 1,
            named_volumes: vec![],
            bind_mount_sources: vec!["/srv/app".into()],
            compose_file_paths: vec![],
            has_brewfile: false,
            db_dumps: vec!["app.sql".into()],
            docker_root_dir: "/var/lib/docker".into(),
            excluded_docker_volumes: vec![],
            running_volume_containers: std::collections::BTreeMap::new(),
        };

        struct FailSelectiveRestoreRunner {
            inner: MacOsRestoreMockRunner,
        }

        impl CommandRunner for FailSelectiveRestoreRunner {
            fn run(&self, spec: &CommandSpec) -> Result<CommandOutput> {
                if spec.program == "restic"
                    && spec.args.contains(&"restore".to_string())
                    && spec.args.contains(&"--exclude".to_string())
                {
                    return Ok(CommandOutput::err(
                        1,
                        "Fatal: no space left on device while extracting /srv/app/big.bin",
                    ));
                }
                self.inner.run(spec)
            }

            fn which(&self, program: &str) -> bool {
                self.inner.which(program)
            }
        }

        let inner_mock = MockRunner::new();
        inner_mock.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        let runner = FailSelectiveRestoreRunner {
            inner: MacOsRestoreMockRunner {
                inner: inner_mock,
                manifest,
                meta_dir_posix: DEFAULT_META_DIR.into(),
                compose_yaml: Some("services:\n  web:\n    image: nginx:alpine\n".into()),
                tar_volumes: vec![],
                fs_fallback_volumes: vec![],
            },
        };

        let err = run_restore_macos(
            &runner,
            &MacOsRestoreOptions {
                repo: "/tmp/repo".into(),
                password_file: pw_file.to_string_lossy().into_owned(),
                dest: dest.clone(),
                snapshot: "latest".into(),
                host: None,
                meta_dir: None,
                cache_dir: None,
                cleanup_archives: false,
                force_amd64: false,
                no_start: false,
                dry_run: false,
                helper_image: DEFAULT_HELPER_IMAGE.into(),
                overwrite_volumes: false,
                volume_timeout_secs: 0,
                extra_includes: vec![],
            },
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("no space left on device"),
            "expected selective restore error: {err:#}"
        );

        let report_path = dest.join("MIGRATION_REPORT.md");
        assert!(
            report_path.is_file(),
            "MIGRATION_REPORT.md must still be written on selective restore failure"
        );
        let report = fs::read_to_string(&report_path).unwrap();
        assert!(report.contains("selective filesystem restore failed"));
        assert!(report.contains("no space left on device"));
        assert!(report.contains("app.sql"));
    }

    #[test]
    fn test_overwrite_volumes_tar_precheck_suppresses_stdout_and_uses_long_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let meta_dest = dir.path().join("meta");
        let fs_root = dir.path().join("fs");
        let archive_dir = meta_dest.join("docker/volume_archives");
        fs::create_dir_all(&archive_dir).unwrap();
        fs::write(archive_dir.join("pg_data.tar"), b"fake-tar").unwrap();

        let mock = MockRunner::new();
        mock.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        mock.push_response(
            "docker volume inspect pg_data",
            CommandOutput::ok("[{\"Name\":\"pg_data\"}]"),
        );
        mock.push_response(
            "docker ps -q --filter volume=pg_data",
            CommandOutput::ok(""),
        );
        mock.push_response(
            "docker image inspect alpine:latest",
            CommandOutput::ok("[{\"Id\":\"sha256:abc\"}]"),
        );

        let res = import_named_volumes(
            &mock,
            &["pg_data".to_string()],
            &meta_dest,
            &fs_root,
            "/var/lib/docker",
            "alpine:latest",
            true,
        )
        .expect("overwrite import should succeed");
        assert_eq!(res.imported, vec!["pg_data".to_string()]);

        let calls = mock.calls();
        assert!(
            !calls
                .iter()
                .any(|c| c.program == "docker" && c.args.iter().any(|a| a.contains("tar -tf"))),
            "single-pass staged overwrite should not run redundant tar -tf pass"
        );

        let extract_call = calls
            .iter()
            .find(|c| {
                c.program == "docker"
                    && c.args.first().map(String::as_str) == Some("run")
                    && c.args.contains(&"-i".to_string())
                    && c.args
                        .iter()
                        .any(|a| a.contains("tar $TAR_OWNER -xpf - -C \"$STAGE\""))
            })
            .expect("expected tar extraction docker run call");
        assert_eq!(extract_call.timeout_secs, None);

        // Also verify validate_docker_bind_host_dir rejects ':' in volume archive dir
        let err = validate_docker_bind_host_dir("/Users/alice/restore:2026/meta", "volume archive directory")
            .unwrap_err();
        assert!(err.to_string().contains("volume archive directory"));
        assert!(err.to_string().contains("':'"));
    }

    #[test]
    fn test_cleanup_archives_deletes_each_tar_immediately_after_successful_volume_import() {
        let dir = tempfile::tempdir().unwrap();
        let meta_dest = dir.path().join("meta");
        let fs_root = dir.path().join("fs");
        let archive_dir = meta_dest.join("docker/volume_archives");
        fs::create_dir_all(&archive_dir).unwrap();
        fs::create_dir_all(&fs_root).unwrap();
        let tar1 = archive_dir.join("vol_one.tar");
        let tar2 = archive_dir.join("vol_two.tar");
        fs::write(&tar1, b"tar-one").unwrap();
        fs::write(&tar2, b"tar-two").unwrap();

        let mock = MockRunner::new();
        mock.push_response("docker info", CommandOutput::ok("ok"));
        mock.push_response("docker volume inspect vol_one", CommandOutput::err(1, "no such volume"));
        mock.push_response("docker volume inspect vol_two", CommandOutput::err(1, "no such volume"));
        mock.push_response("docker image inspect alpine:latest", CommandOutput::ok("[]"));
        mock.push_response("docker volume create vol_one", CommandOutput::ok("vol_one"));
        // vol_one succeeds, vol_two fails -> tar1 MUST already have been removed while tar2 stays!
        mock.push_response("docker", CommandOutput::ok("")); // vol_one import
        mock.push_response("docker volume create vol_two", CommandOutput::ok("vol_two"));
        mock.push_response("docker", CommandOutput::err(1, "simulated vol_two import failure"));

        let err = import_named_volumes_with_options(
            &mock,
            &["vol_one".to_string(), "vol_two".to_string()],
            &meta_dest,
            &fs_root,
            "/var/lib/docker",
            "alpine:latest",
            false,
            true,
            Some(3600),
        )
        .expect_err("vol_two failure should propagate");
        assert!(err.to_string().contains("vol_two"));
        assert!(
            mock.calls()
                .iter()
                .any(|c| c.program == "docker" && c.args.first().map(String::as_str) == Some("run") && c.timeout_secs == Some(3600)),
            "explicit volume_timeout_secs must propagate to docker run"
        );
        assert!(
            !tar1.exists(),
            "vol_one.tar must be deleted immediately after vol_one succeeds when cleanup_archives=true"
        );
        assert!(
            tar2.exists(),
            "vol_two.tar must NOT be deleted when vol_two import fails"
        );
    }

    #[test]
    fn test_move_dir_rejects_unrelated_pwa_manifest_and_overwrite_stages_before_wipe() {
        let dir = tempfile::tempdir().unwrap();

        // 1. move_dir_into_place refuses to wipe a non-empty dir containing only an unrelated PWA manifest.json
        let src = dir.path().join("staged_meta");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("manifest.json"), "{}").unwrap();

        let pwa_dst = dir.path().join("webapp_meta");
        fs::create_dir_all(&pwa_dst).unwrap();
        fs::write(
            pwa_dst.join("manifest.json"),
            r#"{"name":"PWA App","start_url":"/"}"#,
        )
        .unwrap();
        fs::write(pwa_dst.join("app.js"), b"console.log('keep')").unwrap();

        let move_err = move_dir_into_place(&src, &pwa_dst)
            .expect_err("unrelated PWA manifest.json must NOT authorize rm -rf")
            .to_string();
        assert!(move_err.contains("refusing to delete"), "unexpected error: {move_err}");
        assert!(pwa_dst.join("app.js").is_file());

        // 2. --overwrite-volumes extracts into staging dir BEFORE removing old /dst entries
        let meta_dest = dir.path().join("meta");
        let fs_root = dir.path().join("fs");
        let archive_dir = meta_dest.join("docker/volume_archives");
        fs::create_dir_all(&archive_dir).unwrap();
        fs::write(archive_dir.join("pg_data.tar"), b"fake-tar").unwrap();

        let mock = MockRunner::new();
        mock.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        mock.push_response(
            "docker volume inspect pg_data",
            CommandOutput::ok("[{\"Name\":\"pg_data\"}]"),
        );
        mock.push_response(
            "docker ps -q --filter volume=pg_data",
            CommandOutput::ok(""),
        );
        mock.push_response(
            "docker image inspect alpine:latest",
            CommandOutput::ok("[{\"Id\":\"sha256:abc\"}]"),
        );

        import_named_volumes(
            &mock,
            &["pg_data".to_string()],
            &meta_dest,
            &fs_root,
            "/var/lib/docker",
            "alpine:latest",
            true,
        )
        .unwrap();

        let extract_cmd = mock
            .calls()
            .into_iter()
            .find(|c| {
                c.program == "docker"
                    && c.args.first().map(String::as_str) == Some("run")
                    && c.args.iter().any(|a| a.contains("tar $TAR_OWNER -xpf -"))
            })
            .expect("expected tar extraction command");
        let script = extract_cmd
            .args
            .iter()
            .find(|a| a.contains("tar $TAR_OWNER -xpf -"))
            .expect("expected shell script arg");
        let idx_tar = script.find("tar $TAR_OWNER -xpf -").unwrap();
        let idx_wipe_dst = script.find("find /dst -maxdepth 1").unwrap();
        assert!(
            script.contains(".alpine-vault-import-stage") && idx_tar < idx_wipe_dst,
            "overwrite must stage tar extraction BEFORE wiping existing /dst data: {script}"
        );
        let idx_save_uid = script
            .find("ORIG_UID_GID=\"$(stat -c '%u:%g' \"$STAGE\")\"")
            .expect("staged overwrite must capture volume root UID:GID before chmod");
        let idx_chmod_stage = script
            .find("chmod u+rwx -- \"$STAGE\"")
            .expect("staged overwrite must ensure $STAGE is writable before moving entries");
        let idx_chown = script
            .find("chown \"$ORIG_UID_GID\" /dst")
            .expect("staged overwrite must restore volume root UID:GID onto /dst");
        let idx_chmod = script
            .find("chmod \"$ORIG_MODE\" /dst")
            .expect("staged overwrite must restore volume root mode onto /dst");
        let idx_rmdir = script.find("rmdir -- \"$STAGE\"").unwrap();
        assert!(idx_save_uid < idx_chmod_stage && idx_chmod_stage < idx_wipe_dst);
        assert!(idx_chown < idx_rmdir && idx_chmod < idx_rmdir);

        // 3. Empty or directory --password-file is rejected before invoking restic
        let empty_pw = dir.path().join("empty.key");
        fs::write(&empty_pw, " \n").unwrap();
        let bad_mock = MockRunner::new();
        bad_mock.allow_bin("restic");
        let pw_err = run_restore_macos(
            &bad_mock,
            &MacOsRestoreOptions {
                repo: "/tmp/repo".into(),
                password_file: empty_pw.to_string_lossy().into_owned(),
                dest: dir.path().join("out"),
                snapshot: "latest".into(),
                host: None,
                meta_dir: None,
                cache_dir: None,
                cleanup_archives: false,
                force_amd64: false,
                no_start: true,
                dry_run: true,
                helper_image: DEFAULT_HELPER_IMAGE.into(),
                overwrite_volumes: false,
                volume_timeout_secs: 0,
                extra_includes: vec![],
            },
        )
        .expect_err("empty password_file must be rejected")
        .to_string();
        assert!(pw_err.contains("empty"), "unexpected pw error: {pw_err}");
    }

    #[test]
    fn test_p1_macos_restore_dest_and_helper_image_validation() {
        let home = Some("/Users/alice");
        for dangerous in [
            "/",
            "/System",
            "/System/Library",
            "/etc",
            "/etc/nginx",
            "/usr/local",
            "/Library",
            "/Applications",
            "/Volumes",
            "/Users",
            "/tmp",
            "/private/tmp",
            "/Users/alice",
            "/Users/alice/",
        ] {
            assert!(
                validate_macos_restore_dest_path(Path::new(dangerous), home).is_err(),
                "dangerous --dest '{dangerous}' must be rejected"
            );
        }

        for safe in [
            "/Users/alice/alpine-restore",
            "/Volumes/ExtDisk/alpine-restore",
            "/private/tmp/restore-test-dir",
        ] {
            assert!(
                validate_macos_restore_dest_path(Path::new(safe), home).is_ok(),
                "safe --dest '{safe}' should be accepted"
            );
        }

        // Unsafe --helper-image with leading '-' is rejected before invoking restic/docker
        let dir = tempfile::tempdir().unwrap();
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret\n").unwrap();
        let mock = MockRunner::new();
        mock.allow_bin("restic");
        let img_err = run_restore_macos(
            &mock,
            &MacOsRestoreOptions {
                repo: "/tmp/repo".into(),
                password_file: pw_file.to_string_lossy().into_owned(),
                dest: dir.path().join("out"),
                snapshot: "latest".into(),
                host: None,
                meta_dir: None,
                cache_dir: None,
                cleanup_archives: false,
                force_amd64: false,
                no_start: true,
                dry_run: true,
                helper_image: "--privileged".into(),
                overwrite_volumes: false,
                volume_timeout_secs: 0,
                extra_includes: vec![],
            },
        )
        .expect_err("leading '-' helper_image must be rejected")
        .to_string();
        assert!(img_err.contains("invalid Docker helper image"));
        assert!(mock.calls().is_empty());

        // Alpine snapshot without tar archives (e.g. default export_docker_volumes="auto") MUST
        // narrow `/var/lib/docker/volumes` to only listed named volumes (skipping anonymous volumes),
        // and omit `/var/lib/docker/volumes` entirely when `named_volumes` is empty.
        let alpine_no_tar_manifest = Manifest {
            schema_version: 1,
            created_at: "2026-12-23T00:00:00Z".into(),
            source_os: TargetOs::Alpine,
            arch: "x86_64".into(),
            backup_mode: BackupMode::FullSystem,
            include_paths: vec![],
            docker_available: true,
            container_count: 1,
            named_volumes: vec!["pg_data".into()],
            bind_mount_sources: vec![],
            compose_file_paths: vec![],
            has_brewfile: false,
            db_dumps: vec![],
            docker_root_dir: "/var/lib/docker".into(),
            excluded_docker_volumes: vec![],
            running_volume_containers: std::collections::BTreeMap::new(),
        };
        let dest_no_tar = dir.path().join("no_tar_restore");
        let inner_no_tar = MockRunner::new();
        inner_no_tar.allow_bin("restic");
        inner_no_tar.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        inner_no_tar.push_response("docker info", CommandOutput::err(1, "no docker"));
        let runner_no_tar = MacOsRestoreMockRunner {
            inner: inner_no_tar,
            manifest: alpine_no_tar_manifest.clone(),
            meta_dir_posix: DEFAULT_META_DIR.into(),
            compose_yaml: None,
            tar_volumes: vec![],
            fs_fallback_volumes: vec!["pg_data".into()],
        };
        let summary_no_tar = run_restore_macos(
            &runner_no_tar,
            &MacOsRestoreOptions {
                repo: "/tmp/repo".into(),
                password_file: pw_file.to_string_lossy().into_owned(),
                dest: dest_no_tar,
                snapshot: "latest".into(),
                host: None,
                meta_dir: None,
                cache_dir: None,
                cleanup_archives: false,
                force_amd64: false,
                no_start: true,
                dry_run: false,
                helper_image: DEFAULT_HELPER_IMAGE.into(),
                overwrite_volumes: false,
                volume_timeout_secs: 0,
                extra_includes: vec![],
            },
        )
        .unwrap();
        assert!(
            !summary_no_tar
                .extracted_paths
                .iter()
                .any(|p| p == "/var/lib/docker/volumes"),
            "whole /var/lib/docker/volumes must be narrowed even when no tar archives exist: {:?}",
            summary_no_tar.extracted_paths
        );
        assert!(
            summary_no_tar
                .extracted_paths
                .iter()
                .any(|p| p == "/var/lib/docker/volumes/pg_data"),
            "specific named volume subpath must be included: {:?}",
            summary_no_tar.extracted_paths
        );

        // When named_volumes is empty, `/var/lib/docker/volumes` must be omitted completely
        let mut empty_vol_manifest = alpine_no_tar_manifest;
        empty_vol_manifest.named_volumes.clear();
        let dest_empty_vol = dir.path().join("empty_vol_restore");
        let inner_empty_vol = MockRunner::new();
        inner_empty_vol.allow_bin("restic");
        inner_empty_vol.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        let runner_empty_vol = MacOsRestoreMockRunner {
            inner: inner_empty_vol,
            manifest: empty_vol_manifest,
            meta_dir_posix: DEFAULT_META_DIR.into(),
            compose_yaml: None,
            tar_volumes: vec![],
            fs_fallback_volumes: vec![],
        };
        let summary_empty = run_restore_macos(
            &runner_empty_vol,
            &MacOsRestoreOptions {
                repo: "/tmp/repo".into(),
                password_file: pw_file.to_string_lossy().into_owned(),
                dest: dest_empty_vol,
                snapshot: "latest".into(),
                host: None,
                meta_dir: None,
                cache_dir: None,
                cleanup_archives: false,
                force_amd64: false,
                no_start: true,
                dry_run: false,
                helper_image: DEFAULT_HELPER_IMAGE.into(),
                overwrite_volumes: false,
                volume_timeout_secs: 0,
                extra_includes: vec![],
            },
        )
        .unwrap();
        assert!(
            !summary_empty
                .extracted_paths
                .iter()
                .any(|p| p.starts_with("/var/lib/docker/volumes")),
            "empty named_volumes must skip Docker volumes extraction completely: {:?}",
            summary_empty.extracted_paths
        );
    }

    #[test]
    fn test_audit_case_insensitive_dest_validation_stdin_tar_import_root_user_numeric_owner_and_report_scrub_note(
    ) {
        // 1. Case-insensitive APFS bypass attempts must be rejected
        let home = Some("/Users/alice");
        for ci_dangerous in [
            "/users/alice",
            "/USERS/ALICE/",
            "/library",
            "/system/Library",
            "/applications",
            "/volumes",
            "/PRIVATE/tmp",
        ] {
            assert!(
                validate_macos_restore_dest_path(Path::new(ci_dangerous), home).is_err(),
                "case-variant dangerous --dest '{ci_dangerous}' must be rejected on APFS"
            );
        }

        // 2. Tar volume import streams via stdin (`docker run -i --rm --user 0:0`), never host `-v ...:/src:ro`,
        //    probes `--numeric-owner`, and makes `$STAGE` writable before moving on overwrite.
        let dir = tempfile::tempdir().unwrap();
        let meta_dest = dir.path().join("meta");
        let fs_root = dir.path().join("fs");
        let archive_dir = meta_dest.join("docker/volume_archives");
        fs::create_dir_all(&archive_dir).unwrap();
        fs::write(archive_dir.join("pg_data.tar"), b"fake-tar-stream").unwrap();

        let mock = MockRunner::new();
        mock.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        mock.push_response(
            "docker volume inspect pg_data",
            CommandOutput::ok("[{\"Name\":\"pg_data\"}]"),
        );
        mock.push_response(
            "docker ps -q --filter volume=pg_data",
            CommandOutput::ok(""),
        );
        mock.push_response(
            "docker image inspect alpine:latest",
            CommandOutput::ok("[{\"Id\":\"sha256:abc\"}]"),
        );

        let res = import_named_volumes(
            &mock,
            &["pg_data".to_string()],
            &meta_dest,
            &fs_root,
            "/var/lib/docker",
            "alpine:latest",
            true,
        )
        .expect("stdin tar overwrite import should succeed");
        assert_eq!(res.imported, vec!["pg_data".to_string()]);

        let run_calls: Vec<_> = mock
            .calls()
            .into_iter()
            .filter(|c| c.program == "docker" && c.args.first().map(String::as_str) == Some("run"))
            .collect();
        assert_eq!(run_calls.len(), 1, "expected single-pass staged extract docker run call");
        for call in &run_calls {
            assert!(
                call.args.contains(&"-i".to_string()),
                "stdin tar import must pass -i: {:?}",
                call.args
            );
            let user_idx = call
                .args
                .iter()
                .position(|a| a == "--user")
                .expect("docker run must pass --user 0:0");
            assert_eq!(call.args.get(user_idx + 1).map(String::as_str), Some("0:0"));
            assert!(
                !call.args.iter().any(|a| a.ends_with(":/src:ro")),
                "tar import must stream via stdin instead of host -v :/src:ro bind mount: {:?}",
                call.args
            );
        }
        assert!(
            run_calls[0]
                .args
                .iter()
                .any(|a| a.contains("--numeric-owner") && a.contains("chmod u+rwx")),
            "extract script must probe --numeric-owner and ensure $STAGE is writable: {:?}",
            run_calls[0].args
        );

        // 3. MIGRATION_REPORT.md reminds operator to scrub plaintext db_dumps & containers-inspect.json
        let manifest = Manifest {
            schema_version: 1,
            created_at: "2026-12-23T00:00:00Z".into(),
            source_os: TargetOs::Alpine,
            arch: "x86_64".into(),
            backup_mode: BackupMode::FullSystem,
            include_paths: vec![],
            docker_available: true,
            container_count: 1,
            named_volumes: vec!["pg_data".into()],
            bind_mount_sources: vec![],
            compose_file_paths: vec![],
            has_brewfile: false,
            db_dumps: vec!["pg.sql".into()],
            docker_root_dir: "/var/lib/docker".into(),
            excluded_docker_volumes: vec![],
            running_volume_containers: Default::default(),
        };
        let report = generate_migration_report(
            &manifest,
            dir.path(),
            &[],
            &["pg_data".into()],
            None,
            None,
            Some("arm64"),
            &[],
        );
        assert!(
            report.contains("containers-inspect.json") && report.contains("db_dumps"),
            "MIGRATION_REPORT.md should remind operator to remove plaintext sensitive metadata after migration"
        );
    }

    #[test]
    fn test_remap_compose_strips_linux_bind_propagation_flags_with_warnings() {
        let input = r#"
services:
  clouddrive2:
    image: cloudnas/clouddrive2:latest
    volumes:
      - /mnt/clouddrive:/CloudNAS:shared
      - /srv/media:/media:ro,rslave
      - /srv/cfg:/cfg:rprivate
      - type: bind
        source: /srv/long
        target: /long
        bind:
          propagation: rshared
"#;
        let fs_root = Path::new("/Users/alice/alpine-restore/fs");
        let (remapped, warnings) =
            remap_compose_for_macos(input, fs_root, false, &[]).expect("remap compose");
        let parsed: Value = serde_yaml::from_str(&remapped).expect("parse remapped yaml");
        let vols = parsed["services"]["clouddrive2"]["volumes"]
            .as_sequence()
            .unwrap();

        assert_eq!(
            vols[0].as_str(),
            Some("/Users/alice/alpine-restore/fs/mnt/clouddrive:/CloudNAS")
        );
        assert_eq!(
            vols[1].as_str(),
            Some("/Users/alice/alpine-restore/fs/srv/media:/media:ro")
        );
        assert_eq!(
            vols[2].as_str(),
            Some("/Users/alice/alpine-restore/fs/srv/cfg:/cfg")
        );
        assert_eq!(
            vols[3]["source"].as_str(),
            Some("/Users/alice/alpine-restore/fs/srv/long")
        );
        assert!(
            vols[3].as_mapping().unwrap().get(Value::String("bind".into())).is_none(),
            "empty bind mapping after stripping propagation should be removed: {:?}",
            vols[3]
        );
        assert!(
            warnings.iter().any(|w| w.contains("shared") && w.contains("propagation")),
            "expected warning for stripped shared propagation: {warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("rslave") && w.contains("propagation")),
            "expected warning for stripped rslave propagation: {warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("rshared") && w.contains("propagation")),
            "expected warning for stripped long-syntax rshared propagation: {warnings:?}"
        );
    }

    #[test]
    fn test_overwrite_volumes_avoids_redundant_tar_tf_when_staging_and_uses_prechecked_direct_mode_on_low_vm_space(
    ) {
        let dir = tempfile::tempdir().unwrap();
        let meta_dest = dir.path().join("meta");
        let fs_root = dir.path().join("fs");
        let archive_dir = meta_dest.join("docker/volume_archives");
        fs::create_dir_all(&archive_dir).unwrap();
        fs::write(archive_dir.join("pg_data.tar"), b"fake-tar-payload").unwrap();

        // 1. Default path (sufficient space): single-pass staged extraction with NO redundant `tar -tf` pass
        let mock_staged = MockRunner::new();
        mock_staged.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        mock_staged.push_response(
            "docker volume inspect pg_data",
            CommandOutput::ok("[{\"Name\":\"pg_data\"}]"),
        );
        mock_staged.push_response(
            "docker ps -q --filter volume=pg_data",
            CommandOutput::ok(""),
        );
        mock_staged.push_response(
            "docker image inspect alpine:latest",
            CommandOutput::ok("[{\"Id\":\"sha256:abc\"}]"),
        );
        import_named_volumes(
            &mock_staged,
            &["pg_data".to_string()],
            &meta_dest,
            &fs_root,
            "/var/lib/docker",
            "alpine:latest",
            true,
        )
        .expect("single-pass staged overwrite should succeed");

        let staged_run_calls: Vec<_> = mock_staged
            .calls()
            .into_iter()
            .filter(|c| c.program == "docker" && c.args.first().map(String::as_str) == Some("run"))
            .collect();
        assert!(
            !staged_run_calls
                .iter()
                .any(|c| c.args.iter().any(|a| a.contains("tar -tf"))),
            "staged overwrite must NOT perform a redundant full tar -tf stream pass: {staged_run_calls:?}"
        );
        assert!(
            staged_run_calls
                .iter()
                .any(|c| c.args.iter().any(|a| a.contains(".alpine-vault-import-stage"))),
            "expected single-pass staged extraction"
        );

        // 2. Helper decision logic: when VM free space < tar_len * 1.15, chooses prechecked direct mode
        //    (avoiding 2x Docker.raw ENOSPC); when VM free space suffices or is unknown, uses staged mode.
        assert!(should_use_direct_overwrite_for_space(Some(500), 1000));
        assert!(should_use_direct_overwrite_for_space(Some(1100), 1000));
        assert!(!should_use_direct_overwrite_for_space(Some(1200), 1000));
        assert!(!should_use_direct_overwrite_for_space(None, 1000));

        // 3. C2: join_snapshot_rel_path rejects relative traversal paths
        assert!(join_snapshot_rel_path(dir.path(), "../../../etc").is_err());
        assert!(join_snapshot_rel_path(dir.path(), "relative/meta").is_err());
    }

    #[test]
    fn test_round5_macos_restore_socket_norm_colon_dest_volume_inspect_err_and_early_preflight() {
        // M8: `--dest` containing `:` is rejected (while Windows drive letter `C:\...` is allowed)
        assert!(validate_macos_restore_dest_path(Path::new("/Users/alice/my:restore"), None).is_err());
        assert!(validate_macos_restore_dest_path(Path::new(r"C:\Users\alice\restore"), None).is_ok());

        // M9: Compose remap normalizes `/run/docker.sock` -> `/var/run/docker.sock` and strips propagation
        let compose = r#"
services:
  portainer:
    image: portainer/portainer-ce
    volumes:
      - /run/docker.sock:/var/run/docker.sock:ro,rprivate
      - type: bind
        source: /run/docker.sock
        target: /tmp/docker.sock
        bind:
          propagation: rprivate
"#;
        let (remapped, warnings) =
            remap_compose_for_macos(compose, Path::new("/Users/alice/restore/fs"), false, &[])
                .unwrap();
        assert!(remapped.contains("- /var/run/docker.sock:/var/run/docker.sock:ro"));
        assert!(!remapped.contains("- /run/docker.sock:"));
        assert!(remapped.contains("source: /var/run/docker.sock"));
        assert!(!remapped.contains("source: /run/docker.sock"));
        assert!(!remapped.contains("rprivate"));
        assert!(warnings.iter().any(|w| w.contains("normalized Docker socket")));

        // H6: Non-missing `docker volume inspect` failure (daemon timeout / permission denied) errors loudly
        let mock = MockRunner::new();
        mock.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        mock.push_response(
            "docker volume inspect pg_data",
            CommandOutput::err(1, "permission denied while trying to connect to the Docker daemon socket"),
        );
        let inspect_err = preflight_docker_volumes(&mock, &["pg_data".to_string()], false)
            .err()
            .expect("daemon permission error must not be treated as missing volume");
        assert!(inspect_err.to_string().contains("permission denied"));

        // M10: Early `<dest>/meta` preflight rejects non-empty non-alpine-vault dir BEFORE full restore
        let dir = tempfile::tempdir().unwrap();
        let bad_meta = dir.path().join("meta");
        fs::create_dir_all(&bad_meta).unwrap();
        fs::write(bad_meta.join("user_file.txt"), b"important").unwrap();
        assert!(validate_meta_dest_eligible(&bad_meta).is_err());

        // H10: recursive_dir_size_bytes computes total size of `_data` fallback directory
        let data_dir = dir.path().join("_data");
        fs::create_dir_all(data_dir.join("sub")).unwrap();
        fs::write(data_dir.join("a.bin"), vec![0u8; 123]).unwrap();
        fs::write(data_dir.join("sub/b.bin"), vec![0u8; 456]).unwrap();
        assert_eq!(recursive_dir_size_bytes(&data_dir), 579);

        // H7: small_metadata_includes escapes glob metacharacters
        let escaped = small_metadata_includes("/var/backups/[prod]/meta");
        assert_eq!(escaped[0], r"/var/backups/\[prod]/meta/manifest.json");

        // H4: resolve_path_confined_under_root confines `{meta_dest}/docker/volume_archives`
        // inside `meta_dest` (absolute symlink cannot escape onto host outside `--dest`).
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            let outside_file = outside.path().join("victim.txt");
            fs::write(&outside_file, b"keep-me").unwrap();
            let meta_root = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(outside.path(), meta_root.path().join("docker")).unwrap();
            let confined =
                resolve_path_confined_under_root(meta_root.path(), "/docker/volume_archives")
                    .unwrap();
            assert!(
                confined.starts_with(meta_root.path()),
                "confined archive_dir '{}' must stay inside meta_root '{}'",
                confined.display(),
                meta_root.path().display()
            );
            assert!(outside_file.exists());
        }
    }

    #[test]
    fn test_round1_macos_restore_colon_dest_dev_warning_space_check_and_non_empty_fs_guard() {
        // C4: Container destination path containing `:` is preserved intact when stripping propagation
        let (clean, stripped) =
            strip_short_syntax_bind_propagation("/data/foo:bar:ro,rprivate");
        assert_eq!(clean, "/data/foo:bar:ro");
        assert_eq!(stripped, vec!["rprivate".to_string()]);

        let (untouched, stripped_none) =
            strip_short_syntax_bind_propagation("/data/2026:backup");
        assert_eq!(untouched, "/data/2026:backup");
        assert!(stripped_none.is_empty());

        // C15: `/dev/...` bind-mount warning is recognized as Linux-incompatible
        assert!(has_linux_incompatible_compose_warnings(&[
            "service 'vpn' bind-mounts Linux device path '/dev/net/tun' in volumes, which may not exist on macOS Docker VM".to_string()
        ]));

        // C11: direct overwrite space guard refuses to wipe volume when vm_avail + existing < required * 1.05
        assert!(direct_overwrite_would_exceed_vm_space(
            Some(500),
            Some(400),
            1000
        ));
        assert!(!direct_overwrite_would_exceed_vm_space(
            Some(700),
            Some(500),
            1000
        ));

        // C9: Non-empty unrelated `<dest>/fs` is rejected before extraction
        let dir = tempfile::tempdir().unwrap();
        let fs_root = dir.path().join("fs");
        let meta_dest = dir.path().join("meta");
        fs::create_dir_all(&fs_root).unwrap();
        fs::write(fs_root.join("unrelated.txt"), b"user data").unwrap();
        assert!(
            validate_restore_dest_and_fs_eligible(dir.path(), &fs_root, &meta_dest).is_err(),
            "non-empty unrelated <dest>/fs must be refused"
        );

        // R2-C1: --dest overlapping local --repo, --password-file, or --cache-dir must be rejected
        assert!(validate_macos_dest_not_overlapping_inputs(
            Path::new("/Volumes/Backup/repo"),
            "/Volumes/Backup/repo",
            "/Users/alice/.config/restic.key",
            None
        )
        .is_err());
        assert!(validate_macos_dest_not_overlapping_inputs(
            Path::new("/Volumes/Backup"),
            "/Volumes/Backup/repo",
            "/Users/alice/.config/restic.key",
            None
        )
        .is_err());
        assert!(validate_macos_dest_not_overlapping_inputs(
            Path::new("/Users/alice/restore"),
            "s3:s3.amazonaws.com/bucket/repo",
            "/Users/alice/.config/restic.key",
            Some("/Users/alice/restore/cache")
        )
        .is_err());
        assert!(validate_macos_dest_not_overlapping_inputs(
            Path::new("/Users/alice/restore"),
            "/Volumes/Backup/repo",
            "/Users/alice/.config/restic.key",
            Some("/Users/alice/Library/Caches/restic")
        )
        .is_ok());

        // R3-C2: macOS user/runtime-specific Docker socket paths normalize to `/var/run/docker.sock`
        let mac_sock_compose = r#"
services:
  portainer:
    image: portainer/portainer-ce
    volumes:
      - /Users/alice/.orbstack/run/docker.sock:/var/run/docker.sock:ro
      - type: bind
        source: /Users/alice/.colima/default/docker.sock
        target: /tmp/docker.sock
"#;
        let (norm_yaml, sock_warnings) = remap_compose_for_macos(
            mac_sock_compose,
            Path::new("/Users/bob/restore/fs"),
            false,
            &[],
        )
        .unwrap();
        assert!(norm_yaml.contains("- /var/run/docker.sock:/var/run/docker.sock:ro"));
        assert!(!norm_yaml.contains(".orbstack/run/docker.sock"));
        assert!(!norm_yaml.contains(".colima/default/docker.sock"));
        assert!(norm_yaml.contains("source: /var/run/docker.sock"));
        assert!(sock_warnings
            .iter()
            .filter(|w| w.contains("normalized Docker socket"))
            .count()
            >= 2);
    }
}
