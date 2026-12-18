use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_yaml::Value;
use tracing::{info, warn};
use walkdir::WalkDir;

use crate::inventory::docker_compose::{sanitize_archive_stem, validate_docker_volume_name};
use crate::inventory::{HostServicesInventory, Manifest};
use crate::platform::{normalize_posix_path, TargetOs};
use crate::repo::ResticRepo;
use crate::runner::{CommandRunner, CommandSpec};

const DEFAULT_META_DIR: &str = "/var/backups/alpine-vault/meta";

#[derive(Debug, Clone)]
pub struct MacOsRestoreOptions {
    pub repo: String,
    pub password_file: String,
    pub dest: PathBuf,
    pub snapshot: String,
    pub meta_dir: Option<String>,
    pub force_amd64: bool,
    pub no_start: bool,
    pub dry_run: bool,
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
    norm == "/var/run/docker.sock" || norm == "/run/docker.sock"
}

fn join_fs_root_and_bind(fs_root_posix: &str, bind_src: &str) -> String {
    let norm_src = normalize_posix_path(bind_src);
    if fs_root_posix == "/" {
        norm_src
    } else {
        format!("{fs_root_posix}{norm_src}")
    }
}

/// Remaps a generated `docker-compose.yml` for macOS Docker Desktop/OrbStack:
/// - Rewrites absolute host bind mounts to `<fs_root><original_path>` (keeping Docker socket paths untouched).
/// - Emits warnings for Linux host `devices` and `network_mode: host`.
/// - Optionally injects `platform: linux/amd64` on services that do not already declare a platform.
/// - Preserves all other YAML fields losslessly via `serde_yaml::Value`.
pub fn remap_compose_for_macos(
    compose_yaml: &str,
    fs_root: &Path,
    inject_amd64: bool,
) -> Result<(String, Vec<String>)> {
    let mut doc: Value = serde_yaml::from_str(compose_yaml)
        .context("failed to parse docker-compose YAML for macOS remapping")?;
    let mut warnings = Vec::new();
    let fs_root_posix = path_to_posix_clean(fs_root);

    let services_key = Value::String("services".to_string());
    let volumes_key = Value::String("volumes".to_string());
    let devices_key = Value::String("devices".to_string());
    let network_mode_key = Value::String("network_mode".to_string());
    let platform_key = Value::String("platform".to_string());

    if let Some(services) = doc.as_mapping_mut().and_then(|m| m.get_mut(&services_key)) {
        if let Some(services_map) = services.as_mapping_mut() {
            for (svc_key, svc_val) in services_map.iter_mut() {
                let svc_name = svc_key.as_str().unwrap_or("<unnamed>").to_string();
                let Some(svc_map) = svc_val.as_mapping_mut() else {
                    continue;
                };

                // Remap string volume entries
                if let Some(Value::Sequence(vols)) = svc_map.get_mut(&volumes_key) {
                    for entry in vols.iter_mut() {
                        let Some(raw) = entry.as_str() else {
                            continue;
                        };
                        let Some((src, rest)) = raw.split_once(':') else {
                            continue;
                        };
                        if !src.starts_with('/') {
                            continue;
                        }
                        if is_docker_socket_path(src) {
                            warnings.push(format!(
                                "service '{svc_name}' mounts Docker socket '{src}' (kept unchanged for macOS Docker host)"
                            ));
                        } else {
                            let remapped_src = join_fs_root_and_bind(&fs_root_posix, src);
                            *entry = Value::String(format!("{remapped_src}:{rest}"));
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

                // Optionally inject platform: linux/amd64
                if inject_amd64 && !svc_map.contains_key(&platform_key) {
                    svc_map.insert(
                        platform_key.clone(),
                        Value::String("linux/amd64".to_string()),
                    );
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

/// Generates `MIGRATION_REPORT.md` adapted automatically to `manifest.source_os`
/// (Alpine/Linux migration checklist vs macOS Homebrew one-click restore).
pub fn generate_migration_report(
    manifest: &Manifest,
    dest: &Path,
    compose_warnings: &[String],
    imported_volumes: &[String],
    apk_world: Option<&str>,
    host_services_json: Option<&str>,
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
    let _ = writeln!(md, "- **Backup Mode**: `{:?}`", manifest.backup_mode);
    let _ = writeln!(md, "- **Snapshot Created At**: `{}`", manifest.created_at);
    let _ = writeln!(md, "- **Schema Version**: `{}`\n", manifest.schema_version);

    // 2. Restored Files Root
    let _ = writeln!(md, "## Restored Files Root\n");
    let _ = writeln!(md, "- **Restored Filesystem Root**: `{fs_root}`");
    let _ = writeln!(md, "- **Restored Metadata Directory**: `{meta_root}`\n");

    // 3. Extracted Paths & Bind-Mount Mapping
    let _ = writeln!(md, "## Extracted Paths & Bind-Mount Mapping\n");
    if manifest.include_paths.is_empty() && manifest.bind_mount_sources.is_empty() {
        let _ = writeln!(md, "_No explicit include paths or Docker bind mounts recorded._\n");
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
        for p in &manifest.compose_file_paths {
            let _ = writeln!(md, "- `{p}`");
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
        let _ = writeln!(md, "### Named Volumes Recorded in Manifest (Not Yet Imported)\n");
        for vol in &manifest.named_volumes {
            let _ = writeln!(md, "- `{vol}`");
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
            let _ = writeln!(
                md,
                "_No `Brewfile` was present in this macOS snapshot._\n"
            );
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
        let _ = writeln!(
            md,
            "- **`/etc` Config Reference Path**: `{fs_root}/etc`\n"
        );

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
        let _ = writeln!(md, "### Recommended Homebrew Packages (from `apk-world.txt`)\n");
        if mapped_pkgs.is_empty() {
            let _ = writeln!(md, "_No mapped Alpine packages detected._\n");
        } else {
            let _ = writeln!(md, "```sh");
            let _ = writeln!(md, "brew install {}", mapped_pkgs.join(" "));
            let _ = writeln!(md, "```\n");
        }
    }

    md
}

fn join_snapshot_rel_path(base: &Path, snapshot_posix_path: &str) -> PathBuf {
    let norm = normalize_posix_path(snapshot_posix_path);
    let trimmed = norm.trim_start_matches('/');
    let mut out = base.to_path_buf();
    for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
        out.push(seg);
    }
    out
}

fn discover_meta_dir(repo: &ResticRepo<'_>, opts: &MacOsRestoreOptions) -> Result<String> {
    if let Some(ref explicit) = opts.meta_dir {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Ok(normalize_posix_path(trimmed));
        }
    }

    let paths = repo
        .ls_paths(&opts.snapshot)
        .context("failed to list snapshot paths while locating meta_dir/manifest.json")?;

    let default_manifest = format!("{DEFAULT_META_DIR}/manifest.json");
    if paths.iter().any(|p| p == &default_manifest) {
        return Ok(DEFAULT_META_DIR.to_string());
    }

    if let Some(found) = paths
        .into_iter()
        .find(|p| p.ends_with("/manifest.json") || p == "/manifest.json")
    {
        let parent = found
            .rsplit_once('/')
            .map(|(dir, _)| if dir.is_empty() { "/" } else { dir })
            .unwrap_or(DEFAULT_META_DIR);
        return Ok(parent.to_string());
    }

    Ok(DEFAULT_META_DIR.to_string())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)
        .with_context(|| format!("failed to create directory '{}'", dst.display()))?;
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
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target)
                .with_context(|| format!("failed to create directory '{}'", target.display()))?;
        } else if entry.file_type().is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create parent directory '{}'", parent.display())
                })?;
            }
            fs::copy(entry.path(), &target).with_context(|| {
                format!(
                    "failed to copy '{}' to '{}'",
                    entry.path().display(),
                    target.display()
                )
            })?;
        }
    }
    Ok(())
}

fn build_selective_includes(manifest: &Manifest) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut push_unique = |raw: &str| {
        let norm = normalize_posix_path(raw);
        if !norm.is_empty() && seen.insert(norm.clone()) {
            out.push(norm);
        }
    };

    for p in &manifest.bind_mount_sources {
        push_unique(p);
    }
    for p in &manifest.include_paths {
        push_unique(p);
    }
    if manifest.source_os.is_linux() {
        push_unique("/var/lib/docker/volumes");
        push_unique("/etc");
    }

    out
}

fn import_named_volumes(
    runner: &dyn CommandRunner,
    volumes: &[String],
    meta_dest: &Path,
    fs_root: &Path,
) -> Result<Vec<String>> {
    if volumes.is_empty() {
        return Ok(Vec::new());
    }

    let docker_ready = runner
        .run(&CommandSpec::new("docker").arg("info"))
        .map(|o| o.success())
        .unwrap_or(false);
    if !docker_ready {
        warn!("Docker daemon is not available; skipping named volume imports");
        return Ok(Vec::new());
    }

    let archive_dir = meta_dest.join("docker").join("volume_archives");
    let mut imported = Vec::new();

    for raw_vol in volumes {
        let vol = raw_vol.trim();
        if vol.is_empty() {
            continue;
        }
        validate_docker_volume_name(vol)?;

        let create_out = runner
            .run(&CommandSpec::new("docker").args(["volume", "create", vol]))
            .with_context(|| format!("failed to execute `docker volume create {vol}`"))?;
        if !create_out.success() {
            bail!(
                "docker volume create '{vol}' failed (exit {}): {}",
                create_out.status_code,
                create_out.stderr.trim()
            );
        }

        let safe_vol = sanitize_archive_stem(vol);
        let tar_name = format!("{safe_vol}.tar");
        let tar_path = archive_dir.join(&tar_name);
        let host_vol_data = fs_root
            .join("var")
            .join("lib")
            .join("docker")
            .join("volumes")
            .join(vol)
            .join("_data");

        if tar_path.is_file() {
            let src_dir = fs::canonicalize(&archive_dir).unwrap_or_else(|_| archive_dir.clone());
            let src_dir_str = src_dir.to_string_lossy().into_owned();
            let spec = CommandSpec::new("docker").args([
                "run",
                "--rm",
                "-v",
                &format!("{vol}:/dst"),
                "-v",
                &format!("{src_dir_str}:/src:ro"),
                "alpine",
                "tar",
                "-xf",
                &format!("/src/{tar_name}"),
                "-C",
                "/dst",
            ]);
            let out = runner
                .run(&spec)
                .with_context(|| format!("failed to import volume archive '{tar_name}' into '{vol}'"))?;
            if !out.success() {
                bail!(
                    "docker volume tar import failed for '{vol}' (exit {}): {}",
                    out.status_code,
                    out.stderr.trim()
                );
            }
            imported.push(vol.to_string());
        } else if host_vol_data.is_dir() {
            let src_data =
                fs::canonicalize(&host_vol_data).unwrap_or_else(|_| host_vol_data.clone());
            let src_data_str = src_data.to_string_lossy().into_owned();
            let spec = CommandSpec::new("docker").args([
                "run",
                "--rm",
                "-v",
                &format!("{vol}:/dst"),
                "-v",
                &format!("{src_data_str}:/src:ro"),
                "alpine",
                "sh",
                "-c",
                "cp -a /src/. /dst/",
            ]);
            let out = runner
                .run(&spec)
                .with_context(|| format!("failed to copy volume data into '{vol}'"))?;
            if !out.success() {
                bail!(
                    "docker volume directory import failed for '{vol}' (exit {}): {}",
                    out.status_code,
                    out.stderr.trim()
                );
            }
            imported.push(vol.to_string());
        } else {
            warn!(
                volume = %vol,
                archive = %tar_path.display(),
                fallback_dir = %host_vol_data.display(),
                "created empty Docker volume; neither tar archive nor restored _data directory was found"
            );
        }
    }

    Ok(imported)
}

/// Restores either an Alpine/Linux snapshot or a macOS snapshot onto macOS, selectively
/// extracting data paths, importing Docker named volumes, remapping `docker-compose.yml`,
/// and generating `MIGRATION_REPORT.md`.
pub fn run_restore_macos(
    runner: &dyn CommandRunner,
    opts: &MacOsRestoreOptions,
) -> Result<MacOsRestoreSummary> {
    if !runner.which("restic") {
        bail!("restic binary not found in PATH");
    }
    if !Path::new(&opts.password_file).exists() {
        bail!(
            "Restic password file '{}' does not exist",
            opts.password_file
        );
    }

    let repo = ResticRepo::new(runner, &opts.repo, &opts.password_file, None);
    let meta_dir_in_snap = discover_meta_dir(&repo, opts)?;

    // Always stage metadata into a temporary directory first so `--dry-run` never pollutes `opts.dest`.
    let stage = tempfile::tempdir()
        .context("failed to create temporary metadata staging directory")?;
    repo.restore(&opts.snapshot, stage.path(), std::slice::from_ref(&meta_dir_in_snap))
        .with_context(|| {
            format!(
                "failed to restore metadata directory '{meta_dir_in_snap}' from snapshot '{}'",
                opts.snapshot
            )
        })?;

    let staged_meta_root = {
        let nested = join_snapshot_rel_path(stage.path(), &meta_dir_in_snap);
        if nested.join("manifest.json").is_file() {
            nested
        } else if stage.path().join("manifest.json").is_file() {
            stage.path().to_path_buf()
        } else {
            bail!(
                "manifest.json not found after restoring '{meta_dir_in_snap}' from snapshot '{}'",
                opts.snapshot
            );
        }
    };

    let manifest_raw = fs::read_to_string(staged_meta_root.join("manifest.json"))
        .context("failed to read staged manifest.json")?;
    let manifest: Manifest =
        serde_json::from_str(&manifest_raw).context("failed to parse manifest.json")?;

    let apk_world = fs::read_to_string(staged_meta_root.join("apk-world.txt")).ok();
    let host_services_json = fs::read_to_string(staged_meta_root.join("host-services.json")).ok();
    let compose_src =
        fs::read_to_string(staged_meta_root.join("docker").join("docker-compose.generated.yml"))
            .ok();

    let includes = build_selective_includes(&manifest);

    // Detect cross-architecture migration (e.g. Alpine x86_64 -> Apple Silicon arm64).
    let host_arch = runner
        .run(&CommandSpec::new("uname").arg("-m"))
        .ok()
        .filter(|o| o.success())
        .map(|o| o.stdout.trim().to_string())
        .unwrap_or_default();

    let mut compose_warnings = Vec::new();
    if manifest.arch == "x86_64" && matches!(host_arch.as_str(), "arm64" | "aarch64") {
        if opts.force_amd64 {
            compose_warnings.push(
                "cross-architecture migration (x86_64 -> arm64): injected `platform: linux/amd64` into compose services"
                    .to_string(),
            );
        } else {
            compose_warnings.push(
                "cross-architecture migration detected (snapshot is x86_64, host is arm64): \
                 re-run with `--force-amd64` if any container image lacks native arm64 support"
                    .to_string(),
            );
        }
    }

    let fs_root = opts.dest.join("fs");
    let meta_dest = opts.dest.join("meta");
    let report_path = opts.dest.join("MIGRATION_REPORT.md");

    let remapped_compose = if let Some(ref raw_yaml) = compose_src {
        let (yaml, mut warnings) =
            remap_compose_for_macos(raw_yaml, &fs_root, opts.force_amd64)?;
        compose_warnings.append(&mut warnings);
        Some(yaml)
    } else {
        None
    };

    let planned_compose_path = remapped_compose
        .as_ref()
        .map(|_| opts.dest.join("docker-compose.macos.yml"));

    if opts.dry_run {
        info!(
            snapshot = %opts.snapshot,
            source_os = %manifest.source_os.as_str(),
            dest = %opts.dest.display(),
            includes = ?includes,
            "dry-run macOS restore plan prepared; destination and Docker were not modified"
        );
        return Ok(MacOsRestoreSummary {
            source_os: manifest.source_os,
            dest: opts.dest.clone(),
            extracted_paths: includes,
            imported_volumes: Vec::new(),
            compose_path: planned_compose_path,
            compose_warnings,
            containers_started: false,
            report_path,
            dry_run: true,
        });
    }

    fs::create_dir_all(&fs_root)
        .with_context(|| format!("failed to create '{}'", fs_root.display()))?;
    copy_dir_recursive(&staged_meta_root, &meta_dest)
        .context("failed to copy staged metadata into destination")?;

    if !includes.is_empty() {
        repo.restore(&opts.snapshot, &fs_root, &includes)
            .with_context(|| {
                format!(
                    "failed to selectively restore {} path(s) into '{}'",
                    includes.len(),
                    fs_root.display()
                )
            })?;
    }

    let imported_volumes =
        import_named_volumes(runner, &manifest.named_volumes, &meta_dest, &fs_root)?;

    let mut containers_started = false;
    if let (Some(ref compose_path), Some(ref yaml)) = (&planned_compose_path, &remapped_compose) {
        fs::write(compose_path, yaml).with_context(|| {
            format!(
                "failed to write remapped compose file '{}'",
                compose_path.display()
            )
        })?;

        if !opts.no_start {
            let compose_str = compose_path.to_string_lossy().into_owned();
            let spec = CommandSpec::new("docker").args(["compose", "-f", &compose_str, "up", "-d"]);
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

    let report_md = generate_migration_report(
        &manifest,
        &opts.dest,
        &compose_warnings,
        &imported_volumes,
        apk_world.as_deref(),
        host_services_json.as_deref(),
    );
    fs::write(&report_path, report_md)
        .with_context(|| format!("failed to write '{}'", report_path.display()))?;

    Ok(MacOsRestoreSummary {
        source_os: manifest.source_os,
        dest: opts.dest.clone(),
        extracted_paths: includes,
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
    use crate::config::BackupMode;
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
      - web_data:/data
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
volumes:
  web_data:
    external: true
"#;

        let fs_root = Path::new("/Users/alice/alpine-restore/fs");
        let (remapped, warnings) =
            remap_compose_for_macos(input, fs_root, true).expect("remap compose");

        let parsed: Value = serde_yaml::from_str(&remapped).expect("parse remapped yaml");
        let web = &parsed["services"]["web"];
        let web_vols: Vec<&str> = web["volumes"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();

        assert_eq!(
            web_vols,
            vec![
                "/Users/alice/alpine-restore/fs/srv/web/html:/usr/share/nginx/html:ro",
                "/var/run/docker.sock:/var/run/docker.sock",
                "web_data:/data",
            ]
        );
        assert_eq!(web["platform"].as_str(), Some("linux/amd64"));
        // Preserves unrelated fields losslessly
        assert_eq!(web["labels"]["com.example.keep"].as_str(), Some("yes"));
        assert_eq!(parsed["volumes"]["web_data"]["external"].as_bool(), Some(true));

        let pinned = &parsed["services"]["pinned"];
        // Existing platform is preserved, not overwritten
        assert_eq!(pinned["platform"].as_str(), Some("linux/arm64"));
        let pinned_vols: Vec<&str> = pinned["volumes"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            pinned_vols,
            vec![
                "/run/docker.sock:/run/docker.sock:ro",
                "/Users/alice/alpine-restore/fs/opt/redis/conf:/usr/local/etc/redis",
            ]
        );

        assert!(warnings.iter().any(|w| w.contains("/dev/dri")));
        assert!(warnings.iter().any(|w| w.contains("network_mode: host")));
        assert!(warnings.iter().any(|w| w.contains("/var/run/docker.sock")));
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
        );

        assert!(alpine_report.contains("Alpine Native Services & Packages Migration"));
        assert!(!alpine_report.contains("Homebrew One-Click Restore"));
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
        );

        assert!(macos_report.contains("Homebrew One-Click Restore"));
        assert!(!macos_report.contains("Alpine Native Services & Packages Migration"));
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
                && spec.args.first().map(String::as_str) == Some("restore")
                && out.success()
            {
                if let Some(pos) = spec.args.iter().position(|a| a == "--target") {
                    if let Some(target_dir) = spec.args.get(pos + 1) {
                        let target_path = Path::new(target_dir);
                        let is_meta_restore = spec
                            .args
                            .iter()
                            .any(|a| a == &self.meta_dir_posix);
                        if is_meta_restore {
                            let meta_root =
                                join_snapshot_rel_path(target_path, &self.meta_dir_posix);
                            fs::create_dir_all(meta_root.join("docker/volume_archives"))?;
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
                            for vol in &self.tar_volumes {
                                fs::write(
                                    meta_root
                                        .join("docker/volume_archives")
                                        .join(format!("{vol}.tar")),
                                    b"fake-tar",
                                )?;
                            }
                        } else {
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
    fn test_run_restore_macos_dry_run_and_full_flow_with_tar_and_fallback_volumes() {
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

        // 1. Dry-run must NOT create dest directory or invoke docker
        let dry_dest = dir.path().join("dry_dest");
        let dry_inner = MockRunner::new();
        dry_inner.push_response(
            "restic ls -- latest",
            CommandOutput::ok("/custom/meta/manifest.json\n/etc/hosts\n"),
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
                dest: dry_dest.clone(),
                snapshot: "latest".into(),
                meta_dir: None,
                force_amd64: true,
                no_start: false,
                dry_run: true,
            },
        )
        .unwrap();

        assert!(dry_summary.dry_run);
        assert!(!dry_dest.exists(), "dry-run must not pollute dest");
        assert!(!dry_summary.containers_started);
        assert!(dry_summary.extracted_paths.contains(&"/srv/web".to_string()));
        assert!(dry_summary.extracted_paths.contains(&"/opt/custom".to_string()));
        assert!(dry_summary
            .extracted_paths
            .contains(&"/var/lib/docker/volumes".to_string()));
        assert!(dry_summary.extracted_paths.contains(&"/etc".to_string()));
        assert!(dry_summary
            .compose_warnings
            .iter()
            .any(|w| w.contains("platform: linux/amd64")));
        assert!(dry_inner.calls().iter().all(|c| c.program != "docker"));

        // 2. Real run extracts files, imports both tar & _data fallback volumes, starts compose, writes report
        let real_dest = dir.path().join("real_dest");
        let real_inner = MockRunner::new();
        real_inner.push_response(
            "restic ls -- latest",
            CommandOutput::ok("/custom/meta/manifest.json\n/etc/hosts\n"),
        );
        real_inner.push_response("uname -m", CommandOutput::ok("arm64\n"));
        real_inner.push_response("docker info", CommandOutput::ok("Server Version: 27.0\n"));
        let real_runner = MacOsRestoreMockRunner {
            inner: real_inner.clone(),
            manifest,
            meta_dir_posix: "/custom/meta".into(),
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
                meta_dir: None,
                force_amd64: true,
                no_start: false,
                dry_run: false,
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
            .any(|c| c.program == "docker" && c.args.contains(&"tar".to_string())));
        assert!(calls
            .iter()
            .any(|c| c.program == "docker" && c.args.contains(&"cp -a /src/. /dst/".to_string())));
        assert!(calls
            .iter()
            .any(|c| c.program == "docker" && c.args.first().map(String::as_str) == Some("compose")));
    }
}
