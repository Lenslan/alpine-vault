# `alpine-vault` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `alpine-vault`, a cross-platform (Alpine Linux + macOS) Rust CLI backup and disaster-recovery orchestrator backed by official `restic` and a native CloudDrive2-safe incremental sync engine, with deep TOML config validation and dual-platform recovery (`Alpine→Alpine`, `Alpine→macOS`, `macOS→macOS`).

**Architecture:** Single pure-Rust crate with zero C/OpenSSL dependencies so it cross-compiles cleanly to Alpine `musl` static binaries and macOS native binaries. All external commands (`restic`, `docker`, `rc-service`, `brew`, `blkid`, `chroot`, etc.) sit behind a `CommandRunner` trait so every core module is thoroughly unit-tested with `MockRunner` and `tempfile` on any OS.

**Tech Stack:** Rust (Edition 2021), `clap` 4, `serde` / `serde_json` / `serde_yaml` / `toml`, `anyhow` / `thiserror`, `sha2`, `walkdir`, `chrono`, `fs2`, `ctrlc`, `tracing`.

---

## File Map

| Path | Responsibility |
|---|---|
| `Cargo.toml`, `.gitignore` | Crate manifest and ignore rules |
| `src/lib.rs`, `src/main.rs`, `src/cli.rs` | Module tree, logging/exit codes, `clap` CLI subcommands |
| `src/platform.rs` | Runtime OS detection (`Alpine`/`Linux`/`MacOs`), platform default excludes, mount-table parsing |
| `src/runner.rs` | `CommandRunner` trait, `CommandSpec`, `CommandOutput`, `RealRunner`, `MockRunner` |
| `src/config.rs` | Strict TOML config structs (`deny_unknown_fields`), 3-layer `validate_config()`, example templates |
| `src/lock.rs` | Exclusive RAII file lock (`FileLock`), shutdown atomic flag, free disk space query |
| `src/inventory/docker_compose.rs` | `docker inspect` JSON → `docker-compose.generated.yml` generator + Named Volume tar export |
| `src/inventory/system.rs` | Alpine (`apk`/OpenRC/disks/boot) & macOS (`Brewfile`/brew services/launchd) collectors |
| `src/inventory/mod.rs` | `Manifest`, `SystemInfo`, `collect_inventory()` orchestrator |
| `src/quiesce.rs` | Cross-platform RAII `ServiceGuard` (Docker + OpenRC + Brew) and `db_dumps` runner |
| `src/repo.rs` | Official `restic` command wrapper (`init`, `backup`, `forget`, `check`, `snapshots`, `ls`, `restore`) |
| `src/cloud_sync.rs` | CloudDrive2 mount health probe, 4-batch ordered sync, size-mismatch resume, throttling, verify & retry |
| `src/backup.rs` | 6-stage backup pipeline (`local-mirror` & `direct-cloud`), `last-run.json`, notification hooks |
| `src/restore_alpine.rs` | Alpine 1:1 restore, `fstab` UUID rewriter, `chroot` `MountGuard` + `mkinitfs`/GRUB/extlinux |
| `src/restore_macos.rs` | `Alpine→macOS` & `macOS→macOS` restore, bind-mount remapping, volume import, `MIGRATION_REPORT.md` |
| `src/doctor.rs` | Comprehensive health check (config, binaries, free space, mount probe, local/cloud snapshot alignment) |
| `deploy/*`, `config.*.example.toml`, `Dockerfile.musl`, `docs/RESTORE.md` | Deployment templates, static musl build, disaster-recovery guide |

---

### Task 1: Project Scaffolding, Platform Helpers & `CommandRunner` Abstraction

**Files:**
- Create: `Cargo.toml`
- Create: `.gitignore`
- Create: `src/lib.rs`
- Create: `src/platform.rs`
- Create: `src/runner.rs`

- [ ] **Step 1: Create `Cargo.toml` and `.gitignore`**

```toml
# Cargo.toml
[package]
name = "alpine-vault"
version = "0.1.0"
edition = "2021"
description = "Cross-platform Alpine Linux & macOS encrypted incremental backup and disaster recovery tool for CloudDrive2/BaiduNetdisk"

[dependencies]
anyhow = "1"
chrono = { version = "0.4", features = ["serde"] }
clap = { version = "4", features = ["derive"] }
ctrlc = "3"
fs2 = "0.4"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
serde_yaml = "0.9"
sha2 = "0.10"
thiserror = "2"
toml = "0.8"
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter"] }
walkdir = "2"

[dev-dependencies]
tempfile = "3"
```

```gitignore
# .gitignore
/target
Cargo.lock
*.log
*.key
.DS_Store
```

- [ ] **Step 2: Write `src/lib.rs`, `src/platform.rs`, and `src/runner.rs` with unit tests**

```rust
// src/lib.rs
pub mod platform;
pub mod runner;
```

```rust
// src/platform.rs
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetOs {
    Alpine,
    Linux,
    MacOs,
    Other,
}

impl TargetOs {
    pub fn detect() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "linux") {
            if Path::new("/etc/alpine-release").exists() {
                Self::Alpine
            } else {
                Self::Linux
            }
        } else {
            Self::Other
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Alpine => "alpine",
            Self::Linux => "linux",
            Self::MacOs => "macos",
            Self::Other => "other",
        }
    }

    pub fn is_linux(&self) -> bool {
        matches!(self, Self::Alpine | Self::Linux)
    }

    pub fn default_excludes(&self, exclude_docker_overlay2: bool) -> Vec<String> {
        let mut out = match self {
            Self::Alpine | Self::Linux => vec![
                "/proc".to_string(),
                "/sys".to_string(),
                "/dev".to_string(),
                "/run".to_string(),
                "/tmp".to_string(),
                "/mnt".to_string(),
                "/media".to_string(),
                "/lost+found".to_string(),
                "/var/cache/apk".to_string(),
            ],
            Self::MacOs => vec![
                "**/Library/Caches".to_string(),
                "**/.Trash".to_string(),
                "**/.DS_Store".to_string(),
                "**/Library/Application Support/MobileSync".to_string(),
                "/Volumes".to_string(),
                "/private/tmp".to_string(),
                "/private/var/vm".to_string(),
            ],
            Self::Other => vec![],
        };
        if exclude_docker_overlay2 && self.is_linux() {
            out.push("/var/lib/docker/overlay2".to_string());
            out.push("/var/lib/docker/buildkit".to_string());
        }
        out
    }
}

/// Normalize path string using forward slashes for cross-platform prefix checks.
pub fn normalize_posix_path(p: &str) -> String {
    let trimmed = p.trim();
    let replaced = trimmed.replace('\\', "/");
    if replaced == "/" {
        "/".to_string()
    } else {
        replaced.trim_end_matches('/').to_string()
    }
}

/// Returns true if `child` equals `parent` or is strictly inside `parent`.
pub fn path_is_same_or_under(child: &str, parent: &str) -> bool {
    let c = normalize_posix_path(child);
    let p = normalize_posix_path(parent);
    if c.is_empty() || p.is_empty() {
        return false;
    }
    if p == "/" {
        return c.starts_with('/');
    }
    c == p || c.starts_with(&format!("{p}/"))
}

pub fn is_absolute_unix_or_native(p: &str) -> bool {
    let trimmed = p.trim();
    if trimmed.is_empty() {
        return false;
    }
    trimmed.starts_with('/') || Path::new(trimmed).is_absolute()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_path_containment() {
        assert!(path_is_same_or_under("/mnt/cd/repo", "/mnt/cd"));
        assert!(path_is_same_or_under("/mnt/cd/", "/mnt/cd"));
        assert!(!path_is_same_or_under("/mnt/cd2/repo", "/mnt/cd"));
        assert!(!path_is_same_or_under("/var/backups", "/mnt/cd"));
    }

    #[test]
    fn test_default_excludes_by_platform() {
        let alpine = TargetOs::Alpine.default_excludes(true);
        assert!(alpine.contains(&"/proc".to_string()));
        assert!(alpine.contains(&"/var/lib/docker/overlay2".to_string()));

        let macos = TargetOs::MacOs.default_excludes(true);
        assert!(macos.contains(&"**/Library/Caches".to_string()));
        assert!(!macos.contains(&"/var/lib/docker/overlay2".to_string()));
    }
}
```

```rust
// src/runner.rs
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub envs: Vec<(String, String)>,
    pub stdin_data: Option<Vec<u8>>,
}

impl CommandSpec {
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            envs: Vec::new(),
            stdin_data: None,
        }
    }

    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn env(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.envs.push((k.into(), v.into()));
        self
    }
}

#[derive(Debug, Clone)]
pub struct CommandOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            status_code: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    pub fn err(code: i32, stderr: impl Into<String>) -> Self {
        Self {
            status_code: code,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }

    pub fn success(&self) -> bool {
        self.status_code == 0
    }
}

pub trait CommandRunner: Send + Sync {
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput>;

    fn which(&self, program: &str) -> bool {
        let probe = if cfg!(windows) {
            CommandSpec::new("where").arg(program)
        } else {
            CommandSpec::new("which").arg(program)
        };
        self.run(&probe).map(|o| o.success()).unwrap_or(false)
    }
}

#[derive(Debug, Default)]
pub struct RealRunner;

impl CommandRunner for RealRunner {
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput> {
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args);
        for (k, v) in &spec.envs {
            cmd.env(k, v);
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        if spec.stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn command `{}`", spec.program))?;

        if let Some(data) = &spec.stdin_data {
            use std::io::Write;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(data)?;
            }
        }

        let output = child
            .wait_with_output()
            .with_context(|| format!("failed waiting on command `{}`", spec.program))?;

        Ok(CommandOutput {
            status_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
        })
    }
}

/// Deterministic mock runner for unit and integration tests.
#[derive(Debug, Default, Clone)]
pub struct MockRunner {
    calls: Arc<Mutex<Vec<CommandSpec>>>,
    responses: Arc<Mutex<HashMap<String, Vec<CommandOutput>>>>,
    available_bins: Arc<Mutex<Vec<String>>>,
}

impl MockRunner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Key format: `"program arg1 arg2"` (joined by space).
    pub fn push_response(&self, key: impl Into<String>, output: CommandOutput) {
        self.responses
            .lock()
            .unwrap()
            .entry(key.into())
            .or_default()
            .push(output);
    }

    pub fn allow_bin(&self, bin: impl Into<String>) {
        self.available_bins.lock().unwrap().push(bin.into());
    }

    pub fn calls(&self) -> Vec<CommandSpec> {
        self.calls.lock().unwrap().clone()
    }

    fn key_for(spec: &CommandSpec) -> String {
        if spec.args.is_empty() {
            spec.program.clone()
        } else {
            format!("{} {}", spec.program, spec.args.join(" "))
        }
    }
}

impl CommandRunner for MockRunner {
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput> {
        self.calls.lock().unwrap().push(spec.clone());
        let mut map = self.responses.lock().unwrap();
        let exact = Self::key_for(spec);
        if let Some(queue) = map.get_mut(&exact) {
            if !queue.is_empty() {
                return Ok(queue.remove(0));
            }
        }
        if let Some(queue) = map.get_mut(&spec.program) {
            if !queue.is_empty() {
                return Ok(queue.remove(0));
            }
        }
        Ok(CommandOutput::ok(""))
    }

    fn which(&self, program: &str) -> bool {
        let bins = self.available_bins.lock().unwrap();
        bins.is_empty() || bins.iter().any(|b| b == program)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mock_runner_records_and_returns() {
        let mock = MockRunner::new();
        mock.push_response("restic version", CommandOutput::ok("restic 0.17.0"));
        let out = mock
            .run(&CommandSpec::new("restic").arg("version"))
            .unwrap();
        assert!(out.success());
        assert_eq!(out.stdout, "restic 0.17.0");
        assert_eq!(mock.calls().len(), 1);
    }
}
```

- [ ] **Step 3: Run `cargo test` to verify scaffolding compiles and tests pass**

Run: `cargo test`
Expected: PASS (3 tests passing)

- [ ] **Step 4: Commit Task 1**

```bash
git add Cargo.toml .gitignore src/lib.rs src/platform.rs src/runner.rs
git commit -m "feat: scaffold crate with platform detection and CommandRunner abstraction

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```

---

### Task 2: TOML Configuration Schema & 3-Layer `config check` Validator

**Files:**
- Create: `src/config.rs`
- Modify: `src/lib.rs` (add `pub mod config;`)

- [ ] **Step 1: Implement `src/config.rs` with strict `#[serde(deny_unknown_fields)]` schema, 3-layer validator, example TOML templates, and comprehensive tests**

Key types and functions exported by `src/config.rs`:
- Structs: `Config`, `BackupConfig`, `BackupMode` (`FullSystem` | `Directories`), `ExportVolumesMode` (`Auto` | `Always` | `Never`), `RepositoryConfig`, `StorageMode` (`LocalMirror` | `DirectCloud`), `CompressionMode` (`Auto` | `Off` | `Max`), `RetentionConfig`, `CloudConfig`, `VerifyMode` (`Size` | `Sha256`), `QuiesceConfig`, `DbDumpConfig`, `DumpTiming` (`BeforeStop` | `WhileStopped`), `HooksConfig`.
- Validation types: `Severity` (`Error` | `Warn`), `Diagnostic { severity, field, message, suggestion }`, `ValidationReport { diagnostics }` with `.has_errors()`, `.has_warnings()`, `.is_ok(strict: bool)`, `.format_human()`.
- Functions:
  - `load_and_validate(path: &Path, os: TargetOs) -> (Option<Config>, ValidationReport)`
  - `parse_and_validate_str(raw: &str, os: TargetOs, check_fs: bool) -> (Option<Config>, ValidationReport)`
  - `validate_config(cfg: &Config, os: TargetOs, check_fs: bool) -> ValidationReport`
  - `is_valid_restic_subset(s: &str) -> bool` (validates `<1..=100>%`, `<N>/<M>`, `<N><K|M|G|T>`)
  - `is_valid_prune_max_unused(s: &str) -> bool` (validates `unlimited`, `<0..=100>%`, `<N><B|K|M|G|T>`)
  - `example_toml(os: TargetOs) -> &'static str`

Validation rules enforced in `validate_config`:
1. Absolute path checks on `meta_dir`, `password_file`, `include_paths`, `local_repo` (when `local-mirror`), `cache_dir` (when non-empty), `cloud.mount_root` & `cloud.target_repo` (when `cloud.enabled`).
2. `StorageMode::DirectCloud` requires `cloud.enabled == true`; `StorageMode::LocalMirror` requires non-empty `local_repo`.
3. Path containment conflict checks:
   - `meta_dir` vs `local_repo` (neither inside the other);
   - `cache_dir` vs `meta_dir` and `local_repo` (neither inside the other);
   - `cloud.target_repo` must be strictly under `cloud.mount_root` (not equal to `mount_root`, or at least same-or-under `mount_root` — enforce under `mount_root`);
   - `cloud.target_repo` must not overlap with `local_repo` or `meta_dir`.
4. `BackupMode::Directories` requires `!include_paths.is_empty()`.
5. Platform check: `os == TargetOs::MacOs && cfg.backup.mode == BackupMode::FullSystem` → `ERROR`.
6. Numeric/format checks: `pack_size_mib` in `4..=128`, retention sum `>= 1`, `cloud.max_retries >= 1`, `quiesce.command_timeout_secs >= 10`, `prune_max_unused` valid, `check_read_subset` valid.
7. `db_dumps`: non-empty `name`/`command`/`output_filename`, no `..`, `/`, `\` in `output_filename`, no duplicate `name` or `output_filename`.
8. No empty strings in `stop_openrc_services`, `stop_brew_services`, `stop_docker_containers`, `exclude_docker_volumes`; duplicate entries emit `WARN`.
9. Cross-platform service hints: `MacOs` + non-empty `stop_openrc_services` → `WARN`; `is_linux()` + non-empty `stop_brew_services` → `WARN`.
10. Filesystem checks (when `check_fs == true`):
    - `password_file` must exist and be non-empty (`ERROR`); on Unix (`#[cfg(unix)]`), `(mode & 0o077) != 0` → `ERROR` with suggestion `chmod 600 <path>`.
    - Non-existent `include_paths` → `WARN`.
    - `cloud.enabled && !Path::new(&cloud.mount_root).exists()` → `WARN`.

Tests in `src/config.rs`:
- `test_valid_alpine_config`
- `test_rejects_unknown_field_typo`
- `test_rejects_macos_full_system_mode`
- `test_rejects_nested_repo_and_meta_paths`
- `test_rejects_direct_cloud_when_cloud_disabled`
- `test_rejects_invalid_pack_size_and_zero_retention`
- `test_rejects_db_dump_path_traversal_and_duplicates`
- `test_warns_on_cross_platform_services_and_strict_mode`
- `test_validates_password_file_existence_and_nonempty`
- `test_example_templates_parse_and_validate_cleanly`

- [ ] **Step 2: Run `cargo test config` and verify all config tests pass**

Run: `cargo test config`
Expected: PASS (10 tests passing)

- [ ] **Step 3: Commit Task 2**

```bash
git add src/lib.rs src/config.rs
git commit -m "feat: add TOML config schema and 3-layer config check validator

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```

---

### Task 3: Exclusive File Lock, Signal Handling & Free Disk Space Check

**Files:**
- Create: `src/lock.rs`
- Modify: `src/lib.rs` (add `pub mod lock;`)

- [ ] **Step 1: Implement `src/lock.rs`**

Exports:
- `FileLock::acquire(primary: &Path, fallback: &Path) -> Result<Self>` using `fs2::FileExt::try_lock_exclusive()`, unlocking automatically on `Drop`.
- `ShutdownFlag` wrapping `Arc<AtomicBool>` with `install_signal_handler() -> Result<ShutdownFlag>` (via `ctrlc::set_handler`) and `is_requested(&self) -> bool`.
- `available_space_gib(path: &Path) -> Result<u64>` using `fs2::available_space(path)` (works cross-platform on Linux, macOS, and Windows!).

Unit tests:
- `test_file_lock_prevents_concurrent_acquisition_and_releases_on_drop`
- `test_available_space_gib_succeeds_on_tempdir`

- [ ] **Step 2: Run `cargo test lock`**

Run: `cargo test lock`
Expected: PASS (2 tests passing)

- [ ] **Step 3: Commit Task 3**

```bash
git add src/lib.rs src/lock.rs
git commit -m "feat: add exclusive RAII file lock, signal flag, and disk space check

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```

---

### Task 4: Docker `inspect` → `docker-compose.generated.yml` Generator & Volume Archive Exporter

**Files:**
- Create: `src/inventory/docker_compose.rs`
- Create: `src/inventory/mod.rs` (initial stub exporting `docker_compose`)
- Modify: `src/lib.rs` (add `pub mod inventory;`)

- [ ] **Step 1: Implement `src/inventory/docker_compose.rs`**

Core functionality:
- Strongly typed serde structs for relevant parts of `docker inspect` JSON (`ContainerInspect`, `ContainerConfig`, `HostConfig`, `MountInfo`, `NetworkSettings`, `PortBinding`, `DeviceMapping`).
- `ComposeFile`, `ComposeService`, `ComposeNetwork`, `ComposeVolume` structs serializable to clean YAML via `serde_yaml`.
- `generate_compose_from_inspect(inspect_json: &str) -> Result<GeneratedDockerInventory>`:
  - Parses JSON array of containers (both Compose-managed and manual `docker run`).
  - Deterministically sorts services by container name so generated YAML diffs cleanly across weeks.
  - Preserves: `image`, `container_name`, `restart` (skipping `"no"` or empty), `entrypoint`, `command`, `working_dir`, `user`, `environment` (sorted), `ports` (`host_ip:host_port:container_port` normalized), `volumes` (bind mounts & named volumes with `:ro` when `!rw`), `network_mode` (e.g. `host` or `container:...`) OR `networks` (non-default custom networks declared in top-level `networks:`), `privileged`, `cap_add`, `devices`, `extra_hosts`, `labels`.
  - Also collects:
    - `bind_mount_sources: Vec<String>` (deduplicated absolute host paths excluding `/var/run/docker.sock`)
    - `named_volumes: Vec<String>` (deduplicated)
    - `compose_file_paths: Vec<String>` (from label `com.docker.compose.project.config_files`)
- `export_named_volumes(runner: &dyn CommandRunner, volumes: &[String], exclude: &[String], out_dir: &Path) -> Result<Vec<PathBuf>>`:
  - Runs `docker run --rm -v <vol>:/src:ro -v <out_dir>:/dst alpine tar -cf /dst/<vol>.tar -C /src .` for each volume not in `exclude`.

Unit tests:
- `test_generate_compose_from_mixed_mode_containers` (verifies `docker run` container with ports, env, bind mount `:ro`, named volume, custom network, `cap_add`, `devices`, restart policy, plus a `docker-compose` labeled container and `network_mode: host` container)
- `test_export_named_volumes_respects_exclude_list` (using `MockRunner`)

- [ ] **Step 2: Run `cargo test inventory::docker_compose`**

Run: `cargo test inventory::docker_compose`
Expected: PASS

- [ ] **Step 3: Commit Task 4**

```bash
git add src/lib.rs src/inventory/mod.rs src/inventory/docker_compose.rs
git commit -m "feat: add Docker inspect to docker-compose generator and volume exporter

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```

---

### Task 5: Platform-Adaptive System Inventory Collectors (Alpine + macOS + Docker)

**Files:**
- Create: `src/inventory/system.rs`
- Modify: `src/inventory/mod.rs`

- [ ] **Step 1: Implement `src/inventory/system.rs` and complete `src/inventory/mod.rs`**

Exports:
- `SystemInfo { source_os, hostname, arch, os_release, kernel, bootloader: Option<BootloaderInfo> }`
- `BootloaderInfo { firmware: String, kind: String }` (`uefi`/`bios`, `grub`/`extlinux`/`unknown`)
- `HostServicesInventory { openrc_services, brew_services, launchd_plists, crontabs }`
- `Manifest { schema_version: u32, created_at: String, source_os: TargetOs, arch: String, backup_mode: BackupMode, include_paths: Vec<String>, docker_available: bool, named_volumes: Vec<String>, bind_mount_sources: Vec<String>, has_brewfile: bool, db_dumps: Vec<String> }`
- `collect_inventory(runner: &dyn CommandRunner, cfg: &Config, os: TargetOs, meta_dir: &Path) -> Result<Manifest>`:
  - Recreates `meta_dir` cleanly.
  - On Alpine/Linux: collects `apk info -v`, copies `/etc/apk/world` (if readable), `rc-status -a`, `rc-update show`, `blkid`, `/etc/fstab` copy, bootloader probe, `/etc/crontabs/*`.
  - On macOS: collects `sw_vers`, runs `brew bundle dump --force --file=<meta>/Brewfile`, `brew services list`, scans `~/Library/LaunchAgents` & `/Library/LaunchDaemons` plist filenames, `crontab -l`.
  - Common Docker collection (if `docker info` succeeds): `docker ps -aq` → `docker inspect`, `docker volume ls --format json`, `docker network ls --format json`, generates `meta/docker/docker-compose.generated.yml` and `compose-files-index.json`.
  - Writes `meta/system.json`, `meta/host-services.json`, `meta/manifest.json`.

Unit tests:
- `test_collect_inventory_alpine_with_docker` (using `MockRunner` + `TempDir`)
- `test_collect_inventory_macos_with_brewfile_and_docker` (using `MockRunner` + `TempDir`)
- `test_collect_inventory_succeeds_without_docker`

- [ ] **Step 2: Run `cargo test inventory`**

Run: `cargo test inventory`
Expected: PASS

- [ ] **Step 3: Commit Task 5**

```bash
git add src/inventory/system.rs src/inventory/mod.rs
git commit -m "feat: add Alpine and macOS platform-adaptive system inventory collectors

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```

---

### Task 6: Cross-Platform RAII `ServiceGuard` & Database Logical Dump Runner

**Files:**
- Create: `src/quiesce.rs`
- Modify: `src/lib.rs` (add `pub mod quiesce;`)

- [ ] **Step 1: Implement `src/quiesce.rs`**

Exports:
- `ServiceGuard<'a>`:
  - `ServiceGuard::quiesce(runner: &'a dyn CommandRunner, cfg: &QuiesceConfig, os: TargetOs) -> Result<Self>`
    - For each container in `stop_docker_containers`: checks `docker inspect -f {{.State.Running}} <c>`; if `"true"`, runs `docker stop <c>` and records it for restart.
    - On Linux/Alpine: for each service in `stop_openrc_services`: checks `rc-service <svc> status`; if exit code 0, runs `rc-service <svc> stop` and records it.
    - On macOS: queries `brew services list` once; for each service in `stop_brew_services` whose status is `started`, runs `brew services stop <svc>` and records it.
    - If stopping any item fails mid-way, already-stopped items are immediately rolled back (because `ServiceGuard` holds them and `Drop` runs on unwind/error!).
  - `impl Drop for ServiceGuard<'_>`:
    - Restarts stopped Brew services (reverse order), then stopped OpenRC services (reverse order), then stopped Docker containers (reverse order). Logs errors without panicking.
- `run_db_dumps(runner: &dyn CommandRunner, dumps: &[DbDumpConfig], timing: DumpTiming, out_dir: &Path) -> Result<Vec<String>>`:
  - Creates `out_dir`, runs each matching `DbDumpConfig` via `sh -c <command>`, writes stdout to `out_dir/<output_filename>`, fails cleanly on non-zero exit.

Unit tests:
- `test_service_guard_restores_in_reverse_order_and_skips_already_stopped_alpine`
- `test_service_guard_restores_on_error_mid_quiesce`
- `test_service_guard_macos_brew_services_and_docker`
- `test_run_db_dumps_filters_by_timing_and_writes_files`

- [ ] **Step 2: Run `cargo test quiesce`**

Run: `cargo test quiesce`
Expected: PASS (4 tests passing)

- [ ] **Step 3: Commit Task 6**

```bash
git add src/lib.rs src/quiesce.rs
git commit -m "feat: add cross-platform RAII ServiceGuard and db dump runner

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```

---

### Task 7: Official `restic` Repository Wrapper

**Files:**
- Create: `src/repo.rs`
- Modify: `src/lib.rs` (add `pub mod repo;`)

- [ ] **Step 1: Implement `src/repo.rs`**

Exports:
- `ResticRepo<'a> { runner, repo_path: String, password_file: String, cache_dir: Option<String> }`
  - Always passes `RESTIC_REPOSITORY` and `RESTIC_PASSWORD_FILE` via environment variables (never CLI args).
  - `is_initialized(&self) -> bool` (checks `restic cat config` exit 0)
  - `init(&self) -> Result<()>`
  - `backup(&self, req: &BackupRequest) -> Result<String>` (passes `--compression`, `--pack-size`, `--one-file-system` when `one_file_system == true`, `--exclude` list, `--tag` list, `--json`, returns parsed `snapshot_id` from Restic JSON summary)
  - `forget_and_prune(&self, retention: &RetentionConfig, max_unused: &str) -> Result<String>` (runs `restic forget --keep-last ... --keep-weekly ... --keep-monthly ... --prune --max-unused <max_unused>`)
  - `check(&self, subset: &str) -> Result<String>` (`restic check --read-data-subset=<subset>`)
  - `snapshots(&self) -> Result<Vec<SnapshotInfo>>` (`restic snapshots --json`)
  - `ls_paths(&self, snapshot: &str) -> Result<Vec<String>>` (`restic ls <snapshot>`)
  - `restore(&self, snapshot: &str, target: &Path, includes: &[String]) -> Result<()>`

Unit tests:
- `test_restic_uses_env_vars_never_password_in_args`
- `test_restic_backup_builds_flags_and_parses_snapshot_id`
- `test_restic_forget_passes_max_unused_and_retention`
- `test_restic_snapshots_parses_json`

- [ ] **Step 2: Run `cargo test repo`**

Run: `cargo test repo`
Expected: PASS (4 tests passing)

- [ ] **Step 3: Commit Task 7**

```bash
git add src/lib.rs src/repo.rs
git commit -m "feat: add official restic CLI wrapper with env-based secret handling

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```

---

### Task 8: CloudDrive2 Mount Health Probe & 4-Batch Resumable Throttled Sync Engine

**Files:**
- Create: `src/cloud_sync.rs`
- Modify: `src/lib.rs` (add `pub mod cloud_sync;`)

- [ ] **Step 1: Implement `src/cloud_sync.rs`**

Exports:
- `SyncPlan { batch1_upload: Vec<String>, batch2_upload: Vec<String>, batch3_delete: Vec<String>, batch4_delete: Vec<String>, skipped_unchanged: usize, bytes_to_upload: u64 }`
- `SyncStats { uploaded_files: usize, uploaded_bytes: u64, deleted_files: usize, skipped_files: usize }`
- Pure mount-table parsers (cross-platform unit-testable):
  - `is_mounted_in_proc_mounts(proc_mounts_content: &str, mount_root: &str) -> bool` (checks that `mount_root` or a non-`/` ancestor is mounted on a distinct mount entry)
  - `is_mounted_in_macos_mount_output(mount_output: &str, mount_root: &str) -> bool` (parses `<src> on <path> (<opts>)` lines)
- `verify_cloud_mount_health(runner: &dyn CommandRunner, os: TargetOs, mount_root: &Path, target_repo: &Path) -> Result<()>`:
  - Checks mount table (on Linux reads `/proc/mounts`, on macOS runs `mount`), verifies `mount_root` exists, ensures `target_repo` (or its parent) is readable, and performs `.alpine-vault-probe-<pid>` write + read-back + delete probe.
- `plan_sync(local_repo: &Path, remote_repo: &Path) -> Result<SyncPlan>`:
  - Recursively walks both directories with relative POSIX paths.
  - Strictly ignores `locks` / `locks/*` and `.alpine-vault-probe*`.
  - Classifies files:
    - Upload if missing on remote OR remote file size != local file size (broken/partial upload recovery!).
    - Batch 1: `config`, `keys/*`, `data/*`.
    - Batch 2: `index/*`, `snapshots/*`, and any other top-level metadata files.
    - Batch 3 delete: remote-only `snapshots/*`, `index/*`.
    - Batch 4 delete: remote-only `data/*`, `keys/*`.
- `execute_sync(local_repo: &Path, remote_repo: &Path, cfg: &CloudConfig, dry_run: bool) -> Result<SyncStats>`:
  - Computes `plan_sync`. If `dry_run`, returns projected stats without modifying remote.
  - Uploads Batch 1 then Batch 2 sequentially with `copy_with_throttle_and_verify` (respecting `bandwidth_limit_mbps`, `verify_mode` (`Size` | `Sha256`), and exponential backoff retries up to `max_retries`).
  - **Safety invariant**: if any upload fails after retries, returns `Err` immediately and **never runs Batch 3 or Batch 4 deletions**.
  - Executes Batch 3 then Batch 4 deletions.

Unit tests:
- `test_plan_sync_skips_locks_orders_batches_and_detects_size_mismatch`
- `test_execute_sync_copies_verifies_sha256_and_prunes_stale_remote_files`
- `test_execute_sync_dry_run_makes_no_changes`
- `test_proc_mounts_and_macos_mount_parsers`

- [ ] **Step 2: Run `cargo test cloud_sync`**

Run: `cargo test cloud_sync`
Expected: PASS (4 tests passing)

- [ ] **Step 3: Commit Task 8**

```bash
git add src/lib.rs src/cloud_sync.rs
git commit -m "feat: add CloudDrive2 mount probe and 4-batch resumable sync engine

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```

---

### Task 9: 6-Stage Backup Pipeline (`backup.rs`) & System Health Check (`doctor.rs`)

**Files:**
- Create: `src/backup.rs`
- Create: `src/doctor.rs`
- Modify: `src/lib.rs` (add `pub mod backup; pub mod doctor;`)

- [ ] **Step 1: Implement `src/backup.rs` and `src/doctor.rs`**

`src/backup.rs`:
- `LastRunReport { started_at, finished_at, source_os, storage_mode, status, snapshot_id, uploaded_files, uploaded_bytes, error, stages_ms }` serialized to `<meta_dir>/../last-run.json`.
- `run_backup(runner: &dyn CommandRunner, cfg: &Config, os: TargetOs, skip_sync: bool, dry_run: bool) -> Result<LastRunReport>`:
  - Stage 1: Validate config, acquire `FileLock`, verify `restic` present, check `available_space_gib >= cfg.backup.min_free_space_gib` (for `local-mirror`), check CloudDrive2 mount early only if `storage_mode == DirectCloud`.
  - Stage 2: Collect platform + Docker inventory into `meta_dir`.
  - Stage 3: Run `before_stop` `db_dumps` → acquire RAII `ServiceGuard` → run `while_stopped` `db_dumps` → export Docker Named Volumes tar archives when `should_export_volumes(cfg, os)` is true.
  - Stage 4: Run `restic backup` against active repo (`local_repo` or `cloud.target_repo`) → `drop(service_guard)` immediately → remove temporary `meta_dir/docker/volume_archives/` to reclaim disk space.
  - Stage 5: Run `restic forget --prune --max-unused` and `restic check --read-data-subset`.
  - Stage 6: If `local-mirror` && `cloud.enabled` && `!skip_sync`, verify CloudDrive2 mount health & run `execute_sync`.
  - Write `last-run.json` and trigger `on_success_cmd` / `on_failure_cmd` hooks with `ALPINE_VAULT_STATUS`, `ALPINE_VAULT_SNAPSHOT_ID`, `ALPINE_VAULT_ERROR`.
- `run_init(runner: &dyn CommandRunner, cfg: &Config, os: TargetOs) -> Result<()>`:
  - Initializes active repo (and cloud target repo in `local-mirror` if mounted) and prints key-backup reminder.

`src/doctor.rs`:
- `DoctorCheck { name: String, ok: bool, detail: String }`
- `run_doctor(runner: &dyn CommandRunner, config_path: &Path, os: TargetOs) -> Result<Vec<DoctorCheck>>`:
  - Runs `load_and_validate`, checks `restic` & `docker` availability, free disk space on local repo partition, local repo initialization + snapshot count, CloudDrive2 mount health + remote snapshot count alignment.

Unit tests:
- `test_backup_pipeline_local_mirror_end_to_end_with_mock_runner` (verifies service stop → backup → service restart → prune → sync → `last-run.json` written and `volume_archives` cleaned)
- `test_backup_pipeline_direct_cloud_skips_local_sync`
- `test_doctor_reports_checks`

- [ ] **Step 2: Run `cargo test backup doctor`**

Run: `cargo test backup doctor`
Expected: PASS

- [ ] **Step 3: Commit Task 9**

```bash
git add src/lib.rs src/backup.rs src/doctor.rs
git commit -m "feat: add 6-stage backup pipeline with hooks and doctor health check

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```

---

### Task 10: Dual-Platform Restore Engines (`restore_alpine.rs` & `restore_macos.rs`)

**Files:**
- Create: `src/restore_alpine.rs`
- Create: `src/restore_macos.rs`
- Modify: `src/lib.rs` (add `pub mod restore_alpine; pub mod restore_macos;`)

- [ ] **Step 1: Implement `src/restore_alpine.rs`**

Exports:
- `AlpineRestoreOptions { repo, password_file, target: PathBuf, snapshot: String, meta_dir: String, boot_disk: Option<String>, efi_dir: Option<PathBuf>, skip_bootloader: bool, dry_run: bool, yes: bool }`
- `rewrite_fstab_uuids(original_fstab: &str, mount_uuids: &HashMap<String, String>) -> (String, Vec<String>)`:
  - Preserves comments and blank lines; replaces device/UUID column with `UUID=<new_uuid>` for matching mountpoints; returns updated content and a list of changed/unmatched notes.
- `rewrite_extlinux_root_uuid(conf: &str, new_root_uuid: &str) -> String`:
  - Updates `root=UUID=...` in `/boot/extlinux.conf`.
- `ChrootMountGuard<'a>`: RAII guard binding `/dev`, `/proc`, `/sys` (and `/sys/firmware/efi/efivars` if UEFI) into `<target>` and unmounting in reverse order on `Drop`.
- `run_restore_alpine(runner: &dyn CommandRunner, opts: &AlpineRestoreOptions) -> Result<()>`:
  - Validates snapshot, checks `source_os == Alpine`, prints plan, runs `restic restore`, creates virtual mountpoint dirs, backs up and rewrites `/etc/fstab`, and runs `mkinitfs` + GRUB (UEFI/BIOS) or extlinux inside `chroot`.

- [ ] **Step 2: Implement `src/restore_macos.rs`**

Exports:
- `MacOsRestoreOptions { repo, password_file, dest: PathBuf, snapshot: String, meta_dir: Option<String>, force_amd64: bool, no_start: bool, dry_run: bool }`
- `remap_compose_for_macos(compose_yaml: &str, fs_root: &Path, inject_amd64: bool) -> Result<(String, Vec<String>)>`:
  - Rewrites host bind mounts (except `/var/run/docker.sock`) from `/orig/path` to `<fs_root>/orig/path`.
  - Records warnings for Linux-specific `devices` or `network_mode: host`.
  - Injects `platform: linux/amd64` when `inject_amd64 == true`.
- `map_apk_to_brew(apk_world: &str) -> Vec<String>`:
  - Maps common Alpine packages (`nginx`, `mariadb`, `postgresql`, `redis`, `git`, `python3`, `nodejs`, `go`, `caddy`, `sqlite`, `tmux`, `curl`, `wget`, `jq`, `htop`, `rsync`, `ffmpeg`) to Homebrew formula names.
- `generate_migration_report(manifest: &Manifest, dest: &Path, compose_warnings: &[String], apk_world: Option<&str>, host_services_json: Option<&str>) -> String`:
  - Adapts automatically to `manifest.source_os`:
    - `Alpine`: includes bind-mount map, Docker summary, OpenRC/crontab list, `db_dumps` paths, and `brew install ...` suggestions.
    - `MacOs`: includes bind-mount map, Docker summary, Homebrew/launchd list, `db_dumps` paths, and `brew bundle --file=<dest>/meta/Brewfile` one-liner.
- `run_restore_macos(runner: &dyn CommandRunner, opts: &MacOsRestoreOptions) -> Result<()>`:
  - Extracts `meta/` first (auto-locates `manifest.json` via `restic ls` if `--meta-dir` not provided and default not found).
  - Computes selective `--include` list (bind mounts, `include_paths`, plus `/var/lib/docker/volumes` & `/etc` for Alpine sources).
  - Extracts files to `<dest>/fs`.
  - Imports Named Volumes (prefers `meta/docker/volume_archives/<vol>.tar`, falls back to `<dest>/fs/var/lib/docker/volumes/<vol>/_data`).
  - Writes `<dest>/docker-compose.macos.yml`, optionally runs `docker compose up -d`, and writes `<dest>/MIGRATION_REPORT.md`.

Unit tests:
- `test_rewrite_fstab_uuids_replaces_matched_and_preserves_comments`
- `test_rewrite_extlinux_root_uuid`
- `test_remap_compose_for_macos_rewrites_binds_keeps_docker_sock_and_sets_platform`
- `test_generate_migration_report_alpine_source_and_macos_source`

- [ ] **Step 3: Run `cargo test restore_`**

Run: `cargo test restore_`
Expected: PASS (4+ tests passing)

- [ ] **Step 4: Commit Task 10**

```bash
git add src/lib.rs src/restore_alpine.rs src/restore_macos.rs
git commit -m "feat: add Alpine 1:1 restore and dual-source macOS migration restore engines

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```

---

### Task 11: CLI Entrypoint, Deployment Assets, Build Dockerfile & Restore Guide

**Files:**
- Create: `src/cli.rs`
- Create: `src/main.rs`
- Modify: `src/lib.rs` (add `pub mod cli;`)
- Create: `config.alpine.example.toml`
- Create: `config.macos.example.toml`
- Create: `deploy/alpine-vault.cron`
- Create: `deploy/logrotate-alpine-vault`
- Create: `deploy/com.alpine-vault.backup.plist`
- Create: `Dockerfile.musl`
- Create: `docs/RESTORE.md`

- [ ] **Step 1: Implement `src/cli.rs` and `src/main.rs`**

Subcommands wired in `clap`:
- `init [-c <config>] [--write-example]`
- `config check [-c <config>] [--strict] [--json]`
- `backup [-c <config>] [--skip-sync] [--dry-run]`
- `sync [-c <config>] [--dry-run]`
- `verify [-c <config>] [--subset <spec>]`
- `list [-c <config>] [--cloud]`
- `doctor [-c <config>]`
- `restore-alpine --repo ... --password-file ... --target ... [--snapshot latest] [--meta-dir ...] [--boot-disk ...] [--efi-dir ...] [--skip-bootloader] [--dry-run] [--yes]`
- `restore-macos --repo ... --password-file ... --dest ... [--snapshot latest] [--meta-dir ...] [--force-amd64] [--no-start] [--dry-run]`

Exit codes: `0` success, `1` runtime error, `2` config validation failure.

- [ ] **Step 2: Create `config.alpine.example.toml`, `config.macos.example.toml`, `deploy/*`, `Dockerfile.musl`, and `docs/RESTORE.md`**

- [ ] **Step 3: Run full verification suite**

Run:
1. `cargo test`
2. `cargo clippy --all-targets -- -D warnings`
3. `cargo run -- --help`
4. `cargo run -- config check -c config.alpine.example.toml` (verifies CLI end-to-end parsing and diagnostic output)

- [ ] **Step 4: Commit Task 11**

```bash
git add src/lib.rs src/cli.rs src/main.rs config.alpine.example.toml config.macos.example.toml deploy/ Dockerfile.musl docs/RESTORE.md
git commit -m "feat: wire CLI entrypoint, deployment templates, musl Dockerfile, and restore guide

Co-Authored-By: Claude Code <noreply@anthropic.com>"
```
