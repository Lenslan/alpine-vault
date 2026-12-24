use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::Path;
use std::time::Instant;

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::backup::{
    existing_last_run_path, existing_quiesced_state_path, fallback_last_run_path,
    fallback_quiesced_state_path, last_run_path, legacy_last_run_path, quiesced_state_path,
    resolve_host_id, LastRunReport,
};
use crate::cloud_sync::{
    compute_mirror_owner_id, run_with_timeout, sha256_file, verify_cloud_mount_health,
};
use crate::config::{
    load_and_validate, path_under_for_os, paths_overlap_for_os, CommandNotifyPolicy, Config,
    ExportVolumesMode, StorageMode,
};
use crate::lock::available_space_gib;
use crate::notify::{
    self, HttpTransport, NotificationEvent, NotifyCheckItem, NotifyCommand, NotifySeverity,
};
use crate::platform::TargetOs;
use crate::repo::{parse_restic_version, ResticRepo};
use crate::runner::{CommandRunner, CommandSpec};

const PROBE_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

fn optional_cache_dir(cache_dir: &str) -> Option<String> {
    let trimmed = cache_dir.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn extract_docker_version_summary(stdout: &str) -> String {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Server Version:") {
            return format!("Docker daemon reachable ({trimmed})");
        }
    }
    "Docker daemon reachable".to_string()
}

struct DoctorExecution {
    checks: Vec<DoctorCheck>,
    parsed_cfg: Option<Config>,
    orphaned_quiesced: bool,
    cloud_identity_conflict: bool,
}

/// Runs a 7-point diagnostic check covering configuration validity, `restic`, `docker`,
/// local disk space, active Restic repository health, CloudDrive2 mount/snapshot alignment,
/// and recent `last-run.json` backup status/freshness.
pub fn run_doctor(
    runner: &dyn CommandRunner,
    config_path: &Path,
    os: TargetOs,
) -> Vec<DoctorCheck> {
    run_doctor_detailed(runner, config_path, os).checks
}

/// Runs the 7-point doctor check and dispatches notifications according to
/// `notify.notify_on_doctor` (optionally overridden by CLI `--notify` / `--no-notify`).
pub fn run_doctor_with_notify(
    runner: &dyn CommandRunner,
    config_path: &Path,
    os: TargetOs,
    notify_override: Option<bool>,
    transport: Option<&dyn HttpTransport>,
) -> Vec<DoctorCheck> {
    let started_instant = Instant::now();
    let started_at = Utc::now().to_rfc3339();
    let exec = run_doctor_detailed(runner, config_path, os);
    let finished_at = Utc::now().to_rfc3339();
    let duration_secs = started_instant.elapsed().as_secs();

    if let Some(ref cfg) = exec.parsed_cfg {
        let all_ok = exec.checks.iter().all(|c| c.ok);
        let is_failure = !all_ok;
        let effective = match notify_override {
            Some(true) => CommandNotifyPolicy::Always,
            Some(false) => CommandNotifyPolicy::Never,
            None => cfg.notify.notify_on_doctor,
        };
        let should_send = match effective {
            CommandNotifyPolicy::Never => false,
            CommandNotifyPolicy::OnFailure => is_failure,
            CommandNotifyPolicy::Always => true,
        };
        if should_send {
            if !cfg.notify.enabled {
                if notify_override == Some(true) {
                    tracing::info!(
                        "doctor --notify requested, but notify.enabled = false; skipping notification"
                    );
                }
            } else {
            let severity = if all_ok {
                NotifySeverity::Success
            } else if exec.orphaned_quiesced || exec.cloud_identity_conflict {
                NotifySeverity::Critical
            } else {
                NotifySeverity::Error
            };
            let host_id =
                resolve_host_id(runner, cfg, os).unwrap_or_else(|| "unknown-host".to_string());
            let failed_names: Vec<&str> = exec
                .checks
                .iter()
                .filter(|c| !c.ok)
                .map(|c| c.name.as_str())
                .collect();
            let check_items: Vec<NotifyCheckItem> = exec
                .checks
                .iter()
                .map(|c| NotifyCheckItem {
                    name: c.name.clone(),
                    ok: c.ok,
                    detail: c.detail.clone(),
                })
                .collect();
            let mut event = NotificationEvent {
                command: NotifyCommand::Doctor,
                severity,
                host_id,
                source_os: os,
                storage_mode: cfg.repository.storage_mode,
                status_label: if all_ok {
                    "success".to_string()
                } else {
                    "failure".to_string()
                },
                started_at,
                finished_at,
                duration_secs,
                failed_stage: None,
                completed_stages: Vec::new(),
                snapshot_id: None,
                local_snapshot_safe: None,
                services_resumed: if exec.orphaned_quiesced {
                    Some(false)
                } else {
                    None
                },
                service_resume_error: None,
                cloud_sync_status: None,
                uploaded_files: 0,
                uploaded_bytes: 0,
                deleted_files: 0,
                error: if is_failure {
                    Some(format!(
                        "Doctor failed on {} check(s): {}",
                        failed_names.len(),
                        failed_names.join(", ")
                    ))
                } else {
                    None
                },
                warnings: Vec::new(),
                check_items,
                remediations: Vec::new(),
                is_test: false,
            };
            let mount_root = (!cfg.cloud.mount_root.trim().is_empty())
                .then_some(cfg.cloud.mount_root.as_str());
            event.remediations =
                notify::remediation::generate_remediations(&event, cfg.notify.locale, mount_root);
            match transport {
                Some(t) => notify::dispatch_best_effort_with_transport(cfg, &event, t),
                None => notify::dispatch_best_effort(cfg, &event),
            }
            }
        }
    }

    exec.checks
}

fn run_doctor_detailed(
    runner: &dyn CommandRunner,
    config_path: &Path,
    os: TargetOs,
) -> DoctorExecution {
    let mut checks = Vec::with_capacity(7);
    let mut orphaned_quiesced = false;
    let mut cloud_identity_conflict = false;

    // 1. Configuration validation
    let (maybe_cfg, report) = load_and_validate(config_path, os);
    let config_ok = maybe_cfg.is_some() && !report.has_errors();
    checks.push(DoctorCheck {
        name: "config".to_string(),
        ok: config_ok,
        detail: report.format_human(),
    });

    let Some(cfg) = maybe_cfg else {
        // Config could not be parsed; stop early.
        return DoctorExecution {
            checks,
            parsed_cfg: None,
            orphaned_quiesced,
            cloud_identity_conflict,
        };
    };

    // 2. `restic` binary availability & version
    let restic_ok = if !runner.which("restic") {
        checks.push(DoctorCheck {
            name: "restic".to_string(),
            ok: false,
            detail: "restic binary not found in PATH".to_string(),
        });
        false
    } else {
        match runner.run(
            &CommandSpec::new("restic")
                .arg("version")
                .timeout_secs(PROBE_TIMEOUT_SECS),
        ) {
            Ok(out) if out.success() => {
                let version = out.stdout.trim();
                match parse_restic_version(version) {
                    Some(ver) if ver < (0, 16, 0) => {
                        checks.push(DoctorCheck {
                            name: "restic".to_string(),
                            ok: false,
                            detail: format!(
                                "{version} (unsupported: Restic >= 0.16.0 is required for --pack-size, --compression, and --no-lock)"
                            ),
                        });
                        false
                    }
                    _ => {
                        let detail = if version.is_empty() {
                            "restic available".to_string()
                        } else {
                            version.to_string()
                        };
                        checks.push(DoctorCheck {
                            name: "restic".to_string(),
                            ok: true,
                            detail,
                        });
                        true
                    }
                }
            }
            Ok(out) => {
                checks.push(DoctorCheck {
                    name: "restic".to_string(),
                    ok: false,
                    detail: format!(
                        "`restic version` failed (exit {}): {}",
                        out.status_code,
                        out.stderr.trim()
                    ),
                });
                false
            }
            Err(err) => {
                checks.push(DoctorCheck {
                    name: "restic".to_string(),
                    ok: false,
                    detail: format!("failed to execute `restic version`: {err}"),
                });
                false
            }
        }
    };

    // 3. `docker` binary & daemon reachability (matches Stage 2 `docker_explicitly_required`)
    let docker_required = cfg.backup.export_docker_volumes == ExportVolumesMode::Always
        || cfg.backup.auto_include_docker_binds
        || !cfg.quiesce.stop_docker_containers.is_empty();
    if !runner.which("docker") {
        checks.push(DoctorCheck {
            name: "docker".to_string(),
            ok: !docker_required,
            detail: if docker_required {
                "docker binary not found in PATH, but Docker is explicitly required by configuration (export_docker_volumes = 'always', auto_include_docker_binds = true, or quiesce.stop_docker_containers is non-empty)"
                    .to_string()
            } else {
                "docker binary not found in PATH (non-fatal: Docker backup features skipped)"
                    .to_string()
            },
        });
    } else {
        match runner.run(
            &CommandSpec::new("docker")
                .arg("info")
                .timeout_secs(PROBE_TIMEOUT_SECS),
        ) {
            Ok(out) if out.success() => {
                checks.push(DoctorCheck {
                    name: "docker".to_string(),
                    ok: true,
                    detail: extract_docker_version_summary(&out.stdout),
                });
            }
            Ok(out) => {
                let stderr = out.stderr.trim();
                let reason = if stderr.is_empty() {
                    format!("exit {}", out.status_code)
                } else {
                    stderr.to_string()
                };
                checks.push(DoctorCheck {
                    name: "docker".to_string(),
                    ok: !docker_required,
                    detail: if docker_required {
                        format!(
                            "Docker daemon unreachable ({reason}), but Docker is explicitly required by configuration (export_docker_volumes = 'always', auto_include_docker_binds = true, or quiesce.stop_docker_containers is non-empty)"
                        )
                    } else {
                        format!(
                            "Docker daemon unreachable ({reason}) (non-fatal: Docker backup features skipped)"
                        )
                    },
                });
            }
            Err(err) => {
                checks.push(DoctorCheck {
                    name: "docker".to_string(),
                    ok: !docker_required,
                    detail: if docker_required {
                        format!("failed to execute `docker info`: {err}")
                    } else {
                        format!(
                            "failed to execute `docker info`: {err} (non-fatal: Docker backup features skipped)"
                        )
                    },
                });
            }
        }
    }

    // 4. Local disk space check (local_repo + meta_dir in local-mirror; meta_dir in direct-cloud; plus cache_dir if configured)
    // L1 / M1: When config validation failed and cloud.enabled = true, never stat/probe local_repo,
    // meta_dir, cache_dir, or state files if overlapping cloud.mount_root (OS-aware for macOS APFS).
    let unsafe_fuse_path = |p: &str| -> bool {
        !config_ok
            && cfg.cloud.enabled
            && !p.trim().is_empty()
            && !cfg.cloud.mount_root.trim().is_empty()
            && paths_overlap_for_os(p, &cfg.cloud.mount_root, os)
    };
    let min_gib = cfg.backup.min_free_space_gib;
    let cache_dir_trimmed = cfg.repository.cache_dir.trim();
    let any_disk_path_under_unverified_fuse = unsafe_fuse_path(&cfg.repository.meta_dir)
        || unsafe_fuse_path(cache_dir_trimmed)
        || (cfg.repository.storage_mode == StorageMode::LocalMirror
            && unsafe_fuse_path(&cfg.repository.local_repo));
    if any_disk_path_under_unverified_fuse {
        checks.push(DoctorCheck {
            name: "disk_space".to_string(),
            ok: false,
            detail: format!(
                "skipped (local_repo/meta_dir/cache_dir overlaps unverified cloud.mount_root '{}')",
                cfg.cloud.mount_root
            ),
        });
    } else {
        let cache_space_res = (!cache_dir_trimmed.is_empty())
            .then(|| available_space_gib(Path::new(cache_dir_trimmed)));
        match cfg.repository.storage_mode {
            StorageMode::LocalMirror => {
                let local_res = available_space_gib(Path::new(&cfg.repository.local_repo));
                let meta_res = available_space_gib(Path::new(&cfg.repository.meta_dir));
                match (local_res, meta_res, cache_space_res) {
                    (Ok(local_avail), Ok(meta_avail), None) => {
                        let ok = local_avail >= min_gib && meta_avail >= min_gib;
                        checks.push(DoctorCheck {
                            name: "disk_space".to_string(),
                            ok,
                            detail: format!(
                                "{local_avail} GiB available for local_repo '{}' and {meta_avail} GiB available for meta_dir '{}' (minimum required: {min_gib} GiB)",
                                cfg.repository.local_repo, cfg.repository.meta_dir
                            ),
                        });
                    }
                    (Ok(local_avail), Ok(meta_avail), Some(Ok(cache_avail))) => {
                        let ok = local_avail >= min_gib
                            && meta_avail >= min_gib
                            && cache_avail >= min_gib;
                        checks.push(DoctorCheck {
                            name: "disk_space".to_string(),
                            ok,
                            detail: format!(
                                "{local_avail} GiB available for local_repo '{}', {meta_avail} GiB available for meta_dir '{}', and {cache_avail} GiB available for cache_dir '{}' (minimum required: {min_gib} GiB)",
                                cfg.repository.local_repo, cfg.repository.meta_dir, cache_dir_trimmed
                            ),
                        });
                    }
                    (Err(err), _, _) => {
                        checks.push(DoctorCheck {
                            name: "disk_space".to_string(),
                            ok: false,
                            detail: format!(
                                "failed to query free disk space for local_repo '{}': {err}",
                                cfg.repository.local_repo
                            ),
                        });
                    }
                    (_, Err(err), _) => {
                        checks.push(DoctorCheck {
                            name: "disk_space".to_string(),
                            ok: false,
                            detail: format!(
                                "failed to query free disk space for meta_dir '{}': {err}",
                                cfg.repository.meta_dir
                            ),
                        });
                    }
                    (_, _, Some(Err(err))) => {
                        checks.push(DoctorCheck {
                            name: "disk_space".to_string(),
                            ok: false,
                            detail: format!(
                                "failed to query free disk space for cache_dir '{cache_dir_trimmed}': {err}"
                            ),
                        });
                    }
                }
            }
            StorageMode::DirectCloud => {
                let space_path = &cfg.repository.meta_dir;
                match (available_space_gib(Path::new(space_path)), cache_space_res) {
                    (Ok(avail), None) => {
                        let ok = avail >= min_gib;
                        checks.push(DoctorCheck {
                            name: "disk_space".to_string(),
                            ok,
                            detail: format!(
                                "{avail} GiB available for '{space_path}' (minimum required: {min_gib} GiB)"
                            ),
                        });
                    }
                    (Ok(avail), Some(Ok(cache_avail))) => {
                        let ok = avail >= min_gib && cache_avail >= min_gib;
                        checks.push(DoctorCheck {
                            name: "disk_space".to_string(),
                            ok,
                            detail: format!(
                                "{avail} GiB available for '{space_path}' and {cache_avail} GiB available for cache_dir '{cache_dir_trimmed}' (minimum required: {min_gib} GiB)"
                            ),
                        });
                    }
                    (Err(err), _) => {
                        checks.push(DoctorCheck {
                            name: "disk_space".to_string(),
                            ok: false,
                            detail: format!(
                                "failed to query free disk space for '{space_path}': {err}"
                            ),
                        });
                    }
                    (_, Some(Err(err))) => {
                        checks.push(DoctorCheck {
                            name: "disk_space".to_string(),
                            ok: false,
                            detail: format!(
                                "failed to query free disk space for cache_dir '{cache_dir_trimmed}': {err}"
                            ),
                        });
                    }
                }
            }
        }
    }

    // M1: Use OS-aware containment (`path_under_for_os`) so macOS case-insensitive APFS paths
    // (e.g. `/Volumes/clouddrive/...` under `/Volumes/CloudDrive`) match `validate_config`.
    let cloud_probe_allowed = config_ok
        && path_under_for_os(&cfg.cloud.target_repo, &cfg.cloud.mount_root, os);

    // In direct-cloud mode, verify CloudDrive2 mount health BEFORE running `restic`
    // against `cloud.target_repo`.
    let direct_cloud_mount: Option<Result<(), String>> =
        if cfg.repository.storage_mode == StorageMode::DirectCloud {
            if !cfg.cloud.enabled {
                Some(Err(
                    "cloud sync disabled (cloud.enabled = false); invalid for direct-cloud mode"
                        .to_string(),
                ))
            } else if !cloud_probe_allowed {
                Some(Err(
                    "skipped CloudDrive2 mount probe (configuration has errors or cloud.target_repo is not under cloud.mount_root)"
                        .to_string(),
                ))
            } else {
                let mount_root = Path::new(&cfg.cloud.mount_root);
                let target_repo = Path::new(&cfg.cloud.target_repo);
                Some(
                    verify_cloud_mount_health(
                        runner,
                        os,
                        mount_root,
                        target_repo,
                        false,
                        cfg.cloud.write_probe,
                        cfg.cloud.io_timeout_secs,
                    )
                    .map(|_| ())
                    .map_err(|err| format!("CloudDrive2 mount health check failed: {err}")),
                )
            }
        } else {
            None
        };

    // 5. Active Restic repository initialization & snapshot IDs
    let cache_dir = optional_cache_dir(&cfg.repository.cache_dir);
    let restic_timeout = if cfg.repository.restic_timeout_secs > 0 {
        Some(cfg.repository.restic_timeout_secs)
    } else if cfg.repository.storage_mode == StorageMode::DirectCloud {
        Some(cfg.cloud.io_timeout_secs.max(180))
    } else {
        None
    };
    let mut local_snapshot_ids: Option<BTreeSet<String>> = None;

    if !restic_ok {
        checks.push(DoctorCheck {
            name: "repository".to_string(),
            ok: false,
            detail: "skipped (restic binary unavailable)".to_string(),
        });
    } else if let Some(Err(ref mount_err)) = direct_cloud_mount {
        checks.push(DoctorCheck {
            name: "repository".to_string(),
            ok: false,
            detail: format!("skipped ({mount_err})"),
        });
    } else if unsafe_fuse_path(cfg.active_repo_path()) || unsafe_fuse_path(cache_dir_trimmed) {
        checks.push(DoctorCheck {
            name: "repository".to_string(),
            ok: false,
            detail: format!(
                "skipped (repository/cache path overlaps unverified cloud.mount_root '{}')",
                cfg.cloud.mount_root
            ),
        });
    } else {
        let active_repo_path = cfg.active_repo_path();
        let gomemlimit = {
            let t = cfg.repository.gomemlimit.trim();
            (!t.is_empty()).then(|| t.to_string())
        };
        let repo = ResticRepo::new(
            runner,
            active_repo_path,
            &cfg.repository.password_file,
            cache_dir.clone(),
        )
        .with_no_lock(true)
        .with_timeout_secs(restic_timeout)
        .with_gomaxprocs(cfg.repository.gomaxprocs)
        .with_gogc(cfg.repository.gogc)
        .with_gomemlimit(gomemlimit);
        match repo.check_initialized() {
            Ok(false) => {
                checks.push(DoctorCheck {
                    name: "repository".to_string(),
                    ok: false,
                    detail: format!(
                        "repository '{active_repo_path}' is not initialized (run 'alpine-vault init')"
                    ),
                });
            }
            Err(err) => {
                checks.push(DoctorCheck {
                    name: "repository".to_string(),
                    ok: false,
                    detail: format!("{err}"),
                });
            }
            Ok(true) => match repo.snapshots() {
                Ok(snaps) => {
                    let count = snaps.len();
                    let ids: BTreeSet<String> = snaps.into_iter().map(|s| s.id).collect();
                    local_snapshot_ids = Some(ids);
                    checks.push(DoctorCheck {
                        name: "repository".to_string(),
                        ok: true,
                        detail: format!(
                            "initialized at '{active_repo_path}' ({count} snapshot(s))"
                        ),
                    });
                }
                Err(err) => {
                    checks.push(DoctorCheck {
                        name: "repository".to_string(),
                        ok: false,
                        detail: format!(
                            "repository '{active_repo_path}' is initialized but listing snapshots failed: {err}"
                        ),
                    });
                }
            },
        }
    }

    // 6. CloudDrive2 mount health & local-vs-remote snapshot ID alignment
    if let Some(direct_res) = direct_cloud_mount {
        match direct_res {
            Ok(()) => checks.push(DoctorCheck {
                name: "cloud".to_string(),
                ok: true,
                detail: format!(
                    "mount healthy at '{}' (target_repo: '{}')",
                    cfg.cloud.mount_root, cfg.cloud.target_repo
                ),
            }),
            Err(detail) => checks.push(DoctorCheck {
                name: "cloud".to_string(),
                ok: false,
                detail,
            }),
        }
    } else if !cfg.cloud.enabled {
        checks.push(DoctorCheck {
            name: "cloud".to_string(),
            ok: true,
            detail: "cloud sync disabled (cloud.enabled = false)".to_string(),
        });
    } else if !cloud_probe_allowed {
        checks.push(DoctorCheck {
            name: "cloud".to_string(),
            ok: false,
            detail: "skipped CloudDrive2 mount probe (configuration has errors or cloud.target_repo is not under cloud.mount_root)".to_string(),
        });
    } else {
        let mount_root = Path::new(&cfg.cloud.mount_root);
        let target_repo = Path::new(&cfg.cloud.target_repo);
        match verify_cloud_mount_health(
            runner,
            os,
            mount_root,
            target_repo,
            false,
            cfg.cloud.write_probe,
            cfg.cloud.io_timeout_secs,
        ) {
            Err(err) => {
                checks.push(DoctorCheck {
                    name: "cloud".to_string(),
                    ok: false,
                    detail: format!("CloudDrive2 mount health check failed: {err}"),
                });
            }
            Ok(_token) => {
                // P0-2: Verify local vs remote Restic `config` identity (SHA-256) in local-mirror mode
                // to detect alien or mismatched cloud repositories before any sync, guarded with
                // `run_with_timeout` so a hung FUSE mount never stalls `doctor`.
                let local_cfg = Path::new(&cfg.repository.local_repo).join("config");
                let remote_cfg = target_repo.join("config");
                let config_identity_err: Option<(String, bool)> = if local_cfg.is_file() {
                    let remote_cfg_owned = remote_cfg.clone();
                    let remote_hash_res = run_with_timeout(
                        cfg.cloud.io_timeout_secs,
                        "doctor remote config SHA-256 check",
                        move || {
                            if remote_cfg_owned.is_file() {
                                sha256_file(&remote_cfg_owned).map(Some)
                            } else {
                                Ok(None)
                            }
                        },
                    );
                    match remote_hash_res {
                        Ok(Some(remote_hash)) => match sha256_file(&local_cfg) {
                            Ok(local_hash) if local_hash != remote_hash => Some((
                                format!(
                                    "local and remote Restic repository 'config' SHA-256 mismatch \
                                     (local={local_hash}, remote={remote_hash}); remote '{}' appears to belong to a different repository",
                                    cfg.cloud.target_repo
                                ),
                                true,
                            )),
                            Err(err) => Some((
                                format!(
                                    "failed to hash local repository config '{}': {err}",
                                    local_cfg.display()
                                ),
                                false,
                            )),
                            _ => None,
                        },
                        Ok(None) => None,
                        Err(err) => Some((
                            format!(
                                "failed to hash remote repository config '{}': {err}",
                                remote_cfg.display()
                            ),
                            false,
                        )),
                    }
                } else {
                    None
                };

                // B10: Also verify `.alpine-vault-mirror-owner` in local-mirror mode so host_id /
                // local_repo mismatches or cloned hosts surface in `doctor` before Stage 6 fails.
                let mirror_owner_err: Option<(String, bool)> = if config_identity_err.is_none() {
                    let marker_path = target_repo.join(".alpine-vault-mirror-owner");
                    let marker_owned = marker_path.clone();
                    let marker_res = run_with_timeout(
                        cfg.cloud.io_timeout_secs,
                        "doctor remote mirror owner check",
                        move || match fs::read_to_string(&marker_owned) {
                            Ok(content) => Ok(Some(content)),
                            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
                            Err(err) => Err(anyhow::Error::new(err)),
                        },
                    );
                    match marker_res {
                        Ok(Some(raw_owner)) => {
                            let existing = raw_owner.trim();
                            if !existing.is_empty() {
                                let owner_host = resolve_host_id(runner, &cfg, os)
                                    .unwrap_or_else(|| "unknown-host".to_string());
                                let expected =
                                    compute_mirror_owner_id(&owner_host, &cfg.repository.local_repo);
                                if existing != expected {
                                    Some((
                                        format!(
                                            "remote cloud mirror '{}' is owned by a different host/local_repo (owner mismatch in '{}'); \
                                             Stage 6 / `alpine-vault sync` will refuse to sync until each local-mirror host uses its own cloud.target_repo \
                                             (or remove '{}' if you intentionally migrated local_repo / changed host_id)",
                                            cfg.cloud.target_repo,
                                            marker_path.display(),
                                            marker_path.display()
                                        ),
                                        true,
                                    ))
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        }
                        Ok(None) => None,
                        Err(err) => Some((
                            format!(
                                "failed to read remote mirror owner marker '{}': {err}",
                                marker_path.display()
                            ),
                            false,
                        )),
                    }
                } else {
                    None
                };

                if let Some((mismatch_detail, is_conflict)) = config_identity_err.or(mirror_owner_err) {
                    if is_conflict {
                        cloud_identity_conflict = true;
                    }
                    checks.push(DoctorCheck {
                        name: "cloud".to_string(),
                        ok: false,
                        detail: mismatch_detail,
                    });
                } else if restic_ok {
                    // P2-7 / #3.9: Use `--no-cache` when querying remote mirror so stale local cache
                    // never masks missing/divergent remote snapshots, with a bounded timeout.
                    let remote_timeout_secs = if cfg.repository.restic_timeout_secs > 0 {
                        cfg.repository.restic_timeout_secs
                    } else {
                        cfg.cloud.io_timeout_secs.max(180)
                    };
                    let remote_repo = ResticRepo::new(
                        runner,
                        &cfg.cloud.target_repo,
                        &cfg.repository.password_file,
                        cache_dir,
                    )
                    .with_no_cache(true)
                    .with_no_lock(true)
                    .with_timeout_secs(Some(remote_timeout_secs))
                    .with_gomaxprocs(cfg.repository.gomaxprocs)
                    .with_gogc(cfg.repository.gogc)
                    .with_gomemlimit(
                        (!cfg.repository.gomemlimit.trim().is_empty())
                            .then(|| cfg.repository.gomemlimit.trim().to_string()),
                    );
                    match remote_repo.snapshots() {
                        Ok(remote_snaps) => {
                            let remote_ids: BTreeSet<String> =
                                remote_snaps.into_iter().map(|s| s.id).collect();
                            match local_snapshot_ids {
                                Some(ref local_ids) => {
                                    let missing_on_remote =
                                        local_ids.difference(&remote_ids).count();
                                    let extra_on_remote =
                                        remote_ids.difference(local_ids).count();
                                    if missing_on_remote == 0 && extra_on_remote == 0 {
                                        checks.push(DoctorCheck {
                                            name: "cloud".to_string(),
                                            ok: true,
                                            detail: format!(
                                                "mount healthy at '{}'; snapshots aligned ({} local / {} remote)",
                                                cfg.cloud.mount_root,
                                                local_ids.len(),
                                                remote_ids.len()
                                            ),
                                        });
                                    } else if cfg.cloud.defer_delete
                                        && missing_on_remote == 0
                                        && extra_on_remote > 0
                                    {
                                        let retention_cap = (cfg.repository.retention.keep_last
                                            as usize)
                                            .saturating_add(
                                                cfg.repository.retention.keep_weekly as usize,
                                            )
                                            .saturating_add(
                                                cfg.repository.retention.keep_monthly as usize,
                                            );
                                        let stale_limit = retention_cap.saturating_mul(2).max(4);
                                        if extra_on_remote > stale_limit {
                                            checks.push(DoctorCheck {
                                                name: "cloud".to_string(),
                                                ok: false,
                                                detail: format!(
                                                    "mount healthy at '{}', but {extra_on_remote} deferred stale snapshot(s) have accumulated on remote \
                                                     (exceeds threshold {stale_limit} for retention cap {retention_cap}; defer_delete = true): \
                                                     run 'alpine-vault sync --prune-remote' to reclaim cloud quota",
                                                    cfg.cloud.mount_root
                                                ),
                                            });
                                        } else {
                                            checks.push(DoctorCheck {
                                                name: "cloud".to_string(),
                                                ok: true,
                                                detail: format!(
                                                    "mount healthy at '{}'; {extra_on_remote} deferred stale snapshot(s) on remote (defer_delete = true; run 'alpine-vault sync --prune-remote' when ready)",
                                                    cfg.cloud.mount_root
                                                ),
                                            });
                                        }
                                    } else {
                                        checks.push(DoctorCheck {
                                            name: "cloud".to_string(),
                                            ok: false,
                                            detail: format!(
                                                "mount healthy at '{}', but snapshot IDs diverge ({} local vs {} remote: {missing_on_remote} missing on remote, {extra_on_remote} extra on remote); run 'alpine-vault sync'",
                                                cfg.cloud.mount_root,
                                                local_ids.len(),
                                                remote_ids.len()
                                            ),
                                        });
                                    }
                                }
                                None => {
                                    checks.push(DoctorCheck {
                                        name: "cloud".to_string(),
                                        ok: true,
                                        detail: format!(
                                            "mount healthy at '{}'; remote repository has {} snapshot(s)",
                                            cfg.cloud.mount_root,
                                            remote_ids.len()
                                        ),
                                    });
                                }
                            }
                        }
                        Err(err) => {
                            checks.push(DoctorCheck {
                                name: "cloud".to_string(),
                                ok: false,
                                detail: format!(
                                    "mount healthy at '{}', but querying remote repository '{}' failed: {err}",
                                    cfg.cloud.mount_root, cfg.cloud.target_repo
                                ),
                            });
                        }
                    }
                } else {
                    checks.push(DoctorCheck {
                        name: "cloud".to_string(),
                        ok: true,
                        detail: format!(
                            "mount healthy at '{}' (target_repo: '{}')",
                            cfg.cloud.mount_root, cfg.cloud.target_repo
                        ),
                    });
                }
            }
        }
    }

    // 7. Last backup run status & freshness (`last-run-<hash12>.json`, picking the newest of
    //    primary vs fallback state dir, and checking legacy `last-run.json` when neither exists).
    // M2: Never synchronously stat primary `last_run_path` / `legacy_last_run_path` when it
    // overlaps an unverified `cloud.mount_root` under an invalid config (prevents FUSE hang).
    let primary_lr_path = last_run_path(&cfg);
    let legacy_lr_path = legacy_last_run_path(&cfg);
    let primary_lr_unsafe = unsafe_fuse_path(&primary_lr_path.to_string_lossy())
        || unsafe_fuse_path(&legacy_lr_path.to_string_lossy());
    if primary_lr_unsafe {
        let fb_lr = fallback_last_run_path(&cfg);
        if !unsafe_fuse_path(&fb_lr.to_string_lossy()) && fb_lr.is_file() {
            checks.push(DoctorCheck {
                name: "last_run".to_string(),
                ok: false,
                detail: format!(
                    "skipped primary last-run state check (path overlaps unverified cloud.mount_root '{}'; fallback state exists at '{}')",
                    cfg.cloud.mount_root,
                    fb_lr.display()
                ),
            });
        } else {
            checks.push(DoctorCheck {
                name: "last_run".to_string(),
                ok: false,
                detail: format!(
                    "skipped (last-run state path overlaps unverified cloud.mount_root '{}')",
                    cfg.cloud.mount_root
                ),
            });
        }
    } else {
        let (lr_path, lr_read_res) = if let Some(found) = existing_last_run_path(&cfg) {
            let res = fs::read_to_string(&found);
            (found, res)
        } else if legacy_lr_path != primary_lr_path && legacy_lr_path.exists() {
            let res = fs::read_to_string(&legacy_lr_path);
            (legacy_lr_path, res)
        } else {
            let res = fs::read_to_string(&primary_lr_path);
            (primary_lr_path, res)
        };
        match lr_read_res {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            checks.push(DoctorCheck {
                name: "last_run".to_string(),
                ok: true,
                detail: "no backup recorded yet (last-run.json not found)".to_string(),
            });
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "last_run".to_string(),
                ok: false,
                detail: format!("failed to read '{}': {err}", lr_path.display()),
            });
        }
        Ok(raw) => match serde_json::from_str::<LastRunReport>(&raw) {
            Err(err) => {
                checks.push(DoctorCheck {
                    name: "last_run".to_string(),
                    ok: false,
                    detail: format!("failed to parse '{}': {err}", lr_path.display()),
                });
            }
            Ok(lr) => {
                if lr.status != "success" && lr.status != "partial_success" {
                    let err_detail = lr
                        .error
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .map(|e| format!(" ({e})"))
                        .unwrap_or_default();
                    checks.push(DoctorCheck {
                        name: "last_run".to_string(),
                        ok: false,
                        detail: format!(
                            "last backup did not succeed: status='{}', finished_at='{}'{err_detail}",
                            lr.status, lr.finished_at
                        ),
                    });
                } else {
                    let max_age_days = cfg.backup.max_backup_age_days.max(1);
                    let max_age_secs = (max_age_days.min(36_500) as i64) * 86_400;
                    match DateTime::parse_from_rfc3339(&lr.finished_at) {
                        Err(err) => {
                            checks.push(DoctorCheck {
                                name: "last_run".to_string(),
                                ok: false,
                                detail: format!(
                                    "last backup has invalid finished_at timestamp '{}': {err}",
                                    lr.finished_at
                                ),
                            });
                        }
                        Ok(finished_dt) => {
                            let age_secs =
                                (Utc::now() - finished_dt.with_timezone(&Utc)).num_seconds();
                            if age_secs > max_age_secs {
                                let age_days = age_secs / 86_400;
                                checks.push(DoctorCheck {
                                    name: "last_run".to_string(),
                                    ok: false,
                                    detail: format!(
                                        "last successful backup is stale ({age_days} day(s) old, finished_at='{}'); exceeds {max_age_days}-day threshold",
                                        lr.finished_at
                                    ),
                                });
                            } else {
                                let snap = lr.snapshot_id.as_deref().unwrap_or("unknown");
                                if lr.status == "partial_success" {
                                    let warnings_detail = if lr.warnings.is_empty() {
                                        String::new()
                                    } else {
                                        format!(": {}", lr.warnings.join("; "))
                                    };
                                    checks.push(DoctorCheck {
                                        name: "last_run".to_string(),
                                        ok: false,
                                        detail: format!(
                                            "WARNING: last backup completed with partial_success at '{}' (snapshot {snap}, {} warning(s)){warnings_detail}",
                                            lr.finished_at,
                                            lr.warnings.len()
                                        ),
                                    });
                                } else {
                                    let warn_suffix = if lr.warnings.is_empty() {
                                        String::new()
                                    } else {
                                        format!(" with {} warning(s)", lr.warnings.len())
                                    };
                                    checks.push(DoctorCheck {
                                        name: "last_run".to_string(),
                                        ok: true,
                                        detail: format!(
                                            "last backup succeeded at '{}' (snapshot {snap}){warn_suffix}",
                                            lr.finished_at
                                        ),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        },
        }
    }

    // #2.13 / L1: Surface leftover plaintext sensitive artifacts when cleanup_sensitive_meta_after_backup = true
    // (skipping when meta_dir overlaps an unverified cloud.mount_root).
    if cfg.backup.cleanup_sensitive_meta_after_backup && !unsafe_fuse_path(&cfg.repository.meta_dir)
    {
        let meta_dir = Path::new(&cfg.repository.meta_dir);
        let mut residual_sensitive = Vec::new();
        for rel in [
            "db_dumps",
            "docker/containers-inspect.json",
            "docker/docker-compose.generated.yml",
            "docker/volume_archives",
        ] {
            if meta_dir.join(rel).exists() {
                residual_sensitive.push(rel);
            }
        }
        if !residual_sensitive.is_empty() {
            if let Some(last_check) = checks.last_mut() {
                last_check.ok = false;
                last_check.detail = format!(
                    "{}; WARNING: leftover plaintext sensitive metadata detected under '{}' ({}); remove these artifacts or re-run backup",
                    last_check.detail,
                    meta_dir.display(),
                    residual_sensitive.join(", ")
                );
            }
        }
    }

    // P1-5a / #1.2 / M2: Surface orphaned quiesced services from a previously killed run in Check 7
    // (skipping primary state path if it overlaps an unverified cloud.mount_root).
    let primary_qstate = quiesced_state_path(&cfg);
    let qstate_found = if unsafe_fuse_path(&primary_qstate.to_string_lossy()) {
        let fb = fallback_quiesced_state_path(&cfg);
        (!unsafe_fuse_path(&fb.to_string_lossy()) && fb.is_file()).then_some(fb)
    } else {
        existing_quiesced_state_path(&cfg)
    };
    if let Some(qstate_path) = qstate_found {
        orphaned_quiesced = true;
        if let Some(last_check) = checks.last_mut() {
            last_check.ok = false;
            last_check.detail = format!(
                "{}; ORPHANED QUIESCED SERVICES DETECTED at '{}': a prior run was killed while services were stopped (run 'alpine-vault recover-services' to auto-recover or restart services manually)",
                last_check.detail,
                qstate_path.display()
            );
        }
    }

    DoctorExecution {
        checks,
        parsed_cfg: Some(cfg),
        orphaned_quiesced,
        cloud_identity_conflict,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{CommandOutput, MockRunner};
    use std::fs;
    use tempfile::TempDir;

    fn toml_path(p: &Path) -> String {
        p.to_string_lossy().replace('\\', "/")
    }

    fn write_password_file(path: &Path) {
        fs::write(path, "strong-test-passphrase\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[test]
    fn test_doctor_reports_checks_for_valid_and_invalid_configs() {
        let tmp = TempDir::new().unwrap();

        // 1. Invalid / unparseable TOML stops early with just the config check.
        let invalid_cfg_path = tmp.path().join("invalid.toml");
        fs::write(&invalid_cfg_path, "this is = [not valid toml").unwrap();
        let mock_invalid = MockRunner::new();
        let invalid_checks = run_doctor(&mock_invalid, &invalid_cfg_path, TargetOs::Other);
        assert_eq!(invalid_checks.len(), 1);
        assert_eq!(invalid_checks[0].name, "config");
        assert!(!invalid_checks[0].ok);

        // 2. Valid local-mirror config with aligned local & remote snapshots -> all 6 checks pass.
        let local_repo = tmp.path().join("local_repo");
        let meta_dir = tmp.path().join("meta");
        let cloud_mount = tmp.path().join("cloud_mount");
        let cloud_repo = cloud_mount.join("repo");
        let data_dir = tmp.path().join("data");
        let pw_file = tmp.path().join("restic.key");

        fs::create_dir_all(&local_repo).unwrap();
        fs::create_dir_all(&cloud_mount).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        write_password_file(&pw_file);

        let valid_cfg_path = tmp.path().join("valid.toml");
        let valid_toml = format!(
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
enabled = true
mount_root = "{}"
target_repo = "{}"
"#,
            toml_path(&data_dir),
            toml_path(&local_repo),
            toml_path(&meta_dir),
            toml_path(&pw_file),
            toml_path(&cloud_mount),
            toml_path(&cloud_repo),
        );
        fs::write(&valid_cfg_path, &valid_toml).unwrap();

        let snap_1 = r#"[{"id":"1111","short_id":"1111","time":"2026-12-18T00:00:00Z","hostname":"h","paths":["/data"],"tags":["alpine-vault"]}]"#;

        let mock_ok = MockRunner::new();
        mock_ok.allow_bin("restic");
        mock_ok.allow_bin("docker");
        mock_ok.push_response(
            "restic version",
            CommandOutput::ok("restic 0.17.0 compiled with go1.22\n"),
        );
        mock_ok.push_response(
            "docker info",
            CommandOutput::ok("Server Version: 26.1.3\n"),
        );
        mock_ok.push_response("restic --no-lock cat config", CommandOutput::ok("{}\n"));
        // Local snapshots (queried with --no-lock to avoid lock contention with active backup/prune)
        mock_ok.push_response(
            "restic --no-lock snapshots --json",
            CommandOutput::ok(snap_1),
        );
        // Remote snapshots (aligned: {"1111"} == {"1111"}, queried with --no-cache --no-lock)
        mock_ok.push_response(
            "restic --no-cache --no-lock snapshots --json",
            CommandOutput::ok(snap_1),
        );

        let ok_checks = run_doctor(&mock_ok, &valid_cfg_path, TargetOs::Other);
        assert_eq!(ok_checks.len(), 7);
        for c in &ok_checks {
            assert!(c.ok, "expected check '{}' to pass, got: {}", c.name, c.detail);
        }
        assert!(mock_ok.calls().iter().any(|c| {
            c.program == "restic" && c.args == ["--no-cache", "--no-lock", "snapshots", "--json"]
        }));
        assert!(ok_checks
            .iter()
            .any(|c| c.name == "cloud" && c.detail.contains("1 local / 1 remote")));
        assert!(ok_checks
            .iter()
            .any(|c| c.name == "last_run" && c.detail.contains("no backup recorded yet")));

        // 3. Same-count divergent snapshot IDs ({"1111"} vs {"9999"}) -> cloud check fails with missing/extra counts,
        //    and missing docker binary when unused remains non-fatal (ok = true).
        let snap_other = r#"[{"id":"9999","short_id":"9999","time":"2026-12-19T00:00:00Z","hostname":"h","paths":["/data"],"tags":[]}]"#;
        let mock_diverge = MockRunner::new();
        mock_diverge.allow_bin("restic");
        mock_diverge.push_response("restic version", CommandOutput::ok("restic 0.17.0\n"));
        mock_diverge.push_response("restic --no-lock cat config", CommandOutput::ok("{}\n"));
        mock_diverge.push_response(
            "restic --no-lock snapshots --json",
            CommandOutput::ok(snap_1),
        );
        mock_diverge.push_response(
            "restic --no-cache --no-lock snapshots --json",
            CommandOutput::ok(snap_other),
        );

        let diverge_checks = run_doctor(&mock_diverge, &valid_cfg_path, TargetOs::Other);
        assert_eq!(diverge_checks.len(), 7);
        let docker_check = diverge_checks.iter().find(|c| c.name == "docker").unwrap();
        assert!(docker_check.ok, "unused docker should be non-fatal");
        let cloud_check = diverge_checks.iter().find(|c| c.name == "cloud").unwrap();
        assert!(
            !cloud_check.ok,
            "divergent snapshot IDs must fail cloud check even with equal counts"
        );
        assert!(cloud_check.detail.contains("1 missing on remote"));
        assert!(cloud_check.detail.contains("1 extra on remote"));

        // 3b. Local vs remote `config` SHA-256 mismatch (alien cloud repo) fails Check 6 immediately!
        fs::create_dir_all(&cloud_repo).unwrap();
        fs::write(local_repo.join("config"), b"repo-config-local-id").unwrap();
        fs::write(cloud_repo.join("config"), b"repo-config-ALIEN-id").unwrap();
        let mock_alien = MockRunner::new();
        mock_alien.allow_bin("restic");
        mock_alien.push_response("restic version", CommandOutput::ok("restic 0.17.0\n"));
        mock_alien.push_response("restic --no-lock cat config", CommandOutput::ok("{}\n"));
        mock_alien.push_response(
            "restic --no-lock snapshots --json",
            CommandOutput::ok(snap_1),
        );
        let alien_checks = run_doctor(&mock_alien, &valid_cfg_path, TargetOs::Other);
        let alien_cloud = alien_checks.iter().find(|c| c.name == "cloud").unwrap();
        assert!(!alien_cloud.ok, "mismatched config SHA-256 must fail cloud check");
        assert!(alien_cloud.detail.contains("SHA-256 mismatch"));
        fs::remove_file(local_repo.join("config")).unwrap();
        fs::remove_file(cloud_repo.join("config")).unwrap();

        // 4. DirectCloud checks meta_dir disk space (not skipped) and verifies mount FIRST without running restic against target_repo.
        let unmounted_root = tmp.path().join("unmounted_cloud");
        let unmounted_repo = unmounted_root.join("repo");
        let direct_cfg_path = tmp.path().join("direct.toml");
        let direct_toml = format!(
            r#"
[backup]
mode = "directories"
include_paths = ["{}"]
min_free_space_gib = 0

[repository]
storage_mode = "direct-cloud"
meta_dir = "{}"
password_file = "{}"

[cloud]
enabled = true
mount_root = "{}"
target_repo = "{}"
"#,
            toml_path(&data_dir),
            toml_path(&meta_dir),
            toml_path(&pw_file),
            toml_path(&unmounted_root),
            toml_path(&unmounted_repo),
        );
        fs::write(&direct_cfg_path, &direct_toml).unwrap();

        let mock_direct = MockRunner::new();
        mock_direct.allow_bin("restic");
        mock_direct.push_response("restic version", CommandOutput::ok("restic 0.17.0\n"));

        let direct_checks = run_doctor(&mock_direct, &direct_cfg_path, TargetOs::Other);
        assert_eq!(direct_checks.len(), 7);
        let disk_check = direct_checks.iter().find(|c| c.name == "disk_space").unwrap();
        assert!(disk_check.ok);
        assert!(
            disk_check.detail.contains("GiB available") && !disk_check.detail.contains("skipped"),
            "direct-cloud disk_space check must inspect meta_dir instead of skipping: {}",
            disk_check.detail
        );
        let repo_check = direct_checks.iter().find(|c| c.name == "repository").unwrap();
        let direct_cloud_check = direct_checks.iter().find(|c| c.name == "cloud").unwrap();
        assert!(!repo_check.ok);
        assert!(!direct_cloud_check.ok);
        // Only `restic version` should have been executed; no `restic cat` or `restic snapshots`.
        assert!(!mock_direct
            .calls()
            .iter()
            .any(|c| c.program == "restic" && c.args.first().map(String::as_str) != Some("version")));

        // 5. Semantic config error (target_repo outside mount_root) must skip mount probe without creating dirs.
        let outside_target = tmp.path().join("outside_should_not_be_created");
        let bad_cloud_cfg_path = tmp.path().join("bad_cloud.toml");
        let bad_cloud_toml = format!(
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
enabled = true
mount_root = "{}"
target_repo = "{}"
"#,
            toml_path(&data_dir),
            toml_path(&local_repo),
            toml_path(&meta_dir),
            toml_path(&pw_file),
            toml_path(&cloud_mount),
            toml_path(&outside_target),
        );
        fs::write(&bad_cloud_cfg_path, &bad_cloud_toml).unwrap();

        let mock_bad = MockRunner::new();
        mock_bad.allow_bin("restic");
        mock_bad.push_response("restic version", CommandOutput::ok("restic 0.17.0\n"));
        mock_bad.push_response("restic --no-lock cat config", CommandOutput::ok("{}\n"));
        mock_bad.push_response(
            "restic --no-lock snapshots --json",
            CommandOutput::ok(snap_1),
        );

        let bad_checks = run_doctor(&mock_bad, &bad_cloud_cfg_path, TargetOs::Other);
        assert!(!bad_checks[0].ok);
        let bad_cloud_check = bad_checks.iter().find(|c| c.name == "cloud").unwrap();
        assert!(!bad_cloud_check.ok);
        assert!(bad_cloud_check.detail.contains("skipped"));
        assert!(
            !outside_target.exists(),
            "mount probe must not create directories when config has errors"
        );
    }

    #[test]
    fn test_doctor_last_run_check_fresh_failed_and_stale() {
        use chrono::Duration;
        use std::collections::BTreeMap;

        let tmp = TempDir::new().unwrap();
        let local_repo = tmp.path().join("local_repo");
        let state_dir = tmp.path().join("state");
        let meta_dir = state_dir.join("meta");
        let data_dir = tmp.path().join("data");
        let pw_file = tmp.path().join("restic.key");

        fs::create_dir_all(&local_repo).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        write_password_file(&pw_file);

        let cfg_path = tmp.path().join("cfg.toml");
        let toml = format!(
            r#"
[backup]
mode = "directories"
include_paths = ["{}"]
min_free_space_gib = 0
max_backup_age_days = 3

[repository]
storage_mode = "local-mirror"
local_repo = "{}"
meta_dir = "{}"
password_file = "{}"

[cloud]
enabled = false
"#,
            toml_path(&data_dir),
            toml_path(&local_repo),
            toml_path(&meta_dir),
            toml_path(&pw_file),
        );
        fs::write(&cfg_path, &toml).unwrap();

        let run_once = || {
            let mock = MockRunner::new();
            mock.allow_bin("restic");
            mock.push_response("restic version", CommandOutput::ok("restic 0.17.0\n"));
            mock.push_response("restic --no-lock cat config", CommandOutput::ok("{}\n"));
            mock.push_response(
                "restic --no-lock snapshots --json",
                CommandOutput::ok("[]"),
            );
            run_doctor(&mock, &cfg_path, TargetOs::Other)
        };

        let lr_file = state_dir.join("last-run.json");
        let make_report = |status: &str, finished_at: String, error: Option<String>, warnings: Vec<String>| LastRunReport {
            started_at: finished_at.clone(),
            finished_at,
            source_os: TargetOs::Other,
            storage_mode: StorageMode::LocalMirror,
            status: status.to_string(),
            host_id: None,
            failed_stage: None,
            services_resumed: None,
            service_resume_error: None,
            partial_backup: status == "partial_success",
            snapshot_id: Some("abcd1234".to_string()),
            cloud_sync_status: Some("skipped".to_string()),
            synced_at: None,
            uploaded_files: 0,
            uploaded_bytes: 0,
            deleted_files: 0,
            error,
            warnings,
            stages_ms: BTreeMap::new(),
        };

        // 1. Fresh successful backup (1 hour ago) -> ok = true
        let fresh_ts = (Utc::now() - Duration::hours(1)).to_rfc3339();
        fs::write(
            &lr_file,
            serde_json::to_string(&make_report("success", fresh_ts, None, vec![])).unwrap(),
        )
        .unwrap();
        let checks_fresh = run_once();
        let lr_fresh = checks_fresh.iter().find(|c| c.name == "last_run").unwrap();
        assert!(lr_fresh.ok, "fresh success should pass: {}", lr_fresh.detail);
        assert!(lr_fresh.detail.contains("abcd1234"));

        // 1b. Fresh partial_success -> ok = false with explicit WARNING and warnings detail
        let partial_ts = (Utc::now() - Duration::hours(2)).to_rfc3339();
        fs::write(
            &lr_file,
            serde_json::to_string(&make_report(
                "partial_success",
                partial_ts,
                None,
                vec![
                    "skipped /var/run/sock".to_string(),
                    "permission denied /Users/alice/Documents".to_string(),
                ],
            ))
            .unwrap(),
        )
        .unwrap();
        let checks_partial = run_once();
        let lr_partial = checks_partial.iter().find(|c| c.name == "last_run").unwrap();
        assert!(
            !lr_partial.ok,
            "partial_success must fail doctor check (ok = false) so silent TCC/partial backups are not masked"
        );
        assert!(lr_partial.detail.contains("WARNING"));
        assert!(lr_partial.detail.contains("partial_success"));
        assert!(lr_partial.detail.contains("skipped /var/run/sock"));
        assert!(lr_partial.detail.contains("permission denied /Users/alice/Documents"));

        // 2. Failed last run -> ok = false
        let fail_ts = (Utc::now() - Duration::minutes(10)).to_rfc3339();
        fs::write(
            &lr_file,
            serde_json::to_string(&make_report(
                "failure",
                fail_ts,
                Some("cloud mount offline".to_string()),
                vec![],
            ))
            .unwrap(),
        )
        .unwrap();
        let checks_fail = run_once();
        let lr_fail = checks_fail.iter().find(|c| c.name == "last_run").unwrap();
        assert!(!lr_fail.ok, "failed last run must fail doctor check");
        assert!(lr_fail.detail.contains("cloud mount offline"));

        // 3. Stale successful backup (5 days ago > configured max_backup_age_days=3) -> ok = false
        let stale_ts = (Utc::now() - Duration::days(5)).to_rfc3339();
        fs::write(
            &lr_file,
            serde_json::to_string(&make_report("success", stale_ts, None, vec![])).unwrap(),
        )
        .unwrap();
        let checks_stale = run_once();
        let lr_stale = checks_stale.iter().find(|c| c.name == "last_run").unwrap();
        assert!(
            !lr_stale.ok,
            "stale last run (> max_backup_age_days=3) must fail doctor check"
        );
        assert!(lr_stale.detail.contains("stale"));
        assert!(lr_stale.detail.contains("3-day threshold"));
    }

    #[test]
    fn test_doctor_defer_delete_wrong_password_and_remote_timeout() {
        let tmp = TempDir::new().unwrap();
        let local_repo = tmp.path().join("local_repo");
        let meta_dir = tmp.path().join("meta");
        let cloud_mount = tmp.path().join("cloud_mount");
        let cloud_repo = cloud_mount.join("repo");
        let data_dir = tmp.path().join("data");
        let pw_file = tmp.path().join("restic.key");

        fs::create_dir_all(&local_repo).unwrap();
        fs::create_dir_all(&cloud_mount).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        write_password_file(&pw_file);

        let cfg_path = tmp.path().join("defer.toml");
        let toml = format!(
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
enabled = true
mount_root = "{}"
target_repo = "{}"
defer_delete = true
io_timeout_secs = 60
"#,
            toml_path(&data_dir),
            toml_path(&local_repo),
            toml_path(&meta_dir),
            toml_path(&pw_file),
            toml_path(&cloud_mount),
            toml_path(&cloud_repo),
        );
        fs::write(&cfg_path, &toml).unwrap();

        let snap_1 = r#"[{"id":"1111","short_id":"1111","time":"2026-12-18T00:00:00Z","hostname":"h","paths":["/data"],"tags":[]}]"#;
        let snap_1_and_2 = r#"[{"id":"1111","short_id":"1111","time":"2026-12-18T00:00:00Z","hostname":"h","paths":["/data"],"tags":[]},{"id":"2222","short_id":"2222","time":"2026-12-17T00:00:00Z","hostname":"h","paths":["/data"],"tags":[]}]"#;

        // 1. defer_delete=true with extra snapshot on remote -> cloud check ok=true with deferred note,
        //    remote restic call has bounded timeout (io_timeout_secs.max(180) = 180),
        //    and disk_space checks both local_repo and meta_dir.
        let mock_defer = MockRunner::new();
        mock_defer.allow_bin("restic");
        mock_defer.push_response("restic version", CommandOutput::ok("restic 0.17.0\n"));
        mock_defer.push_response("restic --no-lock cat config", CommandOutput::ok("{}\n"));
        mock_defer.push_response(
            "restic --no-lock snapshots --json",
            CommandOutput::ok(snap_1),
        );
        mock_defer.push_response(
            "restic --no-cache --no-lock snapshots --json",
            CommandOutput::ok(snap_1_and_2),
        );
        let checks = run_doctor(&mock_defer, &cfg_path, TargetOs::Other);
        let cloud = checks.iter().find(|c| c.name == "cloud").unwrap();
        assert!(cloud.ok, "defer_delete extra snapshots should pass: {}", cloud.detail);
        assert!(cloud.detail.contains("1 deferred stale snapshot(s) on remote"));
        assert!(cloud.detail.contains("--prune-remote"));
        let disk = checks.iter().find(|c| c.name == "disk_space").unwrap();
        assert!(disk.ok);
        assert!(disk.detail.contains("local_repo") && disk.detail.contains("meta_dir"));
        let remote_call = mock_defer
            .calls()
            .into_iter()
            .find(|c| {
                c.program == "restic" && c.args == ["--no-cache", "--no-lock", "snapshots", "--json"]
            })
            .expect("remote restic snapshots call");
        assert_eq!(remote_call.timeout_secs, Some(180));

        // 2. Wrong password during `restic cat config` surfaces real error instead of "not initialized"
        let mock_pw = MockRunner::new();
        mock_pw.allow_bin("restic");
        mock_pw.push_response("restic version", CommandOutput::ok("restic 0.17.0\n"));
        mock_pw.push_response(
            "restic --no-lock cat config",
            CommandOutput::err(1, "Fatal: wrong password or no key found"),
        );
        let pw_checks = run_doctor(&mock_pw, &cfg_path, TargetOs::Other);
        let repo_check = pw_checks.iter().find(|c| c.name == "repository").unwrap();
        assert!(!repo_check.ok);
        assert!(
            repo_check.detail.contains("wrong password"),
            "expected real password error, got: {}",
            repo_check.detail
        );
        assert!(!repo_check.detail.contains("is not initialized"));
    }

    #[test]
    fn test_doctor_rejects_old_restic_flags_excess_deferred_snapshots_and_orphaned_quiesce() {
        let tmp = TempDir::new().unwrap();
        let local_repo = tmp.path().join("local_repo");
        let state_dir = tmp.path().join("state");
        let meta_dir = state_dir.join("meta");
        let cloud_mount = tmp.path().join("cloud_mount");
        let cloud_repo = cloud_mount.join("repo");
        let data_dir = tmp.path().join("data");
        let pw_file = tmp.path().join("restic.key");

        fs::create_dir_all(&local_repo).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&cloud_mount).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        write_password_file(&pw_file);

        let cfg_path = tmp.path().join("cfg.toml");
        let toml = format!(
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

[repository.retention]
keep_last = 1
keep_weekly = 0
keep_monthly = 0

[cloud]
enabled = true
mount_root = "{}"
target_repo = "{}"
defer_delete = true
"#,
            toml_path(&data_dir),
            toml_path(&local_repo),
            toml_path(&meta_dir),
            toml_path(&pw_file),
            toml_path(&cloud_mount),
            toml_path(&cloud_repo),
        );
        fs::write(&cfg_path, &toml).unwrap();

        // 1. Restic < 0.16.0 fails Check 2 with explicit version requirement
        let mock_old = MockRunner::new();
        mock_old.allow_bin("restic");
        mock_old.push_response(
            "restic version",
            CommandOutput::ok("restic 0.15.2 compiled with go1.20\n"),
        );
        let old_checks = run_doctor(&mock_old, &cfg_path, TargetOs::Other);
        let restic_check = old_checks.iter().find(|c| c.name == "restic").unwrap();
        assert!(!restic_check.ok, "restic 0.15.2 must fail minimum version check");
        assert!(restic_check.detail.contains("0.16.0"));

        // 2. Excess deferred stale snapshots (> (retention_cap * 2).max(4) = 4) fails Check 6
        //    and orphaned quiesced state file fails Check 7!
        let (cfg_opt, _) = load_and_validate(&cfg_path, TargetOs::Other);
        let parsed_cfg = cfg_opt.unwrap();
        let qstate = crate::backup::quiesced_state_path(&parsed_cfg);
        fs::write(
            &qstate,
            r#"{"stopped_docker":["db"],"stopped_openrc":[],"stopped_brew":[],"created_at":"2026-12-20T03:00:00Z"}"#,
        )
        .unwrap();

        let local_snap = r#"[{"id":"1111","short_id":"1111","time":"2026-12-20T00:00:00Z","hostname":"h","paths":["/data"],"tags":[]}]"#;
        let remote_snaps = r#"[
            {"id":"1111","short_id":"1111","time":"2026-12-20T00:00:00Z","hostname":"h","paths":["/data"],"tags":[]},
            {"id":"2222","short_id":"2222","time":"2026-12-19T00:00:00Z","hostname":"h","paths":["/data"],"tags":[]},
            {"id":"3333","short_id":"3333","time":"2026-12-18T00:00:00Z","hostname":"h","paths":["/data"],"tags":[]},
            {"id":"4444","short_id":"4444","time":"2026-12-17T00:00:00Z","hostname":"h","paths":["/data"],"tags":[]},
            {"id":"5555","short_id":"5555","time":"2026-12-16T00:00:00Z","hostname":"h","paths":["/data"],"tags":[]},
            {"id":"6666","short_id":"6666","time":"2026-12-15T00:00:00Z","hostname":"h","paths":["/data"],"tags":[]}
        ]"#;
        let mock_stale = MockRunner::new();
        mock_stale.allow_bin("restic");
        mock_stale.push_response("restic version", CommandOutput::ok("restic 0.17.3\n"));
        mock_stale.push_response("restic --no-lock cat config", CommandOutput::ok("{}\n"));
        mock_stale.push_response(
            "restic --no-lock snapshots --json",
            CommandOutput::ok(local_snap),
        );
        mock_stale.push_response(
            "restic --no-cache --no-lock snapshots --json",
            CommandOutput::ok(remote_snaps),
        );

        let stale_checks = run_doctor(&mock_stale, &cfg_path, TargetOs::Other);
        let cloud_check = stale_checks.iter().find(|c| c.name == "cloud").unwrap();
        assert!(
            !cloud_check.ok,
            "5 extra deferred snapshots (> limit 4) must warn/fail cloud check: {}",
            cloud_check.detail
        );
        assert!(cloud_check.detail.contains("--prune-remote"));

        let last_run_check = stale_checks.iter().find(|c| c.name == "last_run").unwrap();
        assert!(
            !last_run_check.ok,
            "orphaned quiesced services file must fail last_run check: {}",
            last_run_check.detail
        );
        assert!(last_run_check.detail.contains("ORPHANED QUIESCED SERVICES"));
        assert!(last_run_check.detail.contains("alpine-vault recover-services"));
    }

    #[test]
    fn test_doctor_local_repo_uses_no_lock_and_detects_residual_sensitive_meta() {
        let tmp = TempDir::new().unwrap();
        let local_repo = tmp.path().join("local_repo");
        let meta_dir = tmp.path().join("state").join("meta");
        let data_dir = tmp.path().join("data");
        let pw_file = tmp.path().join("restic.key");

        fs::create_dir_all(&local_repo).unwrap();
        fs::create_dir_all(meta_dir.join("db_dumps")).unwrap();
        fs::create_dir_all(meta_dir.join("docker")).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        write_password_file(&pw_file);

        // Create leftover plaintext sensitive artifacts in meta_dir.
        fs::write(meta_dir.join("db_dumps").join("pg.sql"), b"-- secret dump").unwrap();
        fs::write(
            meta_dir.join("docker").join("containers-inspect.json"),
            b"[{\"Env\":[\"DB_PASS=secret\"]}]",
        )
        .unwrap();

        let cfg_path = tmp.path().join("residual.toml");
        let toml = format!(
            r#"
[backup]
mode = "directories"
include_paths = ["{}"]
min_free_space_gib = 0
cleanup_sensitive_meta_after_backup = true

[repository]
storage_mode = "local-mirror"
local_repo = "{}"
meta_dir = "{}"
password_file = "{}"
gomaxprocs = 2

[cloud]
enabled = false
"#,
            toml_path(&data_dir),
            toml_path(&local_repo),
            toml_path(&meta_dir),
            toml_path(&pw_file),
        );
        fs::write(&cfg_path, &toml).unwrap();

        let mock = MockRunner::new();
        mock.allow_bin("restic");
        mock.push_response("restic version", CommandOutput::ok("restic 0.17.3\n"));
        mock.push_response("restic --no-lock cat config", CommandOutput::ok("{}\n"));
        mock.push_response(
            "restic --no-lock snapshots --json",
            CommandOutput::ok("[]"),
        );

        let checks = run_doctor(&mock, &cfg_path, TargetOs::Other);
        let repo_check = checks.iter().find(|c| c.name == "repository").unwrap();
        assert!(repo_check.ok, "repository check should pass: {}", repo_check.detail);

        // Verify local-mirror Check 5 used `--no-lock` and propagated `GOMAXPROCS=2`.
        let calls = mock.calls();
        let cat_call = calls
            .iter()
            .find(|c| c.program == "restic" && c.args == ["--no-lock", "cat", "config"])
            .expect("doctor Check 5 must use --no-lock for cat config in local-mirror mode");
        assert!(cat_call
            .envs
            .contains(&("GOMAXPROCS".to_string(), "2".to_string())));
        let snap_call = calls
            .iter()
            .find(|c| c.program == "restic" && c.args == ["--no-lock", "snapshots", "--json"])
            .expect("doctor Check 5 must use --no-lock for snapshots in local-mirror mode");
        assert!(snap_call
            .envs
            .contains(&("GOMAXPROCS".to_string(), "2".to_string())));

        // Verify Check 7 FAILS (ok = false) and surfaces leftover sensitive artifacts when cleanup_sensitive_meta_after_backup = true.
        let lr_check = checks.iter().find(|c| c.name == "last_run").unwrap();
        assert!(
            !lr_check.ok,
            "leftover plaintext sensitive metadata must fail doctor Check 7 (ok = false), got ok=true: {}",
            lr_check.detail
        );
        assert!(
            lr_check.detail.contains("leftover plaintext sensitive metadata")
                && lr_check.detail.contains("db_dumps")
                && lr_check.detail.contains("docker/containers-inspect.json"),
            "expected leftover sensitive metadata warning in detail, got: {}",
            lr_check.detail
        );
    }

    #[test]
    fn test_doctor_fails_docker_check_when_export_always_or_auto_include_binds_without_stop_containers(
    ) {
        for (extra_backup_line, label) in [
            ("export_docker_volumes = \"always\"", "export_docker_volumes=always"),
            ("auto_include_docker_binds = true", "auto_include_docker_binds=true"),
        ] {
            let tmp = TempDir::new().unwrap();
            let local_repo = tmp.path().join("repo");
            let meta_dir = tmp.path().join("meta");
            let data_dir = tmp.path().join("data");
            let pw_file = tmp.path().join("restic.key");
            fs::create_dir_all(&local_repo).unwrap();
            fs::create_dir_all(&data_dir).unwrap();
            write_password_file(&pw_file);

            let cfg_path = tmp.path().join("docker_req.toml");
            let toml = format!(
                r#"
[backup]
mode = "directories"
include_paths = ["{}"]
min_free_space_gib = 0
{extra_backup_line}

[repository]
storage_mode = "local-mirror"
local_repo = "{}"
meta_dir = "{}"
password_file = "{}"

[cloud]
enabled = false
"#,
                toml_path(&data_dir),
                toml_path(&local_repo),
                toml_path(&meta_dir),
                toml_path(&pw_file),
            );
            fs::write(&cfg_path, toml).unwrap();

            // Docker CLI present, daemon unreachable, stop_docker_containers is EMPTY
            let mock = MockRunner::new();
            mock.allow_bin("restic");
            mock.allow_bin("docker");
            mock.push_response("restic version", CommandOutput::ok("restic 0.17.3\n"));
            mock.push_response("docker info", CommandOutput::err(1, "Cannot connect to Docker daemon"));
            mock.push_response("restic --no-lock cat config", CommandOutput::ok("{}\n"));
            mock.push_response("restic --no-lock snapshots --json", CommandOutput::ok("[]"));

            let checks = run_doctor(&mock, &cfg_path, TargetOs::Other);
            let docker_check = checks.iter().find(|c| c.name == "docker").unwrap();
            assert!(
                !docker_check.ok,
                "doctor docker check must FAIL when {label} and dockerd is unreachable, got ok=true: {}",
                docker_check.detail
            );
        }
    }

    #[test]
    fn test_round5_doctor_skips_local_paths_under_unverified_fuse_when_config_invalid() {
        let tmp = TempDir::new().unwrap();
        let mount_root = tmp.path().join("cd2_mount");
        let bad_local_repo = mount_root.join("local_repo");
        let bad_meta_dir = mount_root.join("meta");
        let target_repo = mount_root.join("cloud_repo");
        let pw_file = tmp.path().join("restic.key");
        let data_dir = tmp.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();
        fs::write(&pw_file, "secret\n").unwrap();

        let cfg_path = tmp.path().join("bad_fuse_overlap.toml");
        let toml_str = format!(
            r#"
[backup]
mode = "directories"
include_paths = ["{}"]
min_free_space_gib = 0
cleanup_sensitive_meta_after_backup = true

[repository]
storage_mode = "local-mirror"
local_repo = "{}"
meta_dir = "{}"
password_file = "{}"

[cloud]
enabled = true
mount_root = "{}"
target_repo = "{}"
"#,
            toml_path(&data_dir),
            toml_path(&bad_local_repo),
            toml_path(&bad_meta_dir),
            toml_path(&pw_file),
            toml_path(&mount_root),
            toml_path(&target_repo),
        );
        fs::write(&cfg_path, &toml_str).unwrap();

        let mock = MockRunner::new();
        mock.allow_bin("restic");
        mock.push_response("restic version", CommandOutput::ok("restic 0.17.3\n"));
        let checks = run_doctor(&mock, &cfg_path, TargetOs::Other);
        assert!(!checks[0].ok, "config check must fail on FUSE overlap");
        let disk_check = checks.iter().find(|c| c.name == "disk_space").unwrap();
        assert!(!disk_check.ok && disk_check.detail.contains("skipped"));
        let repo_check = checks.iter().find(|c| c.name == "repository").unwrap();
        assert!(!repo_check.ok && repo_check.detail.contains("skipped"));
        assert!(
            mock.calls()
                .iter()
                .all(|c| !c.args.iter().any(|a| a == "cat" || a == "snapshots")),
            "doctor must not invoke restic against local_repo under unverified cloud.mount_root"
        );
        // M2: Check 7 (`last_run`) must also be skipped when meta_dir/state_file is under unverified cloud.mount_root
        let lr_check = checks.iter().find(|c| c.name == "last_run").unwrap();
        assert!(
            !lr_check.ok && lr_check.detail.contains("skipped"),
            "expected skipped last_run check when state overlaps unverified cloud.mount_root, got: {}",
            lr_check.detail
        );
    }

    #[test]
    fn test_doctor_notify_critical_on_orphaned_quiesced_and_config_hash_mismatch() {
        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        let local_repo = tmp.path().join("repo");
        let meta_dir = tmp.path().join("meta");
        let cloud_mount = tmp.path().join("cloud");
        let target_repo = cloud_mount.join("remote_repo");
        let pw_file = tmp.path().join("restic.key");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&local_repo).unwrap();
        fs::create_dir_all(&meta_dir).unwrap();
        fs::create_dir_all(&target_repo).unwrap();
        write_password_file(&pw_file);
        fs::write(local_repo.join("config"), b"local-repo-config").unwrap();
        fs::write(target_repo.join("config"), b"alien-repo-config").unwrap();

        let cfg_path = tmp.path().join("config.toml");
        let toml_str = format!(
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
host_id = "alpine-nas"

[cloud]
enabled = true
mount_root = "{}"
target_repo = "{}"
write_probe = false

[notify]
enabled = true
max_retries = 0

[[notify.webhook]]
name = "all-wh"
url = "https://example.com/hook"
"#,
            toml_path(&data_dir),
            toml_path(&local_repo),
            toml_path(&meta_dir),
            toml_path(&pw_file),
            toml_path(&cloud_mount),
            toml_path(&target_repo),
        );
        fs::write(&cfg_path, &toml_str).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let make_mock = || {
            let m = MockRunner::new();
            m.allow_bin("restic");
            m.push_response("restic version", CommandOutput::ok("restic 0.17.3\n"));
            m.push_response("restic cat config", CommandOutput::ok("{}\n"));
            m.push_response("restic snapshots --json", CommandOutput::ok("[]\n"));
            m
        };

        // 1. Remote config SHA-256 mismatch -> Critical
        let t1 = crate::notify::test_support::MockTransport::ok_json("ok");
        run_doctor_with_notify(&make_mock(), &cfg_path, TargetOs::Other, None, Some(&t1));
        assert_eq!(t1.recorded_requests().len(), 1);
        let p1: serde_json::Value = serde_json::from_str(&t1.recorded_requests()[0].body).unwrap();
        assert_eq!(p1["event"]["severity"], "critical");

        // 2. Fix remote config, plant orphaned quiesced-services file -> Critical + recover-services remediation
        fs::write(target_repo.join("config"), b"local-repo-config").unwrap();
        let (parsed_cfg, _) = load_and_validate(&cfg_path, TargetOs::Other);
        let qpath = quiesced_state_path(&parsed_cfg.unwrap());
        fs::write(&qpath, r#"{"stopped_docker":["db"],"stopped_openrc":[],"stopped_brew":[],"created_at":"2026-12-24T00:00:00Z"}"#).unwrap();
        let m2 = make_mock();
        m2.push_response("restic snapshots --json", CommandOutput::ok("[]\n"));
        let t2 = crate::notify::test_support::MockTransport::ok_json("ok");
        run_doctor_with_notify(&m2, &cfg_path, TargetOs::Other, None, Some(&t2));
        assert_eq!(t2.recorded_requests().len(), 1);
        let p2: serde_json::Value = serde_json::from_str(&t2.recorded_requests()[0].body).unwrap();
        assert_eq!(p2["event"]["severity"], "critical");
        assert!(p2["event"]["remediations"][0].as_str().unwrap().contains("alpine-vault recover-services"));
        let _ = fs::remove_file(&qpath);

        // 3. Regular failure (missing restic) -> Error (NOT Critical)
        let m3 = MockRunner::new();
        m3.allow_bin("unrelated");
        let t3 = crate::notify::test_support::MockTransport::ok_json("ok");
        run_doctor_with_notify(&m3, &cfg_path, TargetOs::Other, None, Some(&t3));
        assert_eq!(t3.recorded_requests().len(), 1);
        let p3: serde_json::Value = serde_json::from_str(&t3.recorded_requests()[0].body).unwrap();
        assert_eq!(p3["event"]["severity"], "error");
    }

    #[test]
    fn test_doctor_notify_policy_and_unparseable_toml() {
        let tmp = TempDir::new().unwrap();

        // 1. Unparseable TOML skips notification cleanly
        let bad_toml = tmp.path().join("broken.toml");
        fs::write(&bad_toml, "not = [valid toml").unwrap();
        let t0 = crate::notify::test_support::MockTransport::ok_json("ok");
        let checks0 = run_doctor_with_notify(&MockRunner::new(), &bad_toml, TargetOs::Other, Some(true), Some(&t0));
        assert!(!checks0[0].ok);
        assert!(t0.recorded_requests().is_empty());

        // 2. Healthy doctor run under default OnFailure sends 0 notifications;
        //    with notify_override = Some(true) sends Success ONLY to min_level=All channel (not Critical)
        let data_dir = tmp.path().join("data");
        let local_repo = tmp.path().join("repo");
        let meta_dir = tmp.path().join("meta");
        let pw_file = tmp.path().join("restic.key");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&local_repo).unwrap();
        fs::create_dir_all(&meta_dir).unwrap();
        write_password_file(&pw_file);

        let ok_cfg_path = tmp.path().join("ok.toml");
        fs::write(
            &ok_cfg_path,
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
host_id = "alpine-nas"

[cloud]
enabled = false

[notify]
enabled = true
max_retries = 0
notify_on_doctor = "on_failure"

[[notify.webhook]]
name = "all-wh"
min_level = "all"
url = "https://example.com/all"

[[notify.webhook]]
name = "crit-wh"
min_level = "critical"
url = "https://example.com/crit"
"#,
                toml_path(&data_dir),
                toml_path(&local_repo),
                toml_path(&meta_dir),
                toml_path(&pw_file),
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&ok_cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let make_ok_mock = || {
            let m = MockRunner::new();
            m.allow_bin("restic");
            m.push_response("restic version", CommandOutput::ok("restic 0.17.3\n"));
            m.push_response("restic cat config", CommandOutput::ok("{}\n"));
            m.push_response("restic snapshots --json", CommandOutput::ok("[]\n"));
            m
        };

        let t_default = crate::notify::test_support::MockTransport::ok_json("ok");
        let checks_ok = run_doctor_with_notify(&make_ok_mock(), &ok_cfg_path, TargetOs::Other, None, Some(&t_default));
        assert!(checks_ok.iter().all(|c| c.ok), "checks={checks_ok:?}");
        assert!(t_default.recorded_requests().is_empty());

        let t_forced = crate::notify::test_support::MockTransport::ok_json("ok");
        run_doctor_with_notify(&make_ok_mock(), &ok_cfg_path, TargetOs::Other, Some(true), Some(&t_forced));
        assert_eq!(t_forced.recorded_requests().len(), 1);
        assert_eq!(t_forced.recorded_requests()[0].url, "https://example.com/all");
        let pf: serde_json::Value = serde_json::from_str(&t_forced.recorded_requests()[0].body).unwrap();
        assert_eq!(pf["event"]["severity"], "success");

        // 3. Parseable TOML with Layer 2 config error still sends Error notification when [notify] is valid & enabled
        let bad_l2_path = tmp.path().join("bad_l2.toml");
        fs::write(
            &bad_l2_path,
            format!(
                r#"
[backup]
mode = "directories"
include_paths = []
min_free_space_gib = 0

[repository]
storage_mode = "local-mirror"
local_repo = "{}"
meta_dir = "{}"
password_file = "{}"
host_id = "alpine-nas"

[cloud]
enabled = false

[notify]
enabled = true
max_retries = 0

[[notify.webhook]]
name = "all-wh"
url = "https://example.com/all"
"#,
                toml_path(&local_repo),
                toml_path(&meta_dir),
                toml_path(&pw_file),
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bad_l2_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let t_l2 = crate::notify::test_support::MockTransport::ok_json("ok");
        let checks_l2 = run_doctor_with_notify(&make_ok_mock(), &bad_l2_path, TargetOs::Other, None, Some(&t_l2));
        assert!(!checks_l2[0].ok);
        assert_eq!(t_l2.recorded_requests().len(), 1);
        let pl2: serde_json::Value = serde_json::from_str(&t_l2.recorded_requests()[0].body).unwrap();
        assert_eq!(pl2["event"]["severity"], "error");
    }
}
