use std::path::Path;

use serde::Serialize;

use crate::cloud_sync::verify_cloud_mount_health;
use crate::config::{load_and_validate, StorageMode};
use crate::lock::available_space_gib;
use crate::platform::TargetOs;
use crate::repo::ResticRepo;
use crate::runner::{CommandRunner, CommandSpec};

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

/// Runs a 6-point diagnostic check covering configuration validity, `restic`, `docker`,
/// local disk space, active Restic repository health, and CloudDrive2 mount/snapshot alignment.
pub fn run_doctor(
    runner: &dyn CommandRunner,
    config_path: &Path,
    os: TargetOs,
) -> Vec<DoctorCheck> {
    let mut checks = Vec::with_capacity(6);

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
        return checks;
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
        match runner.run(&CommandSpec::new("restic").arg("version")) {
            Ok(out) if out.success() => {
                let version = out.stdout.trim();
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

    // 3. `docker` binary & daemon reachability (non-fatal info if Docker unused)
    let docker_required = !cfg.quiesce.stop_docker_containers.is_empty();
    if !runner.which("docker") {
        checks.push(DoctorCheck {
            name: "docker".to_string(),
            ok: !docker_required,
            detail: if docker_required {
                "docker binary not found in PATH, but quiesce.stop_docker_containers is configured"
                    .to_string()
            } else {
                "docker binary not found in PATH (non-fatal: Docker backup features skipped)"
                    .to_string()
            },
        });
    } else {
        match runner.run(&CommandSpec::new("docker").arg("info")) {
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
                            "Docker daemon unreachable ({reason}), but quiesce.stop_docker_containers is configured"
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

    // 4. Local disk space check
    match cfg.repository.storage_mode {
        StorageMode::LocalMirror => match available_space_gib(Path::new(&cfg.repository.local_repo))
        {
            Ok(avail) => {
                let ok = avail >= cfg.backup.min_free_space_gib;
                checks.push(DoctorCheck {
                    name: "disk_space".to_string(),
                    ok,
                    detail: format!(
                        "{avail} GiB available for '{}' (minimum required: {} GiB)",
                        cfg.repository.local_repo, cfg.backup.min_free_space_gib
                    ),
                });
            }
            Err(err) => {
                checks.push(DoctorCheck {
                    name: "disk_space".to_string(),
                    ok: false,
                    detail: format!(
                        "failed to query free disk space for '{}': {err}",
                        cfg.repository.local_repo
                    ),
                });
            }
        },
        StorageMode::DirectCloud => {
            checks.push(DoctorCheck {
                name: "disk_space".to_string(),
                ok: true,
                detail: "skipped (storage_mode = direct-cloud does not use local_repo)".to_string(),
            });
        }
    }

    // 5. Active Restic repository initialization & snapshot count
    let cache_dir = optional_cache_dir(&cfg.repository.cache_dir);
    let mut active_snapshot_count: Option<usize> = None;

    if !restic_ok {
        checks.push(DoctorCheck {
            name: "repository".to_string(),
            ok: false,
            detail: "skipped (restic binary unavailable)".to_string(),
        });
    } else {
        let active_repo_path = cfg.active_repo_path();
        let repo = ResticRepo::new(
            runner,
            active_repo_path,
            &cfg.repository.password_file,
            cache_dir.clone(),
        );
        if !repo.is_initialized() {
            checks.push(DoctorCheck {
                name: "repository".to_string(),
                ok: false,
                detail: format!(
                    "repository '{active_repo_path}' is not initialized (run 'alpine-vault init')"
                ),
            });
        } else {
            match repo.snapshots() {
                Ok(snaps) => {
                    active_snapshot_count = Some(snaps.len());
                    checks.push(DoctorCheck {
                        name: "repository".to_string(),
                        ok: true,
                        detail: format!(
                            "initialized at '{active_repo_path}' ({} snapshot(s))",
                            snaps.len()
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
            }
        }
    }

    // 6. CloudDrive2 mount health & local-vs-remote snapshot alignment
    if !cfg.cloud.enabled {
        checks.push(DoctorCheck {
            name: "cloud".to_string(),
            ok: true,
            detail: "cloud sync disabled (cloud.enabled = false)".to_string(),
        });
    } else {
        let mount_root = Path::new(&cfg.cloud.mount_root);
        let target_repo = Path::new(&cfg.cloud.target_repo);
        match verify_cloud_mount_health(runner, os, mount_root, target_repo) {
            Err(err) => {
                checks.push(DoctorCheck {
                    name: "cloud".to_string(),
                    ok: false,
                    detail: format!("CloudDrive2 mount health check failed: {err}"),
                });
            }
            Ok(()) => {
                if cfg.repository.storage_mode == StorageMode::LocalMirror && restic_ok {
                    let remote_repo = ResticRepo::new(
                        runner,
                        &cfg.cloud.target_repo,
                        &cfg.repository.password_file,
                        cache_dir,
                    );
                    match remote_repo.snapshots() {
                        Ok(remote_snaps) => {
                            let remote_count = remote_snaps.len();
                            match active_snapshot_count {
                                Some(local_count) if local_count == remote_count => {
                                    checks.push(DoctorCheck {
                                        name: "cloud".to_string(),
                                        ok: true,
                                        detail: format!(
                                            "mount healthy at '{}'; snapshots aligned ({local_count} local / {remote_count} remote)",
                                            cfg.cloud.mount_root
                                        ),
                                    });
                                }
                                Some(local_count) => {
                                    checks.push(DoctorCheck {
                                        name: "cloud".to_string(),
                                        ok: false,
                                        detail: format!(
                                            "mount healthy at '{}', but snapshot count differs ({local_count} local vs {remote_count} remote); run 'alpine-vault sync'",
                                            cfg.cloud.mount_root
                                        ),
                                    });
                                }
                                None => {
                                    checks.push(DoctorCheck {
                                        name: "cloud".to_string(),
                                        ok: true,
                                        detail: format!(
                                            "mount healthy at '{}'; remote repository has {remote_count} snapshot(s)",
                                            cfg.cloud.mount_root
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

    checks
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

        let snap_json = r#"[{"id":"1111","short_id":"1111","time":"2026-12-18T00:00:00Z","hostname":"h","paths":["/data"],"tags":["alpine-vault"]}]"#;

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
        mock_ok.push_response("restic cat config", CommandOutput::ok("{}\n"));
        // Local snapshots
        mock_ok.push_response("restic snapshots --json", CommandOutput::ok(snap_json));
        // Remote snapshots (aligned: 1 == 1)
        mock_ok.push_response("restic snapshots --json", CommandOutput::ok(snap_json));

        let ok_checks = run_doctor(&mock_ok, &valid_cfg_path, TargetOs::Other);
        assert_eq!(ok_checks.len(), 6);
        for c in &ok_checks {
            assert!(c.ok, "expected check '{}' to pass, got: {}", c.name, c.detail);
        }
        assert!(ok_checks
            .iter()
            .any(|c| c.name == "cloud" && c.detail.contains("1 local / 1 remote")));

        // 3. Snapshot mismatch between local (2) and remote (1) -> cloud check fails,
        //    and missing docker binary when unused remains non-fatal (ok = true).
        let two_snaps = r#"[
            {"id":"1111","short_id":"1111","time":"2026-12-18T00:00:00Z","hostname":"h","paths":["/data"],"tags":[]},
            {"id":"2222","short_id":"2222","time":"2026-12-19T00:00:00Z","hostname":"h","paths":["/data"],"tags":[]}
        ]"#;
        let mock_mismatch = MockRunner::new();
        mock_mismatch.allow_bin("restic");
        mock_mismatch.push_response("restic version", CommandOutput::ok("restic 0.17.0\n"));
        mock_mismatch.push_response("restic cat config", CommandOutput::ok("{}\n"));
        mock_mismatch.push_response("restic snapshots --json", CommandOutput::ok(two_snaps));
        mock_mismatch.push_response("restic snapshots --json", CommandOutput::ok(snap_json));

        let mismatch_checks = run_doctor(&mock_mismatch, &valid_cfg_path, TargetOs::Other);
        assert_eq!(mismatch_checks.len(), 6);
        let docker_check = mismatch_checks.iter().find(|c| c.name == "docker").unwrap();
        assert!(docker_check.ok, "unused docker should be non-fatal");
        let cloud_check = mismatch_checks.iter().find(|c| c.name == "cloud").unwrap();
        assert!(!cloud_check.ok, "snapshot count mismatch must fail cloud check");
        assert!(cloud_check.detail.contains("2 local vs 1 remote"));
    }
}
