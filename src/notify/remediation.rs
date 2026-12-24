use crate::config::{NotifyLocale, StorageMode};
use crate::notify::{NotificationEvent, NotifyCommand, NotifySeverity};
use crate::platform::TargetOs;

const MAX_REMEDIATIONS: usize = 4;

fn push_unique(out: &mut Vec<String>, item: String) {
    if out.len() < MAX_REMEDIATIONS && !out.iter().any(|existing| existing == &item) {
        out.push(item);
    }
}

/// Generates 1..=4 prioritized, actionable remediation steps from structured event context.
pub fn generate_remediations(
    event: &NotificationEvent,
    locale: NotifyLocale,
    mount_root: Option<&str>,
) -> Vec<String> {
    let mut out = Vec::new();
    let zh = locale == NotifyLocale::Zh;

    // Clean success events only emit optional deferred-prune hint if applicable.
    if event.severity == NotifySeverity::Success {
        if event.command == NotifyCommand::Verify
            && event
                .check_items
                .iter()
                .any(|c| c.name == "extra_on_remote" && !c.detail.is_empty())
        {
            push_unique(
                &mut out,
                if zh {
                    "在 CloudDrive2 确认后台上传队列清空后，可执行 `alpine-vault sync --prune-remote` 清理远端旧块".to_string()
                } else {
                    "After confirming CloudDrive2 background upload queue is empty, run `alpine-vault sync --prune-remote` to clean stale remote files".to_string()
                },
            );
        }
        return out;
    }

    let mut haystack_parts: Vec<&str> = Vec::new();
    if let Some(ref e) = event.error {
        haystack_parts.push(e.as_str());
    }
    if let Some(ref se) = event.service_resume_error {
        haystack_parts.push(se.as_str());
    }
    for w in &event.warnings {
        haystack_parts.push(w.as_str());
    }
    for c in &event.check_items {
        if !c.ok {
            haystack_parts.push(c.detail.as_str());
        }
    }
    let lower = haystack_parts.join("\n").to_ascii_lowercase();

    let doctor_has_orphaned_quiesce = event.command == NotifyCommand::Doctor
        && event
            .check_items
            .iter()
            .any(|c| !c.ok && c.detail.to_ascii_lowercase().contains("orphaned quiesced"));

    // 1. Highest priority: services failed to resume or orphaned quiesced services detected
    if event.services_resumed == Some(false) || doctor_has_orphaned_quiesce {
        push_unique(
            &mut out,
            if zh {
                "立即执行 `alpine-vault recover-services` 拉起停服服务，并用 `docker ps` / `rc-status` / `brew services list` 确认业务已恢复".to_string()
            } else {
                "Run `alpine-vault recover-services` immediately to restart stopped services, then verify with `docker ps` / `rc-status` / `brew services list`".to_string()
            },
        );
    }

    // 2. Mirror owner / cross-host repo conflict
    if lower.contains("mirror-owner")
        || lower.contains("mirror owner")
        || lower.contains("owned by a different host")
        || lower.contains("config' sha-256 mismatch")
        || lower.contains("different repository")
    {
        push_unique(
            &mut out,
            if zh {
                "检查各主机 `cloud.target_repo` 是否误共享同一目录；`local-mirror` 模式下每台主机必须使用独立远端目录".to_string()
            } else {
                "Verify each host uses a dedicated `cloud.target_repo` directory; `local-mirror` hosts must never share the same remote directory".to_string()
            },
        );
    }

    // 3. FUSE / CloudDrive2 mount issues (ignore routine Docker bind-mount / container-mount warnings)
    let is_cloud_mount_issue = lower.contains("fuse")
        || lower.contains("clouddrive")
        || lower.contains("st_dev")
        || lower.contains("mount health")
        || lower.contains("mount_root")
        || lower.contains("mount point")
        || lower.contains("mount probe")
        || lower.contains("write probe");
    if is_cloud_mount_issue {
        let mount_label = mount_root
            .filter(|m| !m.trim().is_empty())
            .unwrap_or("<cloud.mount_root>");
        if event.storage_mode == StorageMode::LocalMirror
            && (event.failed_stage.as_deref() == Some("stage6_cloud_sync")
                || event.local_snapshot_safe == Some(true)
                || event.command == NotifyCommand::Sync)
        {
            push_unique(
                &mut out,
                if zh {
                    format!(
                        "检查 CloudDrive2 进程及挂载点 `{mount_label}`；挂载恢复后执行 `alpine-vault sync` 补传（本地快照未受影响）"
                    )
                } else {
                    format!(
                        "Check CloudDrive2 and mount point `{mount_label}`; once mounted, run `alpine-vault sync` to upload (local snapshot is safe)"
                    )
                },
            );
        } else {
            push_unique(
                &mut out,
                if zh {
                    format!("检查 CloudDrive2 进程及挂载点 `{mount_label}` 是否在线且可写，恢复后重试备份")
                } else {
                    format!("Check that CloudDrive2 and mount point `{mount_label}` are online and writable, then retry")
                },
            );
        }
    }

    // 4. Repository / file lock contention
    if lower.contains("filelock")
        || lower.contains("lock held")
        || lower.contains("already running")
        || lower.contains("already locked")
        || lower.contains("repository is already locked")
        || lower.contains("stale lock")
    {
        push_unique(
            &mut out,
            if zh {
                "确认无其他 `alpine-vault` 实例正在运行；若为上次崩溃遗留仓库锁，执行 `alpine-vault unlock`".to_string()
            } else {
                "Confirm no other `alpine-vault` process is running; if a stale repository lock remains, run `alpine-vault unlock`".to_string()
            },
        );
    }

    // 5. Disk space exhaustion / min_free_space_gib
    if lower.contains("min_free_space_gib")
        || lower.contains("enospc")
        || lower.contains("no space left")
        || lower.contains("insufficient free space")
        || lower.contains("disk space")
    {
        push_unique(
            &mut out,
            if zh {
                "清理本地仓库或 `meta_dir` 所在分区磁盘空间，或调整保留策略 / 开启 `exclude_docker_overlay2` 后重试".to_string()
            } else {
                "Free disk space on the local repo / `meta_dir` volume, or tighten retention / enable `exclude_docker_overlay2` before retrying".to_string()
            },
        );
    }

    // 6. macOS TCC / Full Disk Access permission errors
    if event.source_os == TargetOs::MacOs
        && (lower.contains("operation not permitted")
            || lower.contains("tcc")
            || lower.contains("permission denied"))
    {
        push_unique(
            &mut out,
            if zh {
                "检查 macOS「系统设置 → 隐私与安全性 → 完全磁盘访问权限」中 `/usr/local/bin/alpine-vault` 授权（本地重编译需移除后重新添加）".to_string()
            } else {
                "Check macOS System Settings -> Privacy & Security -> Full Disk Access for `/usr/local/bin/alpine-vault` (re-add after local rebuilds)".to_string()
            },
        );
    }

    // 7. Stage 3 db_dumps failure / timeout
    if event.failed_stage.as_deref() == Some("stage3_quiesce")
        && (lower.contains("db_dumps")
            || lower.contains("db dump")
            || lower.contains("dump")
            || lower.contains("timed out")
            || lower.contains("timeout"))
    {
        push_unique(
            &mut out,
            if zh {
                "检查数据库运行状态与导出命令权限；大库可适当调大 `quiesce.dump_timeout_secs` 后重试".to_string()
            } else {
                "Check database health and dump command permissions; for large databases, increase `quiesce.dump_timeout_secs`".to_string()
            },
        );
    }

    // 8. Stage 1 uninitialized repository
    if (event.failed_stage.as_deref() == Some("stage1_preflight")
        || event.command == NotifyCommand::Doctor)
        && lower.contains("not initialized")
    {
        push_unique(
            &mut out,
            if zh {
                "先执行 `alpine-vault init` 初始化仓库，再重试备份".to_string()
            } else {
                "Run `alpine-vault init` to initialize the repository before running backup".to_string()
            },
        );
    }

    // 9. Partial backup (Restic exit code 3)
    if event.status_label == "partial_success" {
        push_unique(
            &mut out,
            if zh {
                "核对告警中列出的跳过文件路径；本次已自动跳过 `prune` 防止误删历史版本，修复权限或锁定文件后建议手动重跑 `alpine-vault backup`".to_string()
            } else {
                "Inspect skipped paths in warnings; `prune` was skipped automatically to protect older snapshots — fix permissions/locks and re-run `alpine-vault backup`".to_string()
            },
        );
    }

    // 10. Verify discrepancies
    if event.command == NotifyCommand::Verify {
        let has_corrupt_or_missing = event.check_items.iter().any(|c| {
            !c.ok
                && matches!(
                    c.name.as_str(),
                    "hash_mismatched" | "size_mismatched" | "missing_on_remote"
                )
        });
        let has_extra_only = !has_corrupt_or_missing
            && event
                .check_items
                .iter()
                .any(|c| !c.ok && c.name == "extra_on_remote");
        if has_corrupt_or_missing {
            push_unique(
                &mut out,
                if zh {
                    "执行 `alpine-vault sync --verify-existing` 自动重传修复损坏或缺失的云端文件".to_string()
                } else {
                    "Run `alpine-vault sync --verify-existing` to re-upload and repair corrupted or missing remote files".to_string()
                },
            );
        } else if has_extra_only {
            push_unique(
                &mut out,
                if zh {
                    "在 CloudDrive2 确认后台上传队列清空后，执行 `alpine-vault sync --prune-remote` 清理远端旧块".to_string()
                } else {
                    "After confirming CloudDrive2 background upload queue is empty, run `alpine-vault sync --prune-remote` to prune stale remote files".to_string()
                },
            );
        }
    }

    // 11. Doctor failed check targeted hints
    if event.command == NotifyCommand::Doctor {
        for item in event.check_items.iter().filter(|c| !c.ok) {
            let suggestion = match item.name.as_str() {
                "config" => Some(if zh {
                    "运行 `alpine-vault config check` 定位并修复配置错误".to_string()
                } else {
                    "Run `alpine-vault config check` to diagnose and fix configuration errors".to_string()
                }),
                "restic" => Some(if zh {
                    "确认主机已安装 `restic >= 0.16.0` 且位于 PATH 中".to_string()
                } else {
                    "Install `restic >= 0.16.0` and ensure it is available in PATH".to_string()
                }),
                "docker" => Some(if zh {
                    "检查 Docker 守护进程是否正在运行以及当前用户权限".to_string()
                } else {
                    "Verify the Docker daemon is running and accessible by the backup user".to_string()
                }),
                "cloud" if item.detail.to_ascii_lowercase().contains("prune-remote") => Some(if zh {
                    "在 CloudDrive2 队列清空后执行 `alpine-vault sync --prune-remote` 清理积压远端旧快照".to_string()
                } else {
                    "Run `alpine-vault sync --prune-remote` once CloudDrive2 queue is idle to reclaim remote space".to_string()
                }),
                "cloud" if item.detail.to_ascii_lowercase().contains("diverge") => Some(if zh {
                    "执行 `alpine-vault sync` 对齐本地与远端快照".to_string()
                } else {
                    "Run `alpine-vault sync` to align local and remote snapshots".to_string()
                }),
                "last_run" if !item.detail.to_ascii_lowercase().contains("orphaned quiesced") => {
                    Some(if zh {
                        "排查最近一次备份失败或过期原因，必要时手动执行 `alpine-vault backup`".to_string()
                    } else {
                        "Investigate the stale or failed last backup and run `alpine-vault backup` manually".to_string()
                    })
                }
                _ => None,
            };
            if let Some(s) = suggestion {
                push_unique(&mut out, s);
            }
        }
    }

    // 12. Fallback when no specific rule fired (or append doctor check if room & severe)
    if out.is_empty() {
        let cmd_str = event.command.as_str();
        push_unique(
            &mut out,
            if zh {
                format!("查看运行日志或执行 `alpine-vault -v {cmd_str}` 复现详细错误信息")
            } else {
                format!("Inspect logs or run `alpine-vault -v {cmd_str}` for detailed diagnostics")
            },
        );
        push_unique(
            &mut out,
            if zh {
                "运行 `alpine-vault doctor` 做全量 7 项健康体检".to_string()
            } else {
                "Run `alpine-vault doctor` for a full 7-point health check".to_string()
            },
        );
    } else if event.command != NotifyCommand::Doctor && out.len() < MAX_REMEDIATIONS {
        push_unique(
            &mut out,
            if zh {
                "运行 `alpine-vault doctor` 核对系统与仓库整体健康状态".to_string()
            } else {
                "Run `alpine-vault doctor` to verify overall system and repository health".to_string()
            },
        );
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::StorageMode;
    use crate::notify::{NotifyCheckItem, NotifyCommand, NotifySeverity};
    use crate::platform::TargetOs;

    fn base_event(cmd: NotifyCommand, severity: NotifySeverity) -> NotificationEvent {
        NotificationEvent {
            command: cmd,
            severity,
            host_id: "alpine-nas".to_string(),
            source_os: TargetOs::Alpine,
            storage_mode: StorageMode::LocalMirror,
            status_label: "failure".to_string(),
            started_at: "2026-12-24T03:00:00Z".to_string(),
            finished_at: "2026-12-24T03:04:00Z".to_string(),
            duration_secs: 240,
            failed_stage: None,
            completed_stages: vec![],
            snapshot_id: None,
            local_snapshot_safe: None,
            services_resumed: None,
            service_resume_error: None,
            cloud_sync_status: None,
            uploaded_files: 0,
            uploaded_bytes: 0,
            deleted_files: 0,
            error: None,
            warnings: vec![],
            check_items: vec![],
            remediations: vec![],
            is_test: false,
        }
    }

    #[test]
    fn test_remediation_priority_and_coverage() {
        // 1. Service resume failure must be highest priority
        let mut ev = base_event(NotifyCommand::Backup, NotifySeverity::Critical);
        ev.services_resumed = Some(false);
        ev.error = Some("CloudDrive2 FUSE mount timeout".to_string());
        let rem = generate_remediations(&ev, NotifyLocale::Zh, Some("/mnt/clouddrive"));
        assert!(!rem.is_empty());
        assert!(rem[0].contains("alpine-vault recover-services"), "got: {rem:?}");

        // 2. Stage 6 FUSE / mount failure in local-mirror
        let mut ev = base_event(NotifyCommand::Backup, NotifySeverity::Error);
        ev.failed_stage = Some("stage6_cloud_sync".to_string());
        ev.snapshot_id = Some("a1b2c3d4".to_string());
        ev.local_snapshot_safe = Some(true);
        ev.error = Some("FUSE mount probe timed out on /mnt/clouddrive".to_string());
        let rem = generate_remediations(&ev, NotifyLocale::Zh, Some("/mnt/clouddrive"));
        assert!(rem.iter().any(|r| r.contains("/mnt/clouddrive")));
        assert!(rem.iter().any(|r| r.contains("alpine-vault sync")));

        // 3. mirror-owner conflict
        let mut ev = base_event(NotifyCommand::Sync, NotifySeverity::Error);
        ev.error = Some("remote mirror-owner mismatch in .alpine-vault-mirror-owner".to_string());
        let rem = generate_remediations(&ev, NotifyLocale::En, Some("/mnt/clouddrive"));
        assert!(rem.iter().any(|r| r.contains("cloud.target_repo")));

        // 4. FileLock / already locked
        let mut ev = base_event(NotifyCommand::Backup, NotifySeverity::Error);
        ev.error = Some("repository is already locked by PID 123".to_string());
        let rem = generate_remediations(&ev, NotifyLocale::Zh, None);
        assert!(rem.iter().any(|r| r.contains("alpine-vault unlock")));

        // 5. Disk space / ENOSPC
        let mut ev = base_event(NotifyCommand::Backup, NotifySeverity::Error);
        ev.error = Some("available space below min_free_space_gib (No space left on device)".to_string());
        let rem = generate_remediations(&ev, NotifyLocale::Zh, None);
        assert!(rem.iter().any(|r| r.contains("exclude_docker_overlay2")));

        // 6. macOS TCC permission denied
        let mut ev = base_event(NotifyCommand::Backup, NotifySeverity::Error);
        ev.source_os = TargetOs::MacOs;
        ev.error = Some("Operation not permitted reading /Users/me/Documents".to_string());
        let rem = generate_remediations(&ev, NotifyLocale::Zh, None);
        assert!(rem.iter().any(|r| r.contains("完全磁盘访问权限")));

        // 7. Stage 3 db_dumps timeout
        let mut ev = base_event(NotifyCommand::Backup, NotifySeverity::Error);
        ev.failed_stage = Some("stage3_quiesce".to_string());
        ev.error = Some("db_dumps 'pg-all' timed out after 1800s".to_string());
        let rem = generate_remediations(&ev, NotifyLocale::En, None);
        assert!(rem.iter().any(|r| r.contains("quiesce.dump_timeout_secs")));

        // 8. Stage 1 not initialized
        let mut ev = base_event(NotifyCommand::Backup, NotifySeverity::Error);
        ev.failed_stage = Some("stage1_preflight".to_string());
        ev.error = Some("repository is not initialized".to_string());
        let rem = generate_remediations(&ev, NotifyLocale::Zh, None);
        assert!(rem.iter().any(|r| r.contains("alpine-vault init")));

        // 9. partial_backup
        let mut ev = base_event(NotifyCommand::Backup, NotifySeverity::Warning);
        ev.status_label = "partial_success".to_string();
        ev.warnings = vec!["[Stage 4] partial backup (exit 3): skipped /tmp/x".to_string()];
        let rem = generate_remediations(&ev, NotifyLocale::Zh, None);
        assert!(rem.iter().any(|r| r.contains("prune") && r.contains("alpine-vault backup")));

        // 10. verify hash_mismatched vs extra_on_remote only
        let mut ev = base_event(NotifyCommand::Verify, NotifySeverity::Critical);
        ev.check_items = vec![NotifyCheckItem {
            name: "hash_mismatched".to_string(),
            ok: false,
            detail: "data/00/abc".to_string(),
        }];
        let rem = generate_remediations(&ev, NotifyLocale::Zh, None);
        assert!(rem.iter().any(|r| r.contains("alpine-vault sync --verify-existing")));

        let mut ev = base_event(NotifyCommand::Verify, NotifySeverity::Error);
        ev.check_items = vec![NotifyCheckItem {
            name: "extra_on_remote".to_string(),
            ok: false,
            detail: "3 file(s)".to_string(),
        }];
        let rem = generate_remediations(&ev, NotifyLocale::En, None);
        assert!(rem.iter().any(|r| r.contains("alpine-vault sync --prune-remote")));

        // 11. doctor failed checks
        let mut ev = base_event(NotifyCommand::Doctor, NotifySeverity::Critical);
        ev.check_items = vec![
            NotifyCheckItem {
                name: "config".to_string(),
                ok: false,
                detail: "invalid field".to_string(),
            },
            NotifyCheckItem {
                name: "last_run".to_string(),
                ok: false,
                detail: "ORPHANED QUIESCED SERVICES DETECTED".to_string(),
            },
        ];
        let rem = generate_remediations(&ev, NotifyLocale::Zh, None);
        assert!(rem[0].contains("alpine-vault recover-services"));
        assert!(rem.iter().any(|r| r.contains("alpine-vault config check")));

        // 12. Fallback & max 4 cap
        let mut ev = base_event(NotifyCommand::Backup, NotifySeverity::Error);
        ev.error = Some("unexpected obscure internal failure".to_string());
        let rem_zh = generate_remediations(&ev, NotifyLocale::Zh, None);
        let rem_en = generate_remediations(&ev, NotifyLocale::En, None);
        assert!(rem_zh.iter().any(|r| r.contains("alpine-vault -v backup")));
        assert!(rem_zh.iter().any(|r| r.contains("alpine-vault doctor")));
        assert!(rem_en.iter().any(|r| r.contains("alpine-vault -v backup")));
        assert!(rem_zh.len() <= 4);
        assert!(rem_en.len() <= 4);
    }

    #[test]
    fn test_remediation_ignores_docker_mount_warnings_and_detects_filelock_held() {
        // 1. Routine Docker bind-mount / container volume warnings must NOT trigger CloudDrive2 FUSE advice
        let mut ev = base_event(NotifyCommand::Backup, NotifySeverity::Warning);
        ev.status_label = "success".to_string();
        ev.cloud_sync_status = Some("success".to_string());
        ev.warnings = vec![
            "[Stage 3] Docker named volume 'pg_data' is mounted by running container(s) [db] not listed in quiesce.stop_docker_containers".to_string(),
            "[Stage 4] Docker bind-mount source(s) are not covered by backup.include_paths: /srv/app".to_string(),
        ];
        let rem = generate_remediations(&ev, NotifyLocale::Zh, Some("/mnt/clouddrive"));
        assert!(
            !rem.iter().any(|r| r.contains("CloudDrive2") || r.contains("/mnt/clouddrive")),
            "Docker mount warning falsely triggered CloudDrive2 remediation: {rem:?}"
        );

        // 2. Local FileLock::acquire error ("another alpine-vault instance is already running (lock held: ...)")
        let mut ev_lock = base_event(NotifyCommand::Backup, NotifySeverity::Error);
        ev_lock.error = Some(
            "another alpine-vault instance is already running (lock held: /var/run/alpine-vault.lock)".to_string(),
        );
        let rem_lock = generate_remediations(&ev_lock, NotifyLocale::Zh, None);
        assert!(
            rem_lock.iter().any(|r| r.contains("alpine-vault unlock")),
            "FileLock error must trigger lock/unlock remediation: {rem_lock:?}"
        );
    }
}
