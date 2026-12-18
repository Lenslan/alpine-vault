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

#[derive(Debug, Clone)]
pub struct BackupRequest {
    pub paths: Vec<String>,
    pub excludes: Vec<String>,
    pub tags: Vec<String>,
    pub one_file_system: bool,
    pub compression: CompressionMode,
    pub pack_size_mib: u32,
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
        }
    }

    fn base_cmd(&self) -> CommandSpec {
        let mut cmd = CommandSpec::new("restic")
            .env("RESTIC_REPOSITORY", &self.repo_path)
            .env("RESTIC_PASSWORD_FILE", &self.password_file);
        if let Some(ref dir) = self.cache_dir {
            cmd = cmd.args(["--cache-dir", dir]);
        }
        cmd
    }

    pub fn is_initialized(&self) -> bool {
        let cmd = self.base_cmd().args(["cat", "config"]);
        self.runner.run(&cmd).map(|o| o.success()).unwrap_or(false)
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

    pub fn backup(&self, req: &BackupRequest) -> Result<String> {
        if req.paths.is_empty() {
            bail!("restic backup requires at least one path");
        }

        let mut cmd = self
            .base_cmd()
            .args([
                "backup",
                "--json",
                "--compression",
                req.compression.as_str(),
                "--pack-size",
                &req.pack_size_mib.to_string(),
            ]);

        if req.one_file_system {
            cmd = cmd.arg("--one-file-system");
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
        cmd = cmd.arg("--").args(req.paths.iter().cloned());

        let out = self
            .runner
            .run(&cmd)
            .context("failed to execute `restic backup`")?;
        if !out.success() {
            bail!(
                "restic backup failed (exit {}): {}",
                out.status_code,
                out.stderr.trim()
            );
        }

        for line in out.stdout.lines().rev() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                if val.get("message_type").and_then(|v| v.as_str()) == Some("summary") {
                    if let Some(id) = val
                        .get("snapshot_id")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                    {
                        return Ok(id.to_string());
                    }
                }
            }
        }

        Ok("unknown".to_string())
    }

    pub fn forget_and_prune(
        &self,
        retention: &RetentionConfig,
        max_unused: &str,
    ) -> Result<String> {
        if retention.keep_last == 0 && retention.keep_weekly == 0 && retention.keep_monthly == 0 {
            bail!("restic forget --prune refused: retention policy must keep at least 1 snapshot");
        }

        let mut cmd = self.base_cmd().args(["forget", "--prune"]);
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
            bail!(
                "restic forget --prune failed (exit {}): {}",
                out.status_code,
                out.stderr.trim()
            );
        }
        Ok(out.stdout)
    }

    pub fn check(&self, subset: &str) -> Result<String> {
        let mut cmd = self.base_cmd().arg("check");
        let subset = subset.trim();
        if !subset.is_empty() {
            cmd = cmd.arg(format!("--read-data-subset={subset}"));
        }

        let out = self
            .runner
            .run(&cmd)
            .context("failed to execute `restic check`")?;
        if !out.success() {
            bail!(
                "restic check failed (exit {}): {}",
                out.status_code,
                out.stderr.trim()
            );
        }
        Ok(out.stdout)
    }

    pub fn snapshots(&self) -> Result<Vec<SnapshotInfo>> {
        let cmd = self.base_cmd().args(["snapshots", "--json"]);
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

    pub fn ls_paths(&self, snapshot: &str) -> Result<Vec<String>> {
        let snapshot = snapshot.trim();
        if snapshot.is_empty() {
            bail!("restic ls requires a non-empty snapshot ID");
        }

        let cmd = self.base_cmd().args(["ls", "--", snapshot]);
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

    pub fn restore(&self, snapshot: &str, target: &Path, includes: &[String]) -> Result<()> {
        let snapshot = snapshot.trim();
        if snapshot.is_empty() {
            bail!("restic restore requires a non-empty snapshot ID");
        }

        let target_str = target.to_string_lossy().into_owned();
        let mut cmd = self
            .base_cmd()
            .args(["restore", "--target", &target_str]);
        for inc in includes {
            cmd = cmd.args(["--include", inc]);
        }
        cmd = cmd.args(["--", snapshot]);

        let out = self
            .runner
            .run(&cmd)
            .with_context(|| format!("failed to execute `restic restore {snapshot}`"))?;
        if !out.success() {
            bail!(
                "restic restore '{snapshot}' failed (exit {}): {}",
                out.status_code,
                out.stderr.trim()
            );
        }
        Ok(())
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
        mock.push_response("restic check --read-data-subset=5%", CommandOutput::ok("no errors\n"));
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
            r#"{"message_type":"summary","files_new":12,"snapshot_id":"deadbeef12345678"}"#,
            "\n"
        );
        mock.push_response("restic", CommandOutput::ok(ndjson));

        let repo = ResticRepo::new(&mock, "/var/backups/repo", "/etc/alpine-vault/restic.key", None);
        let req = BackupRequest {
            paths: vec!["/etc".into(), "/var/data".into()],
            excludes: vec!["/tmp".into(), "   ".into(), "*.log".into()],
            tags: vec!["alpine-vault".into(), "".into(), "scheduled".into()],
            one_file_system: true,
            compression: CompressionMode::Max,
            pack_size_mib: 64,
        };

        let snap_id = repo.backup(&req).unwrap();
        assert_eq!(snap_id, "deadbeef12345678");

        let calls = mock.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].args,
            vec![
                "backup",
                "--json",
                "--compression",
                "max",
                "--pack-size",
                "64",
                "--one-file-system",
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
        assert_eq!(repo.backup(&req).unwrap(), "unknown");

        // Empty paths must fail without invoking runner
        let empty_req = BackupRequest {
            paths: vec![],
            ..req
        };
        assert!(repo.backup(&empty_req).is_err());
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
        let out = repo.forget_and_prune(&retention, "10%").unwrap();
        assert_eq!(out, "pruned\n");

        let calls = mock.calls();
        assert_eq!(
            calls[0].args,
            vec![
                "forget",
                "--prune",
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

        // Zero retention values are omitted
        let partial_retention = RetentionConfig {
            keep_last: 2,
            keep_weekly: 0,
            keep_monthly: 0,
        };
        repo.forget_and_prune(&partial_retention, "unlimited")
            .unwrap();
        assert_eq!(
            mock.calls()[1].args,
            vec![
                "forget",
                "--prune",
                "--max-unused",
                "unlimited",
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
        assert!(repo.forget_and_prune(&zero_retention, "10%").is_err());
        assert_eq!(mock.calls().len(), 2);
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
}
