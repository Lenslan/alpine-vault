use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::config::{DbDumpConfig, DumpTiming, QuiesceConfig};
use crate::platform::TargetOs;
use crate::runner::{CommandRunner, CommandSpec};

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
/// capturing both `Status` (2nd column) and optional `User` (3rd column).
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
        let user = parts.next().map(ToString::to_string);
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
}

impl<'a> ServiceGuard<'a> {
    pub fn quiesce(
        runner: &'a dyn CommandRunner,
        cfg: &QuiesceConfig,
        os: TargetOs,
    ) -> Result<Self> {
        let timeout = cfg.command_timeout_secs;
        // Initialize guard FIRST so any mid-quiesce error automatically runs Drop
        // and restarts everything already stopped.
        let mut guard = Self {
            runner,
            command_timeout_secs: timeout,
            stopped_docker: Vec::new(),
            stopped_openrc: Vec::new(),
            stopped_brew: Vec::new(),
        };

        // 1. Docker containers
        let docker_stop_timeout = cfg.docker_stop_timeout_secs.to_string();
        for container in dedup_preserving_order(&cfg.stop_docker_containers) {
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
                let stop = CommandSpec::new("docker")
                    .args(["stop", "-t", &docker_stop_timeout, &container])
                    .timeout_secs(timeout);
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
                guard.stopped_docker.push(container);
            }
        }

        // 2. OpenRC services (Alpine / Linux)
        if os.is_linux() {
            for svc in dedup_preserving_order(&cfg.stop_openrc_services) {
                let status = CommandSpec::new("rc-service")
                    .args([&svc, "status"])
                    .timeout_secs(timeout);
                let status_out = runner.run(&status).with_context(|| {
                    format!("failed to execute rc-service status for '{svc}'")
                })?;
                if status_out.success() {
                    let stop = CommandSpec::new("rc-service")
                        .args([&svc, "stop"])
                        .timeout_secs(timeout);
                    let stop_out = runner.run(&stop).with_context(|| {
                        format!("failed to execute rc-service stop for '{svc}'")
                    })?;
                    if !stop_out.success() {
                        bail!(
                            "rc-service '{svc}' stop failed (exit {}): {}",
                            stop_out.status_code,
                            stop_out.stderr.trim()
                        );
                    }
                    guard.stopped_openrc.push(svc);
                } else {
                    let stderr_lower = status_out.stderr.to_lowercase();
                    let init_dir = Path::new("/etc/init.d");
                    let missing_init_script = init_dir.is_dir() && !init_dir.join(&svc).exists();
                    let is_missing = status_out.status_code == 1
                        || stderr_lower.contains("does not exist")
                        || (status_out.status_code != 3 && missing_init_script);
                    if is_missing {
                        bail!(
                            "configured OpenRC service '{svc}' in quiesce.stop_openrc_services does not exist or status check failed (exit {}): {}",
                            status_out.status_code,
                            status_out.stderr.trim()
                        );
                    }
                    // OpenRC exit code 3 indicates the service exists and is stopped; skip cleanly.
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
                let current_is_non_root = std::env::var("USER").as_deref() != Ok("root")
                    && crate::platform::is_current_user_root() != Some(true);
                for svc in brew_services {
                    match entries.get(&svc) {
                        Some(entry) if entry.status == "started" => {
                            if entry.user.as_deref() == Some("root") && current_is_non_root {
                                bail!(
                                    "Homebrew service '{svc}' is running as root; a non-root user/LaunchAgent cannot stop it (remove from stop_brew_services or run with root privileges)"
                                );
                            }
                            let stop = CommandSpec::new("brew")
                                .args(["services", "stop", &svc])
                                .env("HOMEBREW_NO_AUTO_UPDATE", "1")
                                .timeout_secs(timeout);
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
                            guard.stopped_brew.push(svc);
                        }
                        Some(_) => {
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

        Ok(guard)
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
        // Strict reverse order: brew -> openrc -> docker.
        // All restart commands set `ignore_shutdown(true)` so SIGINT/SIGTERM during backup
        // cannot kill service recovery (timeout_secs still protects against hangs).
        for svc in self.stopped_brew.iter().rev() {
            let start = CommandSpec::new("brew")
                .args(["services", "start", svc])
                .env("HOMEBREW_NO_AUTO_UPDATE", "1")
                .timeout_secs(self.command_timeout_secs)
                .ignore_shutdown(true);
            match self.runner.run(&start) {
                Ok(out) if out.success() => {}
                Ok(out) => {
                    tracing::error!(
                        service = %svc,
                        status = out.status_code,
                        stderr = %out.stderr.trim(),
                        "failed to restart brew service during ServiceGuard drop"
                    );
                }
                Err(err) => {
                    tracing::error!(
                        service = %svc,
                        error = %err,
                        "failed to execute brew services start during ServiceGuard drop"
                    );
                }
            }
        }

        for svc in self.stopped_openrc.iter().rev() {
            let start = CommandSpec::new("rc-service")
                .args([svc, "start"])
                .timeout_secs(self.command_timeout_secs)
                .ignore_shutdown(true);
            match self.runner.run(&start) {
                Ok(out) if out.success() => {}
                Ok(out) => {
                    tracing::error!(
                        service = %svc,
                        status = out.status_code,
                        stderr = %out.stderr.trim(),
                        "failed to restart OpenRC service during ServiceGuard drop"
                    );
                }
                Err(err) => {
                    tracing::error!(
                        service = %svc,
                        error = %err,
                        "failed to execute rc-service start during ServiceGuard drop"
                    );
                }
            }
        }

        for container in self.stopped_docker.iter().rev() {
            let start = CommandSpec::new("docker")
                .args(["start", container])
                .timeout_secs(self.command_timeout_secs)
                .ignore_shutdown(true);
            match self.runner.run(&start) {
                Ok(out) if out.success() => {}
                Ok(out) => {
                    tracing::error!(
                        container = %container,
                        status = out.status_code,
                        stderr = %out.stderr.trim(),
                        "failed to restart Docker container during ServiceGuard drop"
                    );
                }
                Err(err) => {
                    tracing::error!(
                        container = %container,
                        error = %err,
                        "failed to execute docker start during ServiceGuard drop"
                    );
                }
            }
        }
    }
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

    let mut created = Vec::with_capacity(validated.len());
    for (dump, filename) in validated {
        let target = out_dir.join(filename);
        let tmp_target = out_dir.join(format!(".{filename}.tmp"));
        let spec = CommandSpec::new("sh")
            .arg("-c")
            .arg(&dump.command)
            .timeout_secs(timeout_secs);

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
            raw_calls
                .iter()
                .all(|c| c.timeout_secs == Some(cfg.command_timeout_secs)),
            "all quiesce and restore commands should carry command_timeout_secs"
        );
        // All restart commands in Drop must ignore shutdown signals; stop/inspect commands must not.
        for c in &raw_calls {
            let is_start = c.args.iter().any(|a| a == "start");
            assert_eq!(
                c.ignore_shutdown, is_start,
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
                "rc-service nginx status",
                "rc-service nginx stop",
                "rc-service mariadb status",
                "rc-service mariadb stop",
                // Automatic rollback via Drop on partial guard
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
        assert_eq!(brew_calls.len(), 5);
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
                "brew services stop postgresql@16",
                "brew services stop nginx",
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
            "sh -c pg_dumpall -U postgres",
            CommandOutput::ok("-- postgres dump\nCREATE TABLE t(id int);\n"),
        );
        mock.push_response(
            "sh -c sqlite3 /data/app.db .dump",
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
            "sh -c mysqldump --all-databases",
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
                "brew services stop postgresql@16",
                "brew services start postgresql@16",
            ]
        );
    }

    #[test]
    fn test_run_db_dumps_rejects_zero_byte_output() {
        let mock = MockRunner::new();
        mock.push_response("sh -c empty_dump", CommandOutput::ok(""));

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

        // When running as a non-root user, attempting to quiesce a root-owned Brew service
        // must fail fast with an actionable message and roll back already-stopped services.
        if std::env::var("USER").as_deref() != Ok("root")
            && crate::platform::is_current_user_root() != Some(true)
        {
            let mock = MockRunner::new();
            mock.push_response(
                "brew services list",
                CommandOutput::ok(
                    "Name          Status  User  File\n\
                     postgresql@16 started admin ~/Library/LaunchAgents/pg.plist\n\
                     nginx         started root  /Library/LaunchDaemons/nginx.plist\n",
                ),
            );
            let cfg = QuiesceConfig {
                stop_brew_services: vec!["postgresql@16".into(), "nginx".into()],
                ..Default::default()
            };
            let err = ServiceGuard::quiesce(&mock, &cfg, TargetOs::MacOs)
                .err()
                .expect("root-owned brew service must fail for non-root user")
                .to_string();
            assert!(err.contains("nginx"));
            assert!(err.contains("running as root"));
            assert_eq!(
                format_calls(&mock.calls()),
                vec![
                    "brew services list",
                    "brew services stop postgresql@16",
                    "brew services start postgresql@16",
                ]
            );
        }
    }
}
