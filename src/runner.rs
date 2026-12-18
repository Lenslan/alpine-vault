use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub envs: Vec<(String, String)>,
    pub stdin_data: Option<Vec<u8>>,
    pub timeout_secs: Option<u64>,
}

impl CommandSpec {
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            envs: Vec::new(),
            stdin_data: None,
            timeout_secs: None,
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

    pub fn stdin_data(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.stdin_data = Some(data.into());
        self
    }

    pub fn timeout_secs(mut self, secs: u64) -> Self {
        self.timeout_secs = Some(secs);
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

    fn run_to_file(&self, spec: &CommandSpec, stdout_path: &Path) -> Result<CommandOutput> {
        let out = self.run(spec)?;
        if out.success() {
            std::fs::write(stdout_path, out.stdout.as_bytes()).with_context(|| {
                format!(
                    "failed to write command output to {}",
                    stdout_path.display()
                )
            })?;
        }
        Ok(out)
    }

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

fn spawn_pipe_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
) -> Option<JoinHandle<std::io::Result<Vec<u8>>>> {
    pipe.map(|mut reader| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            reader.read_to_end(&mut buf)?;
            Ok(buf)
        })
    })
}

fn join_pipe_reader(handle: Option<JoinHandle<std::io::Result<Vec<u8>>>>) -> Vec<u8> {
    handle
        .and_then(|h| h.join().ok())
        .and_then(std::result::Result::ok)
        .unwrap_or_default()
}

fn wait_with_optional_timeout(
    child: &mut Child,
    program: &str,
    timeout_secs: Option<u64>,
) -> Result<ExitStatus> {
    let Some(secs) = timeout_secs else {
        return child
            .wait()
            .with_context(|| format!("failed waiting on command `{program}`"));
    };

    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        match child
            .try_wait()
            .with_context(|| format!("failed polling command `{program}`"))?
        {
            Some(status) => return Ok(status),
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("command '{program}' timed out after {secs}s");
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(remaining.min(Duration::from_millis(25)));
            }
        }
    }
}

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

        let stdout_handle = spawn_pipe_reader(child.stdout.take());
        let stderr_handle = spawn_pipe_reader(child.stderr.take());

        if let Some(data) = &spec.stdin_data {
            use std::io::Write;
            if let Some(mut stdin) = child.stdin.take() {
                if let Err(err) = stdin.write_all(data) {
                    drop(stdin);
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(err.into());
                }
            }
        }

        let status = wait_with_optional_timeout(&mut child, &spec.program, spec.timeout_secs)?;
        let stdout = join_pipe_reader(stdout_handle);
        let stderr = join_pipe_reader(stderr_handle);

        Ok(CommandOutput {
            status_code: status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }

    fn run_to_file(&self, spec: &CommandSpec, stdout_path: &Path) -> Result<CommandOutput> {
        let file = std::fs::File::create(stdout_path).with_context(|| {
            format!(
                "failed to create output file `{}` for command `{}`",
                stdout_path.display(),
                spec.program
            )
        })?;

        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args);
        for (k, v) in &spec.envs {
            cmd.env(k, v);
        }
        cmd.stdout(Stdio::from(file)).stderr(Stdio::piped());
        if spec.stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        let spawn_res = cmd
            .spawn()
            .with_context(|| format!("failed to spawn command `{}`", spec.program));
        // Drop `cmd` before any potential cleanup so its file handle is released on Windows.
        drop(cmd);

        let mut child = match spawn_res {
            Ok(child) => child,
            Err(err) => {
                let _ = std::fs::remove_file(stdout_path);
                return Err(err);
            }
        };

        let stderr_handle = spawn_pipe_reader(child.stderr.take());

        if let Some(data) = &spec.stdin_data {
            use std::io::Write;
            if let Some(mut stdin) = child.stdin.take() {
                if let Err(err) = stdin.write_all(data) {
                    drop(stdin);
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = std::fs::remove_file(stdout_path);
                    return Err(err.into());
                }
            }
        }

        let status = match wait_with_optional_timeout(&mut child, &spec.program, spec.timeout_secs)
        {
            Ok(status) => status,
            Err(err) => {
                let _ = std::fs::remove_file(stdout_path);
                return Err(err);
            }
        };

        let stderr = join_pipe_reader(stderr_handle);
        let status_code = status.code().unwrap_or(-1);
        if status_code != 0 {
            let _ = std::fs::remove_file(stdout_path);
        }

        Ok(CommandOutput {
            status_code,
            stdout: String::new(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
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
        let spec = CommandSpec::new("restic")
            .arg("version")
            .env("RESTIC_REPOSITORY", "/tmp/repo")
            .stdin_data(b"hello".to_vec());
        let out = mock.run(&spec).unwrap();
        assert!(out.success());
        assert_eq!(out.stdout, "restic 0.17.0");
        assert_eq!(mock.calls(), vec![spec]);
    }

    #[test]
    fn test_mock_runner_fallback_and_which() {
        let mock = MockRunner::new();
        mock.push_response("docker", CommandOutput::err(1, "daemon not running"));

        let out = mock
            .run(&CommandSpec::new("docker").args(["ps", "-a"]))
            .unwrap();
        assert!(!out.success());
        assert_eq!(out.status_code, 1);
        assert_eq!(out.stderr, "daemon not running");

        // Unconfigured command falls back to empty ok.
        let default_out = mock.run(&CommandSpec::new("unknown")).unwrap();
        assert!(default_out.success());
        assert_eq!(default_out.stdout, "");

        // When no bins are registered, all bins are allowed.
        assert!(mock.which("restic"));

        mock.allow_bin("restic");
        assert!(mock.which("restic"));
        assert!(!mock.which("docker"));
    }

    #[test]
    fn test_run_to_file_writes_on_success_and_cleans_up_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let ok_path = dir.path().join("dump.sql");
        let fail_path = dir.path().join("failed.sql");

        let mock = MockRunner::new();
        mock.push_response("sh -c dump", CommandOutput::ok("SELECT 1;\n"));
        mock.push_response("sh -c bad", CommandOutput::err(1, "boom"));

        let out = mock
            .run_to_file(&CommandSpec::new("sh").args(["-c", "dump"]), &ok_path)
            .unwrap();
        assert!(out.success());
        assert_eq!(std::fs::read_to_string(&ok_path).unwrap(), "SELECT 1;\n");

        let fail_out = mock
            .run_to_file(&CommandSpec::new("sh").args(["-c", "bad"]), &fail_path)
            .unwrap();
        assert!(!fail_out.success());
        assert!(!fail_path.exists());

        // RealRunner removes created output file if spawn fails
        let real_missing = dir.path().join("real_missing.out");
        let real_err = RealRunner.run_to_file(
            &CommandSpec::new("definitely_nonexistent_alpine_vault_bin_xyz"),
            &real_missing,
        );
        assert!(real_err.is_err());
        assert!(!real_missing.exists());
    }

    #[test]
    fn test_real_runner_timeout_kills_process_and_cleans_output_file() {
        let dir = tempfile::tempdir().unwrap();
        let slow_spec = if cfg!(windows) {
            CommandSpec::new("ping")
                .args(["-n", "10", "127.0.0.1"])
                .timeout_secs(1)
        } else {
            CommandSpec::new("sleep").arg("10").timeout_secs(1)
        };

        let run_err = RealRunner
            .run(&slow_spec)
            .expect_err("slow command should time out");
        assert!(
            run_err.to_string().contains("timed out after 1s"),
            "unexpected timeout message: {run_err}"
        );

        let out_file = dir.path().join("timed_out.out");
        let file_err = RealRunner
            .run_to_file(&slow_spec, &out_file)
            .expect_err("slow run_to_file command should time out");
        assert!(
            file_err.to_string().contains("timed out after 1s"),
            "unexpected run_to_file timeout message: {file_err}"
        );
        assert!(
            !out_file.exists(),
            "timed-out run_to_file must remove partial output file"
        );
    }
}
