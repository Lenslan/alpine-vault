use anyhow::{bail, Context, Result};
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub envs: Vec<(String, String)>,
    pub stdin_data: Option<Vec<u8>>,
    pub timeout_secs: Option<u64>,
    pub grace_period_secs: Option<u64>,
    pub stream_stderr: bool,
    pub ignore_shutdown: bool,
    pub max_stdout_bytes: Option<usize>,
}

impl CommandSpec {
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            envs: Vec::new(),
            stdin_data: None,
            timeout_secs: None,
            grace_period_secs: None,
            stream_stderr: false,
            ignore_shutdown: false,
            max_stdout_bytes: None,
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

    pub fn grace_period_secs(mut self, secs: u64) -> Self {
        self.grace_period_secs = Some(secs);
        self
    }

    pub fn stream_stderr(mut self, enabled: bool) -> Self {
        self.stream_stderr = enabled;
        self
    }

    pub fn ignore_shutdown(mut self, enabled: bool) -> Self {
        self.ignore_shutdown = enabled;
        self
    }

    pub fn max_stdout_bytes(mut self, limit: usize) -> Self {
        self.max_stdout_bytes = Some(limit);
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

fn is_summary_json_line(line: &[u8]) -> bool {
    let s = String::from_utf8_lossy(line);
    s.contains("\"message_type\":\"summary\"") || s.contains("\"message_type\": \"summary\"")
}

fn is_error_json_line(line: &[u8]) -> bool {
    let s = String::from_utf8_lossy(line);
    s.contains("\"message_type\":\"error\"") || s.contains("\"message_type\": \"error\"")
}

fn append_bounded(buf: &mut Vec<u8>, line: &[u8], limit: usize) {
    if buf.len() < limit {
        let remaining = limit - buf.len();
        if line.len() <= remaining {
            buf.extend_from_slice(line);
        } else {
            buf.extend_from_slice(&line[..remaining]);
        }
    }
}

/// Reads stdout line-by-line while capping RAM usage:
/// - Retains `"message_type":"summary"` lines in their own dedicated buffer up to `limit` bytes
///   so even massive floods of `"message_type":"error"` lines can never evict or drop the summary.
/// - Retains `"message_type":"error"` lines in a separate buffer up to `limit` bytes.
/// - Retains a rolling tail buffer of recent non-priority lines capped at `limit` bytes.
/// - Always drains the underlying reader to EOF so child processes never stall on a full pipe.
fn read_bounded_stdout<R: Read>(reader: R, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut buf_reader = BufReader::new(reader);
    let mut line_buf = Vec::new();
    let mut summary = Vec::new();
    let mut errors = Vec::new();
    let mut tail: VecDeque<Vec<u8>> = VecDeque::new();
    let mut tail_bytes: usize = 0;

    loop {
        line_buf.clear();
        let n = buf_reader.read_until(b'\n', &mut line_buf)?;
        if n == 0 {
            break;
        }
        if limit == 0 {
            continue;
        }

        if is_summary_json_line(&line_buf) {
            append_bounded(&mut summary, &line_buf, limit);
        } else if is_error_json_line(&line_buf) {
            append_bounded(&mut errors, &line_buf, limit);
        } else if line_buf.len() >= limit {
            tail.clear();
            let start = line_buf.len() - limit;
            tail.push_back(line_buf[start..].to_vec());
            tail_bytes = limit;
        } else {
            tail_bytes += line_buf.len();
            tail.push_back(line_buf.clone());
            while tail_bytes > limit {
                if let Some(evicted) = tail.pop_front() {
                    tail_bytes = tail_bytes.saturating_sub(evicted.len());
                } else {
                    tail_bytes = 0;
                    break;
                }
            }
        }
    }

    let mut out = Vec::with_capacity(tail_bytes + errors.len() + summary.len() + 2);
    for chunk in tail {
        out.extend_from_slice(&chunk);
    }
    if !errors.is_empty() {
        if !out.is_empty() && !out.ends_with(b"\n") {
            out.push(b'\n');
        }
        out.extend_from_slice(&errors);
    }
    if !summary.is_empty() {
        if !out.is_empty() && !out.ends_with(b"\n") {
            out.push(b'\n');
        }
        out.extend_from_slice(&summary);
    }
    Ok(out)
}

const MAX_STDERR_BYTES: usize = 4 * 1024 * 1024;

fn push_rolling_tail(tail: &mut VecDeque<u8>, data: &[u8], limit: usize) {
    if limit == 0 || data.is_empty() {
        return;
    }
    if data.len() >= limit {
        tail.clear();
        tail.extend(&data[data.len() - limit..]);
        return;
    }
    let overflow = (tail.len() + data.len()).saturating_sub(limit);
    if overflow > 0 {
        tail.drain(..overflow);
    }
    tail.extend(data);
}

/// Drains a stderr stream to EOF while capping retained memory to a rolling tail of `limit` bytes.
/// When `stream_program` is `Some`, every non-empty line is still logged via `tracing::info!`.
fn read_bounded_stderr<R: Read>(
    reader: R,
    limit: usize,
    stream_program: Option<&str>,
) -> std::io::Result<Vec<u8>> {
    let mut tail: VecDeque<u8> = VecDeque::new();
    match stream_program {
        None => {
            let mut reader = reader;
            let mut chunk = [0u8; 8192];
            loop {
                let n = reader.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                push_rolling_tail(&mut tail, &chunk[..n], limit);
            }
        }
        Some(program) => {
            let mut reader = BufReader::new(reader);
            let mut line_buf = Vec::new();
            loop {
                line_buf.clear();
                let n = reader.read_until(b'\n', &mut line_buf)?;
                if n == 0 {
                    break;
                }
                push_rolling_tail(&mut tail, &line_buf, limit);
                let line_lossy = String::from_utf8_lossy(&line_buf);
                let trimmed = line_lossy.trim_end_matches(['\r', '\n']);
                if !trimmed.is_empty() {
                    tracing::info!(cmd = %program, "{trimmed}");
                }
            }
        }
    }
    Ok(Vec::from(tail))
}

const POST_EXIT_PIPE_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

fn spawn_stdout_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
    max_stdout_bytes: Option<usize>,
) -> Option<mpsc::Receiver<std::io::Result<Vec<u8>>>> {
    pipe.map(|reader| {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let res = match max_stdout_bytes {
                None => {
                    let mut reader = reader;
                    let mut buf = Vec::new();
                    reader.read_to_end(&mut buf).map(|_| buf)
                }
                Some(limit) => read_bounded_stdout(reader, limit),
            };
            let _ = tx.send(res);
        });
        rx
    })
}

fn spawn_pipe_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
    stream_program: Option<String>,
) -> Option<mpsc::Receiver<std::io::Result<Vec<u8>>>> {
    pipe.map(|reader| {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let res = read_bounded_stderr(reader, MAX_STDERR_BYTES, stream_program.as_deref());
            let _ = tx.send(res);
        });
        rx
    })
}

fn join_pipe_reader(
    rx: Option<mpsc::Receiver<std::io::Result<Vec<u8>>>>,
    program: &str,
    stream_name: &str,
) -> Vec<u8> {
    let Some(rx) = rx else {
        return Vec::new();
    };
    match rx.recv_timeout(POST_EXIT_PIPE_DRAIN_TIMEOUT) {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) | Err(mpsc::RecvTimeoutError::Disconnected) => Vec::new(),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            tracing::warn!(
                cmd = %program,
                stream = %stream_name,
                timeout_secs = POST_EXIT_PIPE_DRAIN_TIMEOUT.as_secs(),
                "child exited but pipe reader did not reach EOF within post-exit drain timeout (a background grandchild may have inherited stdout/stderr); detaching reader"
            );
            Vec::new()
        }
    }
}

fn terminate_child(child: &mut Child, grace_period_secs: Option<u64>) {
    #[cfg(unix)]
    {
        let pgid = child.id();
        let neg_pgid = format!("-{pgid}");
        let _ = Command::new("kill")
            .args(["-TERM", neg_pgid.as_str()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        let grace_ms = grace_period_secs.map_or(5_000, |s| s.saturating_mul(1_000));
        let grace_deadline = Instant::now() + Duration::from_millis(grace_ms);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => {
                    if Instant::now() >= grace_deadline {
                        break;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                Err(_) => break,
            }
        }

        let _ = Command::new("kill")
            .args(["-KILL", neg_pgid.as_str()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = child.kill();
        let _ = child.wait();
    }
    #[cfg(not(unix))]
    {
        let _ = grace_period_secs;
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn wait_with_optional_timeout_with_shutdown<F>(
    child: &mut Child,
    program: &str,
    timeout_secs: Option<u64>,
    grace_period_secs: Option<u64>,
    ignore_shutdown: bool,
    mut shutdown_requested: F,
) -> Result<ExitStatus>
where
    F: FnMut() -> bool,
{
    let deadline = timeout_secs.map(|secs| (secs, Instant::now() + Duration::from_secs(secs)));
    loop {
        match child
            .try_wait()
            .with_context(|| format!("failed polling command `{program}`"))?
        {
            Some(status) => return Ok(status),
            None => {
                if !ignore_shutdown && shutdown_requested() {
                    terminate_child(child, grace_period_secs);
                    bail!("command '{program}' interrupted by termination signal");
                }
                if let Some((secs, dl)) = deadline {
                    if Instant::now() >= dl {
                        terminate_child(child, grace_period_secs);
                        bail!("command '{program}' timed out after {secs}s");
                    }
                    let remaining = dl.saturating_duration_since(Instant::now());
                    thread::sleep(remaining.min(Duration::from_millis(25)));
                } else {
                    thread::sleep(Duration::from_millis(25));
                }
            }
        }
    }
}

fn wait_with_optional_timeout(
    child: &mut Child,
    program: &str,
    timeout_secs: Option<u64>,
    grace_period_secs: Option<u64>,
    ignore_shutdown: bool,
) -> Result<ExitStatus> {
    wait_with_optional_timeout_with_shutdown(
        child,
        program,
        timeout_secs,
        grace_period_secs,
        ignore_shutdown,
        crate::lock::is_shutdown_requested,
    )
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
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn command `{}`", spec.program))?;

        let stdout_handle = spawn_stdout_reader(child.stdout.take(), spec.max_stdout_bytes);
        let stderr_handle = spawn_pipe_reader(
            child.stderr.take(),
            spec.stream_stderr.then(|| spec.program.clone()),
        );

        if let Some(data) = &spec.stdin_data {
            use std::io::Write;
            if let Some(mut stdin) = child.stdin.take() {
                if let Err(err) = stdin.write_all(data) {
                    drop(stdin);
                    terminate_child(&mut child, spec.grace_period_secs);
                    return Err(err.into());
                }
            }
        }

        let status = wait_with_optional_timeout(
            &mut child,
            &spec.program,
            spec.timeout_secs,
            spec.grace_period_secs,
            spec.ignore_shutdown,
        )?;
        let stdout = join_pipe_reader(stdout_handle, &spec.program, "stdout");
        let stderr = join_pipe_reader(stderr_handle, &spec.program, "stderr");

        Ok(CommandOutput {
            status_code: status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }

    fn run_to_file(&self, spec: &CommandSpec, stdout_path: &Path) -> Result<CommandOutput> {
        let file = {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(stdout_path)
        }
        .with_context(|| {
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
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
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

        let stderr_handle = spawn_pipe_reader(
            child.stderr.take(),
            spec.stream_stderr.then(|| spec.program.clone()),
        );

        if let Some(data) = &spec.stdin_data {
            use std::io::Write;
            if let Some(mut stdin) = child.stdin.take() {
                if let Err(err) = stdin.write_all(data) {
                    drop(stdin);
                    terminate_child(&mut child, spec.grace_period_secs);
                    let _ = std::fs::remove_file(stdout_path);
                    return Err(err.into());
                }
            }
        }

        let status = match wait_with_optional_timeout(
            &mut child,
            &spec.program,
            spec.timeout_secs,
            spec.grace_period_secs,
            spec.ignore_shutdown,
        ) {
            Ok(status) => status,
            Err(err) => {
                let _ = std::fs::remove_file(stdout_path);
                return Err(err);
            }
        };

        let stderr = join_pipe_reader(stderr_handle, &spec.program, "stderr");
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

    #[test]
    fn test_real_runner_stream_stderr_captures_full_output() {
        let base_spec = if cfg!(windows) {
            CommandSpec::new("cmd").args(["/C", "echo stderr-line-1 1>&2 && echo stderr-line-2 1>&2"])
        } else {
            CommandSpec::new("sh").args(["-c", "echo stderr-line-1 >&2; echo stderr-line-2 >&2"])
        };
        assert!(!base_spec.stream_stderr);

        let streamed = base_spec.stream_stderr(true);
        assert!(streamed.stream_stderr);

        let out = RealRunner
            .run(&streamed)
            .expect("streamed stderr command should succeed");
        assert!(out.success());
        assert!(
            out.stderr.contains("stderr-line-1"),
            "missing first line in stderr: {:?}",
            out.stderr
        );
        assert!(
            out.stderr.contains("stderr-line-2"),
            "missing second line in stderr: {:?}",
            out.stderr
        );
    }

    #[test]
    fn test_real_runner_ignore_shutdown_allows_cleanup_command_when_flag_set() {
        // Verify CommandSpec defaults and builder methods
        let default_spec = CommandSpec::new("docker");
        assert!(!default_spec.ignore_shutdown);
        assert_eq!(default_spec.max_stdout_bytes, None);
        assert_eq!(default_spec.grace_period_secs, None);

        let cleanup_spec = CommandSpec::new("docker")
            .ignore_shutdown(true)
            .max_stdout_bytes(4096)
            .grace_period_secs(10);
        assert!(cleanup_spec.ignore_shutdown);
        assert_eq!(cleanup_spec.max_stdout_bytes, Some(4096));
        assert_eq!(cleanup_spec.grace_period_secs, Some(10));

        let spawn_slow = || {
            if cfg!(windows) {
                Command::new("ping")
                    .args(["-n", "6", "127.0.0.1"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("spawn slow ping")
            } else {
                Command::new("sleep")
                    .arg("5")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("spawn slow sleep")
            }
        };

        // 1. With ignore_shutdown = false and shutdown requested -> immediately interrupted
        let mut child_interrupt = spawn_slow();
        let err = wait_with_optional_timeout_with_shutdown(
            &mut child_interrupt,
            "slow-cmd",
            Some(10),
            None,
            false,
            || true,
        )
        .expect_err("non-cleanup command must abort when shutdown is requested");
        assert!(
            err.to_string().contains("interrupted by termination signal"),
            "unexpected error: {err}"
        );

        // 2. With ignore_shutdown = true and shutdown requested -> cleanup command runs to completion
        let mut child_cleanup = if cfg!(windows) {
            Command::new("cmd")
                .args(["/C", "echo cleanup-done"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn cleanup cmd")
        } else {
            Command::new("sh")
                .args(["-c", "echo cleanup-done"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn cleanup sh")
        };
        let status = wait_with_optional_timeout_with_shutdown(
            &mut child_cleanup,
            "cleanup-cmd",
            Some(10),
            None,
            true,
            || true,
        )
        .expect("cleanup command with ignore_shutdown=true must succeed even when shutdown is set");
        assert!(status.success());

        // 3. Even with ignore_shutdown = true, timeout_secs is still enforced
        let mut child_timeout = spawn_slow();
        let timeout_err = wait_with_optional_timeout_with_shutdown(
            &mut child_timeout,
            "hung-cleanup",
            Some(1),
            Some(1),
            true,
            || true,
        )
        .expect_err("ignore_shutdown=true must still enforce timeout_secs");
        assert!(
            timeout_err.to_string().contains("timed out after 1s"),
            "unexpected timeout error: {timeout_err}"
        );
    }

    #[test]
    fn test_bounded_stdout_reader_retains_summary_and_caps_memory() {
        use std::io::Cursor;

        let mut payload = String::new();
        for i in 0..500 {
            payload.push_str(&format!(
                "{{\"message_type\":\"status\",\"percent_done\":0.1,\"item\":\"/early/file-{i:04}\"}}\n"
            ));
        }
        let error_line = r#"{"message_type":"error","during":"archival","item":"/etc/secret","error":"permission denied"}"#;
        payload.push_str(error_line);
        payload.push('\n');

        for i in 0..2000 {
            payload.push_str(&format!(
                "{{\"message_type\":\"status\",\"percent_done\":0.5,\"item\":\"/mid/file-{i:04}\"}}\n"
            ));
        }
        let summary_line =
            r#"{"message_type":"summary","files_new":100,"snapshot_id":"deadbeef12345678"}"#;
        payload.push_str(summary_line);
        payload.push('\n');

        for i in 0..500 {
            payload.push_str(&format!(
                "{{\"message_type\":\"status\",\"percent_done\":0.99,\"item\":\"/tail/file-{i:04}\"}}\n"
            ));
        }
        assert!(
            payload.len() > 200_000,
            "test input should be large (>200 KB), got {} bytes",
            payload.len()
        );

        let limit = 1024;
        let captured = read_bounded_stdout(Cursor::new(payload.as_bytes()), limit).unwrap();
        let captured_str = String::from_utf8(captured).unwrap();

        // Memory strictly bounded (at most limit for tail + limit for errors + limit for summary + 2 newlines)
        assert!(
            captured_str.len() <= limit * 3 + 2,
            "captured stdout ({} bytes) exceeded bounded cap",
            captured_str.len()
        );
        // Priority error & summary lines are preserved despite 200KB+ of status lines
        assert!(
            captured_str.contains(error_line),
            "missing retained error line in bounded stdout"
        );
        assert!(
            captured_str.contains(summary_line),
            "missing retained summary line in bounded stdout"
        );
        // Latest tail line is preserved while early noise was evicted
        assert!(
            captured_str.contains("/tail/file-0499"),
            "missing latest tail line"
        );
        assert!(
            !captured_str.contains("/early/file-0000"),
            "early non-priority status lines should have been evicted"
        );

        // Also verify RealRunner::run wires max_stdout_bytes cleanly
        let spec = if cfg!(windows) {
            CommandSpec::new("cmd")
                .args([
                    "/C",
                    "echo {\"message_type\":\"summary\",\"snapshot_id\":\"abc123\"}",
                ])
                .max_stdout_bytes(512)
        } else {
            CommandSpec::new("sh")
                .args([
                    "-c",
                    r#"echo '{"message_type":"summary","snapshot_id":"abc123"}'"#,
                ])
                .max_stdout_bytes(512)
        };
        let out = RealRunner.run(&spec).expect("bounded RealRunner::run");
        assert!(out.success());
        assert!(out.stdout.contains("abc123"));
    }

    #[test]
    fn test_bounded_stderr_reader_caps_retained_rolling_tail() {
        use std::io::Cursor;

        let mut payload = String::new();
        for i in 0..5000 {
            payload.push_str(&format!("stderr-error-line-{i:05}-padding-bytes\n"));
        }
        assert!(
            payload.len() > 150_000,
            "oversized test payload expected, got {} bytes",
            payload.len()
        );

        let limit = 1024;

        // 1. Non-streamed stderr caps retained bytes to rolling tail
        let raw_tail = read_bounded_stderr(Cursor::new(payload.as_bytes()), limit, None).unwrap();
        assert_eq!(raw_tail.len(), limit);
        assert_eq!(
            raw_tail.as_slice(),
            &payload.as_bytes()[payload.len() - limit..]
        );
        let raw_str = String::from_utf8_lossy(&raw_tail);
        assert!(raw_str.contains("stderr-error-line-04999"));
        assert!(!raw_str.contains("stderr-error-line-00000"));

        // 2. Streamed stderr still drains every line while capping retained memory to rolling tail
        let streamed_tail =
            read_bounded_stderr(Cursor::new(payload.as_bytes()), limit, Some("restic")).unwrap();
        assert_eq!(streamed_tail.len(), limit);
        assert_eq!(
            streamed_tail.as_slice(),
            &payload.as_bytes()[payload.len() - limit..]
        );

        // 3. Single oversized chunk larger than limit keeps exact trailing `limit` bytes
        let huge_line = vec![b'A'; 4096];
        let capped_single = read_bounded_stderr(Cursor::new(&huge_line), limit, None).unwrap();
        assert_eq!(capped_single.len(), limit);

        // 4. Verify MAX_STDERR_BYTES constant is 4 MiB
        assert_eq!(MAX_STDERR_BYTES, 4 * 1024 * 1024);
    }

    #[test]
    fn test_bounded_stdout_never_drops_summary_behind_massive_errors() {
        use std::io::Cursor;

        let mut payload = String::new();
        for i in 0..1000 {
            payload.push_str(&format!(
                "{{\"message_type\":\"error\",\"during\":\"archival\",\"item\":\"/protected/dir/file-{i:05}\",\"error\":\"operation not permitted\"}}\n"
            ));
        }
        assert!(
            payload.len() > 64 * 1024,
            "expected > 64 KiB of error lines, got {} bytes",
            payload.len()
        );
        let summary_line =
            r#"{"message_type":"summary","total_files_processed":42,"snapshot_id":"survives12345678"}"#;
        payload.push_str(summary_line);
        payload.push('\n');

        let limit = 1024;
        let captured = read_bounded_stdout(Cursor::new(payload.as_bytes()), limit).unwrap();
        let captured_str = String::from_utf8(captured).unwrap();

        assert!(
            captured_str.contains(summary_line),
            "summary line must NEVER be dropped or evicted behind massive error lines"
        );
        assert!(
            captured_str.trim_end().ends_with(summary_line),
            "summary line should be appended at the very end of bounded stdout"
        );
        assert!(
            captured_str.len() <= limit * 3 + 2,
            "total bounded stdout ({} bytes) exceeded cap",
            captured_str.len()
        );
    }
}
