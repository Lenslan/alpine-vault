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
    pub stdout_line_suffix_filter: Vec<String>,
    pub priority_stdout_substrings: Vec<String>,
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
            stdout_line_suffix_filter: Vec::new(),
            priority_stdout_substrings: Vec::new(),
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

    pub fn stdout_line_suffix_filter<I, S>(mut self, suffixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.stdout_line_suffix_filter = suffixes
            .into_iter()
            .map(Into::into)
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    pub fn priority_stdout_substrings<I, S>(mut self, needles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.priority_stdout_substrings = needles
            .into_iter()
            .map(Into::into)
            .filter(|s| !s.is_empty())
            .collect();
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
        if cfg!(windows) {
            let probe = CommandSpec::new("where").arg(program).timeout_secs(15);
            return self.run(&probe).map(|o| o.success()).unwrap_or(false);
        }
        let probe = CommandSpec::new("which").arg(program).timeout_secs(15);
        match self.run(&probe) {
            Ok(out) => out.success(),
            Err(_) => {
                // Minimal Linux distros (Fedora, RHEL/Rocky 9, Arch, minimal Debian) omit `which`;
                // fall back to POSIX `sh -c 'command -v "$1" >/dev/null 2>&1' _ <program>`.
                let fallback = CommandSpec::new("sh")
                    .args(["-c", "command -v \"$1\" >/dev/null 2>&1", "_", program])
                    .timeout_secs(15);
                self.run(&fallback).map(|o| o.success()).unwrap_or(false)
            }
        }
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

/// Reads a single `\n`-terminated line (or to EOF) into `out`, retaining at most `max_line` bytes
/// while draining any excess bytes up to `\n` without allocating unbounded memory on newline-less blobs.
/// Returns the total number of bytes consumed from `reader` (`0` on EOF).
fn read_line_capped<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_line: usize,
) -> std::io::Result<usize> {
    out.clear();
    let mut total_read = 0usize;
    loop {
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(ref err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if available.is_empty() {
            break;
        }
        let (consume, found_newline) = match available.iter().position(|&b| b == b'\n') {
            Some(idx) => (idx + 1, true),
            None => (available.len(), false),
        };
        if out.len() < max_line {
            let to_copy = (max_line - out.len()).min(consume);
            out.extend_from_slice(&available[..to_copy]);
        }
        reader.consume(consume);
        total_read += consume;
        if found_newline {
            break;
        }
    }
    Ok(total_read)
}

const DEFAULT_FILTERED_STDOUT_BYTES: usize = 4 * 1024 * 1024;

fn matches_priority_error_item(line: &[u8], priority_paths: &[String]) -> bool {
    if priority_paths.is_empty() {
        return false;
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(line) else {
        return false;
    };
    let Some(item) = val
        .get("item")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let norm_item = crate::platform::normalize_posix_path(item);
    if norm_item.is_empty() {
        return false;
    }
    priority_paths.iter().any(|p| {
        let norm_p = crate::platform::normalize_posix_path(p);
        !norm_p.is_empty() && norm_p == norm_item
    })
}

#[derive(Default)]
struct BoundedStdoutState {
    summary: Vec<u8>,
    pinned_errors: Vec<u8>,
    errors: Vec<u8>,
    tail: VecDeque<Vec<u8>>,
    tail_bytes: usize,
}

impl BoundedStdoutState {
    fn push_line(&mut self, line_buf: &[u8], limit: usize, priority_substrings: &[String]) {
        if limit == 0 || line_buf.is_empty() {
            return;
        }
        if is_summary_json_line(line_buf) {
            append_bounded(&mut self.summary, line_buf, limit);
        } else if is_error_json_line(line_buf) {
            if matches_priority_error_item(line_buf, priority_substrings) {
                append_bounded(&mut self.pinned_errors, line_buf, limit);
            } else {
                append_bounded(&mut self.errors, line_buf, limit);
            }
        } else if line_buf.len() >= limit {
            self.tail.clear();
            let start = line_buf.len() - limit;
            self.tail.push_back(line_buf[start..].to_vec());
            self.tail_bytes = limit;
        } else {
            self.tail_bytes += line_buf.len();
            self.tail.push_back(line_buf.to_vec());
            while self.tail_bytes > limit {
                if let Some(evicted) = self.tail.pop_front() {
                    self.tail_bytes = self.tail_bytes.saturating_sub(evicted.len());
                } else {
                    self.tail_bytes = 0;
                    break;
                }
            }
        }
    }

    fn snapshot(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            self.tail_bytes
                + self.errors.len()
                + self.pinned_errors.len()
                + self.summary.len()
                + 3,
        );
        for chunk in &self.tail {
            out.extend_from_slice(chunk);
        }
        if !self.errors.is_empty() {
            if !out.is_empty() && !out.ends_with(b"\n") {
                out.push(b'\n');
            }
            out.extend_from_slice(&self.errors);
        }
        if !self.pinned_errors.is_empty() {
            if !out.is_empty() && !out.ends_with(b"\n") {
                out.push(b'\n');
            }
            out.extend_from_slice(&self.pinned_errors);
        }
        if !self.summary.is_empty() {
            if !out.is_empty() && !out.ends_with(b"\n") {
                out.push(b'\n');
            }
            out.extend_from_slice(&self.summary);
        }
        out
    }
}

fn read_bounded_stdout_into<R: Read>(
    reader: R,
    limit: usize,
    priority_substrings: &[String],
    state: &Arc<Mutex<BoundedStdoutState>>,
) -> std::io::Result<()> {
    let mut buf_reader = BufReader::new(reader);
    let mut line_buf = Vec::new();
    let max_line = if limit == 0 {
        0
    } else {
        limit.max(64 * 1024)
    };

    loop {
        let n = read_line_capped(&mut buf_reader, &mut line_buf, max_line)?;
        if n == 0 {
            break;
        }
        if limit == 0 {
            continue;
        }
        state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_line(&line_buf, limit, priority_substrings);
    }
    Ok(())
}

/// Streams stdout line-by-line in O(1) memory, retaining ONLY lines (trimmed of trailing `\r\n`)
/// whose suffix matches any entry in `suffixes`, capped at `limit` bytes. Always drains `reader`
/// to EOF so child processes never stall on a full pipe.
fn read_filtered_stdout_into<R: Read>(
    reader: R,
    suffixes: &[String],
    limit: usize,
    out: &Arc<Mutex<Vec<u8>>>,
) -> std::io::Result<()> {
    let mut buf_reader = BufReader::new(reader);
    let mut line_buf = Vec::new();
    let max_line = if limit == 0 {
        0
    } else {
        limit.max(64 * 1024)
    };

    loop {
        let n = read_line_capped(&mut buf_reader, &mut line_buf, max_line)?;
        if n == 0 {
            break;
        }
        if limit == 0 || line_buf.is_empty() {
            continue;
        }
        let line_lossy = String::from_utf8_lossy(&line_buf);
        let trimmed = line_lossy.trim_end_matches(['\r', '\n']);
        if suffixes.iter().any(|suf| trimmed.ends_with(suf.as_str())) {
            let bytes = trimmed.as_bytes();
            let mut guard = out.lock().unwrap_or_else(|e| e.into_inner());
            let needed = bytes.len().saturating_add(1);
            if guard.len().saturating_add(needed) <= limit {
                guard.extend_from_slice(bytes);
                guard.push(b'\n');
            }
        }
    }
    Ok(())
}

/// Reads stdout line-by-line while capping RAM usage:
/// - Retains `"message_type":"summary"` lines in their own dedicated buffer up to `limit` bytes
///   so even massive floods of `"message_type":"error"` lines can never evict or drop the summary.
/// - Retains priority `"message_type":"error"` lines matching `priority_substrings` in a dedicated
///   `pinned_errors` buffer up to `limit` bytes so massive non-top-level error storms never evict them.
/// - Retains other `"message_type":"error"` lines in a separate buffer up to `limit` bytes.
/// - Retains a rolling tail buffer of recent non-priority lines capped at `limit` bytes.
/// - Caps single-line allocations at `max(limit, 64 KiB)` to prevent OOM on newline-less binary output.
/// - Always drains the underlying reader to EOF so child processes never stall on a full pipe.
#[cfg(test)]
fn read_bounded_stdout<R: Read>(reader: R, limit: usize) -> std::io::Result<Vec<u8>> {
    read_bounded_stdout_with_priority(reader, limit, &[])
}

#[cfg(test)]
fn read_bounded_stdout_with_priority<R: Read>(
    reader: R,
    limit: usize,
    priority_substrings: &[String],
) -> std::io::Result<Vec<u8>> {
    let state = Arc::new(Mutex::new(BoundedStdoutState::default()));
    read_bounded_stdout_into(reader, limit, priority_substrings, &state)?;
    let out = state.lock().unwrap_or_else(|e| e.into_inner()).snapshot();
    Ok(out)
}

#[cfg(test)]
fn read_filtered_stdout<R: Read>(
    reader: R,
    suffixes: &[String],
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    let out = Arc::new(Mutex::new(Vec::new()));
    read_filtered_stdout_into(reader, suffixes, limit, &out)?;
    let buf = out.lock().unwrap_or_else(|e| e.into_inner()).clone();
    Ok(buf)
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

fn read_bounded_stderr_into<R: Read>(
    reader: R,
    limit: usize,
    stream_program: Option<&str>,
    tail: &Arc<Mutex<VecDeque<u8>>>,
) -> std::io::Result<()> {
    match stream_program {
        None => {
            let mut reader = reader;
            let mut chunk = [0u8; 8192];
            loop {
                let n = reader.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                let mut guard = tail.lock().unwrap_or_else(|e| e.into_inner());
                push_rolling_tail(&mut guard, &chunk[..n], limit);
            }
        }
        Some(program) => {
            let mut reader = BufReader::new(reader);
            let mut line_buf = Vec::new();
            let max_line = if limit == 0 {
                0
            } else {
                limit.max(64 * 1024)
            };
            loop {
                let n = read_line_capped(&mut reader, &mut line_buf, max_line)?;
                if n == 0 {
                    break;
                }
                {
                    let mut guard = tail.lock().unwrap_or_else(|e| e.into_inner());
                    push_rolling_tail(&mut guard, &line_buf, limit);
                }
                let line_lossy = String::from_utf8_lossy(&line_buf);
                let trimmed = line_lossy.trim_end_matches(['\r', '\n']);
                if !trimmed.is_empty() {
                    tracing::info!(cmd = %program, "{trimmed}");
                }
            }
        }
    }
    Ok(())
}

/// Drains a stderr stream to EOF while capping retained memory to a rolling tail of `limit` bytes.
/// When `stream_program` is `Some`, every non-empty line is still logged via `tracing::info!`.
#[cfg(test)]
fn read_bounded_stderr<R: Read>(
    reader: R,
    limit: usize,
    stream_program: Option<&str>,
) -> std::io::Result<Vec<u8>> {
    let tail = Arc::new(Mutex::new(VecDeque::new()));
    read_bounded_stderr_into(reader, limit, stream_program, &tail)?;
    let guard = tail.lock().unwrap_or_else(|e| e.into_inner());
    Ok(guard.iter().copied().collect())
}

const POST_EXIT_PIPE_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

enum SharedPipeBuffer {
    Raw(Arc<Mutex<Vec<u8>>>),
    BoundedStdout(Arc<Mutex<BoundedStdoutState>>),
    RollingTail(Arc<Mutex<VecDeque<u8>>>),
}

impl SharedPipeBuffer {
    fn snapshot(&self) -> Vec<u8> {
        match self {
            Self::Raw(buf) => buf.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            Self::BoundedStdout(state) => {
                state.lock().unwrap_or_else(|e| e.into_inner()).snapshot()
            }
            Self::RollingTail(tail) => {
                let guard = tail.lock().unwrap_or_else(|e| e.into_inner());
                guard.iter().copied().collect()
            }
        }
    }
}

struct PipeReaderHandle {
    done_rx: mpsc::Receiver<std::io::Result<()>>,
    buffer: SharedPipeBuffer,
}

fn spawn_stdout_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
    max_stdout_bytes: Option<usize>,
    stdout_line_suffix_filter: &[String],
    priority_stdout_substrings: &[String],
) -> Option<PipeReaderHandle> {
    pipe.map(|reader| {
        let (tx, rx) = mpsc::channel();
        if !stdout_line_suffix_filter.is_empty() {
            let shared = Arc::new(Mutex::new(Vec::new()));
            let shared_bg = Arc::clone(&shared);
            let suffixes = stdout_line_suffix_filter.to_vec();
            let limit = max_stdout_bytes.unwrap_or(DEFAULT_FILTERED_STDOUT_BYTES);
            thread::spawn(move || {
                let res = read_filtered_stdout_into(reader, &suffixes, limit, &shared_bg);
                let _ = tx.send(res);
            });
            return PipeReaderHandle {
                done_rx: rx,
                buffer: SharedPipeBuffer::Raw(shared),
            };
        }
        match max_stdout_bytes {
            None => {
                let shared = Arc::new(Mutex::new(Vec::new()));
                let shared_bg = Arc::clone(&shared);
                thread::spawn(move || {
                    let mut reader = reader;
                    let mut chunk = [0u8; 8192];
                    let res = loop {
                        match reader.read(&mut chunk) {
                            Ok(0) => break Ok(()),
                            Ok(n) => {
                                shared_bg
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .extend_from_slice(&chunk[..n]);
                            }
                            Err(ref err) if err.kind() == std::io::ErrorKind::Interrupted => {
                                continue;
                            }
                            Err(err) => break Err(err),
                        }
                    };
                    let _ = tx.send(res);
                });
                PipeReaderHandle {
                    done_rx: rx,
                    buffer: SharedPipeBuffer::Raw(shared),
                }
            }
            Some(limit) => {
                let state = Arc::new(Mutex::new(BoundedStdoutState::default()));
                let state_bg = Arc::clone(&state);
                let priority = priority_stdout_substrings.to_vec();
                thread::spawn(move || {
                    let res = read_bounded_stdout_into(reader, limit, &priority, &state_bg);
                    let _ = tx.send(res);
                });
                PipeReaderHandle {
                    done_rx: rx,
                    buffer: SharedPipeBuffer::BoundedStdout(state),
                }
            }
        }
    })
}

fn spawn_pipe_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
    stream_program: Option<String>,
) -> Option<PipeReaderHandle> {
    pipe.map(|reader| {
        let (tx, rx) = mpsc::channel();
        let tail = Arc::new(Mutex::new(VecDeque::new()));
        let tail_bg = Arc::clone(&tail);
        thread::spawn(move || {
            let res = read_bounded_stderr_into(
                reader,
                MAX_STDERR_BYTES,
                stream_program.as_deref(),
                &tail_bg,
            );
            let _ = tx.send(res);
        });
        PipeReaderHandle {
            done_rx: rx,
            buffer: SharedPipeBuffer::RollingTail(tail),
        }
    })
}

fn join_pipe_reader_with_timeout(
    handle: Option<PipeReaderHandle>,
    program: &str,
    stream_name: &str,
    timeout: Duration,
) -> Vec<u8> {
    let Some(handle) = handle else {
        return Vec::new();
    };
    match handle.done_rx.recv_timeout(timeout) {
        Ok(Ok(())) => handle.buffer.snapshot(),
        Ok(Err(_)) | Err(mpsc::RecvTimeoutError::Disconnected) => handle.buffer.snapshot(),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            let partial = handle.buffer.snapshot();
            tracing::warn!(
                cmd = %program,
                stream = %stream_name,
                timeout_secs = timeout.as_secs(),
                partial_bytes = partial.len(),
                "child exited but pipe reader did not reach EOF within post-exit drain timeout (a background grandchild may have inherited stdout/stderr); preserving partial output and detaching reader"
            );
            partial
        }
    }
}

fn join_pipe_reader(
    handle: Option<PipeReaderHandle>,
    program: &str,
    stream_name: &str,
) -> Vec<u8> {
    join_pipe_reader_with_timeout(handle, program, stream_name, POST_EXIT_PIPE_DRAIN_TIMEOUT)
}

fn spawn_stdin_writer(
    stdin: Option<std::process::ChildStdin>,
    stdin_data: Option<&[u8]>,
) -> Option<thread::JoinHandle<std::io::Result<()>>> {
    let data = stdin_data?.to_vec();
    let mut pipe = stdin?;
    Some(thread::spawn(move || {
        use std::io::Write;
        let res = pipe.write_all(&data);
        drop(pipe);
        res
    }))
}

#[cfg(unix)]
fn send_pgid_signal(sig_name: &str, neg_pgid: &str) {
    // Try GNU coreutils `kill -s <SIG> -- -<pgid>` first; fall back to `kill -<SIG> -<pgid>`
    // for Alpine BusyBox and macOS BSD `/bin/kill` (which reject `--` after `-s <SIG>`).
    let gnu_ok = Command::new("kill")
        .args(["-s", sig_name, "--", neg_pgid])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !gnu_ok {
        let sig_flag = format!("-{sig_name}");
        let _ = Command::new("kill")
            .args([sig_flag.as_str(), neg_pgid])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

const POST_KILL_REAP_TIMEOUT: Duration = Duration::from_secs(5);

fn bounded_reap_after_kill(child: &mut Child) {
    let deadline = Instant::now() + POST_KILL_REAP_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {
                if Instant::now() >= deadline {
                    tracing::error!(
                        pid = child.id(),
                        timeout_secs = POST_KILL_REAP_TIMEOUT.as_secs(),
                        "child process did not exit after SIGKILL within reap timeout (likely wedged in uninterruptible kernel/FUSE D-state); detaching so callers and ServiceGuard cleanup are not deadlocked"
                    );
                    return;
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return,
        }
    }
}

fn terminate_child(child: &mut Child, grace_period_secs: Option<u64>) {
    #[cfg(unix)]
    {
        let pgid = child.id();
        let neg_pgid = format!("-{pgid}");

        let grace_ms = grace_period_secs.map_or(5_000, |s| s.saturating_mul(1_000));
        if grace_ms > 0 {
            send_pgid_signal("TERM", &neg_pgid);
            let grace_deadline = Instant::now() + Duration::from_millis(grace_ms);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => {
                        // Leader exited; still SIGKILL any lingering grandchildren in `-pgid`
                        // that ignored SIGTERM (e.g. a pipeline child under `sh -ec`).
                        send_pgid_signal("KILL", &neg_pgid);
                        return;
                    }
                    Ok(None) => {
                        if Instant::now() >= grace_deadline {
                            break;
                        }
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
            }
        }

        send_pgid_signal("KILL", &neg_pgid);
        let _ = child.kill();
        bounded_reap_after_kill(child);
    }
    #[cfg(not(unix))]
    {
        let _ = grace_period_secs;
        let _ = child.kill();
        bounded_reap_after_kill(child);
    }
}

fn adaptive_poll_interval(elapsed: Duration) -> Duration {
    if elapsed < Duration::from_millis(500) {
        Duration::from_millis(25)
    } else if elapsed < Duration::from_secs(5) {
        Duration::from_millis(100)
    } else {
        Duration::from_millis(250)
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
    let started = Instant::now();
    let deadline = timeout_secs.map(|secs| (secs, started + Duration::from_secs(secs)));
    loop {
        match child
            .try_wait()
            .with_context(|| format!("failed polling command `{program}`"))?
        {
            Some(status) => return Ok(status),
            None => {
                if !ignore_shutdown && shutdown_requested() {
                    let effective_grace = if crate::lock::is_immediate_shutdown_requested() {
                        Some(0)
                    } else {
                        grace_period_secs
                    };
                    terminate_child(child, effective_grace);
                    bail!("command '{program}' interrupted by termination signal");
                }
                let poll_interval = adaptive_poll_interval(started.elapsed());
                if let Some((secs, dl)) = deadline {
                    if Instant::now() >= dl {
                        terminate_child(child, grace_period_secs);
                        bail!("command '{program}' timed out after {secs}s");
                    }
                    let remaining = dl.saturating_duration_since(Instant::now());
                    thread::sleep(remaining.min(poll_interval));
                } else {
                    thread::sleep(poll_interval);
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

        let stdout_handle = spawn_stdout_reader(
            child.stdout.take(),
            spec.max_stdout_bytes,
            &spec.stdout_line_suffix_filter,
            &spec.priority_stdout_substrings,
        );
        let stderr_handle = spawn_pipe_reader(
            child.stderr.take(),
            spec.stream_stderr.then(|| spec.program.clone()),
        );
        let _stdin_handle = spawn_stdin_writer(child.stdin.take(), spec.stdin_data.as_deref());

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
        let _stdin_handle = spawn_stdin_writer(child.stdin.take(), spec.stdin_data.as_deref());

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

    #[test]
    fn test_read_line_capped_and_bounded_stdout_single_line_cap() {
        use std::io::Cursor;

        // 1. Direct unit test of read_line_capped with small max_line
        let input = format!("{}\nsecond-line\n", "X".repeat(1000));
        let mut reader = BufReader::new(Cursor::new(input.as_bytes()));
        let mut line = Vec::new();
        let consumed = read_line_capped(&mut reader, &mut line, 32).unwrap();
        assert_eq!(consumed, 1001, "must drain entire oversized line including newline");
        assert_eq!(line.len(), 32, "retained line buffer must be capped at max_line");
        assert_eq!(line, vec![b'X'; 32]);

        let consumed2 = read_line_capped(&mut reader, &mut line, 32).unwrap();
        assert_eq!(consumed2, "second-line\n".len());
        assert_eq!(line, b"second-line\n");

        let eof = read_line_capped(&mut reader, &mut line, 32).unwrap();
        assert_eq!(eof, 0);

        // 2. read_bounded_stdout handles a giant newline-less binary blob + trailing summary line
        //    without unbounded allocation and still preserves the summary line.
        let mut payload = vec![b'Z'; 256 * 1024];
        payload.push(b'\n');
        let summary_line =
            r#"{"message_type":"summary","files_new":7,"snapshot_id":"capped1234567890"}"#;
        payload.extend_from_slice(summary_line.as_bytes());
        payload.push(b'\n');

        let limit = 1024;
        let captured = read_bounded_stdout(Cursor::new(&payload), limit).unwrap();
        let captured_str = String::from_utf8_lossy(&captured);
        assert!(
            captured.len() <= limit * 3 + 2,
            "bounded stdout ({} bytes) exceeded cap",
            captured.len()
        );
        assert!(
            captured_str.contains(summary_line),
            "summary line after oversized line must be preserved"
        );
    }

    #[test]
    fn test_pipe_reader_preserves_partial_output_on_drain_timeout() {
        struct PartialThenBlockReader {
            first_chunk: Option<Vec<u8>>,
            entered_block_tx: Option<mpsc::Sender<()>>,
            release_rx: mpsc::Receiver<()>,
        }

        impl Read for PartialThenBlockReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if let Some(chunk) = self.first_chunk.take() {
                    let n = chunk.len().min(buf.len());
                    buf[..n].copy_from_slice(&chunk[..n]);
                    return Ok(n);
                }
                if let Some(tx) = self.entered_block_tx.take() {
                    let _ = tx.send(());
                }
                let _ = self.release_rx.recv();
                Ok(0)
            }
        }

        assert_eq!(POST_EXIT_PIPE_DRAIN_TIMEOUT, Duration::from_secs(5));

        // 1. Unbounded stdout preserves partial bytes on drain timeout
        let (tx1, rx1) = mpsc::channel();
        let (ready_tx1, ready_rx1) = mpsc::channel();
        let reader1 = PartialThenBlockReader {
            first_chunk: Some(b"partial-unbounded-stdout\n".to_vec()),
            entered_block_tx: Some(ready_tx1),
            release_rx: rx1,
        };
        let handle1 = spawn_stdout_reader(Some(reader1), None, &[], &[]);
        ready_rx1.recv_timeout(Duration::from_secs(5)).unwrap();
        let partial1 = join_pipe_reader_with_timeout(
            handle1,
            "test-cmd",
            "stdout",
            Duration::from_millis(80),
        );
        let _ = tx1.send(());
        assert_eq!(
            String::from_utf8_lossy(&partial1),
            "partial-unbounded-stdout\n"
        );

        // 2. Bounded stdout preserves summary JSON line on drain timeout
        let (tx2, rx2) = mpsc::channel();
        let (ready_tx2, ready_rx2) = mpsc::channel();
        let summary = "{\"message_type\":\"summary\",\"snapshot_id\":\"partial99\"}\n";
        let reader2 = PartialThenBlockReader {
            first_chunk: Some(summary.as_bytes().to_vec()),
            entered_block_tx: Some(ready_tx2),
            release_rx: rx2,
        };
        let handle2 = spawn_stdout_reader(Some(reader2), Some(1024), &[], &[]);
        ready_rx2.recv_timeout(Duration::from_secs(5)).unwrap();
        let partial2 = join_pipe_reader_with_timeout(
            handle2,
            "restic",
            "stdout",
            Duration::from_millis(80),
        );
        let _ = tx2.send(());
        assert!(
            String::from_utf8_lossy(&partial2).contains("partial99"),
            "bounded stdout must preserve summary on drain timeout, got: {:?}",
            String::from_utf8_lossy(&partial2)
        );

        // 3. Stderr pipe reader preserves partial rolling tail on drain timeout
        let (tx3, rx3) = mpsc::channel();
        let (ready_tx3, ready_rx3) = mpsc::channel();
        let reader3 = PartialThenBlockReader {
            first_chunk: Some(b"partial-stderr-warning\n".to_vec()),
            entered_block_tx: Some(ready_tx3),
            release_rx: rx3,
        };
        let handle3 = spawn_pipe_reader(Some(reader3), None);
        ready_rx3.recv_timeout(Duration::from_secs(5)).unwrap();
        let partial3 = join_pipe_reader_with_timeout(
            handle3,
            "test-cmd",
            "stderr",
            Duration::from_millis(80),
        );
        let _ = tx3.send(());
        assert_eq!(
            String::from_utf8_lossy(&partial3),
            "partial-stderr-warning\n"
        );
    }

    #[test]
    fn test_adaptive_poll_interval_and_which_timeout() {
        assert_eq!(
            adaptive_poll_interval(Duration::from_millis(0)),
            Duration::from_millis(25)
        );
        assert_eq!(
            adaptive_poll_interval(Duration::from_millis(499)),
            Duration::from_millis(25)
        );
        assert_eq!(
            adaptive_poll_interval(Duration::from_millis(500)),
            Duration::from_millis(100)
        );
        assert_eq!(
            adaptive_poll_interval(Duration::from_millis(4999)),
            Duration::from_millis(100)
        );
        assert_eq!(
            adaptive_poll_interval(Duration::from_secs(5)),
            Duration::from_millis(250)
        );
        assert_eq!(
            adaptive_poll_interval(Duration::from_secs(3600)),
            Duration::from_millis(250)
        );

        // Verify CommandRunner::which default impl sets timeout_secs(15)
        struct RecordingRunner {
            calls: Arc<Mutex<Vec<CommandSpec>>>,
        }
        impl CommandRunner for RecordingRunner {
            fn run(&self, spec: &CommandSpec) -> Result<CommandOutput> {
                self.calls.lock().unwrap().push(spec.clone());
                Ok(CommandOutput::ok("/usr/bin/restic\n"))
            }
        }
        let rec = RecordingRunner {
            calls: Arc::new(Mutex::new(Vec::new())),
        };
        assert!(rec.which("restic"));
        let calls = rec.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].timeout_secs, Some(15));
    }

    #[test]
    fn test_stdout_line_suffix_filter_retains_early_markers_across_massive_output() {
        use std::io::Cursor;

        let mut payload = String::new();
        payload.push_str("snapshot deadbeef of [/] at 2026-12-22:\n");
        payload.push_str("/etc/alpine-vault/meta/manifest.json\r\n");
        payload.push_str("/home/alice/backup/meta/system.json\n");
        for i in 0..5000 {
            payload.push_str(&format!(
                "/usr/share/doc/package-{i:05}/very-long-file-name-for-padding.txt\n"
            ));
        }
        payload.push_str("/var/backups/alpine-vault/meta/manifest.json\n");
        assert!(
            payload.len() > 300_000,
            "expected massive ls output (>300 KB), got {} bytes",
            payload.len()
        );

        let suffixes = vec!["/manifest.json".to_string(), "/system.json".to_string()];
        let captured =
            read_filtered_stdout(Cursor::new(payload.as_bytes()), &suffixes, 4096).unwrap();
        let lines: Vec<&str> = std::str::from_utf8(&captured).unwrap().lines().collect();
        assert_eq!(
            lines,
            vec![
                "/etc/alpine-vault/meta/manifest.json",
                "/home/alice/backup/meta/system.json",
                "/var/backups/alpine-vault/meta/manifest.json",
            ],
            "early marker paths must NEVER be evicted by massive trailing output"
        );

        // Verify CommandSpec builder and RealRunner::run wire stdout_line_suffix_filter cleanly
        let spec = if cfg!(windows) {
            CommandSpec::new("cmd")
                .args([
                    "/C",
                    "echo /etc/meta/manifest.json& echo /usr/bin/noise& echo /opt/meta/system.json",
                ])
                .stdout_line_suffix_filter(["/manifest.json", "/system.json"])
        } else {
            CommandSpec::new("sh")
                .args([
                    "-c",
                    "printf '/etc/meta/manifest.json\\n/usr/bin/noise\\n/opt/meta/system.json\\n'",
                ])
                .stdout_line_suffix_filter(["/manifest.json", "/system.json"])
        };
        assert_eq!(
            spec.stdout_line_suffix_filter,
            vec!["/manifest.json".to_string(), "/system.json".to_string()]
        );
        let out = RealRunner.run(&spec).expect("filtered RealRunner::run");
        assert!(out.success());
        let out_lines: Vec<&str> = out.stdout.lines().collect();
        assert_eq!(
            out_lines,
            vec!["/etc/meta/manifest.json", "/opt/meta/system.json"]
        );
    }

    #[test]
    fn test_bounded_stdout_preserves_pinned_top_level_error_behind_massive_other_errors() {
        use std::io::Cursor;

        let mut payload = String::new();
        // Flood > 64 KiB of non-top-level error lines first so the general `errors` buffer fills up completely.
        for i in 0..1000 {
            payload.push_str(&format!(
                "{{\"message_type\":\"error\",\"during\":\"archival\",\"item\":\"/var/cache/noise/file-{i:05}\",\"error\":\"permission denied\"}}\n"
            ));
        }
        let top_level_error = r#"{"message_type":"error","during":"archival","item":"/srv/critical-data","error":"permission denied"}"#;
        payload.push_str(top_level_error);
        payload.push('\n');
        let summary_line =
            r#"{"message_type":"summary","total_files_processed":1000,"snapshot_id":"pinned1234567890"}"#;
        payload.push_str(summary_line);
        payload.push('\n');

        let limit = 1024;
        let priority = vec!["/srv/critical-data".to_string()];
        let captured =
            read_bounded_stdout_with_priority(Cursor::new(payload.as_bytes()), limit, &priority)
                .unwrap();
        let captured_str = String::from_utf8(captured).unwrap();

        assert!(
            captured_str.contains(top_level_error),
            "pinned top-level include_paths error must NEVER be evicted behind massive non-top-level error storm"
        );
        assert!(
            captured_str.contains(summary_line),
            "summary line must still be preserved"
        );
        assert!(
            captured_str.trim_end().ends_with(summary_line),
            "summary line must remain at the end of bounded stdout"
        );
        assert!(
            captured_str.len() <= limit * 4 + 3,
            "bounded stdout ({} bytes) exceeded cap",
            captured_str.len()
        );

        // Verify CommandSpec builder populates priority_stdout_substrings
        let spec = CommandSpec::new("restic")
            .priority_stdout_substrings(["/srv/critical-data", "", "/etc"]);
        assert_eq!(
            spec.priority_stdout_substrings,
            vec!["/srv/critical-data".to_string(), "/etc".to_string()]
        );
    }

    #[test]
    fn test_bounded_stdout_exact_item_matching_prevents_root_and_child_error_floods() {
        use std::io::Cursor;

        let mut payload = String::new();
        // Flood > 64 KiB of child errors under `/srv/critical-data/...` AND under `/...`
        for i in 0..1000 {
            payload.push_str(&format!(
                "{{\"message_type\":\"error\",\"during\":\"archival\",\"item\":\"/srv/critical-data/sub/child-{i:05}\",\"error\":\"permission denied\"}}\n"
            ));
        }
        let top_level_error = r#"{"message_type":"error","during":"archival","item":"/srv/critical-data","error":"permission denied"}"#;
        payload.push_str(top_level_error);
        payload.push('\n');
        let summary_line =
            r#"{"message_type":"summary","total_files_processed":1000,"snapshot_id":"exact1234567890"}"#;
        payload.push_str(summary_line);
        payload.push('\n');

        let limit = 1024;
        // Both "/" (full-system) and "/srv/critical-data" (directories) are in priority list.
        // Neither "/" nor "/srv/critical-data" should match child path "/srv/critical-data/sub/child-00000".
        let priority = vec!["/".to_string(), "/srv/critical-data".to_string()];
        let captured =
            read_bounded_stdout_with_priority(Cursor::new(payload.as_bytes()), limit, &priority)
                .unwrap();
        let captured_str = String::from_utf8(captured).unwrap();

        assert!(
            captured_str.contains(top_level_error),
            "exact top-level error must survive child-path error storm and '/' in priority list"
        );
        assert!(captured_str.contains(summary_line));
    }
}
