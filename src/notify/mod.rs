pub mod dingtalk;
pub mod feishu;
pub mod format;
pub mod remediation;
pub mod telegram;
pub mod webhook;
pub mod wecom;

use std::io::Read as _;
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::cloud_sync::interruptible_sleep;
use crate::config::{Config, NotifyConfig, NotifyLevel, NotifyLocale, StorageMode};
use crate::platform::TargetOs;

const MAX_RESPONSE_BODY_BYTES: u64 = 64 * 1024;
const SHUTDOWN_NOTIFY_TIMEOUT_SECS: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotifySeverity {
    Success,
    Warning,
    Error,
    Critical,
}

pub fn level_allows(level: NotifyLevel, severity: NotifySeverity) -> bool {
    match level {
        NotifyLevel::All => true,
        NotifyLevel::Warning => severity >= NotifySeverity::Warning,
        NotifyLevel::Error => severity >= NotifySeverity::Error,
        NotifyLevel::Critical => severity >= NotifySeverity::Critical,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotifyCommand {
    Backup,
    Sync,
    Verify,
    Doctor,
    Test,
}

impl NotifyCommand {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Backup => "backup",
            Self::Sync => "sync",
            Self::Verify => "verify",
            Self::Doctor => "doctor",
            Self::Test => "test",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyCheckItem {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationEvent {
    pub command: NotifyCommand,
    pub severity: NotifySeverity,
    pub host_id: String,
    pub source_os: TargetOs,
    pub storage_mode: StorageMode,
    pub status_label: String,
    pub started_at: String,
    pub finished_at: String,
    pub duration_secs: u64,
    pub failed_stage: Option<String>,
    pub completed_stages: Vec<String>,
    pub snapshot_id: Option<String>,
    pub local_snapshot_safe: Option<bool>,
    pub services_resumed: Option<bool>,
    pub service_resume_error: Option<String>,
    pub cloud_sync_status: Option<String>,
    pub uploaded_files: usize,
    pub uploaded_bytes: u64,
    pub deleted_files: usize,
    pub error: Option<String>,
    pub warnings: Vec<String>,
    pub check_items: Vec<NotifyCheckItem>,
    pub remediations: Vec<String>,
    pub is_test: bool,
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub timeout_secs: u64,
    pub proxy: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    Timeout(String),
    Network(String),
    Config(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryError {
    Retryable(String),
    Permanent(String),
}

pub(crate) fn classify_http_status(
    resp: &HttpResponse,
    platform: &str,
) -> Result<(), DeliveryError> {
    if (200..300).contains(&resp.status) {
        return Ok(());
    }
    let snippet = crate::notify::format::truncate_chars_utf8(resp.body.trim(), 200);
    let msg = if snippet.is_empty() {
        format!("{platform} returned HTTP {}", resp.status)
    } else {
        format!("{platform} returned HTTP {}: {snippet}", resp.status)
    };
    if resp.status == 429 || (500..=599).contains(&resp.status) {
        Err(DeliveryError::Retryable(msg))
    } else {
        Err(DeliveryError::Permanent(msg))
    }
}

pub trait HttpTransport: Send + Sync {
    fn send(&self, req: &HttpRequest) -> Result<HttpResponse, TransportError>;
}

/// Redacts sensitive tokens from webhook / Bot API URLs:
/// - Telegram `/bot<token>/...` -> `/bot***/...`
/// - Feishu `/hook/<token>` -> `/hook/***`
/// - All query parameter values (`?key=abc&sign=xyz` -> `?key=***&sign=***`)
/// - Userinfo credentials (`https://user:pass@host` -> `https://***@host`)
pub fn redact_url(raw: &str) -> String {
    let (base, fragment) = match raw.split_once('#') {
        Some((b, _)) => (b, true),
        None => (raw, false),
    };
    let (path_part, query_part) = match base.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (base, None),
    };

    let (prefix, rest) = if let Some(idx) = path_part.find("://") {
        (&path_part[..idx + 3], &path_part[idx + 3..])
    } else {
        ("", path_part)
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    let safe_authority = match authority.rsplit_once('@') {
        Some((_, host_port)) => format!("***@{host_port}"),
        None => authority.to_string(),
    };

    let mut out = String::with_capacity(raw.len());
    out.push_str(prefix);
    out.push_str(&safe_authority);

    if !path.is_empty() {
        let segments: Vec<&str> = path.split('/').collect();
        let mut redacted_segments: Vec<String> = Vec::with_capacity(segments.len());
        let mut prev_is_hook = false;
        for seg in segments {
            if prev_is_hook && !seg.is_empty() {
                redacted_segments.push("***".to_string());
                prev_is_hook = false;
            } else if seg.len() > 3 && seg.starts_with("bot") && seg.contains(':') {
                redacted_segments.push("bot***".to_string());
                prev_is_hook = false;
            } else {
                prev_is_hook = seg == "hook";
                redacted_segments.push(seg.to_string());
            }
        }
        out.push_str(&redacted_segments.join("/"));
    }

    if let Some(query) = query_part {
        out.push('?');
        let mut first = true;
        for pair in query.split('&') {
            if !first {
                out.push('&');
            }
            first = false;
            if let Some((k, _)) = pair.split_once('=') {
                out.push_str(k);
                out.push_str("=***");
            } else if !pair.is_empty() {
                out.push_str("***");
            }
        }
    }

    if fragment {
        out.push_str("#***");
    }

    out
}

/// Replaces any occurrence of raw URLs or sensitive substrings inside an error string.
fn redact_error_text(err_text: &str, raw_url: &str, extra_secrets: &[&str]) -> String {
    let mut sanitized = if !raw_url.is_empty() {
        err_text.replace(raw_url, &redact_url(raw_url))
    } else {
        err_text.to_string()
    };
    for secret in extra_secrets {
        let trimmed = secret.trim();
        if !trimmed.is_empty() {
            sanitized = sanitized.replace(trimmed, "***");
        }
    }
    // Scrub any embedded URL across all supported HTTP/SOCKS schemes, picking the earliest match
    // so an earlier https:// URL is never skipped when an http:// URL appears later in the string.
    const SCHEMES: &[&str] = &[
        "https://",
        "http://",
        "socks5h://",
        "socks5://",
        "socks4a://",
        "socks4://",
        "socks://",
    ];
    let mut result = String::with_capacity(sanitized.len());
    let mut rest = sanitized.as_str();
    while let Some(pos) = SCHEMES.iter().filter_map(|s| rest.find(s)).min() {
        result.push_str(&rest[..pos]);
        let after = &rest[pos..];
        let mut end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>'))
            .unwrap_or(after.len());
        // `ureq::Transport::fmt` renders "{url}: {kind}: {message}" — stop before the trailing `:`
        // that separates the URL from the error diagnostic so query/path redaction preserves the cause.
        if end > 0 && after.as_bytes()[end - 1] == b':' {
            end -= 1;
        }
        result.push_str(&redact_url(&after[..end]));
        rest = &after[end..];
    }
    result.push_str(rest);
    result
}

pub struct UreqTransport;

impl HttpTransport for UreqTransport {
    fn send(&self, req: &HttpRequest) -> Result<HttpResponse, TransportError> {
        let timeout = Duration::from_secs(req.timeout_secs.max(1));
        let mut builder = ureq::AgentBuilder::new()
            .timeout(timeout)
            .redirects(0)
            .user_agent(concat!("alpine-vault/", env!("CARGO_PKG_VERSION")));

        if let Some(ref proxy_url) = req.proxy {
            let trimmed = proxy_url.trim();
            if !trimmed.is_empty() {
                let proxy = ureq::Proxy::new(trimmed).map_err(|err| {
                    TransportError::Config(format!(
                        "invalid proxy '{}': {}",
                        redact_url(trimmed),
                        redact_error_text(&err.to_string(), trimmed, &[])
                    ))
                })?;
                builder = builder.proxy(proxy);
            }
        }

        let agent = builder.build();
        let mut request = agent.request(&req.method, &req.url);
        for (k, v) in &req.headers {
            request = request.set(k, v);
        }

        match request.send_string(&req.body) {
            Ok(resp) => read_ureq_response(resp, &req.url, req.proxy.as_deref()),
            Err(ureq::Error::Status(_code, resp)) => {
                read_ureq_response(resp, &req.url, req.proxy.as_deref())
            }
            Err(ureq::Error::Transport(transport_err)) => {
                let raw_msg = transport_err.to_string();
                let proxy_secret = req.proxy.as_deref().unwrap_or("");
                let extra: [&str; 1] = [proxy_secret];
                let msg = redact_error_text(&raw_msg, &req.url, &extra);
                if matches!(
                    transport_err.kind(),
                    ureq::ErrorKind::BadHeader
                        | ureq::ErrorKind::InvalidUrl
                        | ureq::ErrorKind::InvalidProxyUrl
                        | ureq::ErrorKind::UnknownScheme
                ) {
                    return Err(TransportError::Config(msg));
                }
                let is_timeout = matches!(
                    transport_err.kind(),
                    ureq::ErrorKind::Io | ureq::ErrorKind::ConnectionFailed
                ) && raw_msg.to_ascii_lowercase().contains("timed out");
                if is_timeout {
                    Err(TransportError::Timeout(msg))
                } else {
                    Err(TransportError::Network(msg))
                }
            }
        }
    }
}

fn read_ureq_response(
    resp: ureq::Response,
    raw_url: &str,
    proxy: Option<&str>,
) -> Result<HttpResponse, TransportError> {
    let status = resp.status();
    let mut reader = resp.into_reader().take(MAX_RESPONSE_BODY_BYTES);
    let mut buf = Vec::new();
    if let Err(err) = reader.read_to_end(&mut buf) {
        let raw_msg = format!("failed reading HTTP {status} response body: {err}");
        let extra: [&str; 1] = [proxy.unwrap_or("")];
        let msg = redact_error_text(&raw_msg, raw_url, &extra);
        if matches!(
            err.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ) || raw_msg.to_ascii_lowercase().contains("timed out")
        {
            return Err(TransportError::Timeout(msg));
        }
        return Err(TransportError::Network(msg));
    }
    let body = String::from_utf8_lossy(&buf).into_owned();
    Ok(HttpResponse { status, body })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelOutcome {
    pub channel_name: String,
    pub channel_type: String,
    pub ok: bool,
    pub elapsed_ms: u128,
    pub error: Option<String>,
}

struct PreparedChannel {
    name: String,
    channel_type: &'static str,
    request_builders: Vec<Box<dyn Fn() -> HttpRequest + Send>>,
    check_fn: fn(&HttpResponse) -> Result<(), DeliveryError>,
    secrets: Vec<String>,
}

fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("auth")
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("key")
        || lower.contains("pass")
        || lower.contains("cookie")
        || lower.contains("cred")
        || lower.contains("sig")
}

pub struct Notifier<'a> {
    cfg: &'a NotifyConfig,
    transport: &'a dyn HttpTransport,
    sleep_fn: fn(Duration),
    shutdown_override: Option<bool>,
}

impl<'a> Notifier<'a> {
    pub fn new(cfg: &'a NotifyConfig, transport: &'a dyn HttpTransport) -> Self {
        Self {
            cfg,
            transport,
            sleep_fn: interruptible_sleep,
            shutdown_override: None,
        }
    }

    pub fn with_sleep(mut self, sleep_fn: fn(Duration)) -> Self {
        self.sleep_fn = sleep_fn;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_shutdown_active(mut self, active: bool) -> Self {
        self.shutdown_override = Some(active);
        self
    }

    fn is_shutdown(&self) -> bool {
        self.shutdown_override
            .unwrap_or_else(crate::lock::is_shutdown_requested)
    }

    fn resolve_proxy(&self, override_proxy: &str) -> Option<String> {
        let ov = override_proxy.trim();
        if !ov.is_empty() {
            return Some(ov.to_string());
        }
        let global = self.cfg.proxy.trim();
        (!global.is_empty()).then(|| global.to_string())
    }

    fn collect_channels(
        &self,
        event: &NotificationEvent,
        bypass_min_level: bool,
        channel_filter: Option<&str>,
        effective_timeout: u64,
    ) -> Vec<PreparedChannel> {
        let mut prepared = Vec::new();
        let locale = self.cfg.locale;
        let filter_lower = channel_filter.map(|f| f.trim().to_ascii_lowercase());

        let matches_filter = |name: &str| -> bool {
            match &filter_lower {
                Some(target) => name.to_ascii_lowercase() == *target,
                None => true,
            }
        };

        for (idx, ch) in self.cfg.telegram.iter().enumerate() {
            if !ch.enabled
                || ch.bot_token.trim().is_empty()
                || ch.chat_id.trim().is_empty()
                || !is_plausible_http_url(&ch.api_base_url)
            {
                continue;
            }
            let name = resolve_channel_name(&ch.name, "telegram", idx);
            if !matches_filter(&name) {
                continue;
            }
            let min = ch.min_level.unwrap_or(self.cfg.min_level);
            if !bypass_min_level && !level_allows(min, event.severity) {
                continue;
            }
            let req = telegram::build_request(
                ch,
                event,
                locale,
                effective_timeout,
                self.resolve_proxy(&ch.proxy),
            );
            prepared.push(PreparedChannel {
                name,
                channel_type: "telegram",
                request_builders: vec![Box::new(move || req.clone())],
                check_fn: telegram::check_response,
                secrets: vec![ch.bot_token.clone()],
            });
        }

        for (idx, ch) in self.cfg.feishu.iter().enumerate() {
            if !ch.enabled || !is_plausible_http_url(&ch.webhook_url) {
                continue;
            }
            let name = resolve_channel_name(&ch.name, "feishu", idx);
            if !matches_filter(&name) {
                continue;
            }
            let min = ch.min_level.unwrap_or(self.cfg.min_level);
            if !bypass_min_level && !level_allows(min, event.severity) {
                continue;
            }
            let ch_owned = ch.clone();
            let ev_owned = event.clone();
            let proxy = self.resolve_proxy("");
            prepared.push(PreparedChannel {
                name,
                channel_type: "feishu",
                // Recompute timestamp & HMAC-SHA256 signature freshly on each attempt.
                request_builders: vec![Box::new(move || {
                    feishu::build_request(
                        &ch_owned,
                        &ev_owned,
                        locale,
                        effective_timeout,
                        proxy.clone(),
                    )
                })],
                check_fn: feishu::check_response,
                secrets: vec![ch.secret.clone()],
            });
        }

        for (idx, ch) in self.cfg.wecom.iter().enumerate() {
            if !ch.enabled || !is_plausible_http_url(&ch.webhook_url) {
                continue;
            }
            let name = resolve_channel_name(&ch.name, "wecom", idx);
            if !matches_filter(&name) {
                continue;
            }
            let min = ch.min_level.unwrap_or(self.cfg.min_level);
            if !bypass_min_level && !level_allows(min, event.severity) {
                continue;
            }
            let reqs = wecom::build_requests(
                ch,
                event,
                locale,
                effective_timeout,
                self.resolve_proxy(""),
            );
            let request_builders: Vec<Box<dyn Fn() -> HttpRequest + Send>> = reqs
                .into_iter()
                .map(|r| -> Box<dyn Fn() -> HttpRequest + Send> { Box::new(move || r.clone()) })
                .collect();
            prepared.push(PreparedChannel {
                name,
                channel_type: "wecom",
                request_builders,
                check_fn: wecom::check_response,
                secrets: vec![],
            });
        }

        for (idx, ch) in self.cfg.dingtalk.iter().enumerate() {
            if !ch.enabled || !is_plausible_http_url(&ch.webhook_url) {
                continue;
            }
            let name = resolve_channel_name(&ch.name, "dingtalk", idx);
            if !matches_filter(&name) {
                continue;
            }
            let min = ch.min_level.unwrap_or(self.cfg.min_level);
            if !bypass_min_level && !level_allows(min, event.severity) {
                continue;
            }
            let ch_owned = ch.clone();
            let ev_owned = event.clone();
            let proxy = self.resolve_proxy("");
            prepared.push(PreparedChannel {
                name,
                channel_type: "dingtalk",
                // Recompute millisecond timestamp & HMAC-SHA256 signature freshly on each attempt.
                request_builders: vec![Box::new(move || {
                    dingtalk::build_request(
                        &ch_owned,
                        &ev_owned,
                        locale,
                        effective_timeout,
                        proxy.clone(),
                    )
                })],
                check_fn: dingtalk::check_response,
                secrets: vec![ch.secret.clone()],
            });
        }

        for (idx, ch) in self.cfg.webhook.iter().enumerate() {
            if !ch.enabled || !is_plausible_http_url(&ch.url) {
                continue;
            }
            let name = resolve_channel_name(&ch.name, "webhook", idx);
            if !matches_filter(&name) {
                continue;
            }
            let min = ch.min_level.unwrap_or(self.cfg.min_level);
            if !bypass_min_level && !level_allows(min, event.severity) {
                continue;
            }
            let req = webhook::build_request(
                ch,
                event,
                locale,
                effective_timeout,
                self.resolve_proxy(""),
            );
            // Only treat credential-like header values as secrets so short non-secret headers
            // (e.g. `Priority = "5"`) never corrupt HTTP status codes in error diagnostics.
            let secrets: Vec<String> = ch
                .headers
                .iter()
                .filter(|(k, _)| is_sensitive_header_name(k))
                .map(|(_, v)| v.clone())
                .collect();
            prepared.push(PreparedChannel {
                name,
                channel_type: "webhook",
                request_builders: vec![Box::new(move || req.clone())],
                check_fn: webhook::check_response,
                secrets,
            });
        }

        prepared
    }

    fn execute_fanout(
        &self,
        channels: Vec<PreparedChannel>,
        max_retries: u32,
    ) -> Vec<ChannelOutcome> {
        if channels.is_empty() {
            return Vec::new();
        }
        let base_delay = self.cfg.retry_base_delay_secs.clamp(1, 30);
        let transport = self.transport;
        let sleep_fn = self.sleep_fn;
        let shutdown_override = self.shutdown_override;

        std::thread::scope(|s| {
            let handles: Vec<_> = channels
                .into_iter()
                .map(|ch| {
                    s.spawn(move || {
                        deliver_channel(
                            ch,
                            transport,
                            max_retries,
                            base_delay,
                            sleep_fn,
                            shutdown_override,
                        )
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| match h.join() {
                    Ok(outcome) => outcome,
                    Err(_) => ChannelOutcome {
                        channel_name: "unknown".to_string(),
                        channel_type: "unknown".to_string(),
                        ok: false,
                        elapsed_ms: 0,
                        error: Some("notification worker thread panicked".to_string()),
                    },
                })
                .collect()
        })
    }

    /// Dispatches `event` concurrently to all enabled channels whose effective `min_level` matches.
    pub fn dispatch(&self, event: &NotificationEvent) -> Vec<ChannelOutcome> {
        if !self.cfg.enabled {
            return Vec::new();
        }
        let shutdown = self.is_shutdown();
        if shutdown && event.severity < NotifySeverity::Error {
            return Vec::new();
        }
        let clamped_timeout = self.cfg.timeout_secs.clamp(3, 120);
        let clamped_retries = self.cfg.max_retries.min(5);
        let effective_timeout = if shutdown {
            clamped_timeout.min(SHUTDOWN_NOTIFY_TIMEOUT_SECS)
        } else {
            clamped_timeout
        };
        let effective_retries = if shutdown { 0 } else { clamped_retries };

        let channels = self.collect_channels(event, false, None, effective_timeout);
        self.execute_fanout(channels, effective_retries)
    }

    /// Dispatches a synthetic test event, bypassing per-channel `min_level`.
    pub fn dispatch_test(
        &self,
        event: &NotificationEvent,
        channel_filter: Option<&str>,
    ) -> Result<Vec<ChannelOutcome>, String> {
        if !self.cfg.enabled {
            return Err(
                "notifications are disabled (notify.enabled = false); set notify.enabled = true to test"
                    .to_string(),
            );
        }
        let clamped_timeout = self.cfg.timeout_secs.clamp(3, 120);
        let clamped_retries = self.cfg.max_retries.min(5);
        let channels =
            self.collect_channels(event, true, channel_filter, clamped_timeout);
        if channels.is_empty() {
            return match channel_filter {
                Some(name) => Err(format!(
                    "no enabled notification channel named '{name}' found in configuration"
                )),
                None => Err(
                    "no enabled notification channels configured under [notify]".to_string(),
                ),
            };
        }
        Ok(self.execute_fanout(channels, clamped_retries))
    }
}

fn is_plausible_http_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.chars().any(char::is_whitespace) {
        return false;
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"));
    match rest {
        Some(r) => !r.split(['/', '?', '#']).next().unwrap_or("").is_empty(),
        None => false,
    }
}

fn resolve_channel_name(configured: &str, kind: &str, idx: usize) -> String {
    let trimmed = configured.trim();
    if trimmed.is_empty() {
        format!("{kind}[{idx}]")
    } else {
        trimmed.to_string()
    }
}

#[allow(clippy::too_many_arguments)]
fn deliver_single_request(
    build_req: &dyn Fn() -> HttpRequest,
    check_fn: fn(&HttpResponse) -> Result<(), DeliveryError>,
    transport: &dyn HttpTransport,
    max_retries: u32,
    base_delay_secs: u64,
    sleep_fn: &dyn Fn(Duration),
    shutdown_check: &dyn Fn() -> bool,
    secrets: &[&str],
) -> Result<(), String> {
    let mut attempt: u32 = 0;
    loop {
        let req = build_req();
        let res = match transport.send(&req) {
            Ok(resp) => check_fn(&resp),
            Err(TransportError::Config(msg)) => Err(DeliveryError::Permanent(msg)),
            Err(TransportError::Timeout(msg)) => {
                Err(DeliveryError::Retryable(format!("request timed out: {msg}")))
            }
            Err(TransportError::Network(msg)) => {
                Err(DeliveryError::Retryable(format!("network error: {msg}")))
            }
        };

        match res {
            Ok(()) => return Ok(()),
            Err(DeliveryError::Permanent(msg)) => {
                return Err(redact_error_text(&msg, &req.url, secrets));
            }
            Err(DeliveryError::Retryable(msg)) => {
                if attempt >= max_retries || shutdown_check() {
                    return Err(redact_error_text(&msg, &req.url, secrets));
                }
                let backoff_secs = base_delay_secs.saturating_mul(1u64 << attempt.min(10));
                sleep_fn(Duration::from_secs(backoff_secs));
                if shutdown_check() {
                    return Err(redact_error_text(&msg, &req.url, secrets));
                }
                attempt += 1;
            }
        }
    }
}

fn deliver_channel(
    ch: PreparedChannel,
    transport: &dyn HttpTransport,
    max_retries: u32,
    base_delay_secs: u64,
    sleep_fn: fn(Duration),
    shutdown_override: Option<bool>,
) -> ChannelOutcome {
    let started = Instant::now();
    let secret_refs: Vec<&str> = ch.secrets.iter().map(String::as_str).collect();
    let shutdown_check = move || {
        shutdown_override.unwrap_or_else(crate::lock::is_shutdown_requested)
    };

    for build_req in &ch.request_builders {
        if let Err(err) = deliver_single_request(
            build_req.as_ref(),
            ch.check_fn,
            transport,
            max_retries,
            base_delay_secs,
            &sleep_fn,
            &shutdown_check,
            &secret_refs,
        ) {
            return ChannelOutcome {
                channel_name: ch.name,
                channel_type: ch.channel_type.to_string(),
                ok: false,
                elapsed_ms: started.elapsed().as_millis(),
                error: Some(err),
            };
        }
    }

    ChannelOutcome {
        channel_name: ch.name,
        channel_type: ch.channel_type.to_string(),
        ok: true,
        elapsed_ms: started.elapsed().as_millis(),
        error: None,
    }
}

/// Best-effort production notification entrypoint; never returns errors or throws.
pub fn dispatch_best_effort(cfg: &Config, event: &NotificationEvent) {
    let transport = UreqTransport;
    dispatch_best_effort_with_transport(cfg, event, &transport);
}

pub fn dispatch_best_effort_with_transport(
    cfg: &Config,
    event: &NotificationEvent,
    transport: &dyn HttpTransport,
) {
    if !cfg.notify.enabled {
        return;
    }
    let notifier = Notifier::new(&cfg.notify, transport);
    let outcomes = notifier.dispatch(event);
    if outcomes.is_empty() {
        info!(
            command = %event.command.as_str(),
            severity = ?event.severity,
            "no notification channels matched event severity (check notify.min_level and channel enabled/min_level)"
        );
        return;
    }
    for o in outcomes {
        if o.ok {
            info!(
                channel = %o.channel_name,
                channel_type = %o.channel_type,
                command = %event.command.as_str(),
                severity = ?event.severity,
                elapsed_ms = o.elapsed_ms,
                "notification delivered"
            );
        } else {
            warn!(
                channel = %o.channel_name,
                channel_type = %o.channel_type,
                command = %event.command.as_str(),
                severity = ?event.severity,
                elapsed_ms = o.elapsed_ms,
                error = %o.error.as_deref().unwrap_or("unknown error"),
                "notification delivery failed"
            );
        }
    }
}

/// Builds a realistic synthetic `[TEST]` notification event for `alpine-vault notify test`.
pub fn build_test_event(
    cfg: &Config,
    host_id: String,
    os: TargetOs,
    severity: NotifySeverity,
) -> NotificationEvent {
    let now = Utc::now().to_rfc3339();
    let zh = cfg.notify.locale == NotifyLocale::Zh;
    let (status_label, failed_stage, error, warnings, services_resumed, service_resume_error) =
        match severity {
            NotifySeverity::Success => (
                "success".to_string(),
                None,
                None,
                vec![],
                Some(true),
                None,
            ),
            NotifySeverity::Warning => (
                "partial_success".to_string(),
                None,
                None,
                vec![if zh {
                    "[Stage 4] 模拟部分文件跳过（Restic 退出码 3）：/var/tmp/example.lock".to_string()
                } else {
                    "[Stage 4] Simulated partial file skip (Restic exit 3): /var/tmp/example.lock".to_string()
                }],
                Some(true),
                None,
            ),
            NotifySeverity::Error => (
                "failure".to_string(),
                Some("stage6_cloud_sync".to_string()),
                Some(if zh {
                    "模拟异常：CloudDrive2 FUSE 挂载探针超时（60s），Stage 6 同步中止".to_string()
                } else {
                    "Simulated error: CloudDrive2 FUSE mount probe timed out (60s) during Stage 6 sync".to_string()
                }),
                vec![],
                Some(true),
                None,
            ),
            NotifySeverity::Critical => (
                "failure".to_string(),
                Some("stage4_restic_backup".to_string()),
                Some(if zh {
                    "模拟严重故障：备份中断且静默服务未能自动拉起".to_string()
                } else {
                    "Simulated critical failure: backup aborted and quiesced service failed to restart".to_string()
                }),
                vec![],
                Some(false),
                Some("docker start postgres-main failed (simulated)".to_string()),
            ),
        };

    let mut event = NotificationEvent {
        command: NotifyCommand::Test,
        severity,
        host_id,
        source_os: os,
        storage_mode: cfg.repository.storage_mode,
        status_label,
        started_at: now.clone(),
        finished_at: now,
        duration_secs: 42,
        failed_stage,
        completed_stages: vec![
            "stage1_preflight".to_string(),
            "stage2_inventory".to_string(),
            "stage3_quiesce".to_string(),
        ],
        snapshot_id: Some("test1234".to_string()),
        local_snapshot_safe: Some(cfg.repository.storage_mode == StorageMode::LocalMirror),
        services_resumed,
        service_resume_error,
        cloud_sync_status: Some(if severity == NotifySeverity::Error {
            "failure".to_string()
        } else {
            "success".to_string()
        }),
        uploaded_files: 3,
        uploaded_bytes: 12 * 1024 * 1024,
        deleted_files: 0,
        error,
        warnings,
        check_items: vec![],
        remediations: vec![],
        is_test: true,
    };
    let mount_root = (!cfg.cloud.mount_root.trim().is_empty()).then_some(cfg.cloud.mount_root.as_str());
    event.remediations = remediation::generate_remediations(&event, cfg.notify.locale, mount_root);
    event
}

pub fn run_notify_test(
    cfg: &Config,
    host_id: String,
    os: TargetOs,
    channel: Option<&str>,
    severity: NotifySeverity,
) -> Result<Vec<ChannelOutcome>, String> {
    let transport = UreqTransport;
    run_notify_test_with_transport(cfg, host_id, os, channel, severity, &transport)
}

pub fn run_notify_test_with_transport(
    cfg: &Config,
    host_id: String,
    os: TargetOs,
    channel: Option<&str>,
    severity: NotifySeverity,
    transport: &dyn HttpTransport,
) -> Result<Vec<ChannelOutcome>, String> {
    let event = build_test_event(cfg, host_id, os, severity);
    let notifier = Notifier::new(&cfg.notify, transport);
    notifier.dispatch_test(&event, channel)
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    pub struct MockTransport {
        pub recorded: Mutex<Vec<HttpRequest>>,
        scripted: Mutex<VecDeque<Result<HttpResponse, TransportError>>>,
        default_response: Result<HttpResponse, TransportError>,
    }

    impl MockTransport {
        pub fn ok_json(body: &str) -> Self {
            Self {
                recorded: Mutex::new(Vec::new()),
                scripted: Mutex::new(VecDeque::new()),
                default_response: Ok(HttpResponse {
                    status: 200,
                    body: body.to_string(),
                }),
            }
        }

        pub fn with_script(items: Vec<Result<HttpResponse, TransportError>>) -> Self {
            Self {
                recorded: Mutex::new(Vec::new()),
                scripted: Mutex::new(items.into()),
                default_response: Ok(HttpResponse {
                    status: 200,
                    body: r#"{"ok":true,"code":0,"errcode":0}"#.to_string(),
                }),
            }
        }

        pub fn failing(err: TransportError) -> Self {
            Self {
                recorded: Mutex::new(Vec::new()),
                scripted: Mutex::new(VecDeque::new()),
                default_response: Err(err),
            }
        }

        pub fn recorded_requests(&self) -> Vec<HttpRequest> {
            self.recorded.lock().unwrap().clone()
        }
    }

    impl HttpTransport for MockTransport {
        fn send(&self, req: &HttpRequest) -> Result<HttpResponse, TransportError> {
            self.recorded.lock().unwrap().push(req.clone());
            if let Some(next) = self.scripted.lock().unwrap().pop_front() {
                next
            } else {
                self.default_response.clone()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::MockTransport;
    use super::*;
    use crate::config::{
        DingtalkChannelConfig, FeishuChannelConfig, TelegramChannelConfig, WebhookChannelConfig,
        WebhookMethod, WecomChannelConfig,
    };
    use std::collections::BTreeMap;

    fn noop_sleep(_: Duration) {}

    fn sample_event(severity: NotifySeverity) -> NotificationEvent {
        NotificationEvent {
            command: NotifyCommand::Backup,
            severity,
            host_id: "alpine-nas".to_string(),
            source_os: TargetOs::Alpine,
            storage_mode: StorageMode::LocalMirror,
            status_label: "failure".to_string(),
            started_at: "2026-12-24T03:00:00Z".to_string(),
            finished_at: "2026-12-24T03:01:00Z".to_string(),
            duration_secs: 60,
            failed_stage: Some("stage6_cloud_sync".to_string()),
            completed_stages: vec![],
            snapshot_id: Some("a1b2c3d4".to_string()),
            local_snapshot_safe: Some(true),
            services_resumed: Some(true),
            service_resume_error: None,
            cloud_sync_status: Some("failure".to_string()),
            uploaded_files: 0,
            uploaded_bytes: 0,
            deleted_files: 0,
            error: Some("mount timeout".to_string()),
            warnings: vec![],
            check_items: vec![],
            remediations: vec!["alpine-vault sync".to_string()],
            is_test: false,
        }
    }

    fn full_notify_cfg() -> NotifyConfig {
        NotifyConfig {
            enabled: true,
            min_level: NotifyLevel::All,
            locale: NotifyLocale::Zh,
            timeout_secs: 30,
            max_retries: 2,
            retry_base_delay_secs: 1,
            proxy: String::new(),
            notify_on_skip_battery: false,
            notify_on_verify: crate::config::CommandNotifyPolicy::OnFailure,
            notify_on_doctor: crate::config::CommandNotifyPolicy::OnFailure,
            telegram: vec![TelegramChannelConfig {
                name: "ops-tg".to_string(),
                enabled: true,
                min_level: Some(NotifyLevel::All),
                bot_token: "12345:SUPER_SECRET_BOT_TOKEN".to_string(),
                chat_id: "-1001".to_string(),
                message_thread_id: 0,
                api_base_url: "https://api.telegram.org".to_string(),
                proxy: String::new(),
                disable_notification: false,
            }],
            feishu: vec![FeishuChannelConfig {
                name: "ops-feishu".to_string(),
                enabled: true,
                min_level: Some(NotifyLevel::Warning),
                webhook_url: "https://open.feishu.cn/open-apis/bot/v2/hook/secret-hook".to_string(),
                secret: "feishu-secret".to_string(),
                mention_all_on_error: false,
            }],
            wecom: vec![WecomChannelConfig {
                name: "ops-wecom".to_string(),
                enabled: true,
                min_level: Some(NotifyLevel::Error),
                webhook_url: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=WECOM_SECRET_KEY".to_string(),
                mention_all_on_error: false,
            }],
            dingtalk: vec![DingtalkChannelConfig {
                name: "ops-dt".to_string(),
                enabled: true,
                min_level: Some(NotifyLevel::Critical),
                webhook_url: "https://oapi.dingtalk.com/robot/send?access_token=DT_SECRET_TOK".to_string(),
                secret: "SECdemo".to_string(),
                mention_all_on_error: false,
            }],
            webhook: vec![WebhookChannelConfig {
                name: "disabled-wh".to_string(),
                enabled: false,
                min_level: Some(NotifyLevel::All),
                url: "https://example.com/hook".to_string(),
                method: WebhookMethod::Post,
                headers: BTreeMap::new(),
            }],
        }
    }

    #[test]
    fn test_severity_ordering_and_level_filtering() {
        assert!(NotifySeverity::Success < NotifySeverity::Warning);
        assert!(NotifySeverity::Warning < NotifySeverity::Error);
        assert!(NotifySeverity::Error < NotifySeverity::Critical);

        assert!(level_allows(NotifyLevel::All, NotifySeverity::Success));
        assert!(level_allows(NotifyLevel::All, NotifySeverity::Critical));

        assert!(!level_allows(NotifyLevel::Warning, NotifySeverity::Success));
        assert!(level_allows(NotifyLevel::Warning, NotifySeverity::Warning));
        assert!(level_allows(NotifyLevel::Warning, NotifySeverity::Error));

        assert!(!level_allows(NotifyLevel::Error, NotifySeverity::Warning));
        assert!(level_allows(NotifyLevel::Error, NotifySeverity::Error));
        assert!(level_allows(NotifyLevel::Error, NotifySeverity::Critical));

        assert!(!level_allows(NotifyLevel::Critical, NotifySeverity::Error));
        assert!(level_allows(NotifyLevel::Critical, NotifySeverity::Critical));
    }

    #[test]
    fn test_redact_url_masks_telegram_token_and_query_secrets() {
        assert_eq!(
            redact_url("https://api.telegram.org/bot12345:AASECRET/sendMessage"),
            "https://api.telegram.org/bot***/sendMessage"
        );
        assert_eq!(
            redact_url("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc123&foo=bar"),
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=***&foo=***"
        );
        assert_eq!(
            redact_url("https://open.feishu.cn/open-apis/bot/v2/hook/secret-hook-id"),
            "https://open.feishu.cn/open-apis/bot/v2/hook/***"
        );
        assert_eq!(
            redact_url("https://oapi.dingtalk.com/robot/send?access_token=tok&timestamp=1&sign=sig"),
            "https://oapi.dingtalk.com/robot/send?access_token=***&timestamp=***&sign=***"
        );
    }

    #[test]
    fn test_notifier_fanout_and_per_channel_min_level_filtering() {
        let cfg = full_notify_cfg();
        let transport = MockTransport::ok_json(r#"{"ok":true,"code":0,"errcode":0}"#);
        let notifier = Notifier::new(&cfg, &transport)
            .with_sleep(noop_sleep)
            .with_shutdown_active(false);

        let names = |sev| -> Vec<String> {
            let mut res: Vec<String> = notifier
                .dispatch(&sample_event(sev))
                .into_iter()
                .map(|o| {
                    assert!(o.ok, "unexpected failure: {:?}", o.error);
                    o.channel_name
                })
                .collect();
            res.sort();
            res
        };

        assert_eq!(names(NotifySeverity::Success), vec!["ops-tg"]);
        assert_eq!(names(NotifySeverity::Warning), vec!["ops-feishu", "ops-tg"]);
        assert_eq!(names(NotifySeverity::Error), vec!["ops-feishu", "ops-tg", "ops-wecom"]);
        assert_eq!(
            names(NotifySeverity::Critical),
            vec!["ops-dt", "ops-feishu", "ops-tg", "ops-wecom"]
        );
    }

    #[test]
    fn test_notifier_retries_transient_5xx_429_timeout_and_stops_on_4xx_or_business_error() {
        let mut cfg = NotifyConfig {
            enabled: true,
            max_retries: 2,
            ..Default::default()
        };
        cfg.feishu.push(FeishuChannelConfig {
            name: "f1".to_string(),
            enabled: true,
            min_level: None,
            webhook_url: "https://open.feishu.cn/open-apis/bot/v2/hook/abc".to_string(),
            secret: String::new(),
            mention_all_on_error: false,
        });

        // 1. 500 -> Timeout -> 200 ok (3 attempts total, succeeds)
        let t1 = MockTransport::with_script(vec![
            Ok(HttpResponse { status: 500, body: "server err".to_string() }),
            Err(TransportError::Timeout("timed out".to_string())),
            Ok(HttpResponse { status: 200, body: r#"{"code":0}"#.to_string() }),
        ]);
        let outcomes = Notifier::new(&cfg, &t1)
            .with_sleep(noop_sleep)
            .with_shutdown_active(false)
            .dispatch(&sample_event(NotifySeverity::Error));
        assert_eq!(outcomes.len(), 1);
        assert!(outcomes[0].ok);
        assert_eq!(t1.recorded_requests().len(), 3);

        // 2. HTTP 200 business error -> 1 attempt only (no retry)
        let t2 = MockTransport::with_script(vec![Ok(HttpResponse {
            status: 200,
            body: r#"{"code":19021,"msg":"sign match fail"}"#.to_string(),
        })]);
        let outcomes2 = Notifier::new(&cfg, &t2)
            .with_sleep(noop_sleep)
            .with_shutdown_active(false)
            .dispatch(&sample_event(NotifySeverity::Error));
        assert!(!outcomes2[0].ok);
        assert_eq!(t2.recorded_requests().len(), 1);

        // 3. HTTP 400 -> 1 attempt only (no retry)
        let t3 = MockTransport::with_script(vec![Ok(HttpResponse {
            status: 400,
            body: "bad request".to_string(),
        })]);
        let outcomes3 = Notifier::new(&cfg, &t3)
            .with_sleep(noop_sleep)
            .with_shutdown_active(false)
            .dispatch(&sample_event(NotifySeverity::Error));
        assert!(!outcomes3[0].ok);
        assert_eq!(t3.recorded_requests().len(), 1);
    }

    #[test]
    fn test_notifier_shutdown_clamps_timeout_and_disables_retry() {
        let mut cfg = NotifyConfig {
            enabled: true,
            timeout_secs: 30,
            max_retries: 3,
            ..Default::default()
        };
        cfg.webhook.push(WebhookChannelConfig {
            name: "wh".to_string(),
            enabled: true,
            min_level: None,
            url: "https://example.com/hook".to_string(),
            method: WebhookMethod::Post,
            headers: BTreeMap::new(),
        });

        let transport = MockTransport::with_script(vec![Ok(HttpResponse {
            status: 500,
            body: "err".to_string(),
        })]);
        let outcomes = Notifier::new(&cfg, &transport)
            .with_sleep(noop_sleep)
            .with_shutdown_active(true)
            .dispatch(&sample_event(NotifySeverity::Error));
        assert_eq!(outcomes.len(), 1);
        assert!(!outcomes[0].ok);
        let reqs = transport.recorded_requests();
        assert_eq!(reqs.len(), 1, "retries must be disabled during shutdown");
        assert_eq!(reqs[0].timeout_secs, 10, "timeout must be clamped to <= 10s during shutdown");

        // Success events are skipped during shutdown
        let transport2 = MockTransport::ok_json("ok");
        let outcomes2 = Notifier::new(&cfg, &transport2)
            .with_sleep(noop_sleep)
            .with_shutdown_active(true)
            .dispatch(&sample_event(NotifySeverity::Success));
        assert!(outcomes2.is_empty());
    }

    #[test]
    fn test_notifier_wecom_secondary_mention_only_fires_after_primary_succeeds() {
        let mut cfg = NotifyConfig {
            enabled: true,
            max_retries: 0,
            ..Default::default()
        };
        cfg.wecom.push(WecomChannelConfig {
            name: "wc".to_string(),
            enabled: true,
            min_level: None,
            webhook_url: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=SECRET_K".to_string(),
            mention_all_on_error: true,
        });

        // Primary fails permanently -> secondary never fires
        let t_fail = MockTransport::with_script(vec![Ok(HttpResponse {
            status: 200,
            body: r#"{"errcode":93000,"errmsg":"invalid"}"#.to_string(),
        })]);
        let o1 = Notifier::new(&cfg, &t_fail)
            .with_sleep(noop_sleep)
            .with_shutdown_active(false)
            .dispatch(&sample_event(NotifySeverity::Error));
        assert!(!o1[0].ok);
        assert_eq!(t_fail.recorded_requests().len(), 1);

        // Primary succeeds -> secondary @all fires
        let t_ok = MockTransport::with_script(vec![
            Ok(HttpResponse { status: 200, body: r#"{"errcode":0}"#.to_string() }),
            Ok(HttpResponse { status: 200, body: r#"{"errcode":0}"#.to_string() }),
        ]);
        let o2 = Notifier::new(&cfg, &t_ok)
            .with_sleep(noop_sleep)
            .with_shutdown_active(false)
            .dispatch(&sample_event(NotifySeverity::Error));
        assert!(o2[0].ok);
        assert_eq!(t_ok.recorded_requests().len(), 2);
    }

    #[test]
    fn test_notifier_redacts_secrets_in_error_outcomes() {
        let mut cfg = full_notify_cfg();
        cfg.max_retries = 0;
        let transport = MockTransport::failing(TransportError::Network(
            "failed connecting to https://api.telegram.org/bot12345:SUPER_SECRET_BOT_TOKEN/sendMessage and https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=WECOM_SECRET_KEY".to_string(),
        ));
        let outcomes = Notifier::new(&cfg, &transport)
            .with_sleep(noop_sleep)
            .with_shutdown_active(false)
            .dispatch(&sample_event(NotifySeverity::Critical));
        assert!(!outcomes.is_empty());
        for o in outcomes {
            assert!(!o.ok);
            let err = o.error.unwrap();
            assert!(!err.contains("SUPER_SECRET_BOT_TOKEN"), "leaked telegram token: {err}");
            assert!(!err.contains("WECOM_SECRET_KEY"), "leaked wecom key: {err}");
            assert!(!err.contains("DT_SECRET_TOK"), "leaked dingtalk token: {err}");
        }
    }

    #[test]
    fn test_dispatch_test_bypasses_min_level_and_supports_channel_filter() {
        let cfg = full_notify_cfg();
        let transport = MockTransport::ok_json(r#"{"ok":true,"code":0,"errcode":0}"#);
        let notifier = Notifier::new(&cfg, &transport)
            .with_sleep(noop_sleep)
            .with_shutdown_active(false);

        // Success event sent to min_level = Critical channel via --channel ops-dt
        let outcomes = notifier
            .dispatch_test(&sample_event(NotifySeverity::Success), Some("OPS-DT"))
            .unwrap();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].channel_name, "ops-dt");
        assert!(outcomes[0].ok);

        // Unknown channel -> Err
        assert!(notifier
            .dispatch_test(&sample_event(NotifySeverity::Success), Some("nonexistent"))
            .is_err());

        // Disabled notify -> Err
        let mut disabled = cfg.clone();
        disabled.enabled = false;
        assert!(Notifier::new(&disabled, &transport)
            .dispatch_test(&sample_event(NotifySeverity::Success), None)
            .is_err());
    }

    #[test]
    fn test_redact_error_text_preserves_ureq_cause_and_redacts_https_before_http_and_socks5() {
        // 1. ureq formats "{url}: {kind}: {message}" — must preserve ": Io: timed out" while masking key=
        let wecom_err = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=SECRET_KEY: Io: operation timed out";
        let scrubbed_wecom = redact_error_text(wecom_err, "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=SECRET_KEY", &[]);
        assert!(!scrubbed_wecom.contains("SECRET_KEY"), "{scrubbed_wecom}");
        assert!(scrubbed_wecom.contains("operation timed out"), "error cause erased: {scrubbed_wecom}");

        let feishu_err = "https://open.feishu.cn/open-apis/bot/v2/hook/HOOK_SECRET: Connection Failed: refused";
        let scrubbed_feishu = redact_error_text(feishu_err, "https://open.feishu.cn/open-apis/bot/v2/hook/HOOK_SECRET", &[]);
        assert!(!scrubbed_feishu.contains("HOOK_SECRET"), "{scrubbed_feishu}");
        assert!(scrubbed_feishu.contains("Connection Failed: refused"), "error cause erased: {scrubbed_feishu}");

        // 2. https:// appearing BEFORE http:// in same error text must BOTH be redacted (no short-circuit bypass)
        let mixed = "target https://api.telegram.org/bot123:TG_SECRET/sendMessage via proxy http://user:PROXY_PASS@127.0.0.1:7890";
        let scrubbed_mixed = redact_error_text(mixed, "", &[]);
        assert!(!scrubbed_mixed.contains("TG_SECRET"), "https URL bypassed redaction: {scrubbed_mixed}");
        assert!(!scrubbed_mixed.contains("PROXY_PASS"), "proxy password leaked: {scrubbed_mixed}");

        // 3. socks5:// userinfo credentials must also be redacted
        let socks_err = "proxy socks5://alice:SOCKS_PASS@127.0.0.1:1080 failed";
        let scrubbed_socks = redact_error_text(socks_err, "", &[]);
        assert!(!scrubbed_socks.contains("SOCKS_PASS"), "socks5 password leaked: {scrubbed_socks}");
    }

    #[test]
    fn test_notifier_clamps_unvalidated_bounds_skips_invalid_channels_and_stops_retry_on_mid_backoff_shutdown() {
        // 1. Unvalidated NotifyConfig (e.g. from doctor on broken config): clamps timeout/retries and skips empty-URL channels
        let mut bad_cfg = NotifyConfig {
            enabled: true,
            timeout_secs: 99999,
            max_retries: 99,
            retry_base_delay_secs: 9999,
            ..Default::default()
        };
        bad_cfg.feishu.push(FeishuChannelConfig {
            name: "empty-url".to_string(),
            enabled: true,
            min_level: None,
            webhook_url: String::new(),
            secret: String::new(),
            mention_all_on_error: false,
        });
        bad_cfg.webhook.push(WebhookChannelConfig {
            name: "valid-wh".to_string(),
            enabled: true,
            min_level: None,
            url: "https://example.com/hook".to_string(),
            method: WebhookMethod::Post,
            headers: BTreeMap::new(),
        });
        let t1 = MockTransport::with_script(vec![
            Ok(HttpResponse { status: 500, body: "err".to_string() }),
            Ok(HttpResponse { status: 500, body: "err".to_string() }),
            Ok(HttpResponse { status: 500, body: "err".to_string() }),
            Ok(HttpResponse { status: 500, body: "err".to_string() }),
            Ok(HttpResponse { status: 500, body: "err".to_string() }),
            Ok(HttpResponse { status: 500, body: "err".to_string() }),
            Ok(HttpResponse { status: 500, body: "err".to_string() }),
        ]);
        let outcomes = Notifier::new(&bad_cfg, &t1)
            .with_sleep(noop_sleep)
            .with_shutdown_active(false)
            .dispatch(&sample_event(NotifySeverity::Error));
        // Only valid-wh runs; empty-url skipped; retries clamped to <= 5 (max 6 attempts); timeout clamped to <= 120
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].channel_name, "valid-wh");
        let reqs = t1.recorded_requests();
        assert_eq!(reqs.len(), 6, "max_retries must be clamped to 5 (6 attempts)");
        assert_eq!(reqs[0].timeout_secs, 120, "timeout_secs must be clamped to 120");

        // 2. Shutdown requested mid-backoff must abort remaining retries immediately
        let shutdown_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag_for_check = std::sync::Arc::clone(&shutdown_flag);
        let t2 = MockTransport::with_script(vec![
            Ok(HttpResponse { status: 500, body: "err1".to_string() }),
            Ok(HttpResponse { status: 500, body: "err2".to_string() }),
            Ok(HttpResponse { status: 200, body: "ok".to_string() }),
        ]);
        // Deliver with a sleep callback that flips shutdown during the first backoff
        let cfg2 = NotifyConfig {
            enabled: true,
            max_retries: 3,
            retry_base_delay_secs: 1,
            webhook: vec![WebhookChannelConfig {
                name: "wh".to_string(),
                enabled: true,
                min_level: None,
                url: "https://example.com/hook".to_string(),
                method: WebhookMethod::Post,
                headers: BTreeMap::new(),
            }],
            ..Default::default()
        };
        let flag_for_sleep = std::sync::Arc::clone(&shutdown_flag);
        let built_req = webhook::build_request(&cfg2.webhook[0], &sample_event(NotifySeverity::Error), NotifyLocale::Zh, 15, None);
        let res = deliver_single_request(
            &move || built_req.clone(),
            webhook::check_response,
            &t2,
            3,
            1,
            &move |_| {
                flag_for_sleep.store(true, std::sync::atomic::Ordering::SeqCst);
            },
            &move || flag_for_check.load(std::sync::atomic::Ordering::SeqCst),
            &[],
        );
        assert!(res.is_err());
        assert_eq!(t2.recorded_requests().len(), 1, "mid-backoff shutdown must stop further retries");
    }

    #[test]
    fn test_webhook_short_non_secret_header_does_not_corrupt_http_status_in_error() {
        let mut headers = BTreeMap::new();
        headers.insert("Priority".to_string(), "5".to_string());
        headers.insert("Tags".to_string(), "warning".to_string());
        headers.insert("Authorization".to_string(), "Bearer SUPER_SECRET_TOKEN_XYZ".to_string());

        let cfg = NotifyConfig {
            enabled: true,
            max_retries: 0,
            webhook: vec![WebhookChannelConfig {
                name: "ntfy".to_string(),
                enabled: true,
                min_level: None,
                url: "https://ntfy.example.com/vault".to_string(),
                method: WebhookMethod::Post,
                headers,
            }],
            ..Default::default()
        };
        let t = MockTransport::with_script(vec![Ok(HttpResponse {
            status: 502,
            body: "Bad Gateway (token=Bearer SUPER_SECRET_TOKEN_XYZ)".to_string(),
        })]);
        let outcomes = Notifier::new(&cfg, &t)
            .with_sleep(noop_sleep)
            .with_shutdown_active(false)
            .dispatch(&sample_event(NotifySeverity::Error));
        assert_eq!(outcomes.len(), 1);
        assert!(!outcomes[0].ok);
        let err = outcomes[0].error.as_deref().unwrap();
        assert!(err.contains("HTTP 502"), "non-secret header 'Priority=5' mangled HTTP 502: {err}");
        assert!(!err.contains("SUPER_SECRET_TOKEN_XYZ"), "Authorization header leaked: {err}");
    }
}
