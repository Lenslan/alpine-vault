pub mod dingtalk;
pub mod feishu;
pub mod format;
pub mod remediation;
pub mod telegram;
pub mod webhook;
pub mod wecom;

use serde::{Deserialize, Serialize};

use crate::config::{NotifyLevel, StorageMode};
use crate::platform::TargetOs;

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryError {
    Retryable(String),
    Permanent(String),
}

pub(crate) fn classify_http_status(resp: &HttpResponse, platform: &str) -> Result<(), DeliveryError> {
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

    // Split scheme://authority from path so we can redact userinfo & path tokens safely.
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
