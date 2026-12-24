use std::fmt::Write as _;

use base64::Engine;
use hmac::{Hmac, Mac};
use serde_json::json;
use sha2::Sha256;

use crate::config::{DingtalkChannelConfig, NotifyLocale};
use crate::notify::format::{build_rendered_message, render_markdown_with_budget};
use crate::notify::{
    classify_http_status, DeliveryError, HttpRequest, HttpResponse, NotificationEvent,
    NotifySeverity,
};

const DINGTALK_MAX_BYTES: usize = 4000;

/// Computes DingTalk robot webhook signature:
/// `base64(HMAC-SHA256(key = secret, data = "{timestamp_ms}\n{secret}"))`.
pub fn compute_dingtalk_sign(timestamp_ms: i64, secret: &str) -> String {
    let string_to_sign = format!("{timestamp_ms}\n{secret}");
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(string_to_sign.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
}

/// Percent-encodes a query parameter value according to RFC 3986 unreserved characters.
pub fn percent_encode_query_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

pub fn build_request_at(
    cfg: &DingtalkChannelConfig,
    event: &NotificationEvent,
    locale: NotifyLocale,
    timeout_secs: u64,
    effective_proxy: Option<String>,
    timestamp_ms: i64,
) -> HttpRequest {
    let rendered = build_rendered_message(event, locale);
    let at_all = cfg.mention_all_on_error && event.severity >= NotifySeverity::Error;
    let mention_prefix = if at_all { Some("@所有人") } else { None };
    let text = render_markdown_with_budget(event, locale, DINGTALK_MAX_BYTES, mention_prefix);

    let base_url = cfg.webhook_url.trim();
    let secret = cfg.secret.trim();
    let url = if !secret.is_empty() {
        let sign = compute_dingtalk_sign(timestamp_ms, secret);
        let encoded_sign = percent_encode_query_value(&sign);
        let (before_frag, frag) = match base_url.split_once('#') {
            Some((b, f)) => (b, Some(f)),
            None => (base_url, None),
        };
        let sep = if before_frag.contains('?') { '&' } else { '?' };
        match frag {
            Some(f) => format!("{before_frag}{sep}timestamp={timestamp_ms}&sign={encoded_sign}#{f}"),
            None => format!("{before_frag}{sep}timestamp={timestamp_ms}&sign={encoded_sign}"),
        }
    } else {
        base_url.to_string()
    };

    let payload = json!({
        "msgtype": "markdown",
        "markdown": {
            "title": rendered.title,
            "text": text
        },
        "at": {
            "isAtAll": at_all
        }
    });

    HttpRequest {
        method: "POST".to_string(),
        url,
        headers: vec![(
            "Content-Type".to_string(),
            "application/json; charset=utf-8".to_string(),
        )],
        body: payload.to_string(),
        timeout_secs,
        proxy: effective_proxy,
    }
}

pub fn build_request(
    cfg: &DingtalkChannelConfig,
    event: &NotificationEvent,
    locale: NotifyLocale,
    timeout_secs: u64,
    effective_proxy: Option<String>,
) -> HttpRequest {
    build_request_at(
        cfg,
        event,
        locale,
        timeout_secs,
        effective_proxy,
        chrono::Utc::now().timestamp_millis(),
    )
}

pub fn check_response(resp: &HttpResponse) -> Result<(), DeliveryError> {
    classify_http_status(resp, "DingTalk")?;
    let val: serde_json::Value = serde_json::from_str(&resp.body).map_err(|err| {
        DeliveryError::Permanent(format!("DingTalk returned invalid JSON response: {err}"))
    })?;
    if val.get("errcode").and_then(|v| v.as_i64()) == Some(0) {
        Ok(())
    } else {
        let code = val.get("errcode").and_then(|v| v.as_i64()).unwrap_or(-1);
        let msg = val
            .get("errmsg")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown DingTalk error");
        Err(DeliveryError::Permanent(format!(
            "DingTalk API error (errcode {code}): {msg}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    use crate::config::StorageMode;
    use crate::notify::{NotifyCommand, NotifySeverity};
    use crate::platform::TargetOs;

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

    #[test]
    fn test_dingtalk_hmac_sign_and_url_query_handling() {
        let mut mac = Hmac::<Sha256>::new_from_slice(b"SECdemo").unwrap();
        mac.update(b"1700000000000\nSECdemo");
        let expected_sign = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
        assert_eq!(compute_dingtalk_sign(1700000000000, "SECdemo"), expected_sign);
        assert_eq!(percent_encode_query_value("a+b/c="), "a%2Bb%2Fc%3D");

        // URL with existing ?query
        let cfg = DingtalkChannelConfig {
            name: "ops-dt".to_string(),
            enabled: true,
            min_level: None,
            webhook_url: "https://oapi.dingtalk.com/robot/send?access_token=abc".to_string(),
            secret: "SECdemo".to_string(),
            mention_all_on_error: true,
        };
        let req = build_request_at(&cfg, &sample_event(NotifySeverity::Error), NotifyLocale::Zh, 15, None, 1700000000000);
        assert!(req.url.starts_with("https://oapi.dingtalk.com/robot/send?access_token=abc&timestamp=1700000000000&sign="), "url={}", req.url);
        let j: serde_json::Value = serde_json::from_str(&req.body).unwrap();
        assert_eq!(j["msgtype"], "markdown");
        assert_eq!(j["at"]["isAtAll"], true);
        let text = j["markdown"]["text"].as_str().unwrap();
        assert!(text.contains("@所有人"));
        assert!(text.len() <= 4000);

        // URL without ?query
        let mut cfg_no_q = cfg.clone();
        cfg_no_q.webhook_url = "https://proxy.example.com/dingtalk".to_string();
        let req2 = build_request_at(&cfg_no_q, &sample_event(NotifySeverity::Warning), NotifyLocale::En, 15, None, 1700000000000);
        assert!(req2.url.starts_with("https://proxy.example.com/dingtalk?timestamp=1700000000000&sign="), "url={}", req2.url);
        let j2: serde_json::Value = serde_json::from_str(&req2.body).unwrap();
        assert_eq!(j2["at"]["isAtAll"], false);

        // URL with #fragment preserves fragment after query string
        let mut cfg_frag = cfg.clone();
        cfg_frag.webhook_url = "https://oapi.dingtalk.com/robot/send?access_token=abc#frag".to_string();
        let req3 = build_request_at(&cfg_frag, &sample_event(NotifySeverity::Error), NotifyLocale::Zh, 15, None, 1700000000000);
        assert!(req3.url.ends_with("#frag"), "fragment lost: {}", req3.url);
        assert!(req3.url.contains("&timestamp=1700000000000&sign="), "url={}", req3.url);
    }

    #[test]
    fn test_dingtalk_response_classification() {
        assert!(check_response(&HttpResponse { status: 200, body: r#"{"errcode":0,"errmsg":"ok"}"#.to_string() }).is_ok());
        assert!(matches!(
            check_response(&HttpResponse { status: 200, body: r#"{"errcode":310000,"errmsg":"sign not match"}"#.to_string() }),
            Err(DeliveryError::Permanent(_))
        ));
        assert!(matches!(
            check_response(&HttpResponse { status: 429, body: "rate limit".to_string() }),
            Err(DeliveryError::Retryable(_))
        ));
    }
}
