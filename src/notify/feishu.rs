use base64::Engine;
use hmac::{Hmac, Mac};
use serde_json::json;
use sha2::Sha256;

use crate::config::{FeishuChannelConfig, NotifyLocale};
use crate::notify::format::{build_rendered_message, render_markdown_with_budget};
use crate::notify::{
    classify_http_status, DeliveryError, HttpRequest, HttpResponse, NotificationEvent,
    NotifySeverity,
};

const FEISHU_MAX_BYTES: usize = 6000;

/// Computes Feishu custom bot webhook signature:
/// `base64(HMAC-SHA256(key = "{timestamp_secs}\n{secret}", data = ""))`.
pub fn compute_feishu_sign(timestamp_secs: i64, secret: &str) -> String {
    let string_to_sign = format!("{timestamp_secs}\n{secret}");
    let mut mac =
        Hmac::<Sha256>::new_from_slice(string_to_sign.as_bytes()).expect("HMAC accepts any key size");
    mac.update(b"");
    base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
}

fn card_template_color(severity: NotifySeverity) -> &'static str {
    match severity {
        NotifySeverity::Success => "green",
        NotifySeverity::Warning => "orange",
        NotifySeverity::Error => "red",
        NotifySeverity::Critical => "carmine",
    }
}

pub fn build_request_at(
    cfg: &FeishuChannelConfig,
    event: &NotificationEvent,
    locale: NotifyLocale,
    timeout_secs: u64,
    effective_proxy: Option<String>,
    timestamp_secs: i64,
) -> HttpRequest {
    let rendered = build_rendered_message(event, locale);
    let mention_prefix = if cfg.mention_all_on_error && event.severity >= NotifySeverity::Error {
        Some("<at id=all></at>")
    } else {
        None
    };
    let md_content =
        render_markdown_with_budget(event, locale, FEISHU_MAX_BYTES, mention_prefix);

    let mut payload = json!({
        "msg_type": "interactive",
        "card": {
            "config": {
                "wide_screen_mode": true
            },
            "header": {
                "title": {
                    "tag": "plain_text",
                    "content": rendered.title
                },
                "template": card_template_color(event.severity)
            },
            "elements": [
                {
                    "tag": "markdown",
                    "content": md_content
                }
            ]
        }
    });

    let secret = cfg.secret.trim();
    if !secret.is_empty() {
        let sign = compute_feishu_sign(timestamp_secs, secret);
        if let Some(map) = payload.as_object_mut() {
            map.insert("timestamp".to_string(), json!(timestamp_secs.to_string()));
            map.insert("sign".to_string(), json!(sign));
        }
    }

    HttpRequest {
        method: "POST".to_string(),
        url: cfg.webhook_url.trim().to_string(),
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
    cfg: &FeishuChannelConfig,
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
        chrono::Utc::now().timestamp(),
    )
}

pub fn check_response(resp: &HttpResponse) -> Result<(), DeliveryError> {
    classify_http_status(resp, "Feishu")?;
    let val: serde_json::Value = serde_json::from_str(&resp.body).map_err(|err| {
        DeliveryError::Permanent(format!("Feishu returned invalid JSON response: {err}"))
    })?;
    let code_ok = val.get("code").and_then(|v| v.as_i64()) == Some(0)
        || val.get("StatusCode").and_then(|v| v.as_i64()) == Some(0);
    if code_ok {
        Ok(())
    } else {
        let code = val
            .get("code")
            .or_else(|| val.get("StatusCode"))
            .and_then(|v| v.as_i64())
            .unwrap_or(-1);
        let msg = val
            .get("msg")
            .or_else(|| val.get("StatusMessage"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown Feishu error");
        Err(DeliveryError::Permanent(format!(
            "Feishu API error (code {code}): {msg}"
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
    fn test_feishu_hmac_signature_known_vector() {
        let mut mac = Hmac::<Sha256>::new_from_slice(b"1599360473\ndemo-secret").unwrap();
        mac.update(b"");
        let expected = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
        assert_eq!(compute_feishu_sign(1599360473, "demo-secret"), expected);
    }

    #[test]
    fn test_feishu_card_colors_signing_and_mention_all() {
        let cfg = FeishuChannelConfig {
            name: "ops-feishu".to_string(),
            enabled: true,
            min_level: None,
            webhook_url: "https://open.feishu.cn/open-apis/bot/v2/hook/abc".to_string(),
            secret: "demo-secret".to_string(),
            mention_all_on_error: true,
        };

        for (sev, expected_color, should_at_all) in [
            (NotifySeverity::Success, "green", false),
            (NotifySeverity::Warning, "orange", false),
            (NotifySeverity::Error, "red", true),
            (NotifySeverity::Critical, "carmine", true),
        ] {
            let req = build_request_at(&cfg, &sample_event(sev), NotifyLocale::Zh, 15, None, 1599360473);
            let json: serde_json::Value = serde_json::from_str(&req.body).unwrap();
            assert_eq!(json["msg_type"], "interactive");
            assert_eq!(json["timestamp"], "1599360473");
            assert_eq!(json["sign"], compute_feishu_sign(1599360473, "demo-secret"));
            assert_eq!(json["card"]["header"]["template"], expected_color);
            let md = json["card"]["elements"][0]["content"].as_str().unwrap();
            assert_eq!(md.contains("<at id=all></at>"), should_at_all, "sev={sev:?} md={md}");
            assert!(md.len() <= 6000);
        }

        // Without secret, timestamp & sign are omitted
        let mut no_sec = cfg.clone();
        no_sec.secret.clear();
        let req = build_request_at(&no_sec, &sample_event(NotifySeverity::Success), NotifyLocale::En, 15, None, 1599360473);
        let json: serde_json::Value = serde_json::from_str(&req.body).unwrap();
        assert!(json.get("timestamp").is_none());
        assert!(json.get("sign").is_none());
    }

    #[test]
    fn test_feishu_response_classification() {
        assert!(check_response(&HttpResponse { status: 200, body: r#"{"code":0,"msg":"success"}"#.to_string() }).is_ok());
        assert!(check_response(&HttpResponse { status: 200, body: r#"{"StatusCode":0,"StatusMessage":"success"}"#.to_string() }).is_ok());
        assert!(matches!(
            check_response(&HttpResponse { status: 200, body: r#"{"code":19021,"msg":"sign match fail"}"#.to_string() }),
            Err(DeliveryError::Permanent(_))
        ));
        assert!(matches!(
            check_response(&HttpResponse { status: 500, body: "internal error".to_string() }),
            Err(DeliveryError::Retryable(_))
        ));
        assert!(matches!(
            check_response(&HttpResponse { status: 429, body: "rate limited".to_string() }),
            Err(DeliveryError::Retryable(_))
        ));
    }
}
