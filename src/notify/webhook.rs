use serde_json::json;

use crate::config::{NotifyLocale, WebhookChannelConfig};
use crate::notify::format::{build_rendered_message, render_plain_summary};
use crate::notify::{
    classify_http_status, DeliveryError, HttpRequest, HttpResponse, NotificationEvent,
};

const WEBHOOK_SUMMARY_MAX_BYTES: usize = 8000;

pub fn build_request(
    cfg: &WebhookChannelConfig,
    event: &NotificationEvent,
    locale: NotifyLocale,
    timeout_secs: u64,
    effective_proxy: Option<String>,
) -> HttpRequest {
    let rendered = build_rendered_message(event, locale);
    let summary_text = render_plain_summary(event, locale, WEBHOOK_SUMMARY_MAX_BYTES);

    let mut headers: Vec<(String, String)> = Vec::with_capacity(cfg.headers.len() + 1);
    let mut has_content_type = false;
    for (k, v) in &cfg.headers {
        if k.eq_ignore_ascii_case("content-type") {
            has_content_type = true;
        }
        headers.push((k.clone(), v.clone()));
    }
    if !has_content_type {
        headers.push((
            "Content-Type".to_string(),
            "application/json; charset=utf-8".to_string(),
        ));
    }

    let payload = json!({
        "schema_version": 1,
        "title": rendered.title,
        "summary_text": summary_text,
        "event": event,
    });

    HttpRequest {
        method: cfg.method.as_str().to_string(),
        url: cfg.url.trim().to_string(),
        headers,
        body: payload.to_string(),
        timeout_secs,
        proxy: effective_proxy,
    }
}

pub fn check_response(resp: &HttpResponse) -> Result<(), DeliveryError> {
    classify_http_status(resp, "Webhook")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use crate::config::{StorageMode, WebhookMethod};
    use crate::notify::{NotifyCommand, NotifySeverity};
    use crate::platform::TargetOs;

    fn sample_event() -> NotificationEvent {
        NotificationEvent {
            command: NotifyCommand::Backup,
            severity: NotifySeverity::Error,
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
    fn test_webhook_schema_v1_method_and_headers() {
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), "Bearer tok123".to_string());
        let cfg = WebhookChannelConfig {
            name: "custom".to_string(),
            enabled: true,
            min_level: None,
            url: "https://example.com/hooks".to_string(),
            method: WebhookMethod::Put,
            headers,
        };
        let req = build_request(&cfg, &sample_event(), NotifyLocale::En, 15, None);
        assert_eq!(req.method, "PUT");
        assert_eq!(req.url, "https://example.com/hooks");
        assert!(req.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.contains("application/json")));
        assert!(req.headers.iter().any(|(k, v)| k == "Authorization" && v == "Bearer tok123"));
        let j: serde_json::Value = serde_json::from_str(&req.body).unwrap();
        assert_eq!(j["schema_version"], 1);
        assert!(j["title"].as_str().unwrap().contains("[alpine-vault]"));
        assert!(j["summary_text"].as_str().unwrap().contains("alpine-vault sync"));
        assert_eq!(j["event"]["host_id"], "alpine-nas");
        assert_eq!(j["event"]["severity"], "error");
    }

    #[test]
    fn test_webhook_response_classification() {
        assert!(check_response(&HttpResponse { status: 200, body: "ok".to_string() }).is_ok());
        assert!(check_response(&HttpResponse { status: 204, body: String::new() }).is_ok());
        assert!(matches!(check_response(&HttpResponse { status: 429, body: "slow down".to_string() }), Err(DeliveryError::Retryable(_))));
        assert!(matches!(check_response(&HttpResponse { status: 500, body: "err".to_string() }), Err(DeliveryError::Retryable(_))));
        assert!(matches!(check_response(&HttpResponse { status: 403, body: "forbidden".to_string() }), Err(DeliveryError::Permanent(_))));
    }
}
