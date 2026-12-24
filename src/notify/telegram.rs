use serde_json::json;

use crate::config::{NotifyLocale, TelegramChannelConfig};
use crate::notify::format::render_telegram_html;
use crate::notify::{
    classify_http_status, DeliveryError, HttpRequest, HttpResponse, NotificationEvent,
    NotifySeverity,
};

const TELEGRAM_MAX_CHARS: usize = 3800;

pub fn build_request(
    cfg: &TelegramChannelConfig,
    event: &NotificationEvent,
    locale: NotifyLocale,
    timeout_secs: u64,
    effective_proxy: Option<String>,
) -> HttpRequest {
    let base = cfg.api_base_url.trim().trim_end_matches('/');
    let url = format!("{base}/bot{}/sendMessage", cfg.bot_token.trim());
    let text = render_telegram_html(event, locale, TELEGRAM_MAX_CHARS);
    // `disable_notification` only silences Success/Warning; Error/Critical always alert loudly.
    let silent = cfg.disable_notification && event.severity < NotifySeverity::Error;

    let mut payload = json!({
        "chat_id": cfg.chat_id.trim(),
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": true,
        "disable_notification": silent,
    });
    if cfg.message_thread_id > 0 {
        if let Some(map) = payload.as_object_mut() {
            map.insert("message_thread_id".to_string(), json!(cfg.message_thread_id));
        }
    }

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

pub fn check_response(resp: &HttpResponse) -> Result<(), DeliveryError> {
    classify_http_status(resp, "Telegram")?;
    let val: serde_json::Value = serde_json::from_str(&resp.body).map_err(|err| {
        DeliveryError::Permanent(format!("Telegram returned invalid JSON response: {err}"))
    })?;
    if val.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        Ok(())
    } else {
        let desc = val
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown Telegram API error");
        Err(DeliveryError::Permanent(format!("Telegram API error: {desc}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
            failed_stage: Some("stage4_restic_backup".to_string()),
            completed_stages: vec![],
            snapshot_id: None,
            local_snapshot_safe: None,
            services_resumed: Some(true),
            service_resume_error: None,
            cloud_sync_status: None,
            uploaded_files: 0,
            uploaded_bytes: 0,
            deleted_files: 0,
            error: Some("err <tag> & detail".to_string()),
            warnings: vec![],
            check_items: vec![],
            remediations: vec!["alpine-vault doctor".to_string()],
            is_test: false,
        }
    }

    #[test]
    fn test_telegram_build_request_html_escaping_thread_and_silent_override() {
        let cfg = TelegramChannelConfig {
            name: "ops-tg".to_string(),
            enabled: true,
            min_level: None,
            bot_token: "12345:TOKEN".to_string(),
            chat_id: "-100999".to_string(),
            message_thread_id: 77,
            api_base_url: "https://tg.proxy.example/".to_string(),
            proxy: String::new(),
            disable_notification: true,
        };

        let warn_req = build_request(&cfg, &sample_event(NotifySeverity::Warning), NotifyLocale::Zh, 15, None);
        assert_eq!(warn_req.url, "https://tg.proxy.example/bot12345:TOKEN/sendMessage");
        let warn_json: serde_json::Value = serde_json::from_str(&warn_req.body).unwrap();
        assert_eq!(warn_json["chat_id"], "-100999");
        assert_eq!(warn_json["parse_mode"], "HTML");
        assert_eq!(warn_json["disable_web_page_preview"], true);
        assert_eq!(warn_json["message_thread_id"], 77);
        assert_eq!(warn_json["disable_notification"], true);
        let text = warn_json["text"].as_str().unwrap();
        assert!(text.contains("&lt;tag&gt; &amp; detail"));
        assert!(text.chars().count() <= 3800);

        // Error/Critical must override disable_notification to false
        let err_req = build_request(&cfg, &sample_event(NotifySeverity::Error), NotifyLocale::Zh, 15, None);
        let err_json: serde_json::Value = serde_json::from_str(&err_req.body).unwrap();
        assert_eq!(err_json["disable_notification"], false);

        // message_thread_id == 0 must be omitted
        let mut cfg_no_thread = cfg.clone();
        cfg_no_thread.message_thread_id = 0;
        let req2 = build_request(&cfg_no_thread, &sample_event(NotifySeverity::Success), NotifyLocale::En, 15, None);
        let json2: serde_json::Value = serde_json::from_str(&req2.body).unwrap();
        assert!(json2.get("message_thread_id").is_none());
    }

    #[test]
    fn test_telegram_response_classification() {
        assert!(check_response(&HttpResponse { status: 200, body: r#"{"ok":true,"result":{}}"#.to_string() }).is_ok());
        assert!(matches!(
            check_response(&HttpResponse { status: 200, body: r#"{"ok":false,"description":"Bad Request: chat not found"}"#.to_string() }),
            Err(DeliveryError::Permanent(_))
        ));
        assert!(matches!(
            check_response(&HttpResponse { status: 429, body: r#"{"ok":false,"description":"Too Many Requests"}"#.to_string() }),
            Err(DeliveryError::Retryable(_))
        ));
        assert!(matches!(
            check_response(&HttpResponse { status: 502, body: "bad gateway".to_string() }),
            Err(DeliveryError::Retryable(_))
        ));
        assert!(matches!(
            check_response(&HttpResponse { status: 401, body: r#"{"ok":false,"description":"Unauthorized"}"#.to_string() }),
            Err(DeliveryError::Permanent(_))
        ));
    }
}
