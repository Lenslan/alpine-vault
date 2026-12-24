use serde_json::json;

use crate::config::{NotifyLocale, WecomChannelConfig};
use crate::notify::format::{build_rendered_message, render_markdown_with_title_override};
use crate::notify::{
    classify_http_status, DeliveryError, HttpRequest, HttpResponse, NotificationEvent,
    NotifySeverity,
};

const WECOM_MAX_BYTES: usize = 3800;

fn wecom_color_tag(severity: NotifySeverity) -> &'static str {
    match severity {
        NotifySeverity::Success => "info",
        NotifySeverity::Warning => "comment",
        NotifySeverity::Error | NotifySeverity::Critical => "warning",
    }
}

pub fn build_requests(
    cfg: &WecomChannelConfig,
    event: &NotificationEvent,
    locale: NotifyLocale,
    timeout_secs: u64,
    effective_proxy: Option<String>,
) -> Vec<HttpRequest> {
    let rendered = build_rendered_message(event, locale);
    let color = wecom_color_tag(event.severity);
    let colored_title = format!("<font color=\"{color}\">**{}**</font>", rendered.title);
    let content = render_markdown_with_title_override(
        event,
        locale,
        WECOM_MAX_BYTES,
        None,
        Some(&colored_title),
    );

    let url = cfg.webhook_url.trim().to_string();
    let headers = vec![(
        "Content-Type".to_string(),
        "application/json; charset=utf-8".to_string(),
    )];

    let mut requests = vec![HttpRequest {
        method: "POST".to_string(),
        url: url.clone(),
        headers: headers.clone(),
        body: json!({
            "msgtype": "markdown",
            "markdown": {
                "content": content
            }
        })
        .to_string(),
        timeout_secs,
        proxy: effective_proxy.clone(),
    }];

    // WeCom `markdown` messages do not support `mentioned_list`; emit a minimal follow-up
    // `text` message with `mentioned_list: ["@all"]` on Error/Critical when enabled.
    if cfg.mention_all_on_error && event.severity >= NotifySeverity::Error {
        let ping_text = if locale == NotifyLocale::Zh {
            format!("{}（请立即查看上方详细告警）", rendered.title)
        } else {
            format!("{} (see detailed alert above)", rendered.title)
        };
        requests.push(HttpRequest {
            method: "POST".to_string(),
            url,
            headers,
            body: json!({
                "msgtype": "text",
                "text": {
                    "content": ping_text,
                    "mentioned_list": ["@all"]
                }
            })
            .to_string(),
            timeout_secs,
            proxy: effective_proxy,
        });
    }

    requests
}

pub fn check_response(resp: &HttpResponse) -> Result<(), DeliveryError> {
    classify_http_status(resp, "WeCom")?;
    let val: serde_json::Value = serde_json::from_str(&resp.body).map_err(|err| {
        DeliveryError::Permanent(format!("WeCom returned invalid JSON response: {err}"))
    })?;
    if val.get("errcode").and_then(|v| v.as_i64()) == Some(0) {
        Ok(())
    } else {
        let code = val.get("errcode").and_then(|v| v.as_i64()).unwrap_or(-1);
        let msg = val
            .get("errmsg")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown WeCom error");
        Err(DeliveryError::Permanent(format!(
            "WeCom API error (errcode {code}): {msg}"
        )))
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
            error: Some("中文错误详情".repeat(400)),
            warnings: vec![],
            check_items: vec![],
            remediations: vec!["alpine-vault sync".to_string()],
            is_test: false,
        }
    }

    #[test]
    fn test_wecom_markdown_budget_and_mention_all_dual_request() {
        let cfg = WecomChannelConfig {
            name: "ops-wecom".to_string(),
            enabled: true,
            min_level: None,
            webhook_url: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k1".to_string(),
            mention_all_on_error: true,
        };

        // Warning -> single markdown request
        let warn_reqs = build_requests(&cfg, &sample_event(NotifySeverity::Warning), NotifyLocale::Zh, 15, None);
        assert_eq!(warn_reqs.len(), 1);
        let j: serde_json::Value = serde_json::from_str(&warn_reqs[0].body).unwrap();
        assert_eq!(j["msgtype"], "markdown");
        let content = j["markdown"]["content"].as_str().unwrap();
        assert!(content.len() <= 3800, "wecom bytes {} > 3800", content.len());
        assert!(content.contains("alpine-vault sync"));
        let expected_title = crate::notify::format::build_rendered_message(
            &sample_event(NotifySeverity::Warning),
            NotifyLocale::Zh,
        )
        .title;
        assert_eq!(
            content.matches(&expected_title).count(),
            1,
            "WeCom markdown must render title exactly once, got:\n{content}"
        );

        // Error -> 2 requests: markdown + text @all
        let err_reqs = build_requests(&cfg, &sample_event(NotifySeverity::Error), NotifyLocale::Zh, 15, None);
        assert_eq!(err_reqs.len(), 2);
        let j1: serde_json::Value = serde_json::from_str(&err_reqs[0].body).unwrap();
        assert_eq!(j1["msgtype"], "markdown");
        let j2: serde_json::Value = serde_json::from_str(&err_reqs[1].body).unwrap();
        assert_eq!(j2["msgtype"], "text");
        assert_eq!(j2["text"]["mentioned_list"][0], "@all");
    }

    #[test]
    fn test_wecom_response_classification() {
        assert!(check_response(&HttpResponse { status: 200, body: r#"{"errcode":0,"errmsg":"ok"}"#.to_string() }).is_ok());
        assert!(matches!(
            check_response(&HttpResponse { status: 200, body: r#"{"errcode":93000,"errmsg":"invalid webhook"}"#.to_string() }),
            Err(DeliveryError::Permanent(_))
        ));
        assert!(matches!(
            check_response(&HttpResponse { status: 503, body: "unavailable".to_string() }),
            Err(DeliveryError::Retryable(_))
        ));
    }
}
