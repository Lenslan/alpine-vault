use crate::config::{NotifyLocale, StorageMode};
use crate::notify::{NotificationEvent, NotifyCommand, NotifySeverity};
use crate::platform::TargetOs;

const MAX_DISPLAY_WARNINGS: usize = 10;
const MAX_SINGLE_WARNING_CHARS: usize = 240;
const MAX_ERROR_CHARS: usize = 800;

#[derive(Debug, Clone)]
pub struct RenderedMessage {
    pub title: String,
    pub status_lines: Vec<String>,
    pub error_block: Option<String>,
    pub warnings: Vec<String>,
    pub warnings_omitted: usize,
    pub check_lines: Vec<String>,
    pub remediations: Vec<String>,
}

pub fn severity_icon(severity: NotifySeverity) -> &'static str {
    match severity {
        NotifySeverity::Success => "🟢",
        NotifySeverity::Warning => "🟡",
        NotifySeverity::Error => "🔴",
        NotifySeverity::Critical => "🚨",
    }
}

pub fn os_display_name(os: TargetOs) -> &'static str {
    match os {
        TargetOs::Alpine => "Alpine Linux",
        TargetOs::MacOs => "macOS",
        TargetOs::Linux => "Linux",
        TargetOs::Other => "Unix",
    }
}

pub fn storage_mode_display(mode: StorageMode) -> &'static str {
    match mode {
        StorageMode::LocalMirror => "local-mirror",
        StorageMode::DirectCloud => "direct-cloud",
    }
}

pub fn stage_display_name(stage: &str, locale: NotifyLocale) -> String {
    let zh = locale == NotifyLocale::Zh;
    match stage {
        "stage1_preflight" => {
            if zh {
                "Stage 1 预检与加锁".to_string()
            } else {
                "Stage 1 Preflight & Lock".to_string()
            }
        }
        "stage2_inventory" => {
            if zh {
                "Stage 2 资产清点".to_string()
            } else {
                "Stage 2 Inventory".to_string()
            }
        }
        "stage3_quiesce" => {
            if zh {
                "Stage 3 数据库导出与服务静默".to_string()
            } else {
                "Stage 3 DB Dumps & Quiesce".to_string()
            }
        }
        "stage4_restic_backup" => {
            if zh {
                "Stage 4 Restic 快照".to_string()
            } else {
                "Stage 4 Restic Snapshot".to_string()
            }
        }
        "stage5_forget_prune_check" => {
            if zh {
                "Stage 5 留存清理与校验".to_string()
            } else {
                "Stage 5 Prune & Check".to_string()
            }
        }
        "stage6_cloud_sync" => {
            if zh {
                "Stage 6 云端同步".to_string()
            } else {
                "Stage 6 Cloud Sync".to_string()
            }
        }
        other => other.to_string(),
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_duration(secs: u64) -> String {
    if secs >= 3600 {
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        let s = secs % 60;
        format!("{h}h {m}m {s}s")
    } else if secs >= 60 {
        let m = secs / 60;
        let s = secs % 60;
        format!("{m}m {s}s")
    } else {
        format!("{secs}s")
    }
}

pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn truncate_bytes_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    if max_bytes == 0 {
        return String::new();
    }
    let suffix = "...";
    if max_bytes <= suffix.len() {
        let mut end = max_bytes;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        return s[..end].to_string();
    }
    let mut end = max_bytes - suffix.len();
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{suffix}", &s[..end])
}

pub fn truncate_chars_utf8(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars == 0 {
        return String::new();
    }
    let suffix = "...";
    if max_chars <= suffix.len() {
        return s.chars().take(max_chars).collect();
    }
    let prefix: String = s.chars().take(max_chars - suffix.len()).collect();
    format!("{prefix}{suffix}")
}

fn title_action(event: &NotificationEvent, locale: NotifyLocale) -> &'static str {
    let zh = locale == NotifyLocale::Zh;
    match (event.command, event.severity) {
        (NotifyCommand::Backup, NotifySeverity::Success) => {
            if zh { "备份成功" } else { "Backup Succeeded" }
        }
        (NotifyCommand::Backup, NotifySeverity::Warning) => {
            if event.status_label == "skipped-battery" {
                if zh { "备份跳过（电池供电）" } else { "Backup Skipped (Battery)" }
            } else if zh {
                "备份完成（含告警）"
            } else {
                "Backup Completed (Warnings)"
            }
        }
        (NotifyCommand::Backup, NotifySeverity::Error) => {
            if zh { "备份失败" } else { "Backup Failed" }
        }
        (NotifyCommand::Backup, NotifySeverity::Critical) => {
            if zh { "备份严重故障" } else { "Backup CRITICAL Failure" }
        }
        (NotifyCommand::Sync, NotifySeverity::Success) => {
            if zh { "云端同步成功" } else { "Cloud Sync Succeeded" }
        }
        (NotifyCommand::Sync, NotifySeverity::Warning) => {
            if zh { "云端同步完成（含告警）" } else { "Cloud Sync Completed (Warnings)" }
        }
        (NotifyCommand::Sync, NotifySeverity::Error) => {
            if zh { "云端同步失败" } else { "Cloud Sync Failed" }
        }
        (NotifyCommand::Sync, NotifySeverity::Critical) => {
            if zh { "云端同步严重故障" } else { "Cloud Sync CRITICAL Failure" }
        }
        (NotifyCommand::Verify, NotifySeverity::Success) => {
            if zh { "仓库校验通过" } else { "Verification Passed" }
        }
        (NotifyCommand::Verify, NotifySeverity::Warning) => {
            if zh { "仓库校验含告警" } else { "Verification Warnings" }
        }
        (NotifyCommand::Verify, NotifySeverity::Error) => {
            if zh { "仓库校验异常" } else { "Verification Failed" }
        }
        (NotifyCommand::Verify, NotifySeverity::Critical) => {
            if zh { "仓库校验严重异常" } else { "Verification CRITICAL" }
        }
        (NotifyCommand::Doctor, NotifySeverity::Success) => {
            if zh { "健康巡检通过" } else { "Doctor Passed" }
        }
        (NotifyCommand::Doctor, NotifySeverity::Warning) => {
            if zh { "健康巡检告警" } else { "Doctor Warnings" }
        }
        (NotifyCommand::Doctor, NotifySeverity::Error) => {
            if zh { "健康巡检发现异常" } else { "Doctor Failed" }
        }
        (NotifyCommand::Doctor, NotifySeverity::Critical) => {
            if zh { "健康巡检严重异常" } else { "Doctor CRITICAL" }
        }
        (NotifyCommand::Test, _) => {
            if zh { "测试通知" } else { "Test Notification" }
        }
    }
}

pub fn build_rendered_message(event: &NotificationEvent, locale: NotifyLocale) -> RenderedMessage {
    let zh = locale == NotifyLocale::Zh;
    let icon = severity_icon(event.severity);
    let action = title_action(event, locale);
    let test_prefix = if event.is_test { "[TEST] " } else { "" };
    let title = format!(
        "{icon} {test_prefix}[alpine-vault] {action} | {} ({})",
        event.host_id,
        os_display_name(event.source_os)
    );

    let mut status_lines = Vec::new();
    let mode_str = storage_mode_display(event.storage_mode);
    status_lines.push(if zh {
        format!("任务：{}（{mode_str}）| 状态：{}", event.command.as_str(), event.status_label)
    } else {
        format!("Task: {} ({mode_str}) | Status: {}", event.command.as_str(), event.status_label)
    });

    if let Some(ref stage) = event.failed_stage {
        let stage_name = stage_display_name(stage, locale);
        status_lines.push(if zh {
            format!("中断阶段：{stage_name}")
        } else {
            format!("Failed Stage: {stage_name}")
        });
    }

    let dur = format_duration(event.duration_secs);
    if !event.completed_stages.is_empty() {
        status_lines.push(if zh {
            format!("耗时：{dur}（已完成 {} 个阶段）", event.completed_stages.len())
        } else {
            format!("Duration: {dur} ({} stage(s) completed)", event.completed_stages.len())
        });
    } else {
        status_lines.push(if zh {
            format!("耗时：{dur}")
        } else {
            format!("Duration: {dur}")
        });
    }

    if let Some(ref snap) = event.snapshot_id {
        let safety = match event.local_snapshot_safe {
            Some(true) => {
                if zh { "（✅ 本地快照已生成，数据未丢失）" } else { " (✅ local snapshot safe)" }
            }
            Some(false) => {
                if zh { "（⚠️ 仅直写云端或未确认落盘）" } else { " (⚠️ not mirrored locally)" }
            }
            None => "",
        };
        status_lines.push(if zh {
            format!("快照：{snap}{safety}")
        } else {
            format!("Snapshot: {snap}{safety}")
        });
    }

    if let Some(resumed) = event.services_resumed {
        if resumed {
            status_lines.push(if zh {
                "服务状态：✅ 静默服务已全部恢复运行".to_string()
            } else {
                "Services: ✅ All quiesced services resumed".to_string()
            });
        } else {
            let detail = event
                .service_resume_error
                .as_deref()
                .map(|e| format!(" ({})", truncate_chars_utf8(e.trim(), 160)))
                .unwrap_or_default();
            status_lines.push(if zh {
                format!("服务状态：🚨 部分静默服务未能拉起{detail}")
            } else {
                format!("Services: 🚨 Failed to resume quiesced services{detail}")
            });
        }
    }

    if event.uploaded_files > 0 || event.deleted_files > 0 || event.cloud_sync_status.is_some() {
        let sync_st = event.cloud_sync_status.as_deref().unwrap_or("-");
        let bytes_str = format_bytes(event.uploaded_bytes);
        status_lines.push(if zh {
            format!(
                "云端同步：{sync_st} | 上传 {} 个文件（{bytes_str}）| 清理 {} 个",
                event.uploaded_files, event.deleted_files
            )
        } else {
            format!(
                "Cloud Sync: {sync_st} | Uploaded {} file(s) ({bytes_str}) | Deleted {}",
                event.uploaded_files, event.deleted_files
            )
        });
    }

    let error_block = event
        .error
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_chars_utf8(s, MAX_ERROR_CHARS));

    let total_warnings = event.warnings.len();
    let warnings: Vec<String> = event
        .warnings
        .iter()
        .take(MAX_DISPLAY_WARNINGS)
        .map(|w| truncate_chars_utf8(w.trim(), MAX_SINGLE_WARNING_CHARS))
        .collect();
    let warnings_omitted = total_warnings.saturating_sub(warnings.len());

    let check_lines: Vec<String> = event
        .check_items
        .iter()
        .map(|c| {
            let mark = if c.ok { "✅" } else { "❌" };
            format!("{mark} [{}] {}", c.name, truncate_chars_utf8(c.detail.trim(), 200))
        })
        .collect();

    RenderedMessage {
        title,
        status_lines,
        error_block,
        warnings,
        warnings_omitted,
        check_lines,
        remediations: event.remediations.clone(),
    }
}

#[derive(Clone, Copy)]
struct MarkdownStyle<'a> {
    locale: NotifyLocale,
    header_prefix: Option<&'a str>,
    title_override: Option<&'a str>,
    plain: bool,
}

fn assemble_markdown_sections(
    msg: &RenderedMessage,
    style: MarkdownStyle<'_>,
    error_override: Option<&str>,
    warnings_slice: &[String],
    warnings_omitted: usize,
    checks_slice: &[String],
) -> String {
    let zh = style.locale == NotifyLocale::Zh;
    let plain = style.plain;
    let mut parts: Vec<String> = Vec::new();

    if let Some(prefix) = style.header_prefix {
        if !prefix.is_empty() {
            parts.push(prefix.to_string());
        }
    }
    if let Some(custom_title) = style.title_override {
        parts.push(custom_title.to_string());
    } else if plain {
        parts.push(msg.title.clone());
    } else {
        parts.push(format!("**{}**", msg.title));
    }

    let status_block = msg
        .status_lines
        .iter()
        .map(|l| format!("- {l}"))
        .collect::<Vec<_>>()
        .join("\n");
    if !status_block.is_empty() {
        parts.push(status_block);
    }

    if let Some(err) = error_override {
        if !err.is_empty() {
            let heading = match (zh, plain) {
                (true, true) => "错误原因",
                (true, false) => "**错误原因**",
                (false, true) => "Error",
                (false, false) => "**Error**",
            };
            if plain {
                parts.push(format!("{heading}\n{err}"));
            } else {
                parts.push(format!("{heading}\n> {}", err.replace('\n', "\n> ")));
            }
        }
    }

    if !checks_slice.is_empty() {
        let heading = match (zh, plain) {
            (true, true) => "检查项摘要",
            (true, false) => "**检查项摘要**",
            (false, true) => "Checks",
            (false, false) => "**Checks**",
        };
        let body = checks_slice
            .iter()
            .map(|l| format!("- {l}"))
            .collect::<Vec<_>>()
            .join("\n");
        parts.push(format!("{heading}\n{body}"));
    }

    if !warnings_slice.is_empty() || warnings_omitted > 0 {
        let total = warnings_slice.len() + warnings_omitted;
        let heading = match (zh, plain) {
            (true, true) => format!("过程告警（{total} 条）"),
            (true, false) => format!("**过程告警（{total} 条）**"),
            (false, true) => format!("Warnings ({total})"),
            (false, false) => format!("**Warnings ({total})**"),
        };
        let mut lines: Vec<String> = warnings_slice
            .iter()
            .enumerate()
            .map(|(i, w)| format!("{}. {w}", i + 1))
            .collect();
        if warnings_omitted > 0 {
            lines.push(if zh {
                format!("... 其余 {warnings_omitted} 条告警请查看日志或 last-run.json")
            } else {
                format!("... {warnings_omitted} more warning(s) omitted; check logs or last-run.json")
            });
        }
        parts.push(format!("{heading}\n{}", lines.join("\n")));
    }

    if !msg.remediations.is_empty() {
        let heading = match (zh, plain) {
            (true, true) => "建议补救操作",
            (true, false) => "**建议补救操作**",
            (false, true) => "Recommended Actions",
            (false, false) => "**Recommended Actions**",
        };
        let body = msg
            .remediations
            .iter()
            .enumerate()
            .map(|(i, r)| format!("{}. {r}", i + 1))
            .collect::<Vec<_>>()
            .join("\n");
        parts.push(format!("{heading}\n{body}"));
    }

    parts.join("\n\n")
}

fn try_fit_markdown_error(
    msg: &RenderedMessage,
    style: MarkdownStyle<'_>,
    max_bytes: usize,
    orig_err: &str,
    warnings: &[String],
    omitted: usize,
    checks: &[String],
) -> Option<String> {
    let base_without_err =
        assemble_markdown_sections(msg, style, None, warnings, omitted, checks);
    let overhead = 40usize;
    if base_without_err.len() + overhead >= max_bytes {
        return None;
    }
    let mut budget = max_bytes - base_without_err.len() - overhead;
    loop {
        let shrunk = truncate_bytes_utf8(orig_err, budget);
        let cand = assemble_markdown_sections(
            msg,
            style,
            Some(&shrunk),
            warnings,
            omitted,
            checks,
        );
        if cand.len() <= max_bytes {
            return Some(cand);
        }
        if budget <= 24 {
            return None;
        }
        budget = (budget * 3) / 4;
    }
}

fn render_sections_with_budget(
    event: &NotificationEvent,
    style: MarkdownStyle<'_>,
    max_bytes: usize,
) -> String {
    let msg = build_rendered_message(event, style.locale);
    let orig_err = msg.error_block.as_deref();
    let mut warnings = msg.warnings.clone();
    let mut omitted = msg.warnings_omitted;
    let mut checks = msg.check_lines.clone();

    let candidate = assemble_markdown_sections(&msg, style, orig_err, &warnings, omitted, &checks);
    if candidate.len() <= max_bytes {
        return candidate;
    }

    // Step 1: Trim warnings first so core status, error, and remediations survive.
    while !warnings.is_empty() {
        warnings.pop();
        omitted += 1;
        let cand = assemble_markdown_sections(&msg, style, orig_err, &warnings, omitted, &checks);
        if cand.len() <= max_bytes {
            return cand;
        }
    }

    // Step 2: Try shrinking the original error block while keeping checks intact.
    if let Some(e) = orig_err {
        if let Some(fitted) =
            try_fit_markdown_error(&msg, style, max_bytes, e, &warnings, omitted, &checks)
        {
            return fitted;
        }
    }

    // Step 3: Drop passing checks first, then pop failing checks one by one, re-fitting the
    // original error block at each step so `error` is never silently lost when checks are trimmed.
    if !checks.is_empty() {
        checks.retain(|c| c.starts_with('❌'));
        loop {
            let cand =
                assemble_markdown_sections(&msg, style, orig_err, &warnings, omitted, &checks);
            if cand.len() <= max_bytes {
                return cand;
            }
            if let Some(e) = orig_err {
                if let Some(fitted) =
                    try_fit_markdown_error(&msg, style, max_bytes, e, &warnings, omitted, &checks)
                {
                    return fitted;
                }
            }
            if checks.is_empty() {
                break;
            }
            checks.pop();
        }
    }

    // Step 4: Drop omitted-warnings footer if still over budget and try fitting original error once more.
    if let Some(e) = orig_err {
        if let Some(fitted) = try_fit_markdown_error(&msg, style, max_bytes, e, &[], 0, &[]) {
            return fitted;
        }
    }

    // Final safe fallback: keep header + status + remediations intact without tail-slicing remediations.
    let minimal = assemble_markdown_sections(&msg, style, None, &[], 0, &[]);
    if minimal.len() <= max_bytes {
        return minimal;
    }

    // If even status + remediations exceed a very small budget, trim status lines before remediations.
    let mut reduced = msg.clone();
    while !reduced.status_lines.is_empty() {
        reduced.status_lines.pop();
        let cand = assemble_markdown_sections(&reduced, style, None, &[], 0, &[]);
        if cand.len() <= max_bytes {
            return cand;
        }
    }
    truncate_bytes_utf8(
        &assemble_markdown_sections(&reduced, style, None, &[], 0, &[]),
        max_bytes,
    )
}

pub fn render_markdown_with_budget(
    event: &NotificationEvent,
    locale: NotifyLocale,
    max_bytes: usize,
    header_prefix: Option<&str>,
) -> String {
    render_sections_with_budget(
        event,
        MarkdownStyle {
            locale,
            header_prefix,
            title_override: None,
            plain: false,
        },
        max_bytes,
    )
}

pub fn render_markdown_with_title_override(
    event: &NotificationEvent,
    locale: NotifyLocale,
    max_bytes: usize,
    header_prefix: Option<&str>,
    title_override: Option<&str>,
) -> String {
    render_sections_with_budget(
        event,
        MarkdownStyle {
            locale,
            header_prefix,
            title_override,
            plain: false,
        },
        max_bytes,
    )
}

pub fn render_plain_summary(
    event: &NotificationEvent,
    locale: NotifyLocale,
    max_bytes: usize,
) -> String {
    render_sections_with_budget(
        event,
        MarkdownStyle {
            locale,
            header_prefix: None,
            title_override: None,
            plain: true,
        },
        max_bytes,
    )
}

fn assemble_telegram_html_sections(
    msg: &RenderedMessage,
    locale: NotifyLocale,
    error_override: Option<&str>,
    warnings_slice: &[String],
    warnings_omitted: usize,
    checks_slice: &[String],
) -> String {
    let zh = locale == NotifyLocale::Zh;
    let mut parts: Vec<String> = Vec::new();

    parts.push(format!("<b>{}</b>", escape_html(&msg.title)));

    if !msg.status_lines.is_empty() {
        let block = msg
            .status_lines
            .iter()
            .map(|l| format!("• {}", escape_html(l)))
            .collect::<Vec<_>>()
            .join("\n");
        parts.push(block);
    }

    if let Some(err) = error_override {
        if !err.is_empty() {
            let heading = if zh { "错误原因" } else { "Error" };
            parts.push(format!(
                "<b>{heading}</b>\n<pre>{}</pre>",
                escape_html(err)
            ));
        }
    }

    if !checks_slice.is_empty() {
        let heading = if zh { "检查项摘要" } else { "Checks" };
        let body = checks_slice
            .iter()
            .map(|l| format!("• {}", escape_html(l)))
            .collect::<Vec<_>>()
            .join("\n");
        parts.push(format!("<b>{heading}</b>\n{body}"));
    }

    if !warnings_slice.is_empty() || warnings_omitted > 0 {
        let total = warnings_slice.len() + warnings_omitted;
        let heading = if zh {
            format!("过程告警（{total} 条）")
        } else {
            format!("Warnings ({total})")
        };
        let mut lines: Vec<String> = warnings_slice
            .iter()
            .enumerate()
            .map(|(i, w)| format!("{}. {}", i + 1, escape_html(w)))
            .collect();
        if warnings_omitted > 0 {
            let footer = if zh {
                format!("... 其余 {warnings_omitted} 条告警请查看日志或 last-run.json")
            } else {
                format!("... {warnings_omitted} more warning(s) omitted; check logs or last-run.json")
            };
            lines.push(escape_html(&footer));
        }
        parts.push(format!("<b>{heading}</b>\n{}", lines.join("\n")));
    }

    if !msg.remediations.is_empty() {
        let heading = if zh { "建议补救操作" } else { "Recommended Actions" };
        let body = msg
            .remediations
            .iter()
            .enumerate()
            .map(|(i, r)| format!("{}. {}", i + 1, escape_html(r)))
            .collect::<Vec<_>>()
            .join("\n");
        parts.push(format!("<b>{heading}</b>\n{body}"));
    }

    parts.join("\n\n")
}

fn try_fit_telegram_error(
    msg: &RenderedMessage,
    locale: NotifyLocale,
    max_chars: usize,
    orig_err: &str,
    warnings: &[String],
    omitted: usize,
    checks: &[String],
) -> Option<String> {
    let base_without_err =
        assemble_telegram_html_sections(msg, locale, None, warnings, omitted, checks);
    let base_len = base_without_err.chars().count();
    let overhead = 40usize;
    if base_len + overhead >= max_chars {
        return None;
    }
    let mut budget = max_chars - base_len - overhead;
    loop {
        let shrunk = truncate_chars_utf8(orig_err, budget);
        let cand =
            assemble_telegram_html_sections(msg, locale, Some(&shrunk), warnings, omitted, checks);
        if cand.chars().count() <= max_chars {
            return Some(cand);
        }
        if budget <= 24 {
            return None;
        }
        budget = (budget * 3) / 4;
    }
}

pub fn render_telegram_html(
    event: &NotificationEvent,
    locale: NotifyLocale,
    max_chars: usize,
) -> String {
    let msg = build_rendered_message(event, locale);
    let orig_err = msg.error_block.as_deref();
    let mut warnings = msg.warnings.clone();
    let mut omitted = msg.warnings_omitted;
    let mut checks = msg.check_lines.clone();

    let candidate =
        assemble_telegram_html_sections(&msg, locale, orig_err, &warnings, omitted, &checks);
    if candidate.chars().count() <= max_chars {
        return candidate;
    }

    // Step 1: Trim warnings first.
    while !warnings.is_empty() {
        warnings.pop();
        omitted += 1;
        let cand =
            assemble_telegram_html_sections(&msg, locale, orig_err, &warnings, omitted, &checks);
        if cand.chars().count() <= max_chars {
            return cand;
        }
    }

    // Step 2: Try shrinking original error while keeping checks intact.
    if let Some(e) = orig_err {
        if let Some(fitted) =
            try_fit_telegram_error(&msg, locale, max_chars, e, &warnings, omitted, &checks)
        {
            return fitted;
        }
    }

    // Step 3: Drop passing checks first, then progressively pop failing checks while re-fitting error.
    if !checks.is_empty() {
        checks.retain(|c| c.starts_with('❌'));
        loop {
            let cand = assemble_telegram_html_sections(
                &msg, locale, orig_err, &warnings, omitted, &checks,
            );
            if cand.chars().count() <= max_chars {
                return cand;
            }
            if let Some(e) = orig_err {
                if let Some(fitted) =
                    try_fit_telegram_error(&msg, locale, max_chars, e, &warnings, omitted, &checks)
                {
                    return fitted;
                }
            }
            if checks.is_empty() {
                break;
            }
            checks.pop();
        }
    }

    // Step 4: Drop omitted-warnings footer and try fitting original error once more.
    if let Some(e) = orig_err {
        if let Some(fitted) = try_fit_telegram_error(&msg, locale, max_chars, e, &[], 0, &[]) {
            return fitted;
        }
    }

    // Last-resort safe fallback: keep valid balanced HTML tags and strictly enforce `<= max_chars`.
    let mut minimal = RenderedMessage {
        title: truncate_chars_utf8(&msg.title, 200),
        status_lines: msg.status_lines.clone(),
        error_block: None,
        warnings: vec![],
        warnings_omitted: 0,
        check_lines: vec![],
        remediations: msg.remediations.clone(),
    };
    let cand = assemble_telegram_html_sections(&minimal, locale, None, &[], 0, &[]);
    if cand.chars().count() <= max_chars {
        return cand;
    }

    while !minimal.status_lines.is_empty() {
        minimal.status_lines.pop();
        let c = assemble_telegram_html_sections(&minimal, locale, None, &[], 0, &[]);
        if c.chars().count() <= max_chars {
            return c;
        }
    }
    while !minimal.remediations.is_empty() {
        if let Some(last) = minimal.remediations.last_mut() {
            if last.chars().count() > 40 {
                *last = truncate_chars_utf8(last, last.chars().count() / 2);
            } else {
                minimal.remediations.pop();
            }
        }
        let c = assemble_telegram_html_sections(&minimal, locale, None, &[], 0, &[]);
        if c.chars().count() <= max_chars {
            return c;
        }
    }

    let safe_title = truncate_chars_utf8(&minimal.title, max_chars.saturating_sub(16));
    let final_title = format!("<b>{}</b>", escape_html(&safe_title));
    if final_title.chars().count() <= max_chars {
        final_title
    } else {
        escape_html(&truncate_chars_utf8(&minimal.title, max_chars / 5))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::StorageMode;
    use crate::notify::{NotifyCommand, NotifySeverity};
    use crate::platform::TargetOs;

    fn sample_stage6_failure() -> NotificationEvent {
        NotificationEvent {
            command: NotifyCommand::Backup,
            severity: NotifySeverity::Error,
            host_id: "alpine-nas".to_string(),
            source_os: TargetOs::Alpine,
            storage_mode: StorageMode::LocalMirror,
            status_label: "failure".to_string(),
            started_at: "2026-12-24T03:00:00Z".to_string(),
            finished_at: "2026-12-24T03:04:18Z".to_string(),
            duration_secs: 258,
            failed_stage: Some("stage6_cloud_sync".to_string()),
            completed_stages: vec![
                "stage1_preflight".to_string(),
                "stage2_inventory".to_string(),
                "stage3_quiesce".to_string(),
                "stage4_restic_backup".to_string(),
                "stage5_forget_prune_check".to_string(),
            ],
            snapshot_id: Some("a1b2c3d4".to_string()),
            local_snapshot_safe: Some(true),
            services_resumed: Some(true),
            service_resume_error: None,
            cloud_sync_status: Some("failure".to_string()),
            uploaded_files: 0,
            uploaded_bytes: 0,
            deleted_files: 0,
            error: Some("CloudDrive2 mount probe timed out on /mnt/clouddrive <retry & check>".to_string()),
            warnings: vec!["[Stage 3] container app-cache volume exported live".to_string()],
            check_items: vec![],
            remediations: vec![
                "检查 CloudDrive2 与 /mnt/clouddrive 挂载状态".to_string(),
                "恢复挂载后执行补传：alpine-vault sync".to_string(),
            ],
            is_test: false,
        }
    }

    #[test]
    fn test_render_stage6_failure_zh_and_en() {
        let ev = sample_stage6_failure();
        let zh = render_markdown_with_budget(&ev, NotifyLocale::Zh, 4000, None);
        assert!(zh.contains("[alpine-vault]"), "{zh}");
        assert!(zh.contains("alpine-nas"), "{zh}");
        assert!(zh.contains("Stage 6"), "{zh}");
        assert!(zh.contains("a1b2c3d4"), "{zh}");
        assert!(zh.contains("alpine-vault sync"), "{zh}");
        assert!(zh.contains("4m 18s"), "{zh}");

        let en = render_markdown_with_budget(&ev, NotifyLocale::En, 4000, None);
        assert!(en.contains("[alpine-vault]"), "{en}");
        assert!(en.contains("alpine-nas"), "{en}");
        assert!(en.contains("Stage 6"), "{en}");
        assert!(en.contains("a1b2c3d4"), "{en}");
        assert!(en.contains("alpine-vault sync"), "{en}");
    }

    #[test]
    fn test_truncate_utf8_cjk_boundaries_never_panics() {
        let sample = "🔴备份失败：云盘挂载点超时重试失败，无法写入数据块！";
        for limit in 0..=sample.len() + 4 {
            let truncated = truncate_bytes_utf8(sample, limit);
            assert!(
                truncated.len() <= limit || limit < 4,
                "limit={limit}, len={}",
                truncated.len()
            );
        }
        let char_count = sample.chars().count();
        for limit in 0..=char_count + 4 {
            let truncated = truncate_chars_utf8(sample, limit);
            assert!(truncated.chars().count() <= limit);
        }
    }

    #[test]
    fn test_budget_preserves_remediations_and_core_status_under_huge_error_and_warnings() {
        let mut ev = sample_stage6_failure();
        ev.error = Some("中文错误信息<script>&tag".repeat(500));
        ev.warnings = (1..=25)
            .map(|i| format!("[Stage 4] 第{i}条告警：跳过受保护路径 /data/中文目录_{i}/file_<>&.db {}", "详情".repeat(80)))
            .collect();

        let md = render_markdown_with_budget(&ev, NotifyLocale::Zh, 3800, None);
        assert!(md.len() <= 3800, "markdown bytes {} > 3800", md.len());
        assert!(md.contains("alpine-nas"));
        assert!(md.contains("a1b2c3d4"));
        assert!(md.contains("alpine-vault sync"));
        assert!(md.contains("检查 CloudDrive2"));
        assert!(md.contains("其余") || md.contains("omitted") || md.contains("告警"));
        assert!(!md.contains("第15条告警"), "warnings should be capped at <= 10");

        let html = render_telegram_html(&ev, NotifyLocale::Zh, 3800);
        assert!(html.chars().count() <= 3800, "html chars {} > 3800", html.chars().count());
        assert!(html.contains("alpine-nas"));
        assert!(html.contains("a1b2c3d4"));
        assert!(html.contains("alpine-vault sync"));
        assert!(!html.contains("<script>"), "raw HTML tag must be escaped");
        assert!(html.contains("&lt;script&gt;"));
        assert_eq!(html.matches("<b>").count(), html.matches("</b>").count());
        assert_eq!(html.matches("<code>").count(), html.matches("</code>").count());
        assert_eq!(html.matches("<pre>").count(), html.matches("</pre>").count());
    }

    #[test]
    fn test_test_event_title_has_test_badge() {
        let mut ev = sample_stage6_failure();
        ev.is_test = true;
        let rendered = build_rendered_message(&ev, NotifyLocale::Zh);
        assert!(rendered.title.contains("[TEST]"), "title: {}", rendered.title);
    }

    #[test]
    fn test_markdown_budget_preserves_remediations_with_multiline_error_and_all_failing_checks() {
        let mut ev = sample_stage6_failure();
        // Multiline error where `\n` -> `\n> ` adds significant overhead + 7 long failing doctor checks
        ev.error = Some((1..=60).map(|i| format!("第{i}行错误堆栈详情：文件校验失败")).collect::<Vec<_>>().join("\n"));
        ev.check_items = (1..=7)
            .map(|i| crate::notify::NotifyCheckItem {
                name: format!("check_{i}"),
                ok: false,
                detail: format!("详细失败信息：{}", "异常描述".repeat(45)),
            })
            .collect();
        ev.remediations = vec![
            "立即执行 alpine-vault recover-services 恢复服务".to_string(),
            "检查日志后运行 alpine-vault doctor".to_string(),
        ];

        // Tight budget (e.g. 1600 bytes) that forces both error shrink and check trimming
        let md = render_markdown_with_budget(&ev, NotifyLocale::Zh, 1600, None);
        assert!(md.len() <= 1600, "markdown bytes {} > 1600", md.len());
        assert!(
            md.contains("alpine-vault recover-services"),
            "remediation 1 must NEVER be dropped:\n{md}"
        );
        assert!(
            md.contains("alpine-vault doctor"),
            "remediation 2 must NEVER be dropped:\n{md}"
        );
        assert!(
            md.contains("第1行错误堆栈详情"),
            "markdown must restore/preserve truncated error after trimming checks:\n{md}"
        );

        // Telegram HTML with 7 failing checks + HTML-special-char error under tight budget
        let mut tg_ev = ev.clone();
        tg_ev.error = Some("err <tag> & detail ".repeat(80));
        tg_ev.check_items = (1..=7)
            .map(|i| crate::notify::NotifyCheckItem {
                name: format!("check_{i}"),
                ok: false,
                detail: format!("failed <item_{i}> & {}", "x".repeat(180)),
            })
            .collect();
        let html = render_telegram_html(&tg_ev, NotifyLocale::En, 1200);
        assert!(
            html.chars().count() <= 1200,
            "telegram html chars {} > 1200:\n{html}",
            html.chars().count()
        );
        assert_eq!(html.matches("<b>").count(), html.matches("</b>").count());
        assert_eq!(html.matches("<pre>").count(), html.matches("</pre>").count());
        assert!(html.contains("alpine-vault recover-services"), "remediation dropped in Telegram HTML:\n{html}");

        // Plain summary preserves literal `**` globs inside error/warnings
        let mut glob_ev = sample_stage6_failure();
        glob_ev.error = Some("exclude pattern '**/cache/**' matched target".to_string());
        let plain = render_plain_summary(&glob_ev, NotifyLocale::En, 4000);
        assert!(plain.contains("**/cache/**"), "plain summary mangled literal `**`: {plain}");
    }
}
