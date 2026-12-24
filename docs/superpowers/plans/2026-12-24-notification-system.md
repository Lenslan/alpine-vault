# Built-in Notification System Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement a pure-Rust, zero-external-runtime-dependency built-in notification subsystem for `alpine-vault` supporting Telegram, Feishu, WeCom, DingTalk, and generic Webhook across `backup`, `sync`, `verify`, `doctor`, and `notify test`, with stage-aware diagnostics and actionable remediation commands.

**Architecture:** Synchronous pure-Rust HTTP transport (`ureq` with `rustls` + `webpki-roots`) abstracted behind an `HttpTransport` trait for offline testing, paired with a unified `NotificationEvent` model, rule-based remediation engine, bilingual (`zh`/`en`) budget-aware formatter, five platform adapters, and scoped-thread concurrent fan-out with bounded exponential-backoff retry. All existing `[hooks]` behavior and `LastRunReport`/`DoctorCheck` JSON compatibility are preserved.

**Tech Stack:** Rust 2021 (`rustc 1.89` musl static compatible), `ureq` (`rustls` + `webpki-roots`, no OpenSSL / `native-tls`), `hmac` + `sha2` + `base64` (pure Rust signing), `serde` / `serde_json` / `toml`, `clap`, `tracing`.

**Spec:** `docs/superpowers/specs/2026-12-24-notification-system-design.md`

## Global Constraints

- Static musl build (`Dockerfile.musl`) must remain 100% pure Rust with no C/OpenSSL dynamic library dependencies; do not enable `native-tls`, OpenSSL, or `tokio`.
- Config structs must keep `#[serde(deny_unknown_fields)]`; new `LastRunReport` fields must use `#[serde(default)]` and must NOT change existing `LastRunReport.status` string values (`"success"`, `"partial_success"`, `"failure"`, `"skipped-battery"`, `"dry-run"`) or `DoctorCheck` JSON schema.
- When any `[notify]` channel array is non-empty (even `enabled = false`), Unix `config check` must reject group/other-readable `config.toml` (`(mode & 0o044) != 0`) as `Severity::Error` with `chmod 600` suggestion.
- Notification failures, timeouts, or unreachable networks must NEVER change exit codes of `backup`/`sync`/`verify`/`doctor` or delay `ServiceGuard::resume()` / exclusive lock release.
- Credentials (`bot_token`, `secret`, `webhook_url` query params, custom `headers` values) must NEVER appear in `tracing` logs, `stderr`, error chains, `last-run-*.json`, or `notify test` output.
- Message truncation must be UTF-8 char-boundary safe and must preserve title, core status (host/stage/snapshot/service state), and remediation commands ahead of long error/warning bodies.
- Existing `[hooks]` (`on_success_cmd` / `on_warning_cmd` / `on_failure_cmd`) must continue to function identically alongside `[notify]`.

## Review Focus

- **Platform business error returned with HTTP 200** (Feishu `code != 0` / `StatusCode != 0`, WeCom `errcode != 0`, DingTalk `errcode != 0`, Telegram `ok != true`): must be treated as a non-retryable delivery failure, NOT a success and NOT retried — pinned in Tasks 4 & 5.
- **DingTalk webhook URL with vs. without existing `?` query string when appending `&timestamp=...&sign=...`**, and URL-encoding `+`, `/`, `=` in base64 signature: malformed query separator or unencoded `+`/`/` causes silent signature rejection on DingTalk — pinned in Task 5.
- **Multi-byte UTF-8 Chinese error/warning truncation plus HTML/Markdown tag safety**: byte-budget truncation (WeCom 3800 bytes, Telegram 3800 chars, DingTalk 4000 bytes, Feishu 6000 bytes) must never panic on CJK char boundaries, never leave unclosed HTML tags, and never drop the remediation section — pinned in Tasks 3 & 4.
- **Termination signal (`SIGINT`/`SIGTERM`) during backup failure notification**: when `is_shutdown_requested()` is true, `Error`/`Critical` events must still be dispatched with `timeout_secs.min(10)` and `max_retries = 0` so shutdown alerts fire fast without hanging — pinned in Task 6.
- **`verify` with `cloud.defer_delete = true` and `extra_on_remote`-only diff, plus `verify --notify` / `doctor --notify` respecting `notify.enabled` and per-channel `min_level`**: must classify `extra_on_remote`-only under `defer_delete = true` as `Success` (silent under `on_failure`) and never leak `Success` into a `min_level = "critical"` channel — pinned in Tasks 7 & 8.

---

## File Map

- `Cargo.toml` — add pure-Rust `ureq` (with `rustls` + `webpki-roots`), `hmac`, `base64`.
- `src/lib.rs` — export `pub mod notify;`.
- `src/config.rs` — add `NotifyConfig`, `NotifyLevel`, `NotifyLocale`, `CommandNotifyPolicy`, `WebhookMethod`, and 5 channel config structs; Layer 2/3 validation + Unix `0600` secret check; update `EXAMPLE_ALPINE_TOML` and `EXAMPLE_MACOS_TOML`.
- `src/notify/mod.rs` — `NotifySeverity`, `NotifyCommand`, `NotifyCheckItem`, `NotificationEvent`, `HttpRequest`/`HttpResponse`/`HttpTransport`/`UreqTransport`, `ChannelOutcome`, `Notifier` (concurrent fan-out via `std::thread::scope`, bounded backoff retry, shutdown-aware timeout/retry clamping), `redact_url`, `dispatch_best_effort`, and `run_notify_test`.
- `src/notify/remediation.rs` — rule-based `generate_remediations(event, locale, mount_root)` engine covering all spec Section 7 conditions in priority order with deduplication (max 4 items).
- `src/notify/format.rs` — `zh`/`en` localized labels, stage names, `format_bytes`/`format_duration`, `escape_html`, budget-aware truncation (`truncate_chars_utf8`, `truncate_bytes_utf8`), and structured section builder preserving status + remediations.
- `src/notify/telegram.rs` — Telegram Bot API `sendMessage` HTML renderer + `ok == true` response check.
- `src/notify/feishu.rs` — Feishu interactive card renderer + HMAC-SHA256 signing (`"{ts}\n{secret}"` key, empty msg) + `code == 0` / `StatusCode == 0` check.
- `src/notify/wecom.rs` — WeCom Markdown renderer (<= 3800 UTF-8 bytes) + optional secondary `@all` text alert on `Error`/`Critical` + `errcode == 0` check.
- `src/notify/dingtalk.rs` — DingTalk Markdown renderer + millisecond HMAC-SHA256 signing + URL percent-encoding + `errcode == 0` check.
- `src/notify/webhook.rs` — Generic Webhook `schema_version = 1` JSON payload + custom headers + POST/PUT support.
- `src/backup.rs` — extend `BackupProgress` & `LastRunReport` with `host_id`, `failed_stage`, `services_resumed`, `service_resume_error`, `mount_lost`; prefix warnings with `[Stage N]`; wire notifications into `run_backup_with_options`, `run_sync_with_subset`, and `run_verify` (including structured `VerifyFailureKind` for `Critical` vs `Error` classification).
- `src/doctor.rs` — add `DoctorReport { checks, config, critical_flags }` internally (keeping `pub fn run_doctor(...) -> Vec<DoctorCheck>` unchanged for callers/tests) and build/dispatch `NotificationEvent` for `doctor`.
- `src/cli.rs` — add `Commands::Notify { action: NotifyAction::Test { ... } }`, add `--no-notify` to `Backup`/`Sync`, add mutually-exclusive `--notify`/`--no-notify` to `Verify`/`Doctor`.
- `config.alpine.example.toml`, `config.macos.example.toml`, `docs/CONFIG.md`, `README.md` — document `[notify]` configuration and `notify test` / `--notify` / `--no-notify` usage.

---

### Task 1: Dependencies & `[notify]` Configuration Schema + Validation

**Files:**
- Modify: `Cargo.toml`
- Modify: `src/config.rs` (add structs after `HooksConfig`, wire into `Config`, `load_and_validate` Unix `0600` check, `validate_config`, and `EXAMPLE_*_TOML`)

**Interfaces:**
- Consumes: existing `ValidationReport`, `Severity`, `TargetOs`, `Config` in `src/config.rs`.
- Produces (in `crate::config`):
  - `pub enum NotifyLevel { All, Warning, Error, Critical }` (default `All`, `#[serde(rename_all = "lowercase")]`)
  - `pub enum NotifyLocale { Zh, En }` (default `Zh`, `#[serde(rename_all = "lowercase")]`)
  - `pub enum CommandNotifyPolicy { Never, OnFailure, Always }` (default `OnFailure`, `#[serde(rename_all = "snake_case")]`)
  - `pub enum WebhookMethod { Post, Put }` (default `Post`, `#[serde(rename_all = "UPPERCASE")]`)
  - `pub struct NotifyConfig` (`enabled: bool`, `min_level: NotifyLevel`, `locale: NotifyLocale`, `timeout_secs: u64` default `15`, `max_retries: u32` default `2`, `retry_base_delay_secs: u64` default `2`, `proxy: String`, `notify_on_skip_battery: bool`, `notify_on_verify: CommandNotifyPolicy`, `notify_on_doctor: CommandNotifyPolicy`, `telegram: Vec<TelegramChannelConfig>`, `feishu: Vec<FeishuChannelConfig>`, `wecom: Vec<WecomChannelConfig>`, `dingtalk: Vec<DingtalkChannelConfig>`, `webhook: Vec<WebhookChannelConfig>`)
  - `impl NotifyConfig { pub fn has_any_channels(&self) -> bool; pub fn has_enabled_channels(&self) -> bool; }`
  - `pub struct TelegramChannelConfig`, `FeishuChannelConfig`, `WecomChannelConfig`, `DingtalkChannelConfig`, `WebhookChannelConfig` matching spec Section 5.1 fields verbatim.

- [ ] **Step 1: Add pure-Rust dependencies in `Cargo.toml`**

Add `ureq` (with `default-features = false` and pure-Rust TLS + JSON/proxy features, e.g. `ureq = { version = "2", default-features = false, features = ["tls", "json", "socks-proxy"] }` or `ureq = { version = "3", default-features = false, features = ["rustls", "json"] }` — verify with `cargo check` that no OpenSSL / C-TLS crate enters `Cargo.lock` and `webpki-roots` is used), `hmac = "0.12"`, and `base64 = "0.22"`. Run `cargo check` to confirm `Cargo.lock` resolves cleanly.

- [ ] **Step 2: Write failing config tests in `src/config.rs`**

Add tests in `src/config.rs::tests`:
- `test_notify_config_defaults_and_full_parse`: verifies omitted `[notify]` defaults (`enabled = false`, `min_level = All`, `locale = Zh`, `timeout_secs = 15`, `max_retries = 2`, `retry_base_delay_secs = 2`, `notify_on_skip_battery = false`, `notify_on_verify = OnFailure`, `notify_on_doctor = OnFailure`) and full parsing of all 5 channel types.
- `test_notify_validation_bounds_required_urls_and_duplicate_names`: asserts Layer 2 `Severity::Error` on `timeout_secs = 2` and `121`, `max_retries = 6`, `retry_base_delay_secs = 0` and `31`, duplicate channel names (case-insensitive, e.g. `"Ops"` and `"ops"`), missing `bot_token`/`chat_id`/`webhook_url`/`url` on `enabled = true` channels, invalid URL scheme (`ftp://...`), invalid header name with `\r\n`, and `Content-Type` header conflict check; asserts disabled channel with empty fields does NOT emit required-field error.
- `test_notify_validation_warnings`: asserts Layer 3 `Severity::Warning` when channels exist with `notify.enabled = false`, when `notify.enabled = true` with no enabled channels, and when non-localhost `http://` URL is used (while `http://127.0.0.1:8080/hook` and `http://localhost/hook` produce no plaintext warning).
- `test_notify_unix_config_permissions_enforced` (`#[cfg(unix)]`): asserts `0644` config containing a `[notify]` channel (even `enabled = false`) produces `Severity::Error` on `config_file`, and `0600` passes.

- [ ] **Step 3: Run config tests to verify they fail**

Run: `cargo test --lib config::tests::test_notify`
Expected: FAIL (types/fields not defined).

- [ ] **Step 4: Implement `NotifyConfig` types, validation, Unix `0600` check, and example TOML comments in `src/config.rs`**

1. Add `#[serde(default)] pub notify: NotifyConfig` to `Config`.
2. Define all enums/structs with `#[serde(deny_unknown_fields)]` and exact spec defaults.
3. Update `has_sensitive_cmds` in `load_and_validate` (`src/config.rs:821`) to include `parsed.notify.has_any_channels()` (and update the error text to mention `db_dumps, hooks, or notify channels`).
4. Add `validate_notify(cfg: &Config, report: &mut ValidationReport)` called from `validate_config`:
   - Bounds: `timeout_secs` in `3..=120`, `max_retries` in `0..=5`, `retry_base_delay_secs` in `1..=30`.
   - Channel names: collect explicit non-empty names across all 5 arrays, check case-insensitive uniqueness.
   - URL helper: accept `http://` or `https://` with non-empty host; for `proxy` allow `http://`, `https://`, or `socks5://` (matching chosen `ureq` features); warn on `http://` when host is not `localhost` / `127.0.0.1` / `[::1]` / `::1`.
   - Required fields on `enabled == true` channels; header key validation (non-empty RFC 7230 token chars, no `\r`/`\n`, value no `\r`/`\n`).
   - Warnings for `has_any_channels() && !enabled` and `enabled && !has_enabled_channels()`.
5. Add commented `[notify]` block to `EXAMPLE_ALPINE_TOML` and `EXAMPLE_MACOS_TOML` (verifying `EXAMPLE_*_TOML` still parse cleanly with existing tests).

- [ ] **Step 5: Run tests and verify pass**

Run: `cargo test --lib config::tests`
Expected: PASS (all existing + new config tests).

- [ ] **Step 6: Commit**

```bash
git add Cargo.toml Cargo.lock src/config.rs
git commit -m "feat(notify): add notification configuration schema and validation"
```

---

### Task 2: Core Event Model, Remediation Engine, and Redaction (`src/notify/mod.rs` & `src/notify/remediation.rs`)

**Files:**
- Create: `src/notify/mod.rs`
- Create: `src/notify/remediation.rs`
- Modify: `src/lib.rs` (add `pub mod notify;`)

**Interfaces:**
- Consumes: `crate::config::{Config, NotifyConfig, NotifyLevel, NotifyLocale, StorageMode}`, `crate::platform::TargetOs`.
- Produces:
  - In `crate::notify`:
    - `pub enum NotifySeverity { Success, Warning, Error, Critical }` (derives `PartialOrd, Ord, Serialize, Deserialize`)
    - `impl NotifyLevel { pub fn allows(&self, severity: NotifySeverity) -> bool }` (or helper `pub fn level_allows(level: NotifyLevel, severity: NotifySeverity) -> bool`)
    - `pub enum NotifyCommand { Backup, Sync, Verify, Doctor, Test }` (`as_str(&self) -> &'static str`)
    - `pub struct NotifyCheckItem { pub name: String, pub ok: bool, pub detail: String }`
    - `pub struct NotificationEvent` (exact fields from spec Section 6.3)
    - `pub struct HttpRequest { pub method: String, pub url: String, pub headers: Vec<(String, String)>, pub body: String, pub timeout_secs: u64, pub proxy: Option<String> }`
    - `pub struct HttpResponse { pub status: u16, pub body: String }`
    - `pub enum TransportError { Timeout(String), Network(String) }`
    - `pub trait HttpTransport: Send + Sync { fn send(&self, req: &HttpRequest) -> Result<HttpResponse, TransportError>; }`
    - `pub fn redact_url(raw: &str) -> String`
  - In `crate::notify::remediation`:
    - `pub fn generate_remediations(event: &NotificationEvent, locale: NotifyLocale, mount_root: Option<&str>) -> Vec<String>`

- [ ] **Step 1: Write failing unit tests in `src/notify/remediation.rs` and `src/notify/mod.rs`**

Tests to include:
- `test_severity_ordering_and_level_filtering`: asserts `Success < Warning < Error < Critical` and `NotifyLevel::{All, Warning, Error, Critical}` filtering matrix.
- `test_redact_url_masks_telegram_token_and_query_secrets`:
  - `"https://api.telegram.org/bot12345:AASECRET/sendMessage"` -> `"https://api.telegram.org/bot***/sendMessage"`
  - `"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc123&foo=bar"` -> `"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=***&foo=***"`
  - `"https://open.feishu.cn/open-apis/bot/v2/hook/secret-hook-id"` -> masks final hook token segment or preserves host/prefix without leaking full token (`".../hook/***"`).
  - `"https://oapi.dingtalk.com/robot/send?access_token=tok&timestamp=1&sign=sig"` -> all query values masked to `***`.
- `test_remediation_priority_and_coverage`: verifies each rule from spec Section 7:
  1. `services_resumed == Some(false)` puts `alpine-vault recover-services` first.
  2. `mount_lost == true` / FUSE probe timeout suggests checking `<mount_root>` and `alpine-vault sync` (when `LocalMirror` + Stage 6).
  3. `mirror-owner` conflict suggests per-host `cloud.target_repo`.
  4. `FileLock` / `already locked` suggests `alpine-vault unlock`.
  5. `min_free_space_gib` / `ENOSPC` suggests freeing disk space / `exclude_docker_overlay2`.
  6. macOS `Operation not permitted` / `TCC` suggests Full Disk Access re-authorization.
  7. `stage3_quiesce` + `db_dumps` timeout suggests `quiesce.dump_timeout_secs`.
  8. `stage1_preflight` + `not initialized` suggests `alpine-vault init`.
  9. `partial_backup == true` mentions skipped `prune` and re-running `alpine-vault backup`.
  10. `verify` with `hash_mismatched`/`missing_on_remote` suggests `alpine-vault sync --verify-existing`; `extra_on_remote`-only suggests `alpine-vault sync --prune-remote`.
  11. `doctor` failed checks (`config`, `last_run` orphaned quiesced, `cloud`, etc.) generate targeted commands.
  12. Fallback produces `alpine-vault -v <command>` + `alpine-vault doctor`; deduplicated and capped at 4 items; works for both `NotifyLocale::Zh` and `NotifyLocale::En`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test --lib notify::`
Expected: FAIL (module not defined).

- [ ] **Step 3: Implement `src/lib.rs`, `src/notify/mod.rs` (types + `redact_url`), and `src/notify/remediation.rs`**

Create `src/notify/mod.rs` declaring core types, `HttpTransport` trait, `redact_url`, and `pub mod remediation;` (submodules for format/channels added in Tasks 3–6). Implement `generate_remediations` in `src/notify/remediation.rs` with strict priority ordering matching spec Section 7, exact deduplication, and cap of 4 entries.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test --lib notify::`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/lib.rs src/notify/mod.rs src/notify/remediation.rs
git commit -m "feat(notify): add core event model, URL redaction, and remediation engine"
```

---

### Task 3: Bilingual Formatter & Budget-Aware Truncation (`src/notify/format.rs`)

**Files:**
- Create: `src/notify/format.rs`
- Modify: `src/notify/mod.rs` (add `pub mod format;`)

**Interfaces:**
- Consumes: `NotificationEvent`, `NotifySeverity`, `NotifyCommand`, `NotifyLocale`, `StorageMode`, `TargetOs`.
- Produces (in `crate::notify::format`):
  - `pub struct RenderedMessage { pub title: String, pub status_lines: Vec<String>, pub error_block: Option<String>, pub warnings: Vec<String>, pub warnings_omitted: usize, pub check_lines: Vec<String>, pub remediations: Vec<String> }`
  - `pub fn build_rendered_message(event: &NotificationEvent, locale: NotifyLocale) -> RenderedMessage`
  - `pub fn render_plain_summary(event: &NotificationEvent, locale: NotifyLocale, max_bytes: usize) -> String`
  - `pub fn render_markdown_with_budget(event: &NotificationEvent, locale: NotifyLocale, max_bytes: usize, header_prefix: Option<&str>) -> String`
  - `pub fn render_telegram_html(event: &NotificationEvent, locale: NotifyLocale, max_chars: usize) -> String`
  - `pub fn escape_html(s: &str) -> String`
  - `pub fn truncate_bytes_utf8(s: &str, max_bytes: usize) -> String`
  - `pub fn truncate_chars_utf8(s: &str, max_chars: usize) -> String`
  - `pub fn stage_display_name(stage: &str, locale: NotifyLocale) -> String`
  - `pub fn format_bytes(bytes: u64) -> String`
  - `pub fn format_duration(secs: u64) -> String`

- [ ] **Step 1: Write failing formatter tests in `src/notify/format.rs`**

Tests to include:
- `test_render_stage6_failure_zh_and_en`: asserts rendered output contains severity icon, `[alpine-vault]`, `host_id`, OS, storage mode, failed stage name (`Stage 6`), snapshot ID with safe indicator, service resume status, error text, warnings, and remediation lines in both `Zh` and `En`.
- `test_truncate_utf8_cjk_boundaries_never_panics`: tests `truncate_bytes_utf8` and `truncate_chars_utf8` across every byte boundary of a multi-byte Chinese + emoji string.
- `test_budget_preserves_remediations_and_core_status_under_huge_error_and_warnings` (**Review Focus**): feeds a 10 KiB Chinese error string and 25 long warnings into `render_markdown_with_budget(..., 3800, None)` and `render_telegram_html(..., 3800)`. Asserts:
  - Output stays `<= 3800` bytes (for Markdown) / `<= 3800` chars (for Telegram HTML).
  - Title, snapshot/service status lines, and ALL remediation commands are still present intact.
  - Warnings are capped at `<= 10` items with an omitted-count footer.
  - Telegram HTML has balanced `<b>`/`</b>` and `<code>`/`</code>` tags and escaped `&`/`<`/`>`.
- `test_test_event_title_has_test_badge`: asserts `event.is_test == true` includes `[TEST]` in the title.

- [ ] **Step 2: Run formatter tests to verify they fail**

Run: `cargo test --lib notify::format`
Expected: FAIL.

- [ ] **Step 3: Implement `src/notify/format.rs`**

Implement localized strings (`zh`/`en`), stage mapping for all 6 stages, `format_bytes`/`format_duration`, `escape_html`, UTF-8-safe truncation helpers, and two-pass budget layout:
1. Build fixed header (title + core status lines) and fixed footer (remediation section).
2. Compute remaining byte/char budget for optional error block (per-error cap ~800 chars, shrinking further if total budget is tight), check items, and up to 10 warnings (per-warning cap 240 chars, shrinking/dropping excess warnings with `... 其余 N 条告警` / `... N more warning(s)` notice).
3. For Telegram HTML, apply `escape_html` to every dynamic value *before* wrapping in `<b>`/`<code>`/`<pre>` and truncate raw text *before* wrapping so HTML tags are never split mid-tag.

- [ ] **Step 4: Run formatter tests to verify they pass**

Run: `cargo test --lib notify::format`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/notify/format.rs src/notify/mod.rs
git commit -m "feat(notify): add bilingual message formatter and budget-safe truncation"
```

---

### Task 4: Telegram & Feishu Channel Adapters (`src/notify/telegram.rs` & `src/notify/feishu.rs`)

**Files:**
- Create: `src/notify/telegram.rs`
- Create: `src/notify/feishu.rs`
- Modify: `src/notify/mod.rs` (add `pub mod telegram; pub mod feishu;` + `DeliveryError` enum distinguishing `Retryable(String)` vs `Permanent(String)`)

**Interfaces:**
- Consumes: `TelegramChannelConfig`, `FeishuChannelConfig`, `NotifyLocale`, `NotificationEvent`, `NotifySeverity`, `HttpRequest`, `HttpResponse`, `HttpTransport`, `format::*`, `redact_url`.
- Produces:
  - In `crate::notify`: `pub enum DeliveryError { Retryable(String), Permanent(String) }`
  - In `crate::notify::telegram`: `pub fn build_request(cfg: &TelegramChannelConfig, event: &NotificationEvent, locale: NotifyLocale, timeout_secs: u64, effective_proxy: Option<String>) -> HttpRequest` and `pub fn check_response(resp: &HttpResponse) -> Result<(), DeliveryError>`
  - In `crate::notify::feishu`: `pub fn compute_feishu_sign(timestamp_secs: i64, secret: &str) -> String`, `pub fn build_request_at(cfg: &FeishuChannelConfig, event: &NotificationEvent, locale: NotifyLocale, timeout_secs: u64, effective_proxy: Option<String>, timestamp_secs: i64) -> HttpRequest`, `pub fn build_request(...) -> HttpRequest`, and `pub fn check_response(resp: &HttpResponse) -> Result<(), DeliveryError>`

- [ ] **Step 1: Write failing unit tests in `src/notify/telegram.rs` and `src/notify/feishu.rs`**

Tests to include:
- Telegram:
  - `test_telegram_build_request_html_escaping_thread_and_silent_override`: verifies URL `{api_base_url}/bot{token}/sendMessage` (trimming trailing `/`), `parse_mode = "HTML"`, `disable_web_page_preview = true`, `message_thread_id` omitted when `0` and included when `> 0`, `disable_notification = true` applied on `Success`/`Warning` but forced `false` on `Error`/`Critical`, and text length `<= 3800` chars.
  - `test_telegram_response_classification` (**Review Focus**): HTTP 200 `{"ok":true}` -> `Ok(())`; HTTP 200 `{"ok":false,"description":"Bad Request"}` -> `Err(Permanent(_))`; HTTP 429 -> `Err(Retryable(_))`; HTTP 502 -> `Err(Retryable(_))`; HTTP 401 -> `Err(Permanent(_))`.
- Feishu:
  - `test_feishu_hmac_signature_known_vector`: verifies `compute_feishu_sign(1599360473, "demo-secret")` matches independent `HMAC-SHA256(key = "1599360473\ndemo-secret", data = b"")` base64 output.
  - `test_feishu_card_colors_signing_and_mention_all`: verifies `msg_type = "interactive"`, `header.template` mapping (`Success -> "green"`, `Warning -> "orange"`, `Error -> "red"`, `Critical -> "carmine"`), `timestamp`/`sign` included only when `secret` non-empty, `<at id=all></at>` inserted only when `mention_all_on_error && severity >= Error`, and markdown content `<= 6000` bytes.
  - `test_feishu_response_classification` (**Review Focus**): HTTP 200 `{"code":0}` or `{"StatusCode":0}` -> `Ok(())`; HTTP 200 `{"code":19021,"msg":"sign match fail"}` -> `Err(Permanent(_))`; HTTP 500 -> `Err(Retryable(_))`; HTTP 429 -> `Err(Retryable(_))`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test --lib notify::telegram` and `cargo test --lib notify::feishu`
Expected: FAIL.

- [ ] **Step 3: Implement `DeliveryError`, `src/notify/telegram.rs`, and `src/notify/feishu.rs`**

Use `hmac::Hmac<sha2::Sha256>` + `base64::engine::general_purpose::STANDARD` for Feishu signing (`key = format!("{timestamp_secs}\n{secret}")`, empty data). Keep HTTP status classification consistent: `429` or `500..=599` => `Retryable`, other non-2xx => `Permanent`, 2xx with business error JSON => `Permanent`. Never include `bot_token` or `secret` in error strings.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test --lib notify::telegram` and `cargo test --lib notify::feishu`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/notify/mod.rs src/notify/telegram.rs src/notify/feishu.rs
git commit -m "feat(notify): add Telegram and Feishu channel adapters"
```

---

### Task 5: WeCom, DingTalk & Generic Webhook Adapters (`wecom.rs`, `dingtalk.rs`, `webhook.rs`)

**Files:**
- Create: `src/notify/wecom.rs`
- Create: `src/notify/dingtalk.rs`
- Create: `src/notify/webhook.rs`
- Modify: `src/notify/mod.rs` (add `pub mod wecom; pub mod dingtalk; pub mod webhook;`)

**Interfaces:**
- Consumes: `WecomChannelConfig`, `DingtalkChannelConfig`, `WebhookChannelConfig`, `WebhookMethod`, `NotifyLocale`, `NotificationEvent`, `NotifySeverity`, `HttpRequest`, `HttpResponse`, `DeliveryError`, `format::*`.
- Produces:
  - In `crate::notify::wecom`:
    - `pub fn build_requests(cfg: &WecomChannelConfig, event: &NotificationEvent, locale: NotifyLocale, timeout_secs: u64, effective_proxy: Option<String>) -> Vec<HttpRequest>` (returns 1 request normally; returns `[markdown_req, mention_all_text_req]` when `mention_all_on_error && event.severity >= Error`)
    - `pub fn check_response(resp: &HttpResponse) -> Result<(), DeliveryError>`
  - In `crate::notify::dingtalk`:
    - `pub fn compute_dingtalk_sign(timestamp_ms: i64, secret: &str) -> String`
    - `pub fn percent_encode_query_value(s: &str) -> String`
    - `pub fn build_request_at(cfg: &DingtalkChannelConfig, event: &NotificationEvent, locale: NotifyLocale, timeout_secs: u64, effective_proxy: Option<String>, timestamp_ms: i64) -> HttpRequest`
    - `pub fn build_request(...) -> HttpRequest`
    - `pub fn check_response(resp: &HttpResponse) -> Result<(), DeliveryError>`
  - In `crate::notify::webhook`:
    - `pub fn build_request(cfg: &WebhookChannelConfig, event: &NotificationEvent, locale: NotifyLocale, timeout_secs: u64, effective_proxy: Option<String>) -> HttpRequest`
    - `pub fn check_response(resp: &HttpResponse) -> Result<(), DeliveryError>`

- [ ] **Step 1: Write failing unit tests in `wecom.rs`, `dingtalk.rs`, and `webhook.rs`**

Tests to include:
- WeCom:
  - `test_wecom_markdown_budget_and_mention_all_dual_request`: asserts `msgtype = "markdown"`, UTF-8 byte length `<= 3800` even with huge Chinese errors, `build_requests` returns 1 request for `Warning`/`Success` even if `mention_all_on_error = true`, and returns 2 requests (`markdown` + `text` with `mentioned_list: ["@all"]`) for `Error`/`Critical` when `mention_all_on_error = true`.
  - `test_wecom_response_classification` (**Review Focus**): HTTP 200 `{"errcode":0,"errmsg":"ok"}` -> `Ok(())`; HTTP 200 `{"errcode":93000,"errmsg":"invalid webhook"}` -> `Err(Permanent(_))`; HTTP 503 -> `Err(Retryable(_))`.
- DingTalk:
  - `test_dingtalk_hmac_sign_and_url_query_handling` (**Review Focus**): verifies `compute_dingtalk_sign(1700000000000, "SECdemo")` (`HMAC-SHA256(key = secret, data = "{ts_ms}\n{secret}")` base64), verifies `percent_encode_query_value` encodes `+`, `/`, `=` to `%2B`, `%2F`, `%3D`, verifies URL with existing `?access_token=abc` appends `&timestamp=...&sign=...` while URL without `?` appends `?timestamp=...&sign=...`, verifies `at.isAtAll = true` only on `mention_all_on_error && severity >= Error`, and markdown text `<= 4000` bytes.
  - `test_dingtalk_response_classification` (**Review Focus**): HTTP 200 `{"errcode":0}` -> `Ok(())`; HTTP 200 `{"errcode":310000,"errmsg":"sign not match"}` -> `Err(Permanent(_))`; HTTP 429 -> `Err(Retryable(_))`.
- Generic Webhook:
  - `test_webhook_schema_v1_method_and_headers`: verifies `POST` and `PUT`, default `Content-Type: application/json; charset=utf-8` unless custom `Content-Type` (case-insensitive) supplied, custom `Authorization` header forwarded, JSON contains `schema_version: 1`, `title`, `summary_text`, and full `event` object.
  - `test_webhook_response_classification`: 2xx -> `Ok(())`, 429/5xx -> `Retryable`, other 4xx -> `Permanent`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test --lib notify::wecom && cargo test --lib notify::dingtalk && cargo test --lib notify::webhook`
Expected: FAIL.

- [ ] **Step 3: Implement `src/notify/wecom.rs`, `src/notify/dingtalk.rs`, and `src/notify/webhook.rs`**

Follow exact protocol specifications in spec Section 8.1. For WeCom `markdown`, apply `<font color="info|warning|comment">` on the header line and strictly cap `markdown.content.len() <= 3800` bytes. For DingTalk, URL-encode `sign` (RFC 3986 unreserved chars only pass through).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test --lib notify::wecom && cargo test --lib notify::dingtalk && cargo test --lib notify::webhook`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/notify/mod.rs src/notify/wecom.rs src/notify/dingtalk.rs src/notify/webhook.rs
git commit -m "feat(notify): add WeCom, DingTalk, and generic Webhook adapters"
```

---

### Task 6: `UreqTransport`, Concurrent `Notifier` Fan-out, Retry, Shutdown Clamping & `notify test` Engine (`src/notify/mod.rs`)

**Files:**
- Modify: `src/notify/mod.rs`

**Interfaces:**
- Consumes: all 5 channel modules, `remediation::generate_remediations`, `crate::cloud_sync::interruptible_sleep`, `crate::lock::is_shutdown_requested`, `crate::config::{Config, NotifyConfig, NotifyLevel}`.
- Produces (in `crate::notify`):
  - `pub struct UreqTransport;` implementing `HttpTransport` (pure Rust `rustls` + `webpki-roots`, supports per-request `timeout_secs` and optional `proxy`, does NOT follow redirects to avoid leaking credentials across hosts, maps HTTP status responses into `Ok(HttpResponse)` instead of erroring on 4xx/5xx so channel `check_response` handles classification uniformly).
  - `pub struct ChannelOutcome { pub channel_name: String, pub channel_type: &'static str, pub ok: bool, pub elapsed_ms: u128, pub error: Option<String> }`
  - `pub struct Notifier<'a>` with:
    - `pub fn new(cfg: &'a NotifyConfig, transport: &'a dyn HttpTransport) -> Self`
    - `pub fn with_sleep(self, sleep_fn: fn(Duration)) -> Self` (injectable zero-sleep for fast unit tests)
    - `pub fn dispatch(&self, event: &NotificationEvent) -> Vec<ChannelOutcome>` (concurrent via `std::thread::scope`, respects `cfg.enabled`, per-channel `enabled` and `min_level`, shutdown clamping)
    - `pub fn dispatch_test(&self, event: &NotificationEvent, channel_filter: Option<&str>) -> Result<Vec<ChannelOutcome>, String>` (requires `cfg.enabled`, ignores `min_level`, matches optional `--channel` case-insensitively, errors if no enabled channel matches)
  - `pub fn dispatch_best_effort(cfg: &Config, event: &NotificationEvent)` (production entrypoint using `UreqTransport`, never returns `Err`, logs `tracing::info!` on success and `tracing::warn!` with redacted error on failure)
  - `pub fn build_test_event(cfg: &Config, host_id: String, os: TargetOs, severity: NotifySeverity) -> NotificationEvent`
  - `pub fn run_notify_test(cfg: &Config, host_id: String, os: TargetOs, channel: Option<&str>, severity: NotifySeverity) -> Result<Vec<ChannelOutcome>, String>`

- [ ] **Step 1: Write failing dispatcher & retry tests in `src/notify/mod.rs`**

Implement a `#[cfg(test)] pub struct MockTransport` recording every `HttpRequest` and returning scripted responses/errors. Tests:
- `test_notifier_fanout_and_per_channel_min_level_filtering`: configures Telegram (`All`), Feishu (`Warning`), WeCom (`Error`), DingTalk (`Critical`), Webhook (`enabled = false`). Dispatches `Success`, `Warning`, `Error`, `Critical` and asserts exact set of channels invoked for each.
- `test_notifier_retries_transient_5xx_429_timeout_and_stops_on_4xx_or_business_error`: asserts `max_retries = 2` makes 3 attempts on HTTP 500 / 429 / `TransportError::Timeout` (succeeding if 3rd returns 200), and makes only 1 attempt on HTTP 400 or Feishu HTTP 200 `{"code":19021}`.
- `test_notifier_shutdown_clamps_timeout_and_disables_retry` (**Review Focus**): simulates shutdown active (via testable `shutdown_active: bool` hook on `Notifier` defaulting to `crate::lock::is_shutdown_requested()`): asserts `Error`/`Critical` still fires with `req.timeout_secs == 10` (when config is `30`) and `max_retries == 0` (only 1 attempt even on 500).
- `test_notifier_wecom_secondary_mention_only_fires_after_primary_succeeds`: asserts when WeCom primary markdown succeeds, the `@all` text request is sent; when primary fails permanently, secondary is not sent; when secondary fails, overall outcome warns or reports error without leaking webhook key.
- `test_notifier_redacts_secrets_in_error_outcomes`: simulates transport error containing raw URL with `bot_token` / `key=` / `access_token=` and asserts `ChannelOutcome.error` contains none of those raw secrets.
- `test_dispatch_test_bypasses_min_level_and_supports_channel_filter`: asserts `dispatch_test` sends `Success` to a `min_level = "critical"` channel, filters cleanly by `--channel ops-tg`, and returns `Err` when `notify.enabled = false` or `--channel unknown`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test --lib notify::tests`
Expected: FAIL.

- [ ] **Step 3: Implement `UreqTransport`, `Notifier`, `dispatch_best_effort`, and `run_notify_test` in `src/notify/mod.rs`**

Key implementation details:
- `UreqTransport::send` builds a `ureq` agent configured with `rustls` (`webpki-roots`), `timeout = Duration::from_secs(req.timeout_secs)`, `redirects(0)`, and optional `Proxy::new(&proxy)`. Read response body up to 64 KiB cap (preventing unbounded memory read on misbehaving endpoints). Always redact URLs in any `TransportError` message via `redact_url`.
- `Notifier` resolves each channel's effective name (`cfg.name` trimmed if non-empty, else `"{kind}[{idx}]"`), effective `min_level` (`ch.min_level.unwrap_or(cfg.min_level)`), and effective `proxy` (channel proxy if non-empty, else global `cfg.proxy` if non-empty).
- `Notifier::dispatch` runs `std::thread::scope` across matching channels so a slow/hanging channel never delays others.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test --lib notify::`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/notify/mod.rs
git commit -m "feat(notify): implement UreqTransport, concurrent Notifier, retry, and notify test"
```

---

### Task 7: Stage-Aware Context & Notification Wiring in `backup`, `sync`, and `verify` (`src/backup.rs`)

**Files:**
- Modify: `src/backup.rs`

**Interfaces:**
- Consumes: `crate::notify::{self, NotificationEvent, NotifyCheckItem, NotifyCommand, NotifySeverity, HttpTransport, Notifier}`, `crate::notify::remediation::generate_remediations`.
- Produces (in `crate::backup`):
  - Extended `LastRunReport` with `#[serde(default)]` fields:
    - `pub host_id: Option<String>`
    - `pub failed_stage: Option<String>`
    - `pub services_resumed: Option<bool>`
    - `pub service_resume_error: Option<String>`
  - Backwards-compatible wrappers + notification-aware entrypoints:
    - `pub fn run_backup_with_notify(runner: &dyn CommandRunner, cfg: &Config, os: TargetOs, skip_sync: bool, skip_prune: bool, dry_run: bool, no_notify: bool, transport: Option<&dyn HttpTransport>) -> Result<LastRunReport>` (existing `run_backup_with_options` delegates with `no_notify: false, transport: None`)
    - `pub fn run_sync_with_notify(runner: &dyn CommandRunner, cfg: &Config, os: TargetOs, dry_run: bool, verify_existing: bool, subset: Option<&str>, prune_remote: bool, no_notify: bool, transport: Option<&dyn HttpTransport>) -> Result<SyncStats>` (existing `run_sync_with_subset` delegates with `no_notify: false, transport: None`)
    - `pub fn run_verify_with_notify(runner: &dyn CommandRunner, cfg: &Config, os: TargetOs, subset: Option<&str>, full_hash: bool, notify_override: Option<bool>, transport: Option<&dyn HttpTransport>) -> Result<VerifyReport>` (existing `run_verify` delegates with `notify_override: None, transport: None`; `notify_override = Some(true)` forces policy `Always`, `Some(false)` forces `Never`)

- [ ] **Step 1: Write failing integration tests in `src/backup.rs`**

Add tests using `MockRunner` + a local mock `HttpTransport`:
- `test_backup_notifies_stage6_failure_with_local_snapshot_safe_and_services_resumed`: simulates Stage 1–5 succeeding (with a quiesced service resumed cleanly) and Stage 6 mount failure; asserts `LastRunReport` has `failed_stage == Some("stage6_cloud_sync")`, `services_resumed == Some(true)`, `snapshot_id.is_some()`, and dispatched notification has `severity == Error`, `local_snapshot_safe == Some(true)`, and remediation mentioning `alpine-vault sync`.
- `test_backup_notifies_critical_when_service_resume_fails`: simulates `ServiceGuard::resume()` failing; asserts `LastRunReport.services_resumed == Some(false)` and notification `severity == Critical` with `alpine-vault recover-services` as first remediation.
- `test_backup_notifies_warning_on_clean_exit_with_stage_warnings_and_skips_when_no_notify`: simulates backup succeeding with a warning (even without `partial_backup`); asserts notification `severity == Warning` with `[Stage ...]` prefix; verifies `no_notify = true` sends 0 requests; verifies `skipped-battery` only sends when `notify_on_skip_battery = true`.
- `test_backup_notification_failure_does_not_fail_backup`: mock transport always returns `TransportError::Network`; asserts `run_backup_with_notify` still returns `Ok(report)` with `status == "success"`.
- `test_sync_notifies_on_success_and_failure`: verifies `run_sync_with_notify` dispatches `Success`/`Warning` and `Error` events and respects `dry_run` / `no_notify`.
- `test_verify_notify_policy_defer_delete_and_critical_classification` (**Review Focus**):
  1. `defer_delete = true` with `extra_on_remote`-only diff under default `notify_on_verify = OnFailure` -> 0 notifications sent; with `notify_override = Some(true)` (`--notify`) -> `Success` sent (with `sync --prune-remote` hint) ONLY to channels whose `min_level` allows `Success` (not to a `min_level = Critical` channel).
  2. `defer_delete = false` with `extra_on_remote`-only diff under `OnFailure` -> `Error` sent.
  3. `hash_mismatched` non-empty or `restic check` non-zero -> `Critical` sent.
  4. Pre-check failure (e.g. `restic` missing) -> `Error` (not `Critical`) sent.
- `test_last_run_report_deserializes_legacy_json_without_new_fields`: deserializes a legacy JSON missing `host_id`/`failed_stage`/`services_resumed`/`service_resume_error` and asserts `Ok`.

- [ ] **Step 2: Run new backup notification tests to verify they fail**

Run: `cargo test --lib backup::tests::test_backup_notifies` and `cargo test --lib backup::tests::test_verify_notify`
Expected: FAIL.

- [ ] **Step 3: Implement stage tracking, warning prefixes, and notification dispatch in `src/backup.rs`**

1. Extend `BackupProgress` with `current_stage: Option<&'static str>`, `host_id: Option<String>`, `services_resumed: Option<bool>`, `service_resume_error: Option<String>`, `mount_lost: bool`.
2. Set `progress.current_stage` at entry to each stage (`"stage1_preflight"`, `"stage2_inventory"`, `"stage3_quiesce"`, `"stage4_restic_backup"`, `"stage5_forget_prune_check"`, `"stage6_cloud_sync"`).
3. Track `services_resumed`:
   - In Stage 1 orphaned quiesce recovery failure -> `progress.services_resumed = Some(false)`, `progress.service_resume_error = Some(...)`.
   - In Stage 3/4 when `ServiceGuard` stopped >= 1 service -> record `Some(true)` on `resume_res.is_ok()`, or `Some(false)` + error message on `resume_res.is_err()`.
   - Also catch `ServiceGuard` drop-rollback failures during Stage 3 errors (track stopped services before `resume()` or handle explicit `resume()` on Stage 3 error paths before returning `Err`).
4. Set `progress.mount_lost = true` on `direct-cloud` Stage 4 and Stage 5 mount-loss aborts.
5. Prefix pushed warnings in `execute_backup_stages` with `[Stage N]` (checking existing warning assertions in `src/backup.rs` tests — keep substring compatibility so no existing test breaks).
6. Build `NotificationEvent` from `LastRunReport` / `SyncStats` / `VerifyReport` + `generate_remediations(...)` and dispatch **after** `write_last_run_report` and `[hooks]` (and strictly after `ServiceGuard::resume()` has already finished and `_file_lock` is dropped where applicable — note: inside `run_backup_with_options`, `_file_lock` lives inside `execute_backup_stages`, so it is already released before `run_hook` and notification dispatch!).
7. In `run_verify_with_notify`: distinguish pre-check errors (`Error`) vs `restic check` non-zero / `verify_mount_lost` / `hash_mismatched` (`Critical`) vs other `mirror_diff` mismatches (`Error`) vs clean (`Success`). Respect `notify_on_verify` (`Never`/`OnFailure`/`Always`) and `notify_override`.

- [ ] **Step 4: Run full backup test suite to verify pass**

Run: `cargo test --lib backup::tests`
Expected: PASS (all existing + new tests).

- [ ] **Step 5: Commit**

```bash
git add src/backup.rs
git commit -m "feat(notify): integrate stage-aware notifications into backup, sync, and verify"
```

---

### Task 8: `doctor` Notification Integration & CLI (`notify test`, `--notify`, `--no-notify`)

**Files:**
- Modify: `src/doctor.rs`
- Modify: `src/cli.rs`

**Interfaces:**
- Consumes: `crate::notify::*`, `crate::backup::{run_backup_with_notify, run_sync_with_notify, run_verify_with_notify}`.
- Produces:
  - In `crate::doctor`:
    - `pub fn run_doctor(runner: &dyn CommandRunner, config_path: &Path, os: TargetOs) -> Vec<DoctorCheck>` (unchanged signature)
    - `pub fn run_doctor_with_notify(runner: &dyn CommandRunner, config_path: &Path, os: TargetOs, notify_override: Option<bool>, transport: Option<&dyn HttpTransport>) -> Vec<DoctorCheck>`
  - In `crate::cli`:
    - `Commands::Notify { #[command(subcommand)] action: NotifyAction }` with `NotifyAction::Test { config: Option<PathBuf>, channel: Option<String>, level: NotifySeverityArg }`
    - `Backup { ..., #[arg(long)] no_notify: bool }`
    - `Sync { ..., #[arg(long)] no_notify: bool }`
    - `Verify { ..., #[arg(long, conflicts_with = "no_notify")] notify: bool, #[arg(long, conflicts_with = "notify")] no_notify: bool }`
    - `Doctor { ..., #[arg(long, conflicts_with = "no_notify")] notify: bool, #[arg(long, conflicts_with = "notify")] no_notify: bool }`

- [ ] **Step 1: Write failing tests in `src/doctor.rs` and `src/cli.rs`**

Tests to include:
- In `src/doctor.rs`:
  - `test_doctor_notify_critical_on_orphaned_quiesced_and_config_hash_mismatch`: verifies orphaned `quiesced-services-*.json` and remote `config` SHA-256 / `mirror-owner` mismatch escalate `NotificationEvent.severity` to `Critical`; regular failures (e.g. stale `last_run` or low disk) emit `Error`.
  - `test_doctor_notify_policy_and_unparseable_toml` (**Review Focus**):
    1. Unparseable TOML skips notification cleanly without panic.
    2. Parseable TOML with Layer 2 config error still sends `Error` notification if `[notify]` is enabled with valid channel.
    3. All-pass checks under default `notify_on_doctor = OnFailure` send 0 notifications; with `notify_override = Some(true)` sends `Success` respecting `notify.enabled` and per-channel `min_level`.
- In `src/cli.rs`:
  - `test_cli_parses_notify_test_and_notify_flags`: verifies clap parsing for `alpine-vault notify test --channel ops-tg --level critical`, `backup --no-notify`, `sync --no-notify`, `verify --notify`, `doctor --no-notify`, and verifies `--notify --no-notify` together is rejected by clap.
  - `test_cli_notify_test_exit_codes`: verifies `notify test` returns exit code `2` (`CliError::ConfigValidation`) when `notify.enabled = false` or `--channel` not found.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test --lib doctor::tests::test_doctor_notify && cargo test --lib cli::tests::test_cli_notify`
Expected: FAIL.

- [ ] **Step 3: Implement `run_doctor_with_notify` in `src/doctor.rs` and CLI wiring in `src/cli.rs`**

1. In `src/doctor.rs`, refactor `run_doctor` to call internal `run_doctor_detailed(...) -> DoctorExecution { checks, parsed_cfg, orphaned_quiesced, cloud_identity_conflict }`.
   - Set `cloud_identity_conflict = true` when `config_identity_err.is_some() || mirror_owner_err.is_some()`.
   - Set `orphaned_quiesced = true` when `qstate_found.is_some()`.
   - `run_doctor_with_notify` determines severity: if `checks.iter().all(|c| c.ok)` -> `Success`; else if `orphaned_quiesced || cloud_identity_conflict` -> `Critical`; else -> `Error`.
   - Apply `notify_override` vs `cfg.notify.notify_on_doctor`; build `NotificationEvent` with `check_items` populated from `checks`, generate remediations, and dispatch best-effort.
2. In `src/cli.rs`:
   - Add `NotifySeverityArg` (`#[derive(ValueEnum)]`: `Success`, `Warning`, `Error`, `Critical`, default `Success`) and `Commands::Notify { action: NotifyAction::Test { config, channel, level } }`.
   - On `NotifyAction::Test`: load validated config; run `notify::run_notify_test(...)`:
     - If config has `notify.enabled == false` or no matching enabled channel -> return `Err(CliError::ConfigValidation { ... })` (exit code 2).
     - Print per-channel result table (`[OK]`/`[FAIL]`, channel name, type, elapsed ms, redacted error if any).
     - If all `ok` -> `Ok(())` (exit code 0); else `Err(CliError::CheckFailed { ... })` (exit code 1).
   - Wire `--no-notify` / `--notify` in `Backup`, `Sync`, `Verify`, `Doctor` arms to `run_*_with_notify`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test --lib doctor::tests && cargo test --lib cli::tests`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/doctor.rs src/cli.rs
git commit -m "feat(notify): integrate doctor notifications and add CLI notify test & flags"
```

---

### Task 9: Example Configs, Documentation, and Full Verification

**Files:**
- Modify: `config.alpine.example.toml`
- Modify: `config.macos.example.toml`
- Modify: `docs/CONFIG.md`
- Modify: `README.md`

**Interfaces:**
- Consumes: finalized `[notify]` schema and CLI flags from Tasks 1–8.
- Produces: synced example templates and operator documentation.

- [ ] **Step 1: Sync `config.alpine.example.toml` and `config.macos.example.toml` with `EXAMPLE_*_TOML` in `src/config.rs`**

Add the commented `[notify]` section (global options + Telegram, Feishu, WeCom, DingTalk, Generic Webhook examples) to both repo-root example TOML files. Ensure existing example-file parsing tests (if any) or a new test in `src/config.rs` parses both files cleanly.

- [ ] **Step 2: Update `docs/CONFIG.md` and `README.md`**

- In `docs/CONFIG.md`: document `[notify]` global fields and all 5 channel tables (`[[notify.telegram]]`, `[[notify.feishu]]`, `[[notify.wecom]]`, `[[notify.dingtalk]]`, `[[notify.webhook]]`), defaults, `0600` permission requirement, `min_level` routing example, and `notify_on_verify` / `notify_on_doctor`.
- In `README.md`: add built-in notification system to Core Features and CLI usage (`alpine-vault notify test`, `--notify`, `--no-notify`).

- [ ] **Step 3: Run full test suite & dependency/build verification**

Run:
```bash
cargo test
cargo clippy --all-targets
```
Verify `Cargo.lock` contains NO `openssl-sys` / `native-tls` / `tokio` crates (confirming static musl compatibility).
Expected: All unit & integration tests pass with zero warnings/errors.

- [ ] **Step 4: Commit**

```bash
git add config.alpine.example.toml config.macos.example.toml docs/CONFIG.md README.md
git commit -m "docs(notify): add notification examples and configuration reference"
```
