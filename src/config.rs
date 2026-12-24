use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::platform::{
    is_absolute_unix_or_native, normalize_posix_path, path_is_same_or_under, simple_glob_match,
    TargetOs,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub backup: BackupConfig,
    pub repository: RepositoryConfig,
    pub cloud: CloudConfig,
    #[serde(default)]
    pub quiesce: QuiesceConfig,
    #[serde(default)]
    pub hooks: HooksConfig,
    #[serde(default)]
    pub notify: NotifyConfig,
}

impl Config {
    /// Returns the active Restic repository path depending on `repository.storage_mode`.
    pub fn active_repo_path(&self) -> &str {
        match self.repository.storage_mode {
            StorageMode::DirectCloud => &self.cloud.target_repo,
            StorageMode::LocalMirror => &self.repository.local_repo,
        }
    }

    /// Determines whether Docker named volumes should be exported as uncompressed tar archives.
    pub fn should_export_docker_volumes(&self, os: TargetOs) -> bool {
        match self.backup.export_docker_volumes {
            ExportVolumesMode::Always => true,
            ExportVolumesMode::Never => false,
            ExportVolumesMode::Auto => {
                os == TargetOs::MacOs || self.backup.mode == BackupMode::Directories
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BackupMode {
    #[default]
    FullSystem,
    Directories,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportVolumesMode {
    #[default]
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupConfig {
    #[serde(default)]
    pub mode: BackupMode,
    #[serde(default)]
    pub include_paths: Vec<String>,
    #[serde(default)]
    pub extra_excludes: Vec<String>,
    #[serde(default)]
    pub exclude_docker_overlay2: bool,
    #[serde(default)]
    pub export_docker_volumes: ExportVolumesMode,
    #[serde(default)]
    pub exclude_docker_volumes: Vec<String>,
    #[serde(default = "default_docker_helper_image")]
    pub docker_helper_image: String,
    #[serde(default = "default_min_free_space_gib")]
    pub min_free_space_gib: u64,
    #[serde(default = "default_true")]
    pub auto_discover_mounts: bool,
    #[serde(default)]
    pub auto_include_docker_binds: bool,
    #[serde(default)]
    pub include_anonymous_docker_volumes: bool,
    #[serde(default = "default_true")]
    pub cleanup_sensitive_meta_after_backup: bool,
    #[serde(default = "default_max_backup_age_days")]
    pub max_backup_age_days: u64,
    #[serde(default)]
    pub skip_on_battery: bool,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            mode: BackupMode::default(),
            include_paths: Vec::new(),
            extra_excludes: Vec::new(),
            exclude_docker_overlay2: false,
            export_docker_volumes: ExportVolumesMode::default(),
            exclude_docker_volumes: Vec::new(),
            docker_helper_image: default_docker_helper_image(),
            min_free_space_gib: default_min_free_space_gib(),
            auto_discover_mounts: default_true(),
            auto_include_docker_binds: false,
            include_anonymous_docker_volumes: false,
            cleanup_sensitive_meta_after_backup: default_true(),
            max_backup_age_days: default_max_backup_age_days(),
            skip_on_battery: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StorageMode {
    #[default]
    LocalMirror,
    DirectCloud,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompressionMode {
    #[default]
    Auto,
    Off,
    Max,
}

impl CompressionMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Off => "off",
            Self::Max => "max",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionConfig {
    #[serde(default = "default_keep_last")]
    pub keep_last: u32,
    #[serde(default = "default_keep_weekly")]
    pub keep_weekly: u32,
    #[serde(default = "default_keep_monthly")]
    pub keep_monthly: u32,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            keep_last: default_keep_last(),
            keep_weekly: default_keep_weekly(),
            keep_monthly: default_keep_monthly(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryConfig {
    #[serde(default)]
    pub storage_mode: StorageMode,
    #[serde(default)]
    pub local_repo: String,
    pub meta_dir: String,
    #[serde(default)]
    pub cache_dir: String,
    pub password_file: String,
    #[serde(default = "default_pack_size_mib")]
    pub pack_size_mib: u32,
    #[serde(default)]
    pub compression: CompressionMode,
    #[serde(default = "default_prune_max_unused")]
    pub prune_max_unused: String,
    #[serde(default = "default_check_read_subset")]
    pub check_read_subset: String,
    #[serde(default = "default_true")]
    pub allow_partial_backup: bool,
    #[serde(default = "default_true")]
    pub auto_prune: bool,
    #[serde(default = "default_true")]
    pub check_after_backup: bool,
    #[serde(default)]
    pub state_file: String,
    #[serde(default)]
    pub host_id: String,
    #[serde(default)]
    pub retention_tag: String,
    #[serde(default)]
    pub restic_timeout_secs: u64,
    #[serde(default)]
    pub gomaxprocs: u32,
    #[serde(default)]
    pub gogc: u32,
    #[serde(default)]
    pub gomemlimit: String,
    #[serde(default)]
    pub retention: RetentionConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VerifyMode {
    #[default]
    Size,
    Sha256,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub mount_root: String,
    #[serde(default)]
    pub target_repo: String,
    #[serde(default)]
    pub verify_mode: VerifyMode,
    #[serde(default)]
    pub bandwidth_limit_mbps: u64,
    #[serde(default)]
    pub bandwidth_limit_kbps: u64,
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    #[serde(default = "default_retry_base_delay_secs")]
    pub retry_base_delay_secs: u64,
    #[serde(default = "default_io_timeout_secs")]
    pub io_timeout_secs: u64,
    #[serde(default)]
    pub flush_timeout_secs: u64,
    #[serde(default = "default_true")]
    pub defer_delete: bool,
    #[serde(default)]
    pub post_upload_settle_secs: u64,
    #[serde(default)]
    pub wait_for_mount_secs: u64,
    #[serde(default = "default_true")]
    pub write_probe: bool,
}

impl CloudConfig {
    /// Returns the effective upload throttle in bytes/sec.
    /// `bandwidth_limit_kbps` takes precedence over `bandwidth_limit_mbps` when non-zero,
    /// enabling sub-MB/s throttling (e.g. 500 KiB/s on residential uplinks).
    pub fn effective_bandwidth_bytes_per_sec(&self) -> Option<f64> {
        if self.bandwidth_limit_kbps > 0 {
            Some((self.bandwidth_limit_kbps.saturating_mul(1024)) as f64)
        } else if self.bandwidth_limit_mbps > 0 {
            Some((self.bandwidth_limit_mbps.saturating_mul(1024 * 1024)) as f64)
        } else {
            None
        }
    }
}

impl Default for CloudConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            mount_root: String::new(),
            target_repo: String::new(),
            verify_mode: VerifyMode::default(),
            bandwidth_limit_mbps: 0,
            bandwidth_limit_kbps: 0,
            max_retries: default_max_retries(),
            retry_base_delay_secs: default_retry_base_delay_secs(),
            io_timeout_secs: default_io_timeout_secs(),
            flush_timeout_secs: 0,
            defer_delete: default_true(),
            post_upload_settle_secs: 0,
            wait_for_mount_secs: 0,
            write_probe: default_true(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DumpTiming {
    #[default]
    BeforeStop,
    WhileStopped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbDumpConfig {
    pub name: String,
    pub command: String,
    pub output_filename: String,
    #[serde(default)]
    pub when: DumpTiming,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuiesceConfig {
    #[serde(default)]
    pub stop_openrc_services: Vec<String>,
    #[serde(default)]
    pub stop_brew_services: Vec<String>,
    #[serde(default)]
    pub stop_docker_containers: Vec<String>,
    #[serde(default = "default_command_timeout_secs")]
    pub command_timeout_secs: u64,
    #[serde(default = "default_dump_timeout_secs")]
    pub dump_timeout_secs: u64,
    #[serde(default = "default_docker_stop_timeout_secs")]
    pub docker_stop_timeout_secs: u64,
    #[serde(default = "default_volume_export_timeout_secs")]
    pub volume_export_timeout_secs: u64,
    #[serde(default)]
    pub db_dumps: Vec<DbDumpConfig>,
}

impl Default for QuiesceConfig {
    fn default() -> Self {
        Self {
            stop_openrc_services: Vec::new(),
            stop_brew_services: Vec::new(),
            stop_docker_containers: Vec::new(),
            command_timeout_secs: default_command_timeout_secs(),
            dump_timeout_secs: default_dump_timeout_secs(),
            docker_stop_timeout_secs: default_docker_stop_timeout_secs(),
            volume_export_timeout_secs: default_volume_export_timeout_secs(),
            db_dumps: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksConfig {
    #[serde(default)]
    pub on_success_cmd: String,
    #[serde(default)]
    pub on_warning_cmd: String,
    #[serde(default)]
    pub on_failure_cmd: String,
    #[serde(default = "default_hook_timeout_secs")]
    pub timeout_secs: u64,
}

impl Default for HooksConfig {
    fn default() -> Self {
        Self {
            on_success_cmd: String::new(),
            on_warning_cmd: String::new(),
            on_failure_cmd: String::new(),
            timeout_secs: default_hook_timeout_secs(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotifyLevel {
    #[default]
    All,
    Warning,
    Error,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotifyLocale {
    #[default]
    Zh,
    En,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandNotifyPolicy {
    Never,
    #[default]
    OnFailure,
    Always,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum WebhookMethod {
    #[default]
    Post,
    Put,
}

impl WebhookMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Post => "POST",
            Self::Put => "PUT",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelegramChannelConfig {
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub min_level: Option<NotifyLevel>,
    #[serde(default)]
    pub bot_token: String,
    #[serde(default)]
    pub chat_id: String,
    #[serde(default)]
    pub message_thread_id: i64,
    #[serde(default = "default_telegram_api_base_url")]
    pub api_base_url: String,
    #[serde(default)]
    pub proxy: String,
    #[serde(default)]
    pub disable_notification: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeishuChannelConfig {
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub min_level: Option<NotifyLevel>,
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub mention_all_on_error: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WecomChannelConfig {
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub min_level: Option<NotifyLevel>,
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default)]
    pub mention_all_on_error: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DingtalkChannelConfig {
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub min_level: Option<NotifyLevel>,
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub mention_all_on_error: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookChannelConfig {
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub min_level: Option<NotifyLevel>,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub method: WebhookMethod,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub min_level: NotifyLevel,
    #[serde(default)]
    pub locale: NotifyLocale,
    #[serde(default = "default_notify_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_notify_max_retries")]
    pub max_retries: u32,
    #[serde(default = "default_notify_retry_base_delay_secs")]
    pub retry_base_delay_secs: u64,
    #[serde(default)]
    pub proxy: String,
    #[serde(default)]
    pub notify_on_skip_battery: bool,
    #[serde(default)]
    pub notify_on_verify: CommandNotifyPolicy,
    #[serde(default)]
    pub notify_on_doctor: CommandNotifyPolicy,
    #[serde(default)]
    pub telegram: Vec<TelegramChannelConfig>,
    #[serde(default)]
    pub feishu: Vec<FeishuChannelConfig>,
    #[serde(default)]
    pub wecom: Vec<WecomChannelConfig>,
    #[serde(default)]
    pub dingtalk: Vec<DingtalkChannelConfig>,
    #[serde(default)]
    pub webhook: Vec<WebhookChannelConfig>,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_level: NotifyLevel::default(),
            locale: NotifyLocale::default(),
            timeout_secs: default_notify_timeout_secs(),
            max_retries: default_notify_max_retries(),
            retry_base_delay_secs: default_notify_retry_base_delay_secs(),
            proxy: String::new(),
            notify_on_skip_battery: false,
            notify_on_verify: CommandNotifyPolicy::default(),
            notify_on_doctor: CommandNotifyPolicy::default(),
            telegram: Vec::new(),
            feishu: Vec::new(),
            wecom: Vec::new(),
            dingtalk: Vec::new(),
            webhook: Vec::new(),
        }
    }
}

impl NotifyConfig {
    pub fn has_any_channels(&self) -> bool {
        !self.telegram.is_empty()
            || !self.feishu.is_empty()
            || !self.wecom.is_empty()
            || !self.dingtalk.is_empty()
            || !self.webhook.is_empty()
    }

    pub fn has_enabled_channels(&self) -> bool {
        self.telegram.iter().any(|c| c.enabled)
            || self.feishu.iter().any(|c| c.enabled)
            || self.wecom.iter().any(|c| c.enabled)
            || self.dingtalk.iter().any(|c| c.enabled)
            || self.webhook.iter().any(|c| c.enabled)
    }
}

fn default_notify_timeout_secs() -> u64 {
    15
}
fn default_notify_max_retries() -> u32 {
    2
}
fn default_notify_retry_base_delay_secs() -> u64 {
    2
}
fn default_telegram_api_base_url() -> String {
    "https://api.telegram.org".to_string()
}

fn default_docker_helper_image() -> String {
    "alpine:latest".to_string()
}
fn default_min_free_space_gib() -> u64 {
    20
}
fn default_keep_last() -> u32 {
    4
}
fn default_keep_weekly() -> u32 {
    4
}
fn default_keep_monthly() -> u32 {
    1
}
fn default_pack_size_mib() -> u32 {
    64
}
fn default_prune_max_unused() -> String {
    "10%".to_string()
}
fn default_check_read_subset() -> String {
    "5%".to_string()
}
fn default_true() -> bool {
    true
}
fn default_max_retries() -> u32 {
    3
}
fn default_retry_base_delay_secs() -> u64 {
    5
}
fn default_io_timeout_secs() -> u64 {
    60
}
fn default_command_timeout_secs() -> u64 {
    300
}
fn default_dump_timeout_secs() -> u64 {
    1800
}
fn default_docker_stop_timeout_secs() -> u64 {
    60
}
fn default_volume_export_timeout_secs() -> u64 {
    1800
}
fn default_max_backup_age_days() -> u64 {
    8
}
fn default_hook_timeout_secs() -> u64 {
    60
}

// ---------------------------------------------------------------------------
// 3-Layer Config Validation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Error,
    Warn,
}

#[derive(Debug, Clone, Serialize)]
pub struct Diagnostic {
    pub severity: Severity,
    pub field: String,
    pub message: String,
    pub suggestion: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ValidationReport {
    pub diagnostics: Vec<Diagnostic>,
}

impl ValidationReport {
    pub fn error_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count()
    }

    pub fn warn_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warn)
            .count()
    }

    pub fn has_errors(&self) -> bool {
        self.error_count() > 0
    }

    pub fn has_warnings(&self) -> bool {
        self.warn_count() > 0
    }

    pub fn is_ok(&self, strict: bool) -> bool {
        !self.has_errors() && (!strict || !self.has_warnings())
    }

    pub fn format_human(&self) -> String {
        if self.diagnostics.is_empty() {
            return "Configuration check passed (0 errors, 0 warnings).".to_string();
        }
        let mut lines = Vec::with_capacity(self.diagnostics.len() * 2 + 1);
        for d in &self.diagnostics {
            let tag = match d.severity {
                Severity::Error => "ERROR",
                Severity::Warn => "WARN",
            };
            lines.push(format!("[{tag}] {}: {}", d.field, d.message));
            if let Some(ref hint) = d.suggestion {
                lines.push(format!("        hint: {hint}"));
            }
        }
        lines.push(format!(
            "Summary: {} error(s), {} warning(s).",
            self.error_count(),
            self.warn_count()
        ));
        lines.join("\n")
    }

    fn push_error(
        &mut self,
        field: impl Into<String>,
        message: impl Into<String>,
        suggestion: Option<String>,
    ) {
        self.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            field: field.into(),
            message: message.into(),
            suggestion,
        });
    }

    fn push_warn(
        &mut self,
        field: impl Into<String>,
        message: impl Into<String>,
        suggestion: Option<String>,
    ) {
        self.diagnostics.push(Diagnostic {
            severity: Severity::Warn,
            field: field.into(),
            message: message.into(),
            suggestion,
        });
    }
}

const MAX_PASSWORD_FILE_BYTES: u64 = 1024 * 1024;
const MAX_CONFIG_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Validates a `--password-file` argument for restore subcommands:
/// rejects missing, non-regular, oversized, unreadable, or empty/whitespace-only files, and logs a warning
/// on Unix if group/other permission bits are set (warning rather than hard error so emergency
/// disaster recovery from read-only FAT32 USB sticks remains possible).
pub(crate) fn validate_restore_password_file(path_str: &str) -> Result<(), anyhow::Error> {
    let trimmed = path_str.trim();
    if trimmed.is_empty() {
        anyhow::bail!("Restic password file path must not be empty");
    }
    let path = Path::new(trimmed);
    let file = std::fs::File::open(path).map_err(|err| {
        anyhow::anyhow!("Restic password file '{trimmed}' does not exist or cannot be opened: {err}")
    })?;
    let meta = file.metadata().map_err(|err| {
        anyhow::anyhow!("failed to inspect Restic password file '{trimmed}': {err}")
    })?;
    if !meta.is_file() {
        anyhow::bail!("Restic password file '{trimmed}' is not a regular file");
    }
    if meta.len() > MAX_PASSWORD_FILE_BYTES {
        anyhow::bail!(
            "Restic password file '{trimmed}' exceeds maximum allowed size ({MAX_PASSWORD_FILE_BYTES} bytes)"
        );
    }
    use std::io::Read as _;
    let mut bytes = Vec::new();
    file.take(MAX_PASSWORD_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| anyhow::anyhow!("failed to read Restic password file '{trimmed}': {err}"))?;
    if bytes.len() as u64 > MAX_PASSWORD_FILE_BYTES {
        anyhow::bail!(
            "Restic password file '{trimmed}' exceeds maximum allowed size ({MAX_PASSWORD_FILE_BYTES} bytes)"
        );
    }
    if bytes.is_empty() || bytes.iter().all(|b| b.is_ascii_whitespace()) {
        anyhow::bail!("Restic password file '{trimmed}' is empty");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if (mode & 0o077) != 0 {
            tracing::warn!(
                path = %trimmed,
                mode = format_args!("{:04o}", mode & 0o7777),
                "Restic password file has overly permissive mode; run `chmod 600` (or copy off FAT32 media to a 0600 file)"
            );
        }
    }
    Ok(())
}

#[cfg(unix)]
fn check_unix_parent_dir_security(
    path: &Path,
    field: &str,
    label: &str,
    report: &mut ValidationReport,
) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let abs_path = if path.is_relative() {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    let my_uid = crate::platform::current_effective_uid();
    let mut cur_opt = abs_path.parent().filter(|p| !p.as_os_str().is_empty());
    let mut is_immediate_parent = true;
    while let Some(cur) = cur_opt {
        let dir_desc = if is_immediate_parent {
            "parent directory"
        } else {
            "ancestor directory"
        };
        if let Ok(sym_meta) = std::fs::symlink_metadata(cur) {
            if sym_meta.file_type().is_symlink() {
                if let Some(uid) = my_uid {
                    if sym_meta.uid() != uid && sym_meta.uid() != 0 {
                        report.push_error(
                            field,
                            format!(
                                "{dir_desc} '{}' of {label} is a symbolic link owned by untrusted UID {} (current effective UID is {}), allowing path redirection",
                                cur.display(),
                                sym_meta.uid(),
                                uid
                            ),
                            Some(format!(
                                "Place {label} under a trusted directory path owned by UID {uid} (or root)."
                            )),
                        );
                    }
                }
            }
        }
        if let Ok(dir_meta) = std::fs::metadata(cur) {
            let pmode = dir_meta.permissions().mode();
            if (pmode & 0o022) != 0 && (pmode & 0o1000) == 0 {
                report.push_error(
                    field,
                    format!(
                        "{dir_desc} '{}' of {label} is writable by group/other without sticky bit (mode {:04o}), allowing local file replacement",
                        cur.display(),
                        pmode & 0o7777
                    ),
                    Some(format!("Run: chmod 700 {}", cur.display())),
                );
            }
            if let Some(uid) = my_uid {
                if dir_meta.uid() != uid && dir_meta.uid() != 0 {
                    report.push_error(
                        field,
                        format!(
                            "{dir_desc} '{}' of {label} is owned by untrusted UID {} (current effective UID is {}), allowing local file replacement",
                            cur.display(),
                            dir_meta.uid(),
                            uid
                        ),
                        Some(format!(
                            "Place {label} in a directory owned by UID {uid} (or root) with mode 0700."
                        )),
                    );
                }
            }
        }
        if cur == Path::new("/") {
            break;
        }
        is_immediate_parent = false;
        cur_opt = cur.parent().filter(|p| !p.as_os_str().is_empty());
    }
}

/// Reads a TOML configuration file from disk and runs all 3 validation layers (including filesystem checks).
pub fn load_and_validate(path: &Path, os: TargetOs) -> (Option<Config>, ValidationReport) {
    use std::io::Read as _;
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(err) => {
            let mut report = ValidationReport::default();
            report.push_error(
                "config_file",
                format!("failed to read config file '{}': {err}", path.display()),
                Some(
                    "Verify the config file exists and is readable, or generate one with 'alpine-vault init --write-example'."
                        .to_string(),
                ),
            );
            return (None, report);
        }
    };
    let open_meta = file.metadata().ok();
    if let Some(ref meta) = open_meta {
        if !meta.is_file() {
            let mut report = ValidationReport::default();
            report.push_error(
                "config_file",
                format!("config file '{}' is not a regular file", path.display()),
                Some("Specify a regular TOML file for configuration.".to_string()),
            );
            return (None, report);
        }
        if meta.len() > MAX_CONFIG_FILE_BYTES {
            let mut report = ValidationReport::default();
            report.push_error(
                "config_file",
                format!(
                    "config file '{}' exceeds maximum allowed size ({MAX_CONFIG_FILE_BYTES} bytes)",
                    path.display()
                ),
                Some("Verify the config path points to an alpine-vault TOML file.".to_string()),
            );
            return (None, report);
        }
    }
    let mut raw_bytes = Vec::new();
    if let Err(err) = file
        .take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_end(&mut raw_bytes)
    {
        let mut report = ValidationReport::default();
        report.push_error(
            "config_file",
            format!("failed to read config file '{}': {err}", path.display()),
            Some(
                "Verify the config file is a valid UTF-8 regular file, or generate one with 'alpine-vault init --write-example'."
                    .to_string(),
            ),
        );
        return (None, report);
    }
    if raw_bytes.len() as u64 > MAX_CONFIG_FILE_BYTES {
        let mut report = ValidationReport::default();
        report.push_error(
            "config_file",
            format!(
                "config file '{}' exceeds maximum allowed size ({MAX_CONFIG_FILE_BYTES} bytes)",
                path.display()
            ),
            Some("Verify the config path points to an alpine-vault TOML file.".to_string()),
        );
        return (None, report);
    }
    let raw = match String::from_utf8(raw_bytes) {
        Ok(s) => s,
        Err(err) => {
            let mut report = ValidationReport::default();
            report.push_error(
                "config_file",
                format!("config file '{}' is not valid UTF-8: {err}", path.display()),
                Some("Save the TOML configuration file using UTF-8 encoding.".to_string()),
            );
            return (None, report);
        }
    };
    let (cfg, mut report) = parse_and_validate_str(&raw, os, true);
    // H8: Reject `repository.state_file` pointing at the loaded config file itself (atomic overwrite).
    if let Some(ref parsed) = cfg {
        let raw_state = parsed.repository.state_file.trim();
        if !raw_state.is_empty() {
            let cfg_str = path.to_string_lossy();
            let canon_cfg = canonicalize_best_effort(&cfg_str);
            let canon_state = canonicalize_best_effort(raw_state);
            if paths_overlap(raw_state, &cfg_str) || paths_overlap(&canon_state, &canon_cfg) {
                report.push_error(
                    "repository.state_file",
                    format!(
                        "'{raw_state}' must not overlap with config file '{}' (writing last-run.json would overwrite the configuration file)",
                        path.display()
                    ),
                    Some("Set 'repository.state_file' to a dedicated JSON state path.".to_string()),
                );
            }
        }
    }
    #[cfg(unix)]
    if let Some(ref parsed) = cfg {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mut is_symlink = false;
        if let Ok(sym_meta) = std::fs::symlink_metadata(path) {
            if sym_meta.file_type().is_symlink() {
                is_symlink = true;
                if let Some(my_uid) = crate::platform::current_effective_uid() {
                    if sym_meta.uid() != my_uid && sym_meta.uid() != 0 {
                        report.push_error(
                            "config_file",
                            format!(
                                "config file symbolic link '{}' is owned by untrusted UID {} (current effective UID is {}), allowing link retargeting",
                                path.display(),
                                sym_meta.uid(),
                                my_uid
                            ),
                            Some(format!(
                                "Replace symlink '{}' with a regular file owned by UID {my_uid} (mode 0600).",
                                path.display()
                            )),
                        );
                    }
                }
                report.push_warn(
                    "config_file",
                    format!(
                        "config file '{}' is a symbolic link; prefer a regular file owned by the executing user",
                        path.display()
                    ),
                    Some(format!(
                        "Replace symlink '{}' with a regular file owned by the executing user (mode 0600).",
                        path.display()
                    )),
                );
            }
        }
        check_unix_parent_dir_security(path, "config_file", "config file", &mut report);
        // R2-A1: Unconditionally canonicalize `path` (even when the leaf file itself is not a
        // symlink) so a symlinked parent/ancestor directory (e.g. `/etc/alpine-vault -> /home/u/cfg`)
        // cannot bypass untrusted ancestor ownership/writability checks.
        let abs_cfg_parent = if path.is_relative() {
            std::env::current_dir()
                .ok()
                .map(|cwd| cwd.join(path))
                .and_then(|p| p.parent().map(Path::to_path_buf))
        } else {
            path.parent().map(Path::to_path_buf)
        };
        if let Ok(canon) = std::fs::canonicalize(path) {
            if canon.parent().map(Path::to_path_buf) != abs_cfg_parent {
                check_unix_parent_dir_security(
                    &canon,
                    "config_file",
                    "canonical config file target",
                    &mut report,
                );
            }
        }
        let _ = is_symlink;
        // Inspect the fstat metadata from the exact open File handle that was read (no read-then-stat TOCTOU).
        if let Some(meta) = open_meta {
            let mode = meta.permissions().mode();
            let has_sensitive_cmds = !parsed.quiesce.db_dumps.is_empty()
                || !parsed.hooks.on_success_cmd.trim().is_empty()
                || !parsed.hooks.on_warning_cmd.trim().is_empty()
                || !parsed.hooks.on_failure_cmd.trim().is_empty()
                || parsed.notify.has_any_channels()
                || !parsed.notify.proxy.trim().is_empty();
            if let Some(my_uid) = crate::platform::current_effective_uid() {
                if meta.uid() != my_uid && meta.uid() != 0 {
                    report.push_error(
                        "config_file",
                        format!(
                            "config file '{}' is owned by untrusted UID {} (current effective UID is {}), allowing local privilege escalation via db_dumps/hooks",
                            path.display(),
                            meta.uid(),
                            my_uid
                        ),
                        Some(format!(
                            "Ensure '{}' is owned by UID {my_uid} (or root) and mode 0600.",
                            path.display()
                        )),
                    );
                }
            }
            if (mode & 0o022) != 0 {
                report.push_error(
                    "config_file",
                    format!(
                        "config file '{}' is writable by group/other (mode {:04o}), allowing local privilege escalation when run via root cron/launchd",
                        path.display(),
                        mode & 0o7777
                    ),
                    Some(format!("Run: chmod 600 {}", path.display())),
                );
            } else if has_sensitive_cmds && (mode & 0o044) != 0 {
                report.push_error(
                    "config_file",
                    format!(
                        "config file '{}' contains db_dumps, hooks, or notify credentials and is readable by group/other (mode {:04o}), risking credential/token disclosure",
                        path.display(),
                        mode & 0o7777
                    ),
                    Some(format!("Run: chmod 600 {}", path.display())),
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = open_meta;
        let _ = &mut report;
    }
    (cfg, report)
}

/// Parses a raw TOML string (Layer 1) and runs semantic & runtime validation (Layers 2 & 3).
pub fn parse_and_validate_str(
    raw: &str,
    os: TargetOs,
    check_fs: bool,
) -> (Option<Config>, ValidationReport) {
    match toml::from_str::<Config>(raw) {
        Ok(cfg) => {
            let report = validate_config(&cfg, os, check_fs);
            (Some(cfg), report)
        }
        Err(err) => {
            let mut report = ValidationReport::default();
            report.push_error(
                "toml",
                err.to_string(),
                Some(
                    "Fix the TOML syntax, field name typo, or enum value reported above."
                        .to_string(),
                ),
            );
            (None, report)
        }
    }
}

/// Validates an already-parsed `Config` across Layer 2 (paths & semantics) and Layer 3 (warnings & runtime fs).
pub fn validate_config(cfg: &Config, os: TargetOs, check_fs: bool) -> ValidationReport {
    let mut report = ValidationReport::default();

    validate_paths_and_storage(cfg, os, &mut report);
    validate_backup_and_platform(cfg, os, &mut report);
    validate_numeric_and_formats(cfg, &mut report);
    validate_quiesce_and_dumps(cfg, os, &mut report);
    validate_duplicates(cfg, &mut report);
    validate_notify(cfg, &mut report);

    if check_fs {
        validate_filesystem(cfg, os, &mut report);
    }

    report
}

fn parse_http_url_host(raw: &str, is_proxy: bool) -> Result<(&str, &str), &'static str> {
    let trimmed = raw.trim();
    let (scheme, rest) = if is_proxy {
        // ureq 2.x Proxy::new supports http://, socks5://, socks4://, socks4a://, socks://
        // (https:// and socks5h:// are rejected at runtime by ureq::Proxy::new).
        if let Some(r) = trimmed.strip_prefix("http://") {
            ("http", r)
        } else if let Some(r) = trimmed.strip_prefix("socks5://") {
            ("socks5", r)
        } else if let Some(r) = trimmed.strip_prefix("socks4a://") {
            ("socks4a", r)
        } else if let Some(r) = trimmed.strip_prefix("socks4://") {
            ("socks4", r)
        } else if let Some(r) = trimmed.strip_prefix("socks://") {
            ("socks", r)
        } else {
            return Err("proxy must start with 'http://', 'socks5://', 'socks4://', 'socks4a://', or 'socks://' (https:// and socks5h:// are not supported)");
        }
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err("must start with 'http://' or 'https://'");
    };

    if trimmed.chars().any(char::is_whitespace) {
        return Err("must not contain whitespace");
    }

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let (host, port_part) = if let Some(bracketed) = host_port.strip_prefix('[') {
        match bracketed.split_once(']') {
            Some((h, after)) if !h.is_empty() => {
                if after.is_empty() {
                    (h, None)
                } else if let Some(p) = after.strip_prefix(':') {
                    (h, Some(p))
                } else {
                    return Err("contains unexpected characters after IPv6 host");
                }
            }
            _ => return Err("contains malformed IPv6 host"),
        }
    } else if let Some((h, p)) = host_port.split_once(':') {
        (h, Some(p))
    } else {
        (host_port, None)
    };
    if host.is_empty() {
        return Err("must contain a non-empty host");
    }
    if let Some(p) = port_part {
        if p.is_empty() || p.parse::<u16>().map_or(true, |n| n == 0) {
            return Err("contains invalid port number (expected 1..=65535)");
        }
    }
    Ok((scheme, host))
}

fn is_localhost_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    lower == "localhost" || lower == "127.0.0.1" || lower == "::1"
}

fn is_valid_http_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
                | b'^' | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
            )
        })
}

fn validate_notify_url(
    field: &str,
    raw: &str,
    is_proxy: bool,
    warn_plaintext: bool,
    report: &mut ValidationReport,
) {
    match parse_http_url_host(raw, is_proxy) {
        Err(reason) => {
            report.push_error(
                field,
                format!("invalid URL: {reason}"),
                Some(if is_proxy {
                    "Use a valid http:// or socks5:// proxy URL (e.g. 'http://127.0.0.1:7890' or 'socks5://127.0.0.1:1080').".to_string()
                } else {
                    "Use a valid https:// (or local http://) URL.".to_string()
                }),
            );
        }
        Ok((scheme, host)) => {
            if is_proxy {
                if let Err(err) = ureq::Proxy::new(raw.trim()) {
                    report.push_error(
                        field,
                        format!("invalid proxy URL rejected by HTTP client: {err}"),
                        Some("Use a valid http:// or socks5:// proxy URL (e.g. 'http://127.0.0.1:7890').".to_string()),
                    );
                }
            } else if warn_plaintext && scheme == "http" && !is_localhost_host(host) {
                report.push_warn(
                    field,
                    format!(
                        "non-localhost plaintext http:// URL (host '{host}') may transmit credentials or alert details unencrypted"
                    ),
                    Some("Prefer an https:// endpoint unless communicating over a trusted local/loopback bridge.".to_string()),
                );
            }
        }
    }
}

fn validate_notify(cfg: &Config, report: &mut ValidationReport) {
    let n = &cfg.notify;

    if !(3..=120).contains(&n.timeout_secs) {
        report.push_error(
            "notify.timeout_secs",
            format!("must be between 3 and 120 seconds (got {})", n.timeout_secs),
            Some("Set 'notify.timeout_secs' to a value in 3..=120 (default: 15).".to_string()),
        );
    }
    if n.max_retries > 5 {
        report.push_error(
            "notify.max_retries",
            format!("must be between 0 and 5 (got {})", n.max_retries),
            Some("Set 'notify.max_retries' to a value in 0..=5 (default: 2).".to_string()),
        );
    }
    if !(1..=30).contains(&n.retry_base_delay_secs) {
        report.push_error(
            "notify.retry_base_delay_secs",
            format!(
                "must be between 1 and 30 seconds (got {})",
                n.retry_base_delay_secs
            ),
            Some("Set 'notify.retry_base_delay_secs' to a value in 1..=30 (default: 2).".to_string()),
        );
    }
    if !n.proxy.trim().is_empty() {
        validate_notify_url("notify.proxy", &n.proxy, true, false, report);
    }

    if n.has_any_channels() && !n.enabled {
        report.push_warn(
            "notify.enabled",
            "notification channels are configured, but notify.enabled is false; no notifications will be sent",
            Some("Set 'notify.enabled = true' when ready to activate notifications.".to_string()),
        );
    } else if n.enabled && !n.has_enabled_channels() {
        report.push_warn(
            "notify.enabled",
            "notify.enabled is true, but no enabled notification channels are configured",
            Some("Add at least one enabled channel under [[notify.telegram]], [[notify.feishu]], [[notify.wecom]], [[notify.dingtalk]], or [[notify.webhook]].".to_string()),
        );
    }

    let mut seen_names: HashSet<String> = HashSet::new();
    let mut check_channel_name = |field: String, raw_name: &str, report: &mut ValidationReport| {
        let trimmed = raw_name.trim();
        if !trimmed.is_empty() {
            let key = trimmed.to_ascii_lowercase();
            if !seen_names.insert(key) {
                report.push_error(
                    field,
                    format!("duplicate notification channel name '{trimmed}' (matched case-insensitively)"),
                    Some("Give each named notification channel a unique 'name'.".to_string()),
                );
            }
        }
    };

    for (idx, ch) in n.telegram.iter().enumerate() {
        check_channel_name(format!("notify.telegram[{idx}].name"), &ch.name, report);
        if ch.enabled {
            if ch.bot_token.trim().is_empty() {
                report.push_error(
                    format!("notify.telegram[{idx}].bot_token"),
                    "must not be empty for an enabled Telegram channel",
                    Some("Set 'bot_token' from @BotFather or set 'enabled = false'.".to_string()),
                );
            }
            if ch.chat_id.trim().is_empty() {
                report.push_error(
                    format!("notify.telegram[{idx}].chat_id"),
                    "must not be empty for an enabled Telegram channel",
                    Some("Set target 'chat_id' or set 'enabled = false'.".to_string()),
                );
            }
        }
        if !ch.api_base_url.trim().is_empty() {
            validate_notify_url(
                &format!("notify.telegram[{idx}].api_base_url"),
                &ch.api_base_url,
                false,
                true,
                report,
            );
        } else if ch.enabled {
            report.push_error(
                format!("notify.telegram[{idx}].api_base_url"),
                "must not be empty for an enabled Telegram channel",
                Some("Leave default 'https://api.telegram.org' or set a valid reverse-proxy URL.".to_string()),
            );
        }
        if !ch.proxy.trim().is_empty() {
            validate_notify_url(
                &format!("notify.telegram[{idx}].proxy"),
                &ch.proxy,
                true,
                false,
                report,
            );
        }
    }

    for (idx, ch) in n.feishu.iter().enumerate() {
        check_channel_name(format!("notify.feishu[{idx}].name"), &ch.name, report);
        if ch.enabled && ch.webhook_url.trim().is_empty() {
            report.push_error(
                format!("notify.feishu[{idx}].webhook_url"),
                "must not be empty for an enabled Feishu channel",
                Some("Set Feishu group bot 'webhook_url' or set 'enabled = false'.".to_string()),
            );
        } else if !ch.webhook_url.trim().is_empty() {
            validate_notify_url(
                &format!("notify.feishu[{idx}].webhook_url"),
                &ch.webhook_url,
                false,
                true,
                report,
            );
        }
    }

    for (idx, ch) in n.wecom.iter().enumerate() {
        check_channel_name(format!("notify.wecom[{idx}].name"), &ch.name, report);
        if ch.enabled && ch.webhook_url.trim().is_empty() {
            report.push_error(
                format!("notify.wecom[{idx}].webhook_url"),
                "must not be empty for an enabled WeCom channel",
                Some("Set WeCom group bot 'webhook_url' or set 'enabled = false'.".to_string()),
            );
        } else if !ch.webhook_url.trim().is_empty() {
            validate_notify_url(
                &format!("notify.wecom[{idx}].webhook_url"),
                &ch.webhook_url,
                false,
                true,
                report,
            );
        }
    }

    for (idx, ch) in n.dingtalk.iter().enumerate() {
        check_channel_name(format!("notify.dingtalk[{idx}].name"), &ch.name, report);
        if ch.enabled && ch.webhook_url.trim().is_empty() {
            report.push_error(
                format!("notify.dingtalk[{idx}].webhook_url"),
                "must not be empty for an enabled DingTalk channel",
                Some("Set DingTalk group bot 'webhook_url' or set 'enabled = false'.".to_string()),
            );
        } else if !ch.webhook_url.trim().is_empty() {
            validate_notify_url(
                &format!("notify.dingtalk[{idx}].webhook_url"),
                &ch.webhook_url,
                false,
                true,
                report,
            );
        }
    }

    for (idx, ch) in n.webhook.iter().enumerate() {
        check_channel_name(format!("notify.webhook[{idx}].name"), &ch.name, report);
        if ch.enabled && ch.url.trim().is_empty() {
            report.push_error(
                format!("notify.webhook[{idx}].url"),
                "must not be empty for an enabled Webhook channel",
                Some("Set target 'url' or set 'enabled = false'.".to_string()),
            );
        } else if !ch.url.trim().is_empty() {
            validate_notify_url(
                &format!("notify.webhook[{idx}].url"),
                &ch.url,
                false,
                true,
                report,
            );
        }
        for (k, v) in &ch.headers {
            if !is_valid_http_header_name(k) {
                report.push_error(
                    format!("notify.webhook[{idx}].headers"),
                    format!("invalid HTTP header name '{k}' (must be non-empty RFC 7230 token characters without whitespace or CRLF)"),
                    Some("Use valid HTTP header names such as 'Authorization' or 'X-Token'.".to_string()),
                );
            } else if k.eq_ignore_ascii_case("content-type") {
                report.push_error(
                    format!("notify.webhook[{idx}].headers"),
                    "custom header 'Content-Type' cannot override the JSON payload content type",
                    Some("Remove 'Content-Type' from headers; alpine-vault sends 'application/json; charset=utf-8' automatically.".to_string()),
                );
            }
            if v.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
                report.push_error(
                    format!("notify.webhook[{idx}].headers"),
                    format!("header '{k}' value must not contain ASCII control characters"),
                    Some("Remove control characters (CR, LF, NUL, etc.) from custom header values.".to_string()),
                );
            }
        }
    }
}

fn paths_overlap(a: &str, b: &str) -> bool {
    path_is_same_or_under(a, b) || path_is_same_or_under(b, a)
}

/// Normalizes a path for macOS case-insensitive APFS & `/var` <-> `/private/var`,
/// `/tmp` <-> `/private/tmp` firmlink/symlink equivalence when comparing against `cloud.mount_root` (M12).
fn normalize_for_os_match(path: &str, os: TargetOs) -> String {
    let norm = normalize_posix_path(path);
    if os != TargetOs::MacOs {
        return norm;
    }
    let lower = norm.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("/private/var/") {
        format!("/var/{rest}")
    } else if lower == "/private/var" {
        "/var".to_string()
    } else if let Some(rest) = lower.strip_prefix("/private/tmp/") {
        format!("/tmp/{rest}")
    } else if lower == "/private/tmp" {
        "/tmp".to_string()
    } else {
        lower
    }
}

pub(crate) fn path_under_for_os(child: &str, parent: &str, os: TargetOs) -> bool {
    if os == TargetOs::MacOs {
        path_is_same_or_under(
            &normalize_for_os_match(child, os),
            &normalize_for_os_match(parent, os),
        )
    } else {
        path_is_same_or_under(child, parent)
    }
}

pub(crate) fn paths_overlap_for_os(a: &str, b: &str, os: TargetOs) -> bool {
    path_under_for_os(a, b, os) || path_under_for_os(b, a, os)
}

fn abs_path_suggestion(raw: &str, default_hint: &str) -> String {
    if raw.trim().starts_with('~') {
        "tilde '~' is not expanded automatically in TOML; write the full absolute path (e.g. '/Users/<user>/...')".to_string()
    } else {
        default_hint.to_string()
    }
}

/// Canonicalizes `path` or its nearest existing ancestor + remaining suffix components
/// (preserving `..` segments), returning a normalized POSIX path string for symlink-aware overlap detection.
pub(crate) fn canonicalize_best_effort(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let p = Path::new(trimmed);
    if let Ok(canon) = std::fs::canonicalize(p) {
        return normalize_posix_path(&canon.to_string_lossy());
    }

    let mut suffix = Vec::new();
    let mut cur = p;
    while let Some(parent) = cur.parent() {
        if let Some(comp) = cur.components().next_back() {
            match comp {
                std::path::Component::Normal(name) => suffix.push(name.to_os_string()),
                std::path::Component::ParentDir => suffix.push(std::ffi::OsString::from("..")),
                std::path::Component::CurDir => {}
                std::path::Component::RootDir | std::path::Component::Prefix(_) => break,
            }
        }
        if parent.as_os_str().is_empty() {
            break;
        }
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            let mut full: PathBuf = canon_parent;
            for part in suffix.into_iter().rev() {
                full.push(part);
            }
            return normalize_posix_path(&full.to_string_lossy());
        }
        cur = parent;
    }

    normalize_posix_path(trimmed)
}

const SYSTEM_VIRTUAL_PATHS: &[&str] = &["/proc", "/sys", "/dev", "/run"];

fn is_system_virtual_path(path: &str) -> bool {
    SYSTEM_VIRTUAL_PATHS
        .iter()
        .any(|vp| path_is_same_or_under(path, vp))
}

fn validate_paths_and_storage(cfg: &Config, os: TargetOs, report: &mut ValidationReport) {
    // Required absolute paths: meta_dir & password_file
    if !is_absolute_unix_or_native(&cfg.repository.meta_dir) {
        report.push_error(
            "repository.meta_dir",
            format!(
                "must be a non-empty absolute path (got '{}')",
                cfg.repository.meta_dir
            ),
            Some(abs_path_suggestion(
                &cfg.repository.meta_dir,
                "Use an absolute path such as '/var/backups/alpine-vault/meta'.",
            )),
        );
    } else if is_system_virtual_path(&cfg.repository.meta_dir) {
        report.push_error(
            "repository.meta_dir",
            format!(
                "must not reside under system virtual filesystem '/proc', '/sys', '/dev', or '/run' (got '{}'), which is always excluded by Restic at runtime",
                cfg.repository.meta_dir
            ),
            Some("Place 'repository.meta_dir' on persistent local storage such as '/var/backups/alpine-vault/meta'.".to_string()),
        );
    }
    if !is_absolute_unix_or_native(&cfg.repository.password_file) {
        report.push_error(
            "repository.password_file",
            format!(
                "must be a non-empty absolute path (got '{}')",
                cfg.repository.password_file
            ),
            Some(abs_path_suggestion(
                &cfg.repository.password_file,
                "Use an absolute path such as '/etc/alpine-vault/restic.key'.",
            )),
        );
    } else if is_system_virtual_path(&cfg.repository.password_file) {
        report.push_error(
            "repository.password_file",
            format!(
                "must not reside under system virtual filesystem '/proc', '/sys', '/dev', or '/run' (got '{}')",
                cfg.repository.password_file
            ),
            Some("Place 'repository.password_file' on persistent local storage such as '/etc/alpine-vault/restic.key'.".to_string()),
        );
    }

    // Storage mode consistency & local_repo check
    let local_repo_non_empty = !cfg.repository.local_repo.trim().is_empty();
    match cfg.repository.storage_mode {
        StorageMode::DirectCloud => {
            if !cfg.cloud.enabled {
                report.push_error(
                    "repository.storage_mode",
                    "storage_mode = 'direct-cloud' requires cloud.enabled = true",
                    Some(
                        "Set 'cloud.enabled = true' or switch to 'storage_mode = \"local-mirror\"'."
                            .to_string(),
                    ),
                );
            }
            if local_repo_non_empty && !is_absolute_unix_or_native(&cfg.repository.local_repo) {
                report.push_error(
                    "repository.local_repo",
                    format!(
                        "must be an absolute path when specified (got '{}')",
                        cfg.repository.local_repo
                    ),
                    Some(abs_path_suggestion(
                        &cfg.repository.local_repo,
                        "Set an absolute path or leave 'local_repo = \"\"'.",
                    )),
                );
            }
        }
        StorageMode::LocalMirror => {
            if !local_repo_non_empty {
                report.push_error(
                    "repository.local_repo",
                    "must be non-empty when storage_mode = 'local-mirror'",
                    Some(
                        "Set 'repository.local_repo' to an absolute path such as '/var/backups/alpine-vault/repo'."
                            .to_string(),
                    ),
                );
            } else if !is_absolute_unix_or_native(&cfg.repository.local_repo) {
                report.push_error(
                    "repository.local_repo",
                    format!(
                        "must be an absolute path (got '{}')",
                        cfg.repository.local_repo
                    ),
                    Some(abs_path_suggestion(
                        &cfg.repository.local_repo,
                        "Use an absolute path such as '/var/backups/alpine-vault/repo'.",
                    )),
                );
            }
        }
    }

    // Optional cache_dir
    let cache_dir_non_empty = !cfg.repository.cache_dir.trim().is_empty();
    if cache_dir_non_empty && !is_absolute_unix_or_native(&cfg.repository.cache_dir) {
        report.push_error(
            "repository.cache_dir",
            format!(
                "must be an absolute path when non-empty (got '{}')",
                cfg.repository.cache_dir
            ),
            Some(abs_path_suggestion(
                &cfg.repository.cache_dir,
                "Set an absolute path or leave 'cache_dir = \"\"'.",
            )),
        );
    }

    // Optional explicit state_file for last-run.json
    let state_file_non_empty = !cfg.repository.state_file.trim().is_empty();
    if state_file_non_empty {
        if !is_absolute_unix_or_native(&cfg.repository.state_file) {
            report.push_error(
                "repository.state_file",
                format!(
                    "must be an absolute path when non-empty (got '{}')",
                    cfg.repository.state_file
                ),
                Some(abs_path_suggestion(
                    &cfg.repository.state_file,
                    "Set an absolute path such as '/var/backups/alpine-vault/last-run.json' or leave 'state_file = \"\"'.",
                )),
            );
        } else if is_system_virtual_path(&cfg.repository.state_file) {
            report.push_error(
                "repository.state_file",
                format!(
                    "must not reside under system virtual filesystem '/proc', '/sys', '/dev', or '/run' (got '{}')",
                    cfg.repository.state_file
                ),
                Some("Place 'repository.state_file' on persistent local storage.".to_string()),
            );
        }
    }

    // Cloud paths when enabled
    if cfg.cloud.enabled {
        if !is_absolute_unix_or_native(&cfg.cloud.mount_root) {
            report.push_error(
                "cloud.mount_root",
                format!(
                    "must be a non-empty absolute path when cloud.enabled = true (got '{}')",
                    cfg.cloud.mount_root
                ),
                Some(abs_path_suggestion(
                    &cfg.cloud.mount_root,
                    "Set 'cloud.mount_root' to the CloudDrive2 mount point (e.g. '/mnt/clouddrive').",
                )),
            );
        }
        if !is_absolute_unix_or_native(&cfg.cloud.target_repo) {
            report.push_error(
                "cloud.target_repo",
                format!(
                    "must be a non-empty absolute path when cloud.enabled = true (got '{}')",
                    cfg.cloud.target_repo
                ),
                Some(abs_path_suggestion(
                    &cfg.cloud.target_repo,
                    "Set 'cloud.target_repo' to a subdirectory under 'cloud.mount_root'.",
                )),
            );
        }
    }

    // Include paths must all be absolute and not under virtual system filesystems
    for (idx, inc) in cfg.backup.include_paths.iter().enumerate() {
        if !is_absolute_unix_or_native(inc) {
            report.push_error(
                format!("backup.include_paths[{idx}]"),
                format!("must be a non-empty absolute path (got '{inc}')"),
                Some(abs_path_suggestion(
                    inc,
                    "Specify an absolute directory or file path.",
                )),
            );
        } else if is_system_virtual_path(inc) {
            report.push_error(
                format!("backup.include_paths[{idx}]"),
                format!(
                    "must not reside under system virtual filesystem '/proc', '/sys', '/dev', or '/run' (got '{inc}'), which is always excluded by Restic at runtime"
                ),
                Some("Remove this virtual filesystem path from 'backup.include_paths'.".to_string()),
            );
        }
    }

    // Path containment / overlap conflict checks (OS-aware for macOS case-insensitive APFS — M1)
    let meta_non_empty = !cfg.repository.meta_dir.trim().is_empty();
    if meta_non_empty
        && local_repo_non_empty
        && paths_overlap_for_os(&cfg.repository.meta_dir, &cfg.repository.local_repo, os)
    {
        report.push_error(
            "repository.meta_dir",
            format!(
                "'{}' and repository.local_repo '{}' must not be the same or nested inside each other",
                cfg.repository.meta_dir, cfg.repository.local_repo
            ),
            Some("Place 'meta_dir' and 'local_repo' in sibling directories (e.g. '.../meta' and '.../repo').".to_string()),
        );
    }

    if cache_dir_non_empty {
        if meta_non_empty
            && paths_overlap_for_os(&cfg.repository.cache_dir, &cfg.repository.meta_dir, os)
        {
            report.push_error(
                "repository.cache_dir",
                format!(
                    "'{}' must not overlap with repository.meta_dir '{}'",
                    cfg.repository.cache_dir, cfg.repository.meta_dir
                ),
                Some("Use a separate directory for 'cache_dir'.".to_string()),
            );
        }
        if local_repo_non_empty
            && paths_overlap_for_os(&cfg.repository.cache_dir, &cfg.repository.local_repo, os)
        {
            report.push_error(
                "repository.cache_dir",
                format!(
                    "'{}' must not overlap with repository.local_repo '{}'",
                    cfg.repository.cache_dir, cfg.repository.local_repo
                ),
                Some("Use a separate directory for 'cache_dir'.".to_string()),
            );
        }
    }

    // H8: Guard against repository.state_file overwriting repository.password_file!
    let pw_non_empty = !cfg.repository.password_file.trim().is_empty();
    if pw_non_empty
        && state_file_non_empty
        && paths_overlap_for_os(&cfg.repository.state_file, &cfg.repository.password_file, os)
    {
        report.push_error(
            "repository.state_file",
            format!(
                "'{}' must not overlap with repository.password_file '{}' (writing last-run.json would destroy the encryption key)",
                cfg.repository.state_file, cfg.repository.password_file
            ),
            Some("Set 'repository.state_file' to a dedicated JSON state path separate from 'repository.password_file'.".to_string()),
        );
    }

    // Guard password_file and state_file against placement inside meta_dir (wiped on every backup!),
    // local_repo (uploaded to cloud!), cache_dir, or cloud.mount_root / cloud.target_repo.
    for (field, raw_p, is_non_empty) in [
        ("repository.password_file", cfg.repository.password_file.as_str(), pw_non_empty),
        ("repository.state_file", cfg.repository.state_file.as_str(), state_file_non_empty),
    ] {
        if !is_non_empty {
            continue;
        }
        if meta_non_empty && paths_overlap_for_os(raw_p, &cfg.repository.meta_dir, os) {
            report.push_error(
                field,
                format!(
                    "'{raw_p}' must not overlap with repository.meta_dir '{}' (meta_dir contents are wiped on every backup)",
                    cfg.repository.meta_dir
                ),
                Some(format!("Move '{field}' outside 'repository.meta_dir'.")),
            );
        }
        if local_repo_non_empty && paths_overlap_for_os(raw_p, &cfg.repository.local_repo, os) {
            report.push_error(
                field,
                format!(
                    "'{raw_p}' must not overlap with repository.local_repo '{}' (files inside local_repo are mirrored to cloud storage)",
                    cfg.repository.local_repo
                ),
                Some(format!("Move '{field}' outside 'repository.local_repo'.")),
            );
        }
        if cache_dir_non_empty && paths_overlap_for_os(raw_p, &cfg.repository.cache_dir, os) {
            report.push_error(
                field,
                format!(
                    "'{raw_p}' must not overlap with repository.cache_dir '{}'",
                    cfg.repository.cache_dir
                ),
                Some(format!("Move '{field}' outside 'repository.cache_dir'.")),
            );
        }
        if cfg.cloud.enabled {
            if !cfg.cloud.mount_root.trim().is_empty()
                && path_under_for_os(raw_p, &cfg.cloud.mount_root, os)
            {
                report.push_error(
                    field,
                    format!(
                        "'{raw_p}' must not reside inside cloud.mount_root '{}' (must stay on local disk, never inside FUSE cloud storage)",
                        cfg.cloud.mount_root
                    ),
                    Some(format!("Move '{field}' to local disk outside 'cloud.mount_root'.")),
                );
            } else if !cfg.cloud.target_repo.trim().is_empty()
                && paths_overlap_for_os(raw_p, &cfg.cloud.target_repo, os)
            {
                report.push_error(
                    field,
                    format!(
                        "'{raw_p}' must not overlap with cloud.target_repo '{}'",
                        cfg.cloud.target_repo
                    ),
                    Some(format!("Move '{field}' outside 'cloud.target_repo'.")),
                );
            }
        }
    }

    if cfg.cloud.enabled {
        let mount_non_empty = !cfg.cloud.mount_root.trim().is_empty();
        let target_non_empty = !cfg.cloud.target_repo.trim().is_empty();

        if mount_non_empty && target_non_empty {
            let strictly_under =
                path_under_for_os(&cfg.cloud.target_repo, &cfg.cloud.mount_root, os)
                    && normalize_for_os_match(&cfg.cloud.target_repo, os)
                        != normalize_for_os_match(&cfg.cloud.mount_root, os);
            if !strictly_under {
                report.push_error(
                    "cloud.target_repo",
                    format!(
                        "'{}' must be strictly inside cloud.mount_root '{}'",
                        cfg.cloud.target_repo, cfg.cloud.mount_root
                    ),
                    Some(
                        "Place 'cloud.target_repo' in a dedicated subdirectory under 'cloud.mount_root'."
                            .to_string(),
                    ),
                );
            }
        }

        if mount_non_empty {
            if local_repo_non_empty
                && path_under_for_os(&cfg.repository.local_repo, &cfg.cloud.mount_root, os)
            {
                report.push_error(
                    "repository.local_repo",
                    format!(
                        "'{}' must not be inside cloud.mount_root '{}' (local repository and locks must reside on local disk, not inside FUSE)",
                        cfg.repository.local_repo, cfg.cloud.mount_root
                    ),
                    Some(
                        "Place 'repository.local_repo' on a local filesystem outside 'cloud.mount_root'."
                            .to_string(),
                    ),
                );
            }
            if meta_non_empty
                && path_under_for_os(&cfg.repository.meta_dir, &cfg.cloud.mount_root, os)
            {
                report.push_error(
                    "repository.meta_dir",
                    format!(
                        "'{}' must not be inside cloud.mount_root '{}' (metadata, DB dumps, and quiesce state must reside on local disk, not inside FUSE)",
                        cfg.repository.meta_dir, cfg.cloud.mount_root
                    ),
                    Some(
                        "Place 'repository.meta_dir' on a local filesystem outside 'cloud.mount_root'."
                            .to_string(),
                    ),
                );
            }
            if cache_dir_non_empty
                && path_under_for_os(&cfg.repository.cache_dir, &cfg.cloud.mount_root, os)
            {
                report.push_error(
                    "repository.cache_dir",
                    format!(
                        "'{}' must not be inside cloud.mount_root '{}' (Restic cache must reside on local disk, not inside FUSE)",
                        cfg.repository.cache_dir, cfg.cloud.mount_root
                    ),
                    Some(
                        "Place 'repository.cache_dir' on a local filesystem outside 'cloud.mount_root'."
                            .to_string(),
                    ),
                );
            }
            for (idx, inc) in cfg.backup.include_paths.iter().enumerate() {
                if !inc.trim().is_empty() && path_under_for_os(inc, &cfg.cloud.mount_root, os) {
                    report.push_error(
                        format!("backup.include_paths[{idx}]"),
                        format!(
                            "'{inc}' must not be inside cloud.mount_root '{}' (backing up the FUSE cloud mount itself risks hung stat() calls and is always excluded at runtime)",
                            cfg.cloud.mount_root
                        ),
                        Some(
                            "Remove paths under 'cloud.mount_root' from 'backup.include_paths'."
                                .to_string(),
                        ),
                    );
                }
            }
        }

        if target_non_empty
            && local_repo_non_empty
            && paths_overlap_for_os(&cfg.cloud.target_repo, &cfg.repository.local_repo, os)
        {
            report.push_error(
                "cloud.target_repo",
                format!(
                    "'{}' must not overlap with repository.local_repo '{}'",
                    cfg.cloud.target_repo, cfg.repository.local_repo
                ),
                Some("Keep local and cloud repository paths completely separate.".to_string()),
            );
        }

        if target_non_empty
            && meta_non_empty
            && paths_overlap_for_os(&cfg.cloud.target_repo, &cfg.repository.meta_dir, os)
        {
            report.push_error(
                "cloud.target_repo",
                format!(
                    "'{}' must not overlap with repository.meta_dir '{}'",
                    cfg.cloud.target_repo, cfg.repository.meta_dir
                ),
                Some("Keep cloud repository and metadata directory paths separate.".to_string()),
            );
        }

        if target_non_empty
            && cache_dir_non_empty
            && paths_overlap_for_os(&cfg.repository.cache_dir, &cfg.cloud.target_repo, os)
        {
            report.push_error(
                "repository.cache_dir",
                format!(
                    "'{}' must not overlap with cloud.target_repo '{}'",
                    cfg.repository.cache_dir, cfg.cloud.target_repo
                ),
                Some("Use a separate local directory for 'cache_dir'.".to_string()),
            );
        }
    }
}

pub(crate) fn exclude_matches_target(target: &str, exclude: &str) -> bool {
    let norm_target = normalize_posix_path(target);
    let ex = exclude.trim();
    if norm_target.is_empty() || ex.is_empty() {
        return false;
    }
    let norm_ex = ex.replace('\\', "/");
    let pat = if norm_ex == "/" {
        "/"
    } else {
        norm_ex.trim_end_matches('/')
    };
    // Single-segment Restic pattern (no `/`): matches any path component (directory or basename).
    if !pat.contains('/')
        && norm_target
            .split('/')
            .filter(|seg| !seg.is_empty())
            .any(|seg| simple_glob_match(pat, seg))
    {
        return true;
    }
    // Multi-segment relative Restic pattern (does not start with `/`, contains `/`):
    // matches trailing subpath on target or any of its ancestor directories
    // (e.g. `"db_dumps/*.sql"`, `"alpine-vault/meta"`, `"docker/volume_archives"`).
    if !pat.starts_with('/') && pat.contains('/') {
        let rel_pat = format!("**/{pat}");
        if simple_glob_match(&rel_pat, &norm_target) {
            return true;
        }
        let mut cur = norm_target.as_str();
        while let Some(idx) = cur.rfind('/') {
            if idx == 0 {
                break;
            }
            cur = &cur[..idx];
            if simple_glob_match(&rel_pat, cur) {
                return true;
            }
        }
    }
    if path_is_same_or_under(&norm_target, pat) {
        return true;
    }
    if pat.contains('*') || pat.contains('?') {
        if simple_glob_match(pat, &norm_target) {
            return true;
        }
        // Check ancestor prefixes so e.g. `/var/*` catches `/var/backups/meta`
        let mut cur = norm_target.as_str();
        while let Some(idx) = cur.rfind('/') {
            if idx == 0 {
                break;
            }
            cur = &cur[..idx];
            if simple_glob_match(pat, cur) {
                return true;
            }
        }
    }
    false
}

fn validate_backup_and_platform(cfg: &Config, os: TargetOs, report: &mut ValidationReport) {
    if cfg.backup.mode == BackupMode::Directories && cfg.backup.include_paths.is_empty() {
        report.push_error(
            "backup.include_paths",
            "must contain at least one path when backup.mode = 'directories'",
            Some("Add one or more absolute paths to 'backup.include_paths'.".to_string()),
        );
    }

    if os == TargetOs::MacOs {
        if cfg.backup.mode == BackupMode::FullSystem {
            report.push_error(
                "backup.mode",
                "backup.mode = 'full-system' is not supported on macOS due to APFS SSV/SIP protection",
                Some("Set 'backup.mode = \"directories\"' and list target paths in 'backup.include_paths'.".to_string()),
            );
        }
        // H9: Reject `/` and SIP-protected `/System` in `backup.include_paths` on macOS
        // (would bypass the full-system ban with one_file_system=false and traverse firmlinks/SSV).
        for (idx, inc) in cfg.backup.include_paths.iter().enumerate() {
            let norm_inc = normalize_for_os_match(inc, TargetOs::MacOs);
            if norm_inc == "/" || path_is_same_or_under(&norm_inc, "/system") {
                report.push_error(
                    format!("backup.include_paths[{idx}]"),
                    format!(
                        "'{inc}' is not supported on macOS due to APFS SSV/SIP and firmlink duplication"
                    ),
                    Some("List specific user/application directories (e.g. '/Users/<name>/Documents') in 'backup.include_paths'.".to_string()),
                );
            }
        }
    }

    // P0-1: Reject extra_excludes that match or cover any include_paths entry or meta_dir
    for (ex_idx, ex) in cfg.backup.extra_excludes.iter().enumerate() {
        let ex_trimmed = ex.trim();
        if ex_trimmed.is_empty() {
            continue;
        }
        for (inc_idx, inc) in cfg.backup.include_paths.iter().enumerate() {
            if exclude_matches_target(inc, ex_trimmed) {
                report.push_error(
                    format!("backup.extra_excludes[{ex_idx}]"),
                    format!(
                        "exclude pattern '{ex_trimmed}' matches or covers backup.include_paths[{inc_idx}] ('{inc}'), which would cause Restic to silently skip it"
                    ),
                    Some(
                        "Remove or narrow this pattern in 'backup.extra_excludes' so it does not exclude configured backup sources."
                            .to_string(),
                    ),
                );
            }
        }
        let norm_meta = normalize_posix_path(&cfg.repository.meta_dir);
        if !norm_meta.is_empty() {
            if exclude_matches_target(&norm_meta, ex_trimmed) {
                report.push_error(
                    format!("backup.extra_excludes[{ex_idx}]"),
                    format!(
                        "exclude pattern '{ex_trimmed}' matches or covers repository.meta_dir ('{}'), which would cause Restic to silently skip inventory, DB dumps, and Docker metadata",
                        cfg.repository.meta_dir
                    ),
                    Some(
                        "Remove or narrow this pattern in 'backup.extra_excludes' so repository.meta_dir is backed up."
                            .to_string(),
                    ),
                );
            } else {
                // Check critical metadata / DB dump / Docker / Brewfile artifacts under meta_dir (M13).
                let mut meta_artifacts: Vec<(String, &str)> = vec![
                    (format!("{norm_meta}/manifest.json"), "critical backup metadata (manifest.json)"),
                    (format!("{norm_meta}/system.json"), "critical system inventory metadata (system.json)"),
                    (
                        format!("{norm_meta}/docker/docker-compose.generated.yml"),
                        "reconstructed Docker Compose metadata (meta_dir/docker/docker-compose.generated.yml)",
                    ),
                ];
                if os == TargetOs::MacOs {
                    meta_artifacts.push((
                        format!("{norm_meta}/Brewfile"),
                        "macOS Homebrew package inventory (meta_dir/Brewfile)",
                    ));
                }
                if !cfg.quiesce.db_dumps.is_empty() {
                    let mut added_configured_dump = false;
                    for dump in &cfg.quiesce.db_dumps {
                        let fname = dump.output_filename.trim();
                        if !fname.is_empty()
                            && fname != "."
                            && !fname.contains("..")
                            && !fname.contains('/')
                            && !fname.contains('\\')
                        {
                            added_configured_dump = true;
                            meta_artifacts.push((
                                format!("{norm_meta}/db_dumps/{fname}"),
                                "configured logical database dump outputs under meta_dir/db_dumps/",
                            ));
                        }
                    }
                    if !added_configured_dump {
                        meta_artifacts.push((
                            format!("{norm_meta}/db_dumps/mysql.sql"),
                            "logical database dumps (meta_dir/db_dumps/*.sql)",
                        ));
                    }
                }
                if cfg.should_export_docker_volumes(os) {
                    meta_artifacts.push((
                        format!("{norm_meta}/docker/volume_archives/vol.tar"),
                        "Docker named volume archives (meta_dir/docker/volume_archives/*.tar)",
                    ));
                }
                let mut reported_error = false;
                for (artifact_path, desc) in &meta_artifacts {
                    if exclude_matches_target(artifact_path, ex_trimmed) {
                        report.push_error(
                            format!("backup.extra_excludes[{ex_idx}]"),
                            format!(
                                "exclude pattern '{ex_trimmed}' matches '{artifact_path}', which would cause Restic to silently exclude {desc}"
                            ),
                            Some(
                                "Remove or scope this pattern to a specific directory (e.g. '/path/to/*.tar') so critical metadata, DB dumps, and Docker volume archives under repository.meta_dir are not excluded."
                                    .to_string(),
                            ),
                        );
                        reported_error = true;
                        break;
                    }
                }
                if !reported_error
                    && !cfg.should_export_docker_volumes(os)
                    && cfg.backup.export_docker_volumes == ExportVolumesMode::Auto
                {
                    let vol_tar_artifact = format!("{norm_meta}/docker/volume_archives/vol.tar");
                    if exclude_matches_target(&vol_tar_artifact, ex_trimmed) {
                        report.push_warn(
                            format!("backup.extra_excludes[{ex_idx}]"),
                            format!(
                                "exclude pattern '{ex_trimmed}' matches '{vol_tar_artifact}'; harmless under Alpine full-system with export_docker_volumes = 'auto', but would exclude Docker volume archives if switched to 'always' or directories mode"
                            ),
                            Some(
                                "Scope this pattern to a specific directory (e.g. '/path/to/*.tar') if you plan to enable export_docker_volumes = 'always'."
                                    .to_string(),
                            ),
                        );
                    }
                }
            }
        }
    }

    for (idx, vol) in cfg.backup.exclude_docker_volumes.iter().enumerate() {
        if vol.trim().is_empty() {
            report.push_error(
                format!("backup.exclude_docker_volumes[{idx}]"),
                "must not be empty or whitespace-only",
                Some("Remove the empty entry from 'backup.exclude_docker_volumes'.".to_string()),
            );
        }
    }

    if cfg.backup.docker_helper_image.is_empty()
        || cfg.backup.docker_helper_image.starts_with('-')
        || cfg
            .backup
            .docker_helper_image
            .chars()
            .any(char::is_whitespace)
    {
        report.push_error(
            "backup.docker_helper_image",
            format!(
                "must be a non-empty Docker image reference with no whitespace and no leading '-' (got '{}')",
                cfg.backup.docker_helper_image
            ),
            Some("Set 'backup.docker_helper_image' to a valid image such as 'alpine:latest' or a local mirror image.".to_string()),
        );
    }

    // Item 8e: DirectCloud + auto_prune warning
    if cfg.repository.storage_mode == StorageMode::DirectCloud && cfg.repository.auto_prune {
        report.push_warn(
            "repository.auto_prune",
            "auto_prune = true in storage_mode = 'direct-cloud' triggers `restic prune` pack repacking over CloudDrive2 FUSE, which can be slow or fragile",
            Some(
                "Set 'repository.auto_prune = false' (and run manual prune periodically) or use a high 'repository.prune_max_unused' such as '25%' or 'unlimited'."
                    .to_string(),
            ),
        );
    }

    // P0-3: CloudDrive2 async upload queue vs synchronous remote delete race warning
    if cfg.repository.storage_mode == StorageMode::LocalMirror
        && cfg.cloud.enabled
        && !cfg.cloud.defer_delete
        && cfg.cloud.post_upload_settle_secs == 0
    {
        report.push_warn(
            "cloud.defer_delete",
            "cloud.defer_delete = false with cloud.post_upload_settle_secs = 0 risks synchronous remote deletes outrunning CloudDrive2's async upload queue after `restic prune`",
            Some(
                "Set 'cloud.defer_delete = true' (recommended; run 'alpine-vault sync --prune-remote' after CloudDrive2 finishes uploading) or set 'cloud.post_upload_settle_secs > 0'."
                    .to_string(),
            ),
        );
    }
}

fn validate_numeric_and_formats(cfg: &Config, report: &mut ValidationReport) {
    if !(4..=128).contains(&cfg.repository.pack_size_mib) {
        report.push_error(
            "repository.pack_size_mib",
            format!(
                "must be in range 4..=128 MiB (got {})",
                cfg.repository.pack_size_mib
            ),
            Some("Use a value between 4 and 128 (recommended: 64 or 128).".to_string()),
        );
    }

    let total_retention = u64::from(cfg.repository.retention.keep_last)
        + u64::from(cfg.repository.retention.keep_weekly)
        + u64::from(cfg.repository.retention.keep_monthly);
    if total_retention < 1 {
        report.push_error(
            "repository.retention",
            "retention policy must keep at least 1 snapshot (keep_last + keep_weekly + keep_monthly >= 1)",
            Some("Set at least one of 'keep_last', 'keep_weekly', or 'keep_monthly' to >= 1.".to_string()),
        );
    }

    if cfg.cloud.max_retries < 1 {
        report.push_error(
            "cloud.max_retries",
            format!("must be >= 1 (got {})", cfg.cloud.max_retries),
            Some("Set 'cloud.max_retries' to at least 1 (default: 3).".to_string()),
        );
    }

    if cfg.cloud.retry_base_delay_secs > 3600 {
        report.push_error(
            "cloud.retry_base_delay_secs",
            format!(
                "must be <= 3600 seconds (got {})",
                cfg.cloud.retry_base_delay_secs
            ),
            Some("Set 'cloud.retry_base_delay_secs' to a reasonable backoff base (e.g. 5..=60).".to_string()),
        );
    }

    if cfg.cloud.io_timeout_secs < 5 {
        report.push_error(
            "cloud.io_timeout_secs",
            format!(
                "must be >= 5 seconds (got {})",
                cfg.cloud.io_timeout_secs
            ),
            Some("Set 'cloud.io_timeout_secs' to at least 5 (default: 60).".to_string()),
        );
    }

    if cfg.cloud.flush_timeout_secs > 0 && cfg.cloud.flush_timeout_secs < cfg.cloud.io_timeout_secs
    {
        report.push_error(
            "cloud.flush_timeout_secs",
            format!(
                "must be 0 (auto) or >= cloud.io_timeout_secs ({}) (got {})",
                cfg.cloud.io_timeout_secs, cfg.cloud.flush_timeout_secs
            ),
            Some(format!(
                "Set 'cloud.flush_timeout_secs = 0' for automatic scaling or >= {}.",
                cfg.cloud.io_timeout_secs
            )),
        );
    }

    if cfg.backup.max_backup_age_days < 1 {
        report.push_error(
            "backup.max_backup_age_days",
            format!("must be >= 1 day (got {})", cfg.backup.max_backup_age_days),
            Some("Set 'backup.max_backup_age_days' to at least 1 (default: 8).".to_string()),
        );
    }

    if !cfg.repository.host_id.is_empty()
        && cfg.repository.host_id.chars().any(char::is_whitespace)
    {
        report.push_error(
            "repository.host_id",
            format!(
                "must not contain whitespace when specified (got '{}')",
                cfg.repository.host_id
            ),
            Some("Use a stable single-token identifier such as 'alpine-prod-01' or 'alice-macbook'.".to_string()),
        );
    }

    if !cfg.repository.retention_tag.is_empty()
        && cfg
            .repository
            .retention_tag
            .chars()
            .any(char::is_whitespace)
    {
        report.push_error(
            "repository.retention_tag",
            format!(
                "must not contain whitespace when specified (got '{}')",
                cfg.repository.retention_tag
            ),
            Some("Use a single-token tag such as 'alpine-prod-db' or leave empty for default 'alpine-vault'.".to_string()),
        );
    }

    if cfg.repository.restic_timeout_secs > 0 && cfg.repository.restic_timeout_secs < 60 {
        report.push_error(
            "repository.restic_timeout_secs",
            format!(
                "must be 0 (no timeout) or >= 60 seconds (got {})",
                cfg.repository.restic_timeout_secs
            ),
            Some("Set 'repository.restic_timeout_secs = 0' for no timeout or >= 60 (e.g. 21600 for 6 hours).".to_string()),
        );
    }

    if !cfg.repository.gomemlimit.is_empty() && !is_valid_gomemlimit(&cfg.repository.gomemlimit) {
        report.push_error(
            "repository.gomemlimit",
            format!(
                "invalid Go GOMEMLIMIT value '{}'",
                cfg.repository.gomemlimit
            ),
            Some("Use a positive integer with Go memory unit suffix such as '512MiB', '1GiB', or leave empty.".to_string()),
        );
    }

    if cfg.quiesce.command_timeout_secs < 10 {
        report.push_error(
            "quiesce.command_timeout_secs",
            format!(
                "must be >= 10 seconds (got {})",
                cfg.quiesce.command_timeout_secs
            ),
            Some("Set 'quiesce.command_timeout_secs' to at least 10 (default: 300).".to_string()),
        );
    }

    if cfg.quiesce.dump_timeout_secs < 10 {
        report.push_error(
            "quiesce.dump_timeout_secs",
            format!(
                "must be >= 10 seconds (got {})",
                cfg.quiesce.dump_timeout_secs
            ),
            Some("Set 'quiesce.dump_timeout_secs' to at least 10 (default: 1800).".to_string()),
        );
    }

    if cfg.quiesce.docker_stop_timeout_secs < 5 {
        report.push_error(
            "quiesce.docker_stop_timeout_secs",
            format!(
                "must be >= 5 seconds (got {})",
                cfg.quiesce.docker_stop_timeout_secs
            ),
            Some("Set 'quiesce.docker_stop_timeout_secs' to at least 5 (default: 60).".to_string()),
        );
    } else if cfg.quiesce.docker_stop_timeout_secs >= cfg.quiesce.command_timeout_secs {
        report.push_warn(
            "quiesce.docker_stop_timeout_secs",
            format!(
                "docker_stop_timeout_secs ({}) is >= command_timeout_secs ({}); runner timeout will automatically add +30s headroom, but raising command_timeout_secs is recommended for clarity",
                cfg.quiesce.docker_stop_timeout_secs, cfg.quiesce.command_timeout_secs
            ),
            Some(format!(
                "Set 'quiesce.command_timeout_secs' to at least {}.",
                cfg.quiesce.docker_stop_timeout_secs.saturating_add(30)
            )),
        );
    }

    if cfg.quiesce.volume_export_timeout_secs > 0 && cfg.quiesce.volume_export_timeout_secs < 10 {
        report.push_error(
            "quiesce.volume_export_timeout_secs",
            format!(
                "must be 0 (no timeout) or >= 10 seconds (got {})",
                cfg.quiesce.volume_export_timeout_secs
            ),
            Some("Set 'quiesce.volume_export_timeout_secs' to 0 or >= 10 (default: 1800).".to_string()),
        );
    }

    if cfg.hooks.timeout_secs < 5 {
        report.push_error(
            "hooks.timeout_secs",
            format!("must be >= 5 seconds (got {})", cfg.hooks.timeout_secs),
            Some("Set 'hooks.timeout_secs' to at least 5 (default: 60).".to_string()),
        );
    }

    if !is_valid_prune_max_unused(&cfg.repository.prune_max_unused) {
        report.push_error(
            "repository.prune_max_unused",
            format!(
                "invalid Restic --max-unused value '{}'",
                cfg.repository.prune_max_unused
            ),
            Some(
                "Use 'unlimited', a percentage like '10%', or a size like '500M' or '2G'."
                    .to_string(),
            ),
        );
    }

    if !is_valid_restic_subset(&cfg.repository.check_read_subset) {
        report.push_error(
            "repository.check_read_subset",
            format!(
                "invalid Restic --read-data-subset value '{}'",
                cfg.repository.check_read_subset
            ),
            Some(
                "Use a percentage like '5%' (1..=100%), a fraction like '1/20', or a size like '2G'."
                    .to_string(),
            ),
        );
    }
}

/// Returns `true` if `command` contains a shell pipeline operator (`|`, including `|&`) outside
/// logical OR (`||`) tokens and outside single- or double-quoted literals.
pub(crate) fn contains_shell_pipe(command: &str) -> bool {
    let bytes = command.as_bytes();
    let mut in_single_quote = false;
    let mut in_double_quote = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single_quote {
            if b == b'\'' {
                in_single_quote = false;
            }
            i += 1;
            continue;
        }
        if in_double_quote {
            match b {
                b'\\' => {
                    i += 2;
                    continue;
                }
                b'"' => {
                    in_double_quote = false;
                    i += 1;
                    continue;
                }
                _ => {
                    i += 1;
                    continue;
                }
            }
        }
        match b {
            b'\\' => {
                i += 2;
                continue;
            }
            b'\'' => {
                in_single_quote = true;
                i += 1;
            }
            b'"' => {
                in_double_quote = true;
                i += 1;
            }
            b'|' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                    i += 2;
                    continue;
                }
                return true;
            }
            _ => {
                i += 1;
            }
        }
    }
    false
}

/// Returns `true` if `command` invokes a nested shell (`sh -c`, `bash -c`, etc.) whose quoted
/// payload contains a single pipe `|` (excluding `||`), where top-level `pipefail` cannot guard
/// the inner subshell pipeline.
pub(crate) fn contains_quoted_subshell_pipe(command: &str) -> bool {
    let invokes_shell = command
        .split_whitespace()
        .any(|tok| {
            let base = tok.rsplit('/').next().unwrap_or(tok);
            matches!(base, "sh" | "ash" | "dash" | "bash" | "zsh" | "ksh")
        })
        && command.split_whitespace().any(|tok| {
            tok == "-c"
                || (tok.starts_with('-')
                    && !tok.starts_with("--")
                    && tok.len() >= 2
                    && tok.ends_with('c'))
        });
    if !invokes_shell {
        return false;
    }
    let bytes = command.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'|' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                i += 2;
                continue;
            }
            return true;
        }
        i += 1;
    }
    false
}

fn validate_quiesce_and_dumps(cfg: &Config, os: TargetOs, report: &mut ValidationReport) {
    for (idx, svc) in cfg.quiesce.stop_openrc_services.iter().enumerate() {
        let trimmed = svc.trim();
        if trimmed.is_empty() {
            report.push_error(
                format!("quiesce.stop_openrc_services[{idx}]"),
                "service name must not be empty or whitespace-only",
                Some("Remove the empty entry from 'quiesce.stop_openrc_services'.".to_string()),
            );
        } else if trimmed.starts_with('-') {
            report.push_error(
                format!("quiesce.stop_openrc_services[{idx}]"),
                format!("service name '{trimmed}' must not start with '-'"),
                Some("Specify a valid OpenRC service name without a leading '-'.".to_string()),
            );
        }
    }
    for (idx, svc) in cfg.quiesce.stop_brew_services.iter().enumerate() {
        let trimmed = svc.trim();
        if trimmed.is_empty() {
            report.push_error(
                format!("quiesce.stop_brew_services[{idx}]"),
                "service name must not be empty or whitespace-only",
                Some("Remove the empty entry from 'quiesce.stop_brew_services'.".to_string()),
            );
        } else if trimmed.starts_with('-') {
            report.push_error(
                format!("quiesce.stop_brew_services[{idx}]"),
                format!("service name '{trimmed}' must not start with '-'"),
                Some("Specify a valid Homebrew service name without a leading '-'.".to_string()),
            );
        }
    }
    for (idx, c) in cfg.quiesce.stop_docker_containers.iter().enumerate() {
        let trimmed = c.trim();
        if trimmed.is_empty() {
            report.push_error(
                format!("quiesce.stop_docker_containers[{idx}]"),
                "container name must not be empty or whitespace-only",
                Some("Remove the empty entry from 'quiesce.stop_docker_containers'.".to_string()),
            );
        } else if trimmed.starts_with('-') {
            report.push_error(
                format!("quiesce.stop_docker_containers[{idx}]"),
                format!("container name '{trimmed}' must not start with '-'"),
                Some("Specify a valid Docker container name or ID without a leading '-'.".to_string()),
            );
        }
    }

    // Cross-platform service hints (Layer 3 WARN)
    if os == TargetOs::MacOs && !cfg.quiesce.stop_openrc_services.is_empty() {
        report.push_warn(
            "quiesce.stop_openrc_services",
            "OpenRC services are configured on macOS and will be ignored",
            Some(
                "Move macOS services to 'quiesce.stop_brew_services' or clear 'stop_openrc_services'."
                    .to_string(),
            ),
        );
    }
    if os.is_linux() && !cfg.quiesce.stop_brew_services.is_empty() {
        report.push_warn(
            "quiesce.stop_brew_services",
            "Homebrew services are configured on Linux and will be ignored",
            Some(
                "Move Linux services to 'quiesce.stop_openrc_services' or clear 'stop_brew_services'."
                    .to_string(),
            ),
        );
    }

    if os.is_linux()
        && cfg.should_export_docker_volumes(os)
        && cfg
            .quiesce
            .stop_openrc_services
            .iter()
            .any(|s| s.trim() == "docker")
    {
        report.push_warn(
            "quiesce.stop_openrc_services",
            "stopping OpenRC service 'docker' while backup.export_docker_volumes is enabled will fail if any quiesced Docker named volumes need to be exported while services are stopped",
            Some(
                "Prefer stopping individual containers in 'quiesce.stop_docker_containers' instead of stopping the 'docker' daemon, or set 'backup.export_docker_volumes = \"never\"'."
                    .to_string(),
            ),
        );
    }

    // Item 4a: Stopping services during direct-cloud uploads can cause multi-hour downtime
    let has_quiesced_services = !cfg.quiesce.stop_openrc_services.is_empty()
        || !cfg.quiesce.stop_brew_services.is_empty()
        || !cfg.quiesce.stop_docker_containers.is_empty();
    if cfg.repository.storage_mode == StorageMode::DirectCloud && has_quiesced_services {
        report.push_warn(
            "quiesce",
            "stopping services or containers in storage_mode = 'direct-cloud' keeps them stopped during the entire cloud upload, which may cause multi-hour downtime",
            Some(
                "Prefer 'before_stop' logical [[quiesce.db_dumps]] without stopping services, or switch to 'storage_mode = \"local-mirror\"'."
                    .to_string(),
            ),
        );
        if cfg.repository.restic_timeout_secs == 0 {
            report.push_warn(
                "repository.restic_timeout_secs",
                "repository.restic_timeout_secs = 0 in storage_mode = 'direct-cloud' with quiesced services risks indefinite service downtime if the FUSE cloud upload stalls while mount_root stat() remains cached",
                Some(
                    "Set a finite 'repository.restic_timeout_secs' (e.g. 14400) or avoid stopping services in direct-cloud mode."
                        .to_string(),
                ),
            );
        }
    }

    if cfg.repository.allow_partial_backup
        && !cfg.hooks.on_success_cmd.trim().is_empty()
        && cfg.hooks.on_warning_cmd.trim().is_empty()
    {
        report.push_warn(
            "hooks.on_warning_cmd",
            "repository.allow_partial_backup = true with hooks.on_success_cmd set and hooks.on_warning_cmd empty will invoke on_success_cmd even on partial_success backups (masked skipped files)",
            Some(
                "Configure a distinct 'hooks.on_warning_cmd' alert (or set 'repository.allow_partial_backup = false')."
                    .to_string(),
            ),
        );
    }

    // Database logical dumps validation
    let mut seen_names = HashSet::new();
    let mut seen_outputs = HashSet::new();

    for (idx, dump) in cfg.quiesce.db_dumps.iter().enumerate() {
        let name = dump.name.trim();
        let command = dump.command.trim();
        let output = dump.output_filename.trim();

        if name.is_empty() {
            report.push_error(
                format!("quiesce.db_dumps[{idx}].name"),
                "must not be empty",
                Some("Provide a unique identifier such as 'postgres-main'.".to_string()),
            );
        } else if !seen_names.insert(name.to_string()) {
            report.push_error(
                format!("quiesce.db_dumps[{idx}].name"),
                format!("duplicate db_dumps name '{name}'"),
                Some("Give each [[quiesce.db_dumps]] entry a unique name.".to_string()),
            );
        }

        if command.is_empty() {
            report.push_error(
                format!("quiesce.db_dumps[{idx}].command"),
                "must not be empty",
                Some("Provide the shell command that writes the database dump to stdout.".to_string()),
            );
        } else if (contains_shell_pipe(command) || contains_quoted_subshell_pipe(command))
            && !command.contains("pipefail")
        {
            report.push_warn(
                format!("quiesce.db_dumps[{idx}].command"),
                "shell pipeline '|' without 'pipefail' (including inside nested `sh -c '...'`) can mask upstream database dump failures (e.g. mysqldump/pg_dump failing before gzip); alpine-vault only enforces top-level pipefail",
                Some(
                    "Add 'set -o pipefail;' inside any nested shell command or omit '| gzip' since Restic already applies Zstd compression and deduplicates uncompressed SQL much better."
                        .to_string(),
                ),
            );
        }

        if output.is_empty() {
            report.push_error(
                format!("quiesce.db_dumps[{idx}].output_filename"),
                "must not be empty",
                Some("Provide a filename such as 'mysql-all.sql'.".to_string()),
            );
        } else {
            if output == "."
                || output.contains("..")
                || output.contains('/')
                || output.contains('\\')
            {
                report.push_error(
                    format!("quiesce.db_dumps[{idx}].output_filename"),
                    format!(
                        "must be a plain filename (cannot be '.' or contain '..', '/', or '\\') (got '{output}')"
                    ),
                    Some("Use a plain filename such as 'mysql-all.sql'; it is stored under meta_dir/db_dumps/.".to_string()),
                );
            }
            if !seen_outputs.insert(output.to_string()) {
                report.push_error(
                    format!("quiesce.db_dumps[{idx}].output_filename"),
                    format!("duplicate db_dumps output_filename '{output}'"),
                    Some("Give each [[quiesce.db_dumps]] entry a distinct output_filename.".to_string()),
                );
            }
        }
    }
}

fn validate_duplicates(cfg: &Config, report: &mut ValidationReport) {
    warn_duplicates(
        "quiesce.stop_openrc_services",
        &cfg.quiesce.stop_openrc_services,
        false,
        report,
    );
    warn_duplicates(
        "quiesce.stop_brew_services",
        &cfg.quiesce.stop_brew_services,
        false,
        report,
    );
    warn_duplicates(
        "quiesce.stop_docker_containers",
        &cfg.quiesce.stop_docker_containers,
        false,
        report,
    );
    warn_duplicates(
        "backup.include_paths",
        &cfg.backup.include_paths,
        true,
        report,
    );
    warn_duplicates(
        "backup.exclude_docker_volumes",
        &cfg.backup.exclude_docker_volumes,
        false,
        report,
    );
}

fn warn_duplicates(field: &str, items: &[String], normalize_path: bool, report: &mut ValidationReport) {
    let mut seen = HashSet::new();
    for (idx, item) in items.iter().enumerate() {
        let key = if normalize_path {
            normalize_posix_path(item)
        } else {
            item.trim().to_string()
        };
        if key.is_empty() {
            continue;
        }
        if !seen.insert(key) {
            report.push_warn(
                format!("{field}[{idx}]"),
                format!("duplicate entry '{item}'"),
                Some(format!("Remove duplicate entries from '{field}'.")),
            );
        }
    }
}

fn validate_filesystem(cfg: &Config, os: TargetOs, report: &mut ValidationReport) {
    let pw_str = cfg.repository.password_file.trim();
    let pw_under_cloud_mount = cfg.cloud.enabled
        && !cfg.cloud.mount_root.trim().is_empty()
        && !pw_str.is_empty()
        && path_under_for_os(pw_str, &cfg.cloud.mount_root, os);
    if !pw_str.is_empty() && !pw_under_cloud_mount {
        let pw_path = Path::new(pw_str);
        match std::fs::File::open(pw_path) {
            Err(err) => {
                report.push_error(
                    "repository.password_file",
                    format!("password file '{pw_str}' does not exist or cannot be accessed: {err}"),
                    Some(format!(
                        "Create a strong passphrase file at '{pw_str}' with mode 0600."
                    )),
                );
            }
            Ok(file) => match file.metadata() {
                Err(err) => {
                    report.push_error(
                        "repository.password_file",
                        format!("failed to inspect password file '{pw_str}': {err}"),
                        Some("Verify permissions on the password file.".to_string()),
                    );
                }
                Ok(meta) => {
                    if !meta.is_file() {
                        report.push_error(
                            "repository.password_file",
                            format!("'{pw_str}' is not a regular file"),
                            Some("Point 'repository.password_file' to a regular file containing the Restic password.".to_string()),
                        );
                    } else if meta.len() > MAX_PASSWORD_FILE_BYTES {
                        report.push_error(
                            "repository.password_file",
                            format!(
                                "password file '{pw_str}' exceeds maximum allowed size ({MAX_PASSWORD_FILE_BYTES} bytes)"
                            ),
                            Some("Point 'repository.password_file' to a passphrase file.".to_string()),
                        );
                    } else {
                        use std::io::Read as _;
                        let mut bytes = Vec::new();
                        match file.take(MAX_PASSWORD_FILE_BYTES + 1).read_to_end(&mut bytes) {
                            Err(err) => {
                                report.push_error(
                                    "repository.password_file",
                                    format!("failed to read password file '{pw_str}': {err}"),
                                    Some("Verify read permissions on the password file.".to_string()),
                                );
                            }
                            Ok(_) if bytes.len() as u64 > MAX_PASSWORD_FILE_BYTES => {
                                report.push_error(
                                    "repository.password_file",
                                    format!(
                                        "password file '{pw_str}' exceeds maximum allowed size ({MAX_PASSWORD_FILE_BYTES} bytes)"
                                    ),
                                    Some("Point 'repository.password_file' to a passphrase file.".to_string()),
                                );
                            }
                            Ok(_) => {
                                if bytes.is_empty() || bytes.iter().all(|b| b.is_ascii_whitespace())
                                {
                                    report.push_error(
                                        "repository.password_file",
                                        format!("password file '{pw_str}' is empty"),
                                        Some("Write a strong non-empty passphrase into the password file.".to_string()),
                                    );
                                }
                            }
                        }

                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::{MetadataExt, PermissionsExt};
                            let mut pw_is_symlink = false;
                            if let Ok(sym_meta) = std::fs::symlink_metadata(pw_path) {
                                if sym_meta.file_type().is_symlink() {
                                    pw_is_symlink = true;
                                    if let Some(my_uid) = crate::platform::current_effective_uid() {
                                        if sym_meta.uid() != my_uid && sym_meta.uid() != 0 {
                                            report.push_error(
                                                "repository.password_file",
                                                format!(
                                                    "password file symbolic link '{pw_str}' is owned by untrusted UID {} (current effective UID is {}), allowing link retargeting",
                                                    sym_meta.uid(),
                                                    my_uid
                                                ),
                                                Some(format!(
                                                    "Replace symlink '{pw_str}' with a regular file owned by UID {my_uid} (mode 0600)."
                                                )),
                                            );
                                        }
                                    }
                                    report.push_warn(
                                        "repository.password_file",
                                        format!(
                                            "password file '{pw_str}' is a symbolic link; prefer a regular file with mode 0600"
                                        ),
                                        Some(format!("Replace symlink '{pw_str}' with a regular file (mode 0600).")),
                                    );
                                }
                            }
                            if crate::platform::is_current_user_root() == Some(true)
                                && meta.uid() != 0
                            {
                                report.push_error(
                                    "repository.password_file",
                                    format!(
                                        "password file '{pw_str}' is owned by non-root UID {} while running as root",
                                        meta.uid()
                                    ),
                                    Some(format!("Run: chown root:root {pw_str} && chmod 600 {pw_str}")),
                                );
                            }
                            let mode = meta.permissions().mode();
                            if (mode & 0o077) != 0 {
                                report.push_error(
                                    "repository.password_file",
                                    format!(
                                        "password file '{pw_str}' has overly permissive mode {:04o}",
                                        mode & 0o7777
                                    ),
                                    Some(format!("Run: chmod 600 {pw_str}")),
                                );
                            }
                            check_unix_parent_dir_security(
                                pw_path,
                                "repository.password_file",
                                "password file",
                                report,
                            );
                            // R2-A1: Also audit canonical ancestors unconditionally to catch symlinked parent dirs.
                            let abs_pw_parent = if pw_path.is_relative() {
                                std::env::current_dir()
                                    .ok()
                                    .map(|cwd| cwd.join(pw_path))
                                    .and_then(|p| p.parent().map(Path::to_path_buf))
                            } else {
                                pw_path.parent().map(Path::to_path_buf)
                            };
                            if let Ok(canon) = std::fs::canonicalize(pw_path) {
                                if canon.parent().map(Path::to_path_buf) != abs_pw_parent {
                                    check_unix_parent_dir_security(
                                        &canon,
                                        "repository.password_file",
                                        "canonical password file target",
                                        report,
                                    );
                                }
                            }
                            let _ = pw_is_symlink;
                        }
                    }
                }
            },
        }
    }

    for (idx, inc) in cfg.backup.include_paths.iter().enumerate() {
        let trimmed = inc.trim();
        if trimmed.is_empty() {
            continue;
        }
        if cfg.cloud.enabled
            && !cfg.cloud.mount_root.trim().is_empty()
            && path_under_for_os(trimmed, &cfg.cloud.mount_root, os)
        {
            // Never call blocking `exists()` on FUSE cloud mount paths (already reported as Error).
            continue;
        }
        if !Path::new(trimmed).exists() {
            report.push_warn(
                format!("backup.include_paths[{idx}]"),
                format!("path '{inc}' does not currently exist"),
                Some("Verify the path spelling or create it before running backup.".to_string()),
            );
        }
    }

    // P0-2: Intentionally do NOT call `exists()` or `canonicalize()` on `cloud.mount_root` or
    // `cloud.target_repo` synchronously on the main thread here: a hung CloudDrive2 FUSE mount
    // blocks `stat()`/`lstat()` indefinitely and would bypass all FUSE watchdogs before any
    // subcommand can even start. Cloud mount health is verified under a timeout watchdog in
    // `cloud_sync::verify_cloud_mount_health`.
    validate_canonical_path_overlaps(cfg, os, report);
}

fn validate_canonical_path_overlaps(cfg: &Config, os: TargetOs, report: &mut ValidationReport) {
    let raw_meta = cfg.repository.meta_dir.trim();
    let raw_local = cfg.repository.local_repo.trim();
    let raw_cache = cfg.repository.cache_dir.trim();
    let raw_pw = cfg.repository.password_file.trim();
    let raw_state = cfg.repository.state_file.trim();
    let raw_mount = cfg.cloud.mount_root.trim();
    let raw_target = cfg.cloud.target_repo.trim();
    let norm_mount = normalize_posix_path(raw_mount);
    let norm_target = normalize_posix_path(raw_target);

    // Never canonicalize paths lexically under CloudDrive2 FUSE `cloud.mount_root` on the main thread
    // (already reported as Error in `validate_paths_and_storage`).
    let safe_canon = |raw: &str| -> String {
        if raw.is_empty() {
            return String::new();
        }
        if cfg.cloud.enabled && !raw_mount.is_empty() && path_under_for_os(raw, raw_mount, os) {
            return normalize_posix_path(raw);
        }
        canonicalize_best_effort(raw)
    };

    let canon_meta = safe_canon(raw_meta);
    let canon_local = safe_canon(raw_local);
    let canon_cache = safe_canon(raw_cache);
    let canon_pw = safe_canon(raw_pw);
    let canon_state = safe_canon(raw_state);

    if !raw_meta.is_empty()
        && !raw_local.is_empty()
        && !paths_overlap_for_os(raw_meta, raw_local, os)
        && paths_overlap_for_os(&canon_meta, &canon_local, os)
    {
        report.push_error(
            "repository.meta_dir",
            format!(
                "canonicalized meta_dir '{canon_meta}' overlaps with canonicalized local_repo '{canon_local}' via symlink"
            ),
            Some("Place 'meta_dir' and 'local_repo' in distinct non-overlapping real directories.".to_string()),
        );
    }

    if !raw_cache.is_empty() {
        if !raw_meta.is_empty()
            && !paths_overlap_for_os(raw_cache, raw_meta, os)
            && paths_overlap_for_os(&canon_cache, &canon_meta, os)
        {
            report.push_error(
                "repository.cache_dir",
                format!(
                    "canonicalized cache_dir '{canon_cache}' overlaps with canonicalized meta_dir '{canon_meta}' via symlink"
                ),
                Some("Use a separate real directory for 'cache_dir'.".to_string()),
            );
        }
        if !raw_local.is_empty()
            && !paths_overlap_for_os(raw_cache, raw_local, os)
            && paths_overlap_for_os(&canon_cache, &canon_local, os)
        {
            report.push_error(
                "repository.cache_dir",
                format!(
                    "canonicalized cache_dir '{canon_cache}' overlaps with canonicalized local_repo '{canon_local}' via symlink"
                ),
                Some("Use a separate real directory for 'cache_dir'.".to_string()),
            );
        }
    }

    // Check symlinked local paths against cloud.mount_root symmetrically (H10, L5) and password_file/state_file overlaps (C4, H8).
    if cfg.cloud.enabled && !norm_mount.is_empty() {
        for (field, raw_p, canon_p) in [
            ("repository.local_repo", raw_local, canon_local.as_str()),
            ("repository.meta_dir", raw_meta, canon_meta.as_str()),
            ("repository.cache_dir", raw_cache, canon_cache.as_str()),
            ("repository.password_file", raw_pw, canon_pw.as_str()),
            ("repository.state_file", raw_state, canon_state.as_str()),
        ] {
            if !raw_p.is_empty()
                && !paths_overlap_for_os(raw_p, raw_mount, os)
                && paths_overlap_for_os(canon_p, &norm_mount, os)
            {
                report.push_error(
                    field,
                    format!(
                        "canonicalized path '{canon_p}' overlaps with cloud.mount_root '{norm_mount}' via symlink (must stay strictly separate on local disk)"
                    ),
                    Some(format!("Move '{field}' to a local path outside 'cloud.mount_root'.")),
                );
            }
        }
    }

    if !raw_pw.is_empty()
        && !raw_state.is_empty()
        && !paths_overlap_for_os(raw_state, raw_pw, os)
        && paths_overlap_for_os(&canon_state, &canon_pw, os)
    {
        report.push_error(
            "repository.state_file",
            format!(
                "canonicalized state_file '{canon_state}' overlaps with canonicalized password_file '{canon_pw}' via symlink"
            ),
            Some("Use a separate path for 'repository.state_file'.".to_string()),
        );
    }

    for (field, raw_p, canon_p) in [
        ("repository.password_file", raw_pw, canon_pw.as_str()),
        ("repository.state_file", raw_state, canon_state.as_str()),
    ] {
        if raw_p.is_empty() {
            continue;
        }
        for (target_field, raw_t, canon_t) in [
            ("repository.meta_dir", raw_meta, canon_meta.as_str()),
            ("repository.local_repo", raw_local, canon_local.as_str()),
            ("repository.cache_dir", raw_cache, canon_cache.as_str()),
        ] {
            if !raw_t.is_empty()
                && !paths_overlap_for_os(raw_p, raw_t, os)
                && paths_overlap_for_os(canon_p, canon_t, os)
            {
                report.push_error(
                    field,
                    format!(
                        "canonicalized path '{canon_p}' overlaps with canonicalized {target_field} '{canon_t}' via symlink"
                    ),
                    Some(format!("Move '{field}' outside '{target_field}'.")),
                );
            }
        }
    }

    // Check backup.include_paths against repo / cache / cloud mount_root / cloud target for symlink alias overlaps
    // (which would bypass Restic's lexical `--exclude` rules and risk recursive backup loops).
    for (idx, inc) in cfg.backup.include_paths.iter().enumerate() {
        let raw_inc = inc.trim();
        if raw_inc.is_empty() {
            continue;
        }
        if cfg.cloud.enabled && !raw_mount.is_empty() && path_under_for_os(raw_inc, raw_mount, os) {
            // Never canonicalize paths under FUSE cloud mount_root on the main thread.
            continue;
        }
        let canon_inc = canonicalize_best_effort(raw_inc);
        let check_targets = [
            ("repository.local_repo", raw_local, canon_local.as_str()),
            ("repository.cache_dir", raw_cache, canon_cache.as_str()),
            (
                "cloud.mount_root",
                if cfg.cloud.enabled { raw_mount } else { "" },
                norm_mount.as_str(),
            ),
            (
                "cloud.target_repo",
                if cfg.cloud.enabled { raw_target } else { "" },
                norm_target.as_str(),
            ),
        ];
        for (target_field, raw_t, canon_t) in check_targets {
            if raw_t.is_empty() {
                continue;
            }
            let inc_inside_target = path_under_for_os(&canon_inc, canon_t, os);
            let symlink_alias_overlap = !paths_overlap_for_os(raw_inc, raw_t, os)
                && paths_overlap_for_os(&canon_inc, canon_t, os);
            if inc_inside_target || symlink_alias_overlap {
                report.push_error(
                    format!("backup.include_paths[{idx}]"),
                    format!(
                        "canonicalized include path '{canon_inc}' overlaps with {target_field} '{canon_t}' (risk of backing up repository/cache/FUSE mount or bypassing excludes via symlink)"
                    ),
                    Some(format!(
                        "Use consistent canonical paths or move '{target_field}' outside 'backup.include_paths'."
                    )),
                );
            }
        }
    }
}

fn parse_ascii_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

/// Validates Go `GOMEMLIMIT` syntax (`<positive_int>[B|KiB|MiB|GiB|TiB]`, e.g. `"512MiB"`, `"2GiB"`).
pub fn is_valid_gomemlimit(s: &str) -> bool {
    if s.is_empty() || s != s.trim() {
        return false;
    }
    for suffix in ["KiB", "MiB", "GiB", "TiB", "B"] {
        if let Some(num) = s.strip_suffix(suffix) {
            return parse_ascii_u64(num).is_some_and(|n| n >= 1);
        }
    }
    parse_ascii_u64(s).is_some_and(|n| n >= 1)
}

/// Validates `--subset` syntax for `alpine-vault sync --verify-existing`:
/// - `<1..=100>%` (e.g. `"10%"`)
/// - `<N>/<M>` where `1 <= N <= M` (e.g. `"1/20"`)
///
/// Rejects byte-size specs (e.g. `"500M"`, `"2G"`) because `DataSample` only supports
/// percentage and rotating bucket partitioning.
pub fn is_valid_sync_subset(s: &str) -> bool {
    if s.is_empty() || s != s.trim() {
        return false;
    }
    if let Some(pct) = s.strip_suffix('%') {
        return parse_ascii_u64(pct).is_some_and(|n| (1..=100).contains(&n));
    }
    if let Some((n_str, m_str)) = s.split_once('/') {
        if let (Some(n), Some(m)) = (parse_ascii_u64(n_str), parse_ascii_u64(m_str)) {
            return n >= 1 && n <= m;
        }
    }
    false
}

/// Validates Restic `--read-data-subset` syntax:
/// - `<1..=100>%` (e.g. `"5%"`)
/// - `<N>/<M>` where `1 <= N <= M` (e.g. `"1/20"`)
/// - `<positive_int><K|M|G|T>` case-insensitive (e.g. `"2G"`, `"500m"`)
pub fn is_valid_restic_subset(s: &str) -> bool {
    if s.is_empty() || s != s.trim() {
        return false;
    }
    if let Some(pct) = s.strip_suffix('%') {
        return parse_ascii_u64(pct).is_some_and(|n| (1..=100).contains(&n));
    }
    if let Some((n_str, m_str)) = s.split_once('/') {
        if let (Some(n), Some(m)) = (parse_ascii_u64(n_str), parse_ascii_u64(m_str)) {
            return n >= 1 && n <= m;
        }
        return false;
    }
    let Some(last) = s.chars().last() else {
        return false;
    };
    if matches!(last.to_ascii_uppercase(), 'K' | 'M' | 'G' | 'T') {
        let num = &s[..s.len() - last.len_utf8()];
        return parse_ascii_u64(num).is_some_and(|n| n >= 1);
    }
    false
}

/// Validates Restic `prune --max-unused` syntax:
/// - `unlimited` (case-insensitive)
/// - `<0..=100>%` (e.g. `"10%"`, `"0%"`)
/// - `<int><B|K|M|G|T>` case-insensitive (e.g. `"500M"`, `"2G"`, `"0B"`)
pub fn is_valid_prune_max_unused(s: &str) -> bool {
    if s.is_empty() || s != s.trim() {
        return false;
    }
    if s.eq_ignore_ascii_case("unlimited") {
        return true;
    }
    if let Some(pct) = s.strip_suffix('%') {
        return parse_ascii_u64(pct).is_some_and(|n| n <= 100);
    }
    let Some(last) = s.chars().last() else {
        return false;
    };
    if matches!(last.to_ascii_uppercase(), 'B' | 'K' | 'M' | 'G' | 'T') {
        let num = &s[..s.len() - last.len_utf8()];
        return parse_ascii_u64(num).is_some();
    }
    false
}

/// Returns a commented example TOML configuration matching the target platform.
pub fn example_toml(os: TargetOs) -> &'static str {
    match os {
        TargetOs::MacOs => EXAMPLE_MACOS_TOML,
        TargetOs::Alpine | TargetOs::Linux | TargetOs::Other => EXAMPLE_ALPINE_TOML,
    }
}

const EXAMPLE_ALPINE_TOML: &str = r#"# alpine-vault configuration template for Alpine Linux
# Default location: /etc/alpine-vault/config.toml

[backup]
mode = "full-system"                      # "full-system" | "directories"
include_paths = []                        # Required when mode = "directories"
extra_excludes = []                       # Additional exclude globs or paths
exclude_docker_overlay2 = false           # Set true to skip re-pullable Docker image layers
export_docker_volumes = "auto"            # "auto" | "always" | "never"
exclude_docker_volumes = []               # Named Docker volumes to skip during tar export
docker_helper_image = "alpine:latest"     # Helper container image for Docker volume tar exports
min_free_space_gib = 20                   # Minimum free space threshold for local repo & meta_dir
auto_discover_mounts = true               # Auto-include separate local disk partitions via /proc/self/mountinfo
auto_include_docker_binds = false         # In directories mode, auto-include Docker bind-mount sources not in include_paths
include_anonymous_docker_volumes = false  # Set true to also export unmounted 64-hex anonymous Docker volumes
cleanup_sensitive_meta_after_backup = true # Remove plaintext db_dumps, containers-inspect.json, and docker-compose.generated.yml immediately after backup
max_backup_age_days = 8                   # Doctor freshness threshold for last-run.json (days, >= 1)
skip_on_battery = false                   # Set true on laptops to skip scheduled backup while running on battery power

[repository]
storage_mode = "local-mirror"             # "local-mirror" | "direct-cloud"
local_repo = "/var/backups/alpine-vault/repo"
meta_dir = "/var/backups/alpine-vault/meta"
cache_dir = ""                            # Optional local SSD cache dir (recommended for direct-cloud)
password_file = "/etc/alpine-vault/restic.key"
pack_size_mib = 64                        # 4..=128 (recommended: 64 or 128)
compression = "auto"                      # "auto" | "off" | "max"
prune_max_unused = "10%"                  # "unlimited", "<0..=100>%", or "<N><B|K|M|G|T>"
check_read_subset = "5%"                  # "<1..=100>%", "<N>/<M>", or "<N><K|M|G|T>"
allow_partial_backup = true               # Accept Restic exit code 3 (valid snapshot with skipped files)
auto_prune = true                         # Set false in direct-cloud mode to defer prune repacking
check_after_backup = true                 # Run `restic check` in Stage 5 after backup (set false to rely on periodic `verify`)
state_file = ""                           # Optional explicit absolute path for last-run.json (empty = auto per-config path)
host_id = ""                              # Optional stable Restic --host identifier (no whitespace)
retention_tag = ""                        # Optional custom Restic --tag isolating `forget --prune` when multiple configs share a repo (empty = "alpine-vault")
restic_timeout_secs = 0                   # Optional hard timeout for Restic commands in seconds (0 = no timeout, or >= 60)
gomaxprocs = 0                            # Optional GOMAXPROCS cap passed to Restic (0 = Restic default, all CPUs)
gogc = 0                                  # Optional Go GOGC target percentage passed to Restic (0 = default 100; e.g. 20 on low-RAM hosts)
gomemlimit = ""                           # Optional Go GOMEMLIMIT soft cap passed to Restic (e.g. "512MiB", "1GiB"; empty = unset)

[repository.retention]
keep_last = 4
keep_weekly = 4
keep_monthly = 1

[cloud]
enabled = true
mount_root = "/mnt/clouddrive"
target_repo = "/mnt/clouddrive/BaiduNetdisk/backups/alpine-vault/repo"
verify_mode = "size"                      # "size" recommended for CloudDrive2/BaiduNetdisk (avoids FUSE upload-cache false positives & full cloud downloads); "sha256" also available
bandwidth_limit_mbps = 0                  # Upload throttle in MiB/s (0 = unlimited; overridden by bandwidth_limit_kbps if > 0)
bandwidth_limit_kbps = 0                  # Fine-grained upload throttle in KiB/s (0 = disabled; e.g. 500 for ~500 KiB/s)
max_retries = 5
retry_base_delay_secs = 10
io_timeout_secs = 60                      # Watchdog timeout for FUSE mount health probes & sync I/O (seconds)
flush_timeout_secs = 0                    # Optional explicit FUSE flush/sync/close watchdog timeout in seconds (0 = auto-scaled, or >= io_timeout_secs)
defer_delete = true                       # Recommended for CloudDrive2: defer remote stale-file deletion until `alpine-vault sync --prune-remote`
post_upload_settle_secs = 0               # Optional settle pause (seconds) between uploads and remote deletions for FUSE upload caches
wait_for_mount_secs = 0                   # Optional seconds to wait for CloudDrive2 mount to come online before failing (0 = fail immediately)
write_probe = true                        # Overwrite fixed per-host `.alpine-vault-probe-<hash8>` file to verify FUSE writability (set false to skip write probe)

[quiesce]
stop_openrc_services = []                 # Stopped in order, restarted in reverse; e.g. ["nginx", "mariadb", "postgresql"]
stop_brew_services = []
stop_docker_containers = []               # e.g. ["postgres-main", "redis"]
command_timeout_secs = 300
dump_timeout_secs = 1800                  # Timeout for logical [[quiesce.db_dumps]] commands (seconds, >= 10)
docker_stop_timeout_secs = 60             # Graceful timeout passed to `docker stop -t <secs>` (>= 5)
volume_export_timeout_secs = 1800         # Timeout for Docker named volume tar export (seconds; 0 = no timeout)

# Optional logical database dumps (stored under meta_dir/db_dumps/):
# Security: use 0600 credential files (~/.my.cnf, ~/.pgpass) instead of inline passwords in `command`
# so secrets never appear in `/proc/<pid>/cmdline`, `ps`, or error logs.
# [[quiesce.db_dumps]]
# name = "mysql-all"
# command = "mysqldump --all-databases --single-transaction"
# output_filename = "mysql-all.sql"
# when = "before_stop"                    # "before_stop" | "while_stopped"

[hooks]
on_success_cmd = ""
on_warning_cmd = ""                       # Optional hook for partial_success backups (defaults to on_success_cmd when empty)
on_failure_cmd = ""
timeout_secs = 60                         # Timeout for notification hooks (seconds, >= 5)

# Optional built-in notification system (Telegram, Feishu, WeCom, DingTalk, Generic Webhook).
# Keep this config file mode 0600 whenever notification channels are configured.
[notify]
enabled = false
min_level = "all"                         # "all" | "warning" | "error" | "critical"
locale = "zh"                             # "zh" | "en"
timeout_secs = 15                         # 3..=120
max_retries = 2                           # 0..=5
retry_base_delay_secs = 2                 # 1..=30
proxy = ""                                # Optional global HTTP/SOCKS5 proxy (http:// or socks5://)
notify_on_skip_battery = false
notify_on_verify = "on_failure"           # "never" | "on_failure" | "always"
notify_on_doctor = "on_failure"           # "never" | "on_failure" | "always"

# [[notify.telegram]]
# name = "ops-tg"
# bot_token = "123456789:AA..."
# chat_id = "-1001234567890"
# api_base_url = "https://api.telegram.org"

# [[notify.feishu]]
# name = "ops-feishu"
# webhook_url = "https://open.feishu.cn/open-apis/bot/v2/hook/xxxx"
# secret = ""
# mention_all_on_error = false

# [[notify.wecom]]
# name = "ops-wecom"
# webhook_url = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxxx"
# mention_all_on_error = false

# [[notify.dingtalk]]
# name = "ops-dingtalk"
# webhook_url = "https://oapi.dingtalk.com/robot/send?access_token=xxxx"
# secret = ""
# mention_all_on_error = false

# [[notify.webhook]]
# name = "custom-webhook"
# url = "https://example.com/hooks/alpine-vault"
# method = "POST"
# headers = { Authorization = "Bearer xxx" }
"#;

const EXAMPLE_MACOS_TOML: &str = r#"# alpine-vault configuration template for macOS
# Recommended location: ~/.config/alpine-vault/config.toml

[backup]
mode = "directories"                      # macOS only supports "directories" (APFS SSV/SIP)
include_paths = [
    "/Users/admin/Documents",
    "/Users/admin/Projects",
]
extra_excludes = []                       # Additional exclude globs or paths
exclude_docker_overlay2 = false
export_docker_volumes = "auto"            # "auto" exports Docker named volumes as tar on macOS
exclude_docker_volumes = []
docker_helper_image = "alpine:latest"     # Helper container image for Docker volume tar exports
min_free_space_gib = 20
auto_discover_mounts = true
auto_include_docker_binds = false         # Set true to auto-include Docker bind-mount sources not in include_paths
include_anonymous_docker_volumes = false  # Set true to also export unmounted 64-hex anonymous Docker volumes
cleanup_sensitive_meta_after_backup = true # Remove plaintext db_dumps, containers-inspect.json, and docker-compose.generated.yml immediately after backup
max_backup_age_days = 8                   # Doctor freshness threshold for last-run.json (days, >= 1)
skip_on_battery = false                   # Set true on MacBooks to skip scheduled backup while running on battery power

[repository]
storage_mode = "local-mirror"             # "local-mirror" | "direct-cloud"
local_repo = "/Users/admin/Backups/alpine-vault/repo"
meta_dir = "/Users/admin/Backups/alpine-vault/meta"
cache_dir = ""                            # Optional local SSD cache dir (recommended for direct-cloud)
password_file = "/Users/admin/.config/alpine-vault/restic.key"
pack_size_mib = 64                        # 4..=128
compression = "auto"                      # "auto" | "off" | "max"
prune_max_unused = "10%"                  # "unlimited", "<0..=100>%", or "<N><B|K|M|G|T>"
check_read_subset = "5%"                  # "<1..=100>%", "<N>/<M>", or "<N><K|M|G|T>"
allow_partial_backup = true               # Accept Restic exit code 3 (valid snapshot with skipped files)
auto_prune = true                         # Set false in direct-cloud mode to defer prune repacking
check_after_backup = true                 # Run `restic check` in Stage 5 after backup (set false to rely on periodic `verify`)
state_file = ""                           # Optional explicit absolute path for last-run.json (empty = auto per-config path)
host_id = ""                              # Optional stable Restic --host identifier (defaults to LocalHostName on macOS)
retention_tag = ""                        # Optional custom Restic --tag isolating `forget --prune` when multiple configs share a repo (empty = "alpine-vault")
restic_timeout_secs = 0                   # Optional hard timeout for Restic commands in seconds (0 = no timeout, or >= 60)
gomaxprocs = 0                            # Optional GOMAXPROCS cap passed to Restic (0 = Restic default, all CPUs)
gogc = 0                                  # Optional Go GOGC target percentage passed to Restic (0 = default 100; e.g. 20 on low-RAM hosts)
gomemlimit = ""                           # Optional Go GOMEMLIMIT soft cap passed to Restic (e.g. "512MiB", "1GiB"; empty = unset)

[repository.retention]
keep_last = 4
keep_weekly = 4
keep_monthly = 1

[cloud]
enabled = true
mount_root = "/Volumes/CloudDrive"
target_repo = "/Volumes/CloudDrive/BaiduNetdisk/backups/macos-vault/repo"
verify_mode = "size"                      # "size" recommended for CloudDrive2/BaiduNetdisk (avoids FUSE upload-cache false positives & full cloud downloads); "sha256" also available
bandwidth_limit_mbps = 0                  # Upload throttle in MiB/s (0 = unlimited; overridden by bandwidth_limit_kbps if > 0)
bandwidth_limit_kbps = 0                  # Fine-grained upload throttle in KiB/s (0 = disabled; e.g. 500 for ~500 KiB/s)
max_retries = 5
retry_base_delay_secs = 10
io_timeout_secs = 60                      # Watchdog timeout for FUSE mount health probes & sync I/O (seconds)
flush_timeout_secs = 0                    # Optional explicit FUSE flush/sync/close watchdog timeout in seconds (0 = auto-scaled, or >= io_timeout_secs)
defer_delete = true                       # Recommended for CloudDrive2: defer remote stale-file deletion until `alpine-vault sync --prune-remote`
post_upload_settle_secs = 0               # Optional settle pause (seconds) between uploads and remote deletions for FUSE upload caches
wait_for_mount_secs = 0                   # Optional seconds to wait for CloudDrive2 mount after wake before failing (0 = fail immediately)
write_probe = true                        # Overwrite fixed per-host `.alpine-vault-probe-<hash8>` file to verify FUSE writability (set false to skip write probe)

[quiesce]
stop_openrc_services = []
stop_brew_services = []                   # Stopped in order, restarted in reverse; e.g. ["nginx", "postgresql@16", "redis"]
stop_docker_containers = []               # e.g. ["postgres-main", "redis"]
command_timeout_secs = 300
dump_timeout_secs = 1800                  # Timeout for logical [[quiesce.db_dumps]] commands (seconds, >= 10)
docker_stop_timeout_secs = 60             # Graceful timeout passed to `docker stop -t <secs>` (>= 5)
volume_export_timeout_secs = 1800         # Timeout for Docker named volume tar export (seconds; 0 = no timeout)

# Optional logical database dumps (stored under meta_dir/db_dumps/):
# Security: use 0600 credential files (~/.my.cnf, ~/.pgpass) instead of inline passwords in `command`
# so secrets never appear in `ps` or error logs.
# [[quiesce.db_dumps]]
# name = "postgres-all"
# command = "pg_dumpall -U postgres"
# output_filename = "postgres-all.sql"
# when = "before_stop"                    # "before_stop" | "while_stopped"

[hooks]
on_success_cmd = ""
on_warning_cmd = ""                       # Optional hook for partial_success backups (defaults to on_success_cmd when empty)
on_failure_cmd = ""
timeout_secs = 60                         # Timeout for notification hooks (seconds, >= 5)

# Optional built-in notification system (Telegram, Feishu, WeCom, DingTalk, Generic Webhook).
# Keep this config file mode 0600 whenever notification channels are configured.
[notify]
enabled = false
min_level = "all"                         # "all" | "warning" | "error" | "critical"
locale = "zh"                             # "zh" | "en"
timeout_secs = 15                         # 3..=120
max_retries = 2                           # 0..=5
retry_base_delay_secs = 2                 # 1..=30
proxy = ""                                # Optional global HTTP/SOCKS5 proxy (http:// or socks5://)
notify_on_skip_battery = false
notify_on_verify = "on_failure"           # "never" | "on_failure" | "always"
notify_on_doctor = "on_failure"           # "never" | "on_failure" | "always"

# [[notify.telegram]]
# name = "ops-tg"
# bot_token = "123456789:AA..."
# chat_id = "-1001234567890"
# api_base_url = "https://api.telegram.org"

# [[notify.feishu]]
# name = "ops-feishu"
# webhook_url = "https://open.feishu.cn/open-apis/bot/v2/hook/xxxx"
# secret = ""
# mention_all_on_error = false

# [[notify.wecom]]
# name = "ops-wecom"
# webhook_url = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxxx"
# mention_all_on_error = false

# [[notify.dingtalk]]
# name = "ops-dingtalk"
# webhook_url = "https://oapi.dingtalk.com/robot/send?access_token=xxxx"
# secret = ""
# mention_all_on_error = false

# [[notify.webhook]]
# name = "custom-webhook"
# url = "https://example.com/hooks/alpine-vault"
# method = "POST"
# headers = { Authorization = "Bearer xxx" }
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn base_alpine_toml() -> &'static str {
        r#"
[backup]
mode = "full-system"

[repository]
storage_mode = "local-mirror"
local_repo = "/var/backups/alpine-vault/repo"
meta_dir = "/var/backups/alpine-vault/meta"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = true
mount_root = "/mnt/clouddrive"
target_repo = "/mnt/clouddrive/BaiduNetdisk/backups/alpine-vault/repo"

[quiesce]
stop_openrc_services = ["nginx", "mariadb"]
stop_docker_containers = ["redis"]
"#
    }

    #[test]
    fn test_valid_alpine_config() {
        let (cfg, report) = parse_and_validate_str(base_alpine_toml(), TargetOs::Alpine, false);
        assert!(report.is_ok(true), "unexpected diagnostics: {}", report.format_human());
        let cfg = cfg.expect("config should parse");
        assert_eq!(cfg.backup.mode, BackupMode::FullSystem);
        assert_eq!(cfg.backup.docker_helper_image, "alpine:latest");
        assert_eq!(cfg.backup.min_free_space_gib, 20);
        assert!(!cfg.backup.skip_on_battery);
        assert_eq!(cfg.repository.pack_size_mib, 64);
        assert_eq!(cfg.repository.compression, CompressionMode::Auto);
        assert_eq!(cfg.repository.compression.as_str(), "auto");
        assert!(cfg.repository.allow_partial_backup);
        assert!(cfg.repository.auto_prune);
        assert!(cfg.repository.check_after_backup);
        assert_eq!(cfg.repository.state_file, "");
        assert_eq!(cfg.repository.retention_tag, "");
        assert_eq!(cfg.repository.retention.keep_last, 4);
        assert_eq!(cfg.repository.retention.keep_weekly, 4);
        assert_eq!(cfg.repository.retention.keep_monthly, 1);
        assert_eq!(cfg.cloud.verify_mode, VerifyMode::Size);
        assert_eq!(cfg.cloud.bandwidth_limit_kbps, 0);
        assert_eq!(cfg.cloud.effective_bandwidth_bytes_per_sec(), None);
        assert_eq!(cfg.cloud.max_retries, 3);
        assert_eq!(cfg.cloud.io_timeout_secs, 60);
        assert!(cfg.cloud.defer_delete);
        assert_eq!(cfg.cloud.post_upload_settle_secs, 0);
        assert_eq!(cfg.cloud.wait_for_mount_secs, 0);
        assert!(cfg.cloud.write_probe);
        assert_eq!(cfg.quiesce.command_timeout_secs, 300);
        assert_eq!(cfg.quiesce.dump_timeout_secs, 1800);
        assert_eq!(cfg.quiesce.volume_export_timeout_secs, 1800);
        assert_eq!(cfg.hooks.timeout_secs, 60);
        assert_eq!(cfg.active_repo_path(), "/var/backups/alpine-vault/repo");
        assert!(!cfg.should_export_docker_volumes(TargetOs::Alpine));
        assert!(cfg.should_export_docker_volumes(TargetOs::MacOs));
    }

    #[test]
    fn test_rejects_unknown_field_typo() {
        let toml = r#"
[backup]
mode = "full-system"

[repository]
local_repo = "/var/backups/repo"
meta_dir = "/var/backups/meta"
password_file = "/etc/alpine-vault/restic.key"

[repository.retention]
keep_week = 4

[cloud]
enabled = false
"#;
        let (cfg, report) = parse_and_validate_str(toml, TargetOs::Alpine, false);
        assert!(cfg.is_none());
        assert!(report.has_errors());
        let msg = &report.diagnostics[0].message;
        assert!(msg.contains("keep_week"), "error should mention unknown field: {msg}");
        assert!(msg.contains("line"), "error should preserve line info: {msg}");
    }

    #[test]
    fn test_rejects_macos_full_system_mode() {
        let (cfg, report) = parse_and_validate_str(base_alpine_toml(), TargetOs::MacOs, false);
        assert!(cfg.is_some());
        assert!(report.has_errors());
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error && d.field == "backup.mode"));
    }

    #[test]
    fn test_rejects_nested_repo_and_meta_paths() {
        let toml = r#"
[backup]
mode = "directories"
include_paths = []

[repository]
storage_mode = "local-mirror"
local_repo = "/var/backups/alpine-vault"
meta_dir = "/var/backups/alpine-vault/meta"
cache_dir = "/var/backups/alpine-vault/meta/cache"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = true
mount_root = "/mnt/clouddrive"
target_repo = "/mnt/clouddrive"
"#;
        let (_, report) = parse_and_validate_str(toml, TargetOs::Alpine, false);
        assert!(report.has_errors());
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.field == "backup.include_paths" && d.severity == Severity::Error));
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.field == "repository.meta_dir" && d.severity == Severity::Error));
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.field == "repository.cache_dir" && d.severity == Severity::Error));
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.field == "cloud.target_repo" && d.severity == Severity::Error));
    }

    #[test]
    fn test_rejects_direct_cloud_when_cloud_disabled() {
        let toml = r#"
[backup]
mode = "full-system"

[repository]
storage_mode = "direct-cloud"
meta_dir = "/var/backups/alpine-vault/meta"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = false
"#;
        let (_, report) = parse_and_validate_str(toml, TargetOs::Alpine, false);
        assert!(report.has_errors());
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.field == "repository.storage_mode" && d.severity == Severity::Error));

        // Valid direct-cloud config uses cloud.target_repo as active_repo_path
        let valid_direct = r#"
[backup]
mode = "full-system"

[repository]
storage_mode = "direct-cloud"
meta_dir = "/var/backups/alpine-vault/meta"
cache_dir = "/var/cache/alpine-vault"
password_file = "/etc/alpine-vault/restic.key"
auto_prune = false

[cloud]
enabled = true
mount_root = "/mnt/clouddrive"
target_repo = "/mnt/clouddrive/BaiduNetdisk/repo"
"#;
        let (cfg, report2) = parse_and_validate_str(valid_direct, TargetOs::Alpine, false);
        assert!(report2.is_ok(true), "{}", report2.format_human());
        let cfg = cfg.unwrap();
        assert_eq!(cfg.active_repo_path(), "/mnt/clouddrive/BaiduNetdisk/repo");
    }

    #[test]
    fn test_direct_cloud_warns_on_auto_prune_and_quiesce_stops_and_validates_new_fields() {
        let toml = r#"
[backup]
mode = "full-system"
docker_helper_image = "alpine:latest"

[repository]
storage_mode = "direct-cloud"
meta_dir = "/var/backups/alpine-vault/meta"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = true
mount_root = "/mnt/clouddrive"
target_repo = "/mnt/clouddrive/BaiduNetdisk/repo"

[quiesce]
stop_docker_containers = ["postgres"]
"#;
        let (_, report) = parse_and_validate_str(toml, TargetOs::Alpine, false);
        assert!(!report.has_errors(), "{}", report.format_human());
        assert!(report.is_ok(false));
        assert!(!report.is_ok(true));
        assert!(report.diagnostics.iter().any(|d| {
            d.severity == Severity::Warn && d.field == "repository.auto_prune"
        }));
        assert!(report.diagnostics.iter().any(|d| {
            d.severity == Severity::Warn && d.field == "quiesce"
        }));

        // Invalid docker_helper_image (whitespace) and hooks.timeout_secs < 5 -> ERROR
        let bad_toml = r#"
[backup]
mode = "full-system"
docker_helper_image = "alpine latest"

[repository]
local_repo = "/var/backups/repo"
meta_dir = "/var/backups/meta"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = false

[hooks]
timeout_secs = 2
"#;
        let (_, bad_report) = parse_and_validate_str(bad_toml, TargetOs::Alpine, false);
        assert!(bad_report.diagnostics.iter().any(|d| {
            d.severity == Severity::Error && d.field == "backup.docker_helper_image"
        }));
        assert!(bad_report.diagnostics.iter().any(|d| {
            d.severity == Severity::Error && d.field == "hooks.timeout_secs"
        }));
    }

    #[test]
    fn test_rejects_invalid_pack_size_and_zero_retention() {
        let toml = r#"
[backup]
mode = "full-system"

[repository]
local_repo = "/var/backups/repo"
meta_dir = "/var/backups/meta"
password_file = "/etc/alpine-vault/restic.key"
pack_size_mib = 256
prune_max_unused = "150%"
check_read_subset = "5/3"

[repository.retention]
keep_last = 0
keep_weekly = 0
keep_monthly = 0

[cloud]
enabled = false
max_retries = 0
io_timeout_secs = 2

[quiesce]
command_timeout_secs = 5
"#;
        let (_, report) = parse_and_validate_str(toml, TargetOs::Alpine, false);
        let err_fields: HashSet<&str> = report
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .map(|d| d.field.as_str())
            .collect();
        assert!(err_fields.contains("repository.pack_size_mib"));
        assert!(err_fields.contains("repository.retention"));
        assert!(err_fields.contains("repository.prune_max_unused"));
        assert!(err_fields.contains("repository.check_read_subset"));
        assert!(err_fields.contains("cloud.max_retries"));
        assert!(err_fields.contains("cloud.io_timeout_secs"));
        assert!(err_fields.contains("quiesce.command_timeout_secs"));
    }

    #[test]
    fn test_rejects_db_dump_path_traversal_and_duplicates() {
        let toml = r#"
[backup]
mode = "full-system"
exclude_docker_volumes = ["   "]

[repository]
local_repo = "/var/backups/repo"
meta_dir = "/var/backups/meta"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = false

[quiesce]
stop_openrc_services = [""]

[[quiesce.db_dumps]]
name = "db1"
command = "mysqldump --all-databases"
output_filename = "../escape.sql"

[[quiesce.db_dumps]]
name = "db1"
command = ""
output_filename = "sub/file.sql"

[[quiesce.db_dumps]]
name = "db2"
command = "pg_dumpall"
output_filename = "same.sql"

[[quiesce.db_dumps]]
name = "db3"
command = "pg_dumpall"
output_filename = "same.sql"
"#;
        let (_, report) = parse_and_validate_str(toml, TargetOs::Alpine, false);
        assert!(report.has_errors());
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.field == "quiesce.db_dumps[0].output_filename" && d.message.contains("..")));
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.field == "quiesce.db_dumps[1].name" && d.message.contains("duplicate")));
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.field == "quiesce.db_dumps[1].command"));
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.field == "quiesce.db_dumps[1].output_filename"));
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.field == "quiesce.db_dumps[3].output_filename" && d.message.contains("duplicate")));
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.field == "backup.exclude_docker_volumes[0]"));
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.field == "quiesce.stop_openrc_services[0]"));
    }

    #[test]
    fn test_warns_on_cross_platform_services_and_strict_mode() {
        let toml = r#"
[backup]
mode = "directories"
include_paths = ["/Users/admin/Docs", "/Users/admin/Docs/"]
exclude_docker_volumes = ["bigdata", "bigdata"]

[repository]
local_repo = "/Users/admin/Backups/repo"
meta_dir = "/Users/admin/Backups/meta"
password_file = "/Users/admin/.config/alpine-vault/restic.key"

[cloud]
enabled = false

[quiesce]
stop_openrc_services = ["nginx"]
stop_brew_services = ["redis", "redis"]
stop_docker_containers = ["app", "app"]
"#;
        let (_, report) = parse_and_validate_str(toml, TargetOs::MacOs, false);
        assert!(!report.has_errors(), "{}", report.format_human());
        assert!(report.has_warnings());
        assert!(report.is_ok(false));
        assert!(!report.is_ok(true));
        assert_eq!(report.warn_count(), 5);
        assert!(report.diagnostics.iter().any(|d| {
            d.field == "backup.exclude_docker_volumes[1]" && d.severity == Severity::Warn
        }));
        assert!(report.format_human().contains("[WARN]"));

        // Linux with brew services also warns
        let linux_toml = r#"
[backup]
mode = "full-system"

[repository]
local_repo = "/var/backups/repo"
meta_dir = "/var/backups/meta"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = false

[quiesce]
stop_brew_services = ["postgresql@16"]
"#;
        let (_, linux_report) = parse_and_validate_str(linux_toml, TargetOs::Alpine, false);
        assert!(linux_report.is_ok(false));
        assert!(!linux_report.is_ok(true));
        assert!(linux_report
            .diagnostics
            .iter()
            .any(|d| d.field == "quiesce.stop_brew_services" && d.severity == Severity::Warn));
    }

    #[test]
    fn test_validates_password_file_existence_and_nonempty() {
        // 1. Missing password file -> ERROR
        let missing_toml = r#"
[backup]
mode = "directories"
include_paths = ["/nonexistent_alpine_vault_path_xyz"]

[repository]
local_repo = "/var/backups/repo"
meta_dir = "/var/backups/meta"
password_file = "/nonexistent_alpine_vault_key_xyz"

[cloud]
enabled = true
mount_root = "/nonexistent_alpine_vault_mount_xyz"
target_repo = "/nonexistent_alpine_vault_mount_xyz/repo"
"#;
        let (_, report) = parse_and_validate_str(missing_toml, TargetOs::Alpine, true);
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.field == "repository.password_file" && d.severity == Severity::Error));
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.field == "backup.include_paths[0]" && d.severity == Severity::Warn));
        // P0-2: validate_filesystem must NOT touch cloud.mount_root synchronously on the main thread
        assert!(!report
            .diagnostics
            .iter()
            .any(|d| d.field == "cloud.mount_root"));

        // 2. Empty password file -> ERROR
        let empty_pw = NamedTempFile::new().expect("create temp file");
        let empty_pw_str = empty_pw.path().to_string_lossy().replace('\\', "/");
        let empty_toml = format!(
            r#"
[backup]
mode = "full-system"

[repository]
local_repo = "/var/backups/repo"
meta_dir = "/var/backups/meta"
password_file = "{empty_pw_str}"

[cloud]
enabled = false
"#
        );
        let (_, empty_report) = parse_and_validate_str(&empty_toml, TargetOs::Alpine, true);
        assert!(empty_report.diagnostics.iter().any(|d| {
            d.field == "repository.password_file"
                && d.severity == Severity::Error
                && d.message.contains("empty")
        }));

        // 3. Non-empty password file -> passes (with chmod 600 on Unix)
        let mut good_pw = NamedTempFile::new().expect("create temp file");
        writeln!(good_pw, "super-secret-passphrase").expect("write password");
        good_pw.flush().expect("flush password");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // First verify overly permissive mode triggers ERROR
            std::fs::set_permissions(good_pw.path(), std::fs::Permissions::from_mode(0o644))
                .expect("chmod 644");
            let good_pw_str = good_pw.path().to_string_lossy().replace('\\', "/");
            let perm_toml = format!(
                r#"
[backup]
mode = "full-system"

[repository]
local_repo = "/var/backups/repo"
meta_dir = "/var/backups/meta"
password_file = "{good_pw_str}"

[cloud]
enabled = false
"#
            );
            let (_, perm_report) = parse_and_validate_str(&perm_toml, TargetOs::Alpine, true);
            assert!(perm_report.diagnostics.iter().any(|d| {
                d.field == "repository.password_file"
                    && d.severity == Severity::Error
                    && d.suggestion
                        .as_deref()
                        .is_some_and(|s| s.contains("chmod 600"))
            }));

            // Then tighten to 0600 and verify pass
            std::fs::set_permissions(good_pw.path(), std::fs::Permissions::from_mode(0o600))
                .expect("chmod 600");
        }

        let good_pw_str = good_pw.path().to_string_lossy().replace('\\', "/");
        let good_toml = format!(
            r#"
[backup]
mode = "full-system"

[repository]
local_repo = "/var/backups/repo"
meta_dir = "/var/backups/meta"
password_file = "{good_pw_str}"

[cloud]
enabled = false
"#
        );
        let (_, good_report) = parse_and_validate_str(&good_toml, TargetOs::Alpine, true);
        assert!(
            good_report.is_ok(true),
            "expected valid fs check: {}",
            good_report.format_human()
        );

        // 4. load_and_validate on a real config file on disk
        let mut cfg_file = NamedTempFile::new().expect("create temp config file");
        write!(cfg_file, "{good_toml}").expect("write config");
        cfg_file.flush().expect("flush config");
        let (loaded_cfg, loaded_report) = load_and_validate(cfg_file.path(), TargetOs::Alpine);
        assert!(loaded_cfg.is_some());
        assert!(
            loaded_report.is_ok(true),
            "expected load_and_validate to pass: {}",
            loaded_report.format_human()
        );
    }

    #[test]
    fn test_example_templates_parse_and_validate_cleanly() {
        let (alpine_cfg, alpine_report) =
            parse_and_validate_str(example_toml(TargetOs::Alpine), TargetOs::Alpine, false);
        assert!(alpine_cfg.is_some());
        assert!(
            alpine_report.is_ok(true),
            "Alpine example failed validation:\n{}",
            alpine_report.format_human()
        );

        let (macos_cfg, macos_report) =
            parse_and_validate_str(example_toml(TargetOs::MacOs), TargetOs::MacOs, false);
        assert!(macos_cfg.is_some());
        assert!(
            macos_report.is_ok(true),
            "macOS example failed validation:\n{}",
            macos_report.format_human()
        );
    }

    #[test]
    fn test_disk_example_config_files_sync_and_validate_cleanly() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));

        for (filename, os) in [
            ("config.alpine.example.toml", TargetOs::Alpine),
            ("config.macos.example.toml", TargetOs::MacOs),
        ] {
            let path = root.join(filename);
            let raw = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("failed to read '{}': {e}", path.display()));
            let normalized = raw.replace("\r\n", "\n");
            assert_eq!(
                normalized,
                example_toml(os),
                "{filename} on disk must match config::example_toml({os:?})"
            );

            let (cfg, report) = parse_and_validate_str(&normalized, os, false);
            assert!(cfg.is_some(), "{filename} failed to parse");
            assert_eq!(
                report.error_count(),
                0,
                "{filename} had validation errors:\n{}",
                report.format_human()
            );
            assert_eq!(
                report.warn_count(),
                0,
                "{filename} had validation warnings:\n{}",
                report.format_human()
            );
            assert!(report.is_ok(true));
        }
    }

    #[test]
    fn test_restic_subset_and_prune_max_unused_validators() {
        // Valid restic subsets
        for ok in ["1%", "5%", "100%", "1/20", "5/5", "10K", "500m", "2G", "1t"] {
            assert!(is_valid_restic_subset(ok), "expected valid subset: {ok}");
        }
        // Invalid restic subsets (including leading/trailing whitespace)
        for bad in [
            "", " 5% ", "5% ", " 2G", "0%", "101%", "+5%", "0/10", "5/4", "1/0", "0G", "5B", "G",
            "abc",
        ] {
            assert!(!is_valid_restic_subset(bad), "expected invalid subset: {bad}");
        }

        // Valid prune --max-unused
        for ok in ["unlimited", "UNLIMITED", "0%", "10%", "100%", "0B", "500M", "2g", "1T", "12k"] {
            assert!(
                is_valid_prune_max_unused(ok),
                "expected valid max_unused: {ok}"
            );
        }
        // Invalid prune --max-unused (including leading/trailing whitespace)
        for bad in [
            "", " 10% ", "10% ", " unlimited", "101%", "-1%", "+10%", "1/5", "500", "G", "10P",
            "never",
        ] {
            assert!(
                !is_valid_prune_max_unused(bad),
                "expected invalid max_unused: {bad}"
            );
        }
    }

    #[test]
    fn test_load_and_validate_missing_file_and_volume_export_modes() {
        let (cfg, report) =
            load_and_validate(Path::new("/nonexistent_alpine_vault_config_file.toml"), TargetOs::Alpine);
        assert!(cfg.is_none());
        assert!(report.has_errors());
        assert_eq!(report.diagnostics[0].field, "config_file");
        assert!(report.diagnostics[0]
            .suggestion
            .as_deref()
            .is_some_and(|s| s.contains("alpine-vault init --write-example")));

        // Verify should_export_docker_volumes for Always / Never / Auto
        let (mut cfg, _) = parse_and_validate_str(base_alpine_toml(), TargetOs::Alpine, false);
        let cfg = cfg.as_mut().unwrap();
        cfg.backup.export_docker_volumes = ExportVolumesMode::Always;
        assert!(cfg.should_export_docker_volumes(TargetOs::Alpine));
        cfg.backup.export_docker_volumes = ExportVolumesMode::Never;
        assert!(!cfg.should_export_docker_volumes(TargetOs::MacOs));
        cfg.backup.export_docker_volumes = ExportVolumesMode::Auto;
        cfg.backup.mode = BackupMode::Directories;
        assert!(cfg.should_export_docker_volumes(TargetOs::Alpine));
    }

    #[test]
    fn test_rejects_relative_paths_and_cloud_repo_overlaps() {
        let toml = r#"
[backup]
mode = "directories"
include_paths = ["relative/dir"]

[repository]
storage_mode = "local-mirror"
local_repo = "relative/repo"
meta_dir = "relative/meta"
cache_dir = "relative/cache"
password_file = "relative/key"

[cloud]
enabled = true
mount_root = "relative/mnt"
target_repo = "relative/mnt/repo"
"#;
        let (_, report) = parse_and_validate_str(toml, TargetOs::Alpine, false);
        let fields: HashSet<&str> = report
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .map(|d| d.field.as_str())
            .collect();
        assert!(fields.contains("backup.include_paths[0]"));
        assert!(fields.contains("repository.local_repo"));
        assert!(fields.contains("repository.meta_dir"));
        assert!(fields.contains("repository.cache_dir"));
        assert!(fields.contains("repository.password_file"));
        assert!(fields.contains("cloud.mount_root"));
        assert!(fields.contains("cloud.target_repo"));

        // Cloud target_repo overlapping with local_repo, meta_dir, and cache_dir
        let overlap_toml = r#"
[backup]
mode = "full-system"

[repository]
storage_mode = "local-mirror"
local_repo = "/mnt/clouddrive/shared/repo"
meta_dir = "/mnt/clouddrive/shared/repo/sub/meta"
cache_dir = "/mnt/clouddrive/shared/repo/sub/cache"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = true
mount_root = "/mnt/clouddrive"
target_repo = "/mnt/clouddrive/shared/repo/sub"
"#;
        let (_, overlap_report) = parse_and_validate_str(overlap_toml, TargetOs::Alpine, false);
        let cloud_errors = overlap_report
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error && d.field == "cloud.target_repo")
            .count();
        assert_eq!(cloud_errors, 2);
        assert!(overlap_report.diagnostics.iter().any(|d| {
            d.severity == Severity::Error
                && d.field == "repository.cache_dir"
                && d.message.contains("cloud.target_repo")
        }));

        // local-mirror requires non-empty local_repo
        let empty_local_toml = r#"
[backup]
mode = "full-system"

[repository]
storage_mode = "local-mirror"
local_repo = ""
meta_dir = "/var/backups/meta"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = false
"#;
        let (_, empty_local_report) =
            parse_and_validate_str(empty_local_toml, TargetOs::Alpine, false);
        assert!(empty_local_report
            .diagnostics
            .iter()
            .any(|d| d.field == "repository.local_repo" && d.severity == Severity::Error));
    }

    #[test]
    fn test_new_fields_defaults_validation_pipe_warn_and_tilde_hint() {
        // 1. Defaults on base config
        let (cfg, report) = parse_and_validate_str(base_alpine_toml(), TargetOs::Alpine, false);
        assert!(report.is_ok(false), "{}", report.format_human());
        let cfg = cfg.unwrap();
        assert!(cfg.backup.auto_discover_mounts);
        assert!(!cfg.backup.auto_include_docker_binds);
        assert!(!cfg.backup.include_anonymous_docker_volumes);
        assert!(cfg.backup.cleanup_sensitive_meta_after_backup);
        assert_eq!(cfg.backup.max_backup_age_days, 8);
        assert!(!cfg.backup.skip_on_battery);
        assert!(cfg.repository.check_after_backup);
        assert_eq!(cfg.repository.state_file, "");
        assert_eq!(cfg.repository.host_id, "");
        assert_eq!(cfg.repository.retention_tag, "");
        assert_eq!(cfg.repository.restic_timeout_secs, 0);
        assert_eq!(cfg.quiesce.dump_timeout_secs, 1800);
        assert_eq!(cfg.quiesce.docker_stop_timeout_secs, 60);
        assert_eq!(cfg.quiesce.volume_export_timeout_secs, 1800);

        // 2. Invalid new numeric / format fields + tilde hint
        let bad_toml = r#"
[backup]
mode = "directories"
include_paths = ["~/Documents"]
max_backup_age_days = 0

[repository]
local_repo = "/var/backups/repo"
meta_dir = "~/meta"
password_file = "~/.config/alpine-vault/restic.key"
host_id = "bad host"
retention_tag = "bad tag"
restic_timeout_secs = 30

[cloud]
enabled = false

[quiesce]
dump_timeout_secs = 5
docker_stop_timeout_secs = 3
"#;
        let (_, bad_report) = parse_and_validate_str(bad_toml, TargetOs::Alpine, false);
        let err_fields: HashSet<&str> = bad_report
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .map(|d| d.field.as_str())
            .collect();
        assert!(err_fields.contains("backup.max_backup_age_days"));
        assert!(err_fields.contains("repository.host_id"));
        assert!(err_fields.contains("repository.retention_tag"));
        assert!(err_fields.contains("repository.restic_timeout_secs"));
        assert!(err_fields.contains("quiesce.dump_timeout_secs"));
        assert!(err_fields.contains("quiesce.docker_stop_timeout_secs"));

        // Tilde suggestions on ~/... paths
        for field in [
            "backup.include_paths[0]",
            "repository.meta_dir",
            "repository.password_file",
        ] {
            let diag = bad_report
                .diagnostics
                .iter()
                .find(|d| d.field == field)
                .unwrap_or_else(|| panic!("expected diagnostic for {field}"));
            assert!(
                diag.suggestion
                    .as_deref()
                    .is_some_and(|s| s.contains("tilde '~' is not expanded")),
                "expected tilde hint for {field}, got: {:?}",
                diag.suggestion
            );
        }

        // 3. DB dump pipeline without pipefail -> WARN; with pipefail -> no WARN
        let pipe_toml = r#"
[backup]
mode = "full-system"

[repository]
local_repo = "/var/backups/repo"
meta_dir = "/var/backups/meta"
password_file = "/etc/alpine-vault/restic.key"
host_id = "alpine-node-01"
restic_timeout_secs = 3600

[cloud]
enabled = false

[quiesce]
docker_stop_timeout_secs = 90

[[quiesce.db_dumps]]
name = "pg-gzip"
command = "pg_dumpall -U postgres | gzip"
output_filename = "pg.sql.gz"

[[quiesce.db_dumps]]
name = "pg-safe"
command = "bash -o pipefail -c 'pg_dumpall -U postgres | gzip'"
output_filename = "pg-safe.sql.gz"
"#;
        let (_, pipe_report) = parse_and_validate_str(pipe_toml, TargetOs::Alpine, false);
        assert!(!pipe_report.has_errors(), "{}", pipe_report.format_human());
        assert_eq!(pipe_report.warn_count(), 1);
        let pipe_warn = &pipe_report.diagnostics[0];
        assert_eq!(pipe_warn.severity, Severity::Warn);
        assert_eq!(pipe_warn.field, "quiesce.db_dumps[0].command");
        assert!(pipe_warn
            .suggestion
            .as_deref()
            .is_some_and(|s| s.contains("pipefail") && s.contains("Zstd")));
    }

    #[test]
    fn test_canonicalize_best_effort_and_include_overlap_check() {
        let dir = tempfile::tempdir().unwrap();
        let real_root = dir.path().join("real");
        std::fs::create_dir_all(&real_root).unwrap();
        let nonexistent_child = real_root.join("future").join("subdir");
        let canon = canonicalize_best_effort(&nonexistent_child.to_string_lossy());
        let expected_parent = normalize_posix_path(
            &std::fs::canonicalize(&real_root)
                .unwrap()
                .to_string_lossy(),
        );
        assert_eq!(canon, format!("{expected_parent}/future/subdir"));

        // include_paths inside local_repo is caught when check_fs == true
        let mut pw = NamedTempFile::new().unwrap();
        writeln!(pw, "secret").unwrap();
        pw.flush().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(pw.path(), std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let repo_dir = dir.path().join("repo");
        let nested_inc = repo_dir.join("data");
        std::fs::create_dir_all(&nested_inc).unwrap();
        let meta_dir = dir.path().join("meta");
        let toml = format!(
            r#"
[backup]
mode = "directories"
include_paths = ["{}"]

[repository]
local_repo = "{}"
meta_dir = "{}"
password_file = "{}"

[cloud]
enabled = false
"#,
            nested_inc.to_string_lossy().replace('\\', "/"),
            repo_dir.to_string_lossy().replace('\\', "/"),
            meta_dir.to_string_lossy().replace('\\', "/"),
            pw.path().to_string_lossy().replace('\\', "/"),
        );
        let (_, report) = parse_and_validate_str(&toml, TargetOs::Alpine, true);
        assert!(
            report.diagnostics.iter().any(|d| {
                d.severity == Severity::Error && d.field == "backup.include_paths[0]"
            }),
            "expected include_paths overlap error, got: {}",
            report.format_human()
        );
    }

    #[test]
    fn test_round3_extra_excludes_conflict_defer_delete_warn_and_state_file() {
        // 1. P0-1: extra_excludes covering include_paths (ancestor & glob) and meta_dir -> ERROR;
        //    non-overlapping sub-path exclude and extension glob (*.tmp) -> OK
        let bad_excludes_toml = r#"
[backup]
mode = "directories"
include_paths = ["/mnt/data/nextcloud", "/Users/admin/Projects"]
extra_excludes = [
    "/mnt/data",
    "/Users/*",
    "**/meta",
    "/mnt/data/nextcloud/cache",
    "*.tmp",
]

[repository]
local_repo = "/var/backups/alpine-vault/repo"
meta_dir = "/var/backups/alpine-vault/meta"
state_file = "relative/last-run.json"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = true
mount_root = "/mnt/clouddrive"
target_repo = "/mnt/clouddrive/BaiduNetdisk/repo"
defer_delete = false
post_upload_settle_secs = 0
"#;
        let (_, report) = parse_and_validate_str(bad_excludes_toml, TargetOs::Alpine, false);
        assert!(report.has_errors());
        assert!(report.diagnostics.iter().any(|d| {
            d.severity == Severity::Error
                && d.field == "backup.extra_excludes[0]"
                && d.message.contains("include_paths[0]")
        }));
        assert!(report.diagnostics.iter().any(|d| {
            d.severity == Severity::Error
                && d.field == "backup.extra_excludes[1]"
                && d.message.contains("include_paths[1]")
        }));
        assert!(report.diagnostics.iter().any(|d| {
            d.severity == Severity::Error
                && d.field == "backup.extra_excludes[2]"
                && d.message.contains("meta_dir")
        }));
        // Sub-path exclude and `*.tmp` must NOT trigger false positives
        assert!(!report
            .diagnostics
            .iter()
            .any(|d| d.field == "backup.extra_excludes[3]" || d.field == "backup.extra_excludes[4]"));
        // Relative state_file -> ERROR
        assert!(report.diagnostics.iter().any(|d| {
            d.severity == Severity::Error && d.field == "repository.state_file"
        }));
        // P0-3: defer_delete=false & post_upload_settle_secs=0 -> WARN
        assert!(report.diagnostics.iter().any(|d| {
            d.severity == Severity::Warn && d.field == "cloud.defer_delete"
        }));

        // 2. Setting post_upload_settle_secs > 0 OR defer_delete = true clears the P0-3 warning
        let settle_toml = r#"
[backup]
mode = "full-system"

[repository]
local_repo = "/var/backups/repo"
meta_dir = "/var/backups/meta"
state_file = "/var/backups/custom-state.json"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = true
mount_root = "/mnt/clouddrive"
target_repo = "/mnt/clouddrive/BaiduNetdisk/repo"
defer_delete = false
post_upload_settle_secs = 30
bandwidth_limit_kbps = 500
wait_for_mount_secs = 60
write_probe = false
"#;
        let (cfg, settle_report) = parse_and_validate_str(settle_toml, TargetOs::Alpine, false);
        assert!(
            settle_report.is_ok(true),
            "unexpected diagnostics: {}",
            settle_report.format_human()
        );
        let cfg = cfg.unwrap();
        assert_eq!(cfg.repository.state_file, "/var/backups/custom-state.json");
        assert_eq!(cfg.cloud.effective_bandwidth_bytes_per_sec(), Some(500.0 * 1024.0));
        assert_eq!(cfg.cloud.wait_for_mount_secs, 60);
        assert!(!cfg.cloud.write_probe);

        // 3. P2-2: Unix config.toml permission warning when db_dumps or hooks are configured
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut pw = NamedTempFile::new().unwrap();
            writeln!(pw, "secret-key").unwrap();
            pw.flush().unwrap();
            std::fs::set_permissions(pw.path(), std::fs::Permissions::from_mode(0o600)).unwrap();

            let mut cfg_file = NamedTempFile::new().unwrap();
            write!(
                cfg_file,
                r#"
[backup]
mode = "full-system"

[repository]
local_repo = "/var/backups/repo"
meta_dir = "/var/backups/meta"
password_file = "{}"

[cloud]
enabled = false

[hooks]
on_failure_cmd = "curl -X POST https://example.com/hook?token=secret"
"#,
                pw.path().to_string_lossy()
            )
            .unwrap();
            cfg_file.flush().unwrap();

            std::fs::set_permissions(cfg_file.path(), std::fs::Permissions::from_mode(0o644))
                .unwrap();
            let (_, perm_err_report) = load_and_validate(cfg_file.path(), TargetOs::Alpine);
            assert!(perm_err_report.diagnostics.iter().any(|d| {
                d.severity == Severity::Error
                    && d.field == "config_file"
                    && d.suggestion
                        .as_deref()
                        .is_some_and(|s| s.contains("chmod 600"))
            }));

            std::fs::set_permissions(cfg_file.path(), std::fs::Permissions::from_mode(0o600))
                .unwrap();
            let (_, clean_report) = load_and_validate(cfg_file.path(), TargetOs::Alpine);
            assert!(
                clean_report.is_ok(true),
                "chmod 600 config should have 0 warnings: {}",
                clean_report.format_human()
            );
        }
    }

    #[test]
    fn test_round6_local_paths_under_cloud_mount_root_rejected() {
        let toml = r#"
[backup]
mode = "full-system"

[repository]
storage_mode = "local-mirror"
local_repo = "/mnt/clouddrive/local-repo"
meta_dir = "/mnt/clouddrive/meta"
cache_dir = "/mnt/clouddrive/cache"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = true
mount_root = "/mnt/clouddrive"
target_repo = "/mnt/clouddrive/BaiduNetdisk/repo"
"#;
        let (_, report) = parse_and_validate_str(toml, TargetOs::Alpine, false);
        assert!(report.has_errors());
        for field in [
            "repository.local_repo",
            "repository.meta_dir",
            "repository.cache_dir",
        ] {
            assert!(
                report.diagnostics.iter().any(|d| {
                    d.severity == Severity::Error
                        && d.field == field
                        && d.message.contains("cloud.mount_root")
                }),
                "expected cloud.mount_root error for {field}, got:\n{}",
                report.format_human()
            );
        }
    }

    #[test]
    fn test_round6_extra_excludes_basename_and_meta_artifact_conflicts() {
        // 1. Single-segment `"meta"`, `"*.tar"`, `"*.sql"`, and `"*.json"` all conflict
        //    with meta_dir, Docker volume archives, DB dumps, and manifest/system JSON.
        let bad_toml = r#"
[backup]
mode = "full-system"
export_docker_volumes = "always"
extra_excludes = ["meta", "*.tar", "*.sql", "*.json", "*.bak"]

[repository]
local_repo = "/var/backups/alpine-vault/repo"
meta_dir = "/var/backups/alpine-vault/meta"
password_file = "/etc/alpine-vault/restic.key"
gomaxprocs = 2

[cloud]
enabled = false

[[quiesce.db_dumps]]
name = "mysql"
command = "mysqldump --all-databases"
output_filename = "mysql-all.sql"
"#;
        let (cfg, report) = parse_and_validate_str(bad_toml, TargetOs::Alpine, false);
        let cfg = cfg.expect("config should parse");
        assert_eq!(cfg.repository.gomaxprocs, 2);

        for (idx, expected_substr) in [
            (0, "meta_dir"),
            (1, "vol.tar"),
            (2, "mysql-all.sql"),
            (3, "manifest.json"),
        ] {
            let field = format!("backup.extra_excludes[{idx}]");
            assert!(
                report.diagnostics.iter().any(|d| {
                    d.severity == Severity::Error
                        && d.field == field
                        && d.message.contains(expected_substr)
                }),
                "expected error on {field} mentioning '{expected_substr}', got:\n{}",
                report.format_human()
            );
        }
        // "*.bak" does not conflict with anything
        assert!(!report
            .diagnostics
            .iter()
            .any(|d| d.field == "backup.extra_excludes[4]"));

        // 2. When export_docker_volumes = "never" and db_dumps is empty, "*.tar" and "*.sql" are allowed.
        let ok_toml = r#"
[backup]
mode = "full-system"
export_docker_volumes = "never"
extra_excludes = ["*.tar", "*.sql"]

[repository]
local_repo = "/var/backups/alpine-vault/repo"
meta_dir = "/var/backups/alpine-vault/meta"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = false
"#;
        let (ok_cfg, ok_report) = parse_and_validate_str(ok_toml, TargetOs::Alpine, false);
        assert!(
            ok_report.is_ok(true),
            "expected no errors/warnings when volumes=never and db_dumps=[], got:\n{}",
            ok_report.format_human()
        );
        assert_eq!(ok_cfg.unwrap().repository.gomaxprocs, 0);
    }

    #[cfg(unix)]
    #[test]
    fn test_round6_group_world_writable_config_is_error_even_without_hooks_or_dumps() {
        use std::os::unix::fs::PermissionsExt;

        let mut pw = NamedTempFile::new().unwrap();
        writeln!(pw, "secret-key").unwrap();
        pw.flush().unwrap();
        std::fs::set_permissions(pw.path(), std::fs::Permissions::from_mode(0o600)).unwrap();

        let mut cfg_file = NamedTempFile::new().unwrap();
        write!(
            cfg_file,
            r#"
[backup]
mode = "full-system"

[repository]
local_repo = "/var/backups/repo"
meta_dir = "/var/backups/meta"
password_file = "{}"

[cloud]
enabled = false
"#,
            pw.path().to_string_lossy()
        )
        .unwrap();
        cfg_file.flush().unwrap();

        // 0664 (group-writable) -> Severity::Error even with empty hooks & db_dumps
        std::fs::set_permissions(cfg_file.path(), std::fs::Permissions::from_mode(0o664)).unwrap();
        let (_, writable_report) = load_and_validate(cfg_file.path(), TargetOs::Alpine);
        assert!(
            writable_report.diagnostics.iter().any(|d| {
                d.severity == Severity::Error
                    && d.field == "config_file"
                    && d.message.contains("writable by group/other")
                    && d.suggestion
                        .as_deref()
                        .is_some_and(|s| s.contains("chmod 600"))
            }),
            "expected writable config ERROR, got:\n{}",
            writable_report.format_human()
        );

        // 0644 without hooks/db_dumps -> no error, no warning
        std::fs::set_permissions(cfg_file.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
        let (_, readable_report) = load_and_validate(cfg_file.path(), TargetOs::Alpine);
        assert!(
            readable_report.is_ok(true),
            "0644 without sensitive commands should pass, got:\n{}",
            readable_report.format_human()
        );
    }

    #[test]
    fn test_round7_rejects_system_virtual_paths_but_allows_tmp() {
        let bad_toml = r#"
[backup]
mode = "directories"
include_paths = ["/proc", "/sys/fs/cgroup", "/dev/shm", "/run/secrets", "/tmp/my-app"]

[repository]
local_repo = "/var/backups/alpine-vault/repo"
meta_dir = "/run/alpine-vault/meta"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = false
"#;
        let (_, report) = parse_and_validate_str(bad_toml, TargetOs::Alpine, false);
        assert!(report.has_errors());
        for expected_field in [
            "repository.meta_dir",
            "backup.include_paths[0]",
            "backup.include_paths[1]",
            "backup.include_paths[2]",
            "backup.include_paths[3]",
        ] {
            assert!(
                report.diagnostics.iter().any(|d| {
                    d.severity == Severity::Error && d.field == expected_field
                }),
                "expected Severity::Error for '{expected_field}', got:\n{}",
                report.format_human()
            );
        }
        // `/tmp/my-app` must NOT be rejected
        assert!(
            !report
                .diagnostics
                .iter()
                .any(|d| d.field == "backup.include_paths[4]"),
            "/tmp/... include_paths must be allowed, got:\n{}",
            report.format_human()
        );

        // `/tmp/...` for both include_paths and meta_dir passes validation cleanly
        let tmp_ok_toml = r#"
[backup]
mode = "directories"
include_paths = ["/tmp/data-dir"]

[repository]
local_repo = "/var/backups/alpine-vault/repo"
meta_dir = "/tmp/alpine-vault-meta"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = false
"#;
        let (_, ok_report) = parse_and_validate_str(tmp_ok_toml, TargetOs::Alpine, false);
        assert!(
            ok_report.is_ok(true),
            "/tmp paths should validate cleanly, got:\n{}",
            ok_report.format_human()
        );
    }

    #[test]
    fn test_round7_multi_segment_relative_excludes_rejected() {
        let bad_toml = r#"
[backup]
mode = "directories"
include_paths = ["/srv/myapp/data"]
export_docker_volumes = "auto"
extra_excludes = [
    "db_dumps/*.sql",
    "alpine-vault/meta",
    "docker/volume_archives",
    "meta/manifest.json",
    "myapp/data",
    "unrelated/cache/*.tmp",
]

[repository]
local_repo = "/var/backups/alpine-vault/repo"
meta_dir = "/var/backups/alpine-vault/meta"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = false

[[quiesce.db_dumps]]
name = "mysql"
command = "mysqldump --all-databases"
output_filename = "mysql.sql"
"#;
        let (_, report) = parse_and_validate_str(bad_toml, TargetOs::Alpine, false);
        assert!(report.has_errors());
        for (idx, expected_substr) in [
            (0, "mysql.sql"),
            (1, "meta_dir"),
            (2, "vol.tar"),
            (3, "manifest.json"),
            (4, "include_paths[0]"),
        ] {
            let field = format!("backup.extra_excludes[{idx}]");
            assert!(
                report.diagnostics.iter().any(|d| {
                    d.severity == Severity::Error
                        && d.field == field
                        && d.message.contains(expected_substr)
                }),
                "expected error on {field} mentioning '{expected_substr}', got:\n{}",
                report.format_human()
            );
        }
        // Unrelated multi-segment relative exclude must not false-positive
        assert!(
            !report
                .diagnostics
                .iter()
                .any(|d| d.field == "backup.extra_excludes[5]"),
            "unrelated relative exclude should not error:\n{}",
            report.format_human()
        );
    }

    #[test]
    fn test_validates_gomemlimit_volume_timeout_retry_delay_and_leading_dash_services() {
        assert!(is_valid_gomemlimit("512MiB"));
        assert!(is_valid_gomemlimit("2GiB"));
        assert!(is_valid_gomemlimit("1048576B"));
        assert!(is_valid_gomemlimit("1000000"));
        assert!(!is_valid_gomemlimit(""));
        assert!(!is_valid_gomemlimit("0MiB"));
        assert!(!is_valid_gomemlimit("512MB"));
        assert!(!is_valid_gomemlimit(" 512MiB"));

        let bad_toml = r#"
[backup]
mode = "full-system"

[repository]
local_repo = "/var/backups/repo"
meta_dir = "/var/backups/meta"
password_file = "/etc/alpine-vault/restic.key"
gomemlimit = "512MB"

[cloud]
enabled = false
retry_base_delay_secs = 9999

[quiesce]
stop_openrc_services = ["-evil"]
stop_brew_services = ["--flag"]
stop_docker_containers = ["-bad"]
volume_export_timeout_secs = 3
"#;
        let (_, report) = parse_and_validate_str(bad_toml, TargetOs::Alpine, false);
        for field in [
            "repository.gomemlimit",
            "cloud.retry_base_delay_secs",
            "quiesce.stop_openrc_services[0]",
            "quiesce.stop_brew_services[0]",
            "quiesce.stop_docker_containers[0]",
            "quiesce.volume_export_timeout_secs",
        ] {
            assert!(
                report
                    .diagnostics
                    .iter()
                    .any(|d| d.severity == Severity::Error && d.field == field),
                "expected error on {field}, got:\n{}",
                report.format_human()
            );
        }

        // include_paths inside cloud.mount_root must be rejected without touching FUSE
        let cloud_inc_toml = r#"
[backup]
mode = "directories"
include_paths = ["/mnt/clouddrive/BaiduNetdisk/docs"]

[repository]
local_repo = "/var/backups/repo"
meta_dir = "/var/backups/meta"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = true
mount_root = "/mnt/clouddrive"
target_repo = "/mnt/clouddrive/BaiduNetdisk/repo"
"#;
        let (_, cloud_report) = parse_and_validate_str(cloud_inc_toml, TargetOs::Alpine, false);
        assert!(
            cloud_report.diagnostics.iter().any(|d| {
                d.severity == Severity::Error
                    && d.field == "backup.include_paths[0]"
                    && d.message.contains("cloud.mount_root")
            }),
            "expected error rejecting include_paths under cloud.mount_root, got:\n{}",
            cloud_report.format_human()
        );
    }

    #[test]
    fn test_p0_p1_pipe_detection_helper_image_flush_timeout_and_docker_openrc_conflict() {
        // 1. contains_shell_pipe distinguishes `|` from `||`, escaped `\|`, single-quoted `'|'`, and double-quoted `"|"`
        assert!(contains_shell_pipe("mysqldump --all-databases | gzip"));
        assert!(contains_shell_pipe("pg_dumpall |& zstd"));
        assert!(contains_shell_pipe(
            r#"pg_dump --exclude-table="tmp_.*|cache_.*" mydb | gzip"#
        ));
        assert!(!contains_shell_pipe("pg_dumpall || echo fallback"));
        assert!(!contains_shell_pipe("grep 'a|b' /etc/hosts"));
        assert!(!contains_shell_pipe(
            r#"pg_dump --exclude-table="tmp_.*|cache_.*" mydb"#
        ));
        assert!(!contains_shell_pipe(r#"echo "a\"|b""#));
        assert!(!contains_shell_pipe(r"echo a\|b"));

        // 2. Leading '-' in docker_helper_image and invalid flush_timeout_secs < io_timeout_secs are ERRORs;
        //    stopping OpenRC `docker` while export_docker_volumes != "never" is a WARN;
        //    `||` in db_dumps does NOT trigger a false-positive pipefail WARN.
        let bad_toml = r#"
[backup]
mode = "full-system"
export_docker_volumes = "always"
docker_helper_image = "--privileged"

[repository]
local_repo = "/var/backups/alpine-vault/repo"
meta_dir = "/var/backups/alpine-vault/meta"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = false
io_timeout_secs = 60
flush_timeout_secs = 30

[quiesce]
stop_openrc_services = ["nginx", "docker"]

[[quiesce.db_dumps]]
name = "fallback-or"
command = "sqlite3 /srv/app.db .dump || sqlite3 /srv/app.db .dump"
output_filename = "app.sql"

[hooks]
on_warning_cmd = "echo partial-warn"
"#;
        let (cfg, report) = parse_and_validate_str(bad_toml, TargetOs::Alpine, false);
        let cfg = cfg.expect("should parse");
        assert_eq!(cfg.hooks.on_warning_cmd, "echo partial-warn");
        assert_eq!(cfg.cloud.flush_timeout_secs, 30);

        assert!(report.diagnostics.iter().any(|d| {
            d.severity == Severity::Error && d.field == "backup.docker_helper_image"
        }));
        assert!(report.diagnostics.iter().any(|d| {
            d.severity == Severity::Error && d.field == "cloud.flush_timeout_secs"
        }));
        assert!(report.diagnostics.iter().any(|d| {
            d.severity == Severity::Warn
                && d.field == "quiesce.stop_openrc_services"
                && d.message.contains("docker")
        }));
        assert!(
            !report
                .diagnostics
                .iter()
                .any(|d| d.field == "quiesce.db_dumps[0].command"),
            "logical OR `||` must not trigger false pipefail warning: {}",
            report.format_human()
        );

        // 3. Valid flush_timeout_secs >= io_timeout_secs and export_docker_volumes = "never" pass cleanly
        let ok_toml = r#"
[backup]
mode = "full-system"
export_docker_volumes = "never"
docker_helper_image = "alpine:3.20"

[repository]
local_repo = "/var/backups/alpine-vault/repo"
meta_dir = "/var/backups/alpine-vault/meta"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = false
io_timeout_secs = 60
flush_timeout_secs = 1800

[quiesce]
stop_openrc_services = ["docker"]
"#;
        let (_, ok_report) = parse_and_validate_str(ok_toml, TargetOs::Alpine, false);
        assert!(
            ok_report.is_ok(true),
            "expected clean validation, got:\n{}",
            ok_report.format_human()
        );

        // 4. Non-.sql db_dumps (`prod.dump`) must NOT false-positive when `extra_excludes = ["*.sql"]`,
        //    while `*.dump` IS caught as conflicting with the configured dump artifact.
        let non_sql_ok = r#"
[backup]
mode = "full-system"
export_docker_volumes = "never"
extra_excludes = ["*.sql"]

[repository]
local_repo = "/var/backups/alpine-vault/repo"
meta_dir = "/var/backups/alpine-vault/meta"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = false

[[quiesce.db_dumps]]
name = "pg-custom"
command = "pg_dump -Fc mydb"
output_filename = "prod.dump"
"#;
        let (_, non_sql_report) = parse_and_validate_str(non_sql_ok, TargetOs::Alpine, false);
        assert!(
            non_sql_report.is_ok(true),
            "*.sql must not false-positive when db_dumps only writes prod.dump: {}",
            non_sql_report.format_human()
        );

        let non_sql_bad = non_sql_ok.replace("*.sql", "*.dump");
        let (_, non_sql_bad_report) = parse_and_validate_str(&non_sql_bad, TargetOs::Alpine, false);
        assert!(non_sql_bad_report.diagnostics.iter().any(|d| {
            d.severity == Severity::Error
                && d.field == "backup.extra_excludes[0]"
                && d.message.contains("prod.dump")
        }));
    }

    #[test]
    fn test_audit_direct_cloud_zero_timeout_quoted_subshell_pipe_and_warning_hook() {
        // 1. direct-cloud + quiesce.stop_* + restic_timeout_secs = 0 warns on repository.restic_timeout_secs
        let dc_toml = r#"
[backup]
mode = "full-system"

[repository]
storage_mode = "direct-cloud"
meta_dir = "/var/backups/alpine-vault/meta"
password_file = "/etc/alpine-vault/restic.key"
auto_prune = false
restic_timeout_secs = 0

[cloud]
enabled = true
mount_root = "/mnt/clouddrive"
target_repo = "/mnt/clouddrive/BaiduNetdisk/repo"

[quiesce]
stop_docker_containers = ["postgres"]
"#;
        let (_, dc_report) = parse_and_validate_str(dc_toml, TargetOs::Alpine, false);
        assert!(
            dc_report.diagnostics.iter().any(|d| {
                d.severity == Severity::Warn
                    && d.field == "repository.restic_timeout_secs"
                    && d.message.contains("direct-cloud")
            }),
            "expected direct-cloud zero-timeout warning with quiesced services, got:\n{}",
            dc_report.format_human()
        );

        // 2. Quoted subshell pipe inside `docker exec pg sh -c 'pg_dumpall | gzip'` triggers pipefail warning
        let subshell_pipe_toml = r#"
[backup]
mode = "full-system"

[repository]
local_repo = "/var/backups/alpine-vault/repo"
meta_dir = "/var/backups/alpine-vault/meta"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = false

[[quiesce.db_dumps]]
name = "pg-nested"
command = "docker exec pg sh -c 'pg_dumpall -U postgres | gzip'"
output_filename = "pg.sql.gz"
"#;
        let (_, sub_report) = parse_and_validate_str(subshell_pipe_toml, TargetOs::Alpine, false);
        assert!(
            sub_report.diagnostics.iter().any(|d| {
                d.severity == Severity::Warn
                    && d.field == "quiesce.db_dumps[0].command"
                    && d.message.contains("pipefail")
            }),
            "quoted subshell pipeline must trigger pipefail warning, got:\n{}",
            sub_report.format_human()
        );

        // Quoted pipe with explicit pipefail does NOT warn
        let subshell_ok_toml = subshell_pipe_toml.replace(
            "'pg_dumpall -U postgres | gzip'",
            "'set -o pipefail; pg_dumpall -U postgres | gzip'",
        );
        let (_, sub_ok_report) = parse_and_validate_str(&subshell_ok_toml, TargetOs::Alpine, false);
        assert!(
            !sub_ok_report
                .diagnostics
                .iter()
                .any(|d| d.field == "quiesce.db_dumps[0].command"),
            "explicit pipefail inside subshell should not warn, got:\n{}",
            sub_ok_report.format_human()
        );

        // 3. allow_partial_backup = true + on_success_cmd without on_warning_cmd warns on hooks.on_warning_cmd
        let hook_toml = r#"
[backup]
mode = "full-system"

[repository]
local_repo = "/var/backups/alpine-vault/repo"
meta_dir = "/var/backups/alpine-vault/meta"
password_file = "/etc/alpine-vault/restic.key"
allow_partial_backup = true

[cloud]
enabled = false

[hooks]
on_success_cmd = "echo backup ok"
"#;
        let (_, hook_report) = parse_and_validate_str(hook_toml, TargetOs::Alpine, false);
        assert!(
            hook_report.diagnostics.iter().any(|d| {
                d.severity == Severity::Warn
                    && d.field == "hooks.on_warning_cmd"
                    && d.message.contains("partial_success")
            }),
            "expected warning when allow_partial_backup=true and on_success_cmd is set without on_warning_cmd, got:\n{}",
            hook_report.format_human()
        );

        // 4. On Alpine full-system + export_docker_volumes = "auto" (no .tar export), `extra_excludes = ["*.tar"]`
        //    must NOT be a hard Error (only a Warn), whereas on macOS or `export_docker_volumes = "always"` it IS Error.
        let tar_auto_toml = r#"
[backup]
mode = "full-system"
export_docker_volumes = "auto"
extra_excludes = ["*.tar"]

[repository]
local_repo = "/var/backups/alpine-vault/repo"
meta_dir = "/var/backups/alpine-vault/meta"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = false
"#;
        let (_, tar_auto_report) = parse_and_validate_str(tar_auto_toml, TargetOs::Alpine, false);
        assert!(
            !tar_auto_report.has_errors(),
            "*.tar should not be a hard error on Alpine full-system + export_docker_volumes='auto':\n{}",
            tar_auto_report.format_human()
        );
        assert!(
            tar_auto_report.diagnostics.iter().any(|d| {
                d.severity == Severity::Warn
                    && d.field == "backup.extra_excludes[0]"
                    && d.message.contains("vol.tar")
            }),
            "expected informational warning on Alpine full-system + auto:\n{}",
            tar_auto_report.format_human()
        );

        // 5. C4: password_file / state_file overlapping meta_dir, local_repo, or cloud.mount_root are rejected
        for (bad_pw, bad_state) in [
            ("/var/backups/alpine-vault/meta/restic.key", ""),
            ("/var/backups/alpine-vault/repo/restic.key", ""),
            ("/mnt/clouddrive/restic.key", ""),
            ("/etc/alpine-vault/restic.key", "/var/backups/alpine-vault/meta/last.json"),
            ("/etc/alpine-vault/restic.key", "/var/backups/alpine-vault/repo/last.json"),
            ("/etc/alpine-vault/restic.key", "/mnt/clouddrive/last.json"),
        ] {
            let c4_toml = format!(
                r#"
[backup]
mode = "full-system"

[repository]
local_repo = "/var/backups/alpine-vault/repo"
meta_dir = "/var/backups/alpine-vault/meta"
password_file = "{bad_pw}"
state_file = "{bad_state}"

[cloud]
enabled = true
mount_root = "/mnt/clouddrive"
target_repo = "/mnt/clouddrive/BaiduNetdisk/repo"
"#
            );
            let (_, c4_rep) = parse_and_validate_str(&c4_toml, TargetOs::Alpine, false);
            assert!(
                c4_rep.has_errors(),
                "expected C4 overlap error for pw='{bad_pw}', state='{bad_state}', got:\n{}",
                c4_rep.format_human()
            );
        }

        // 6. M7: canonicalize_best_effort preserves `..` segments on nonexistent paths
        let tmp = tempfile::tempdir().unwrap();
        let nonexist_with_dotdot = format!(
            "{}/nonexistent/../repo",
            tmp.path().to_string_lossy().replace('\\', "/")
        );
        let resolved_dotdot = canonicalize_best_effort(&nonexist_with_dotdot);
        let expected_repo = canonicalize_best_effort(
            &tmp.path().join("repo").to_string_lossy().replace('\\', "/"),
        );
        assert_eq!(resolved_dotdot, expected_repo);

        // 7. M12: load_and_validate rejects non-regular directory and validate_restore_password_file rejects >1MiB key
        let (_, dir_rep) = load_and_validate(tmp.path(), TargetOs::Other);
        assert!(dir_rep.has_errors());
        let big_key = tmp.path().join("huge.key");
        std::fs::write(&big_key, vec![b'a'; (MAX_PASSWORD_FILE_BYTES as usize) + 64]).unwrap();
        assert!(
            validate_restore_password_file(big_key.to_str().unwrap())
                .unwrap_err()
                .to_string()
                .contains("maximum allowed size")
        );

        // 8. L6: Alpine full-system + export_docker_volumes = "auto" + stop_openrc_services = ["docker"]
        //    produces zero warnings under --strict.
        let docker_auto_ok = r#"
[backup]
mode = "full-system"
export_docker_volumes = "auto"

[repository]
local_repo = "/var/backups/alpine-vault/repo"
meta_dir = "/var/backups/alpine-vault/meta"
password_file = "/etc/alpine-vault/restic.key"

[cloud]
enabled = false

[quiesce]
stop_openrc_services = ["docker"]
"#;
        let (_, l6_rep) = parse_and_validate_str(docker_auto_ok, TargetOs::Alpine, false);
        assert!(
            l6_rep.is_ok(true),
            "Alpine full-system + auto + stop_openrc_services=['docker'] should pass --strict:\n{}",
            l6_rep.format_human()
        );

        // 9. H8: state_file == password_file rejected; H9: macOS include_paths = ["/"] or ["/System"] rejected;
        //    M12: macOS case-variant include_paths under cloud.mount_root rejected; M13: extra_excludes = ["docker", "Brewfile"] rejected
        let h8_h9_toml = r#"
[backup]
mode = "directories"
include_paths = ["/", "/System", "/Volumes/clouddrive/Docs"]
extra_excludes = ["docker", "Brewfile"]

[repository]
local_repo = "/Users/alice/Backups/repo"
meta_dir = "/Users/alice/Backups/meta"
password_file = "/Users/alice/.config/alpine-vault/restic.key"
state_file = "/Users/alice/.config/alpine-vault/restic.key"

[cloud]
enabled = true
mount_root = "/Volumes/CloudDrive"
target_repo = "/Volumes/CloudDrive/BaiduNetdisk/repo"
"#;
        let (_, mac_rep) = parse_and_validate_str(h8_h9_toml, TargetOs::MacOs, false);
        for expected_field in [
            "repository.state_file",
            "backup.include_paths[0]",
            "backup.include_paths[1]",
            "backup.include_paths[2]",
            "backup.extra_excludes[0]",
            "backup.extra_excludes[1]",
        ] {
            assert!(
                mac_rep
                    .diagnostics
                    .iter()
                    .any(|d| d.severity == Severity::Error && d.field == expected_field),
                "expected Error on {expected_field}, got:\n{}",
                mac_rep.format_human()
            );
        }
    }

    #[test]
    fn test_round6_macos_case_insensitive_overlap_checks_reject_mixed_case_collisions() {
        let toml_str = r#"
[backup]
mode = "directories"
include_paths = ["/Users/Alice/Documents"]

[repository]
storage_mode = "local-mirror"
local_repo = "/Users/alice/backups/Meta"
meta_dir = "/Users/Alice/Backups/meta"
cache_dir = "/Users/ALICE/BACKUPS/META/cache"
password_file = "/Users/alice/restic.key"

[cloud]
enabled = true
mount_root = "/Volumes/CloudDrive"
target_repo = "/Volumes/clouddrive/BaiduNetdisk/repo"
"#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        let rep = validate_config(&cfg, TargetOs::MacOs, false);
        assert!(
            rep.diagnostics
                .iter()
                .any(|d| d.severity == Severity::Error && d.field == "repository.meta_dir"),
            "case-insensitive meta_dir vs local_repo collision must error on macOS:\n{}",
            rep.format_human()
        );
        assert!(
            rep.diagnostics
                .iter()
                .any(|d| d.severity == Severity::Error && d.field == "repository.cache_dir"),
            "case-insensitive cache_dir collision must error on macOS:\n{}",
            rep.format_human()
        );
        // Mixed-case target_repo under mount_root is valid on macOS APFS
        assert!(
            !rep.diagnostics
                .iter()
                .any(|d| d.severity == Severity::Error && d.field == "cloud.target_repo"),
            "mixed-case cloud.target_repo under cloud.mount_root should be valid on macOS:\n{}",
            rep.format_human()
        );
    }

    #[test]
    fn test_notify_config_defaults_and_full_parse() {
        let (cfg, report) = parse_and_validate_str(base_alpine_toml(), TargetOs::Alpine, false);
        assert!(report.is_ok(true), "base toml failed: {}", report.format_human());
        let cfg = cfg.unwrap();
        assert!(!cfg.notify.enabled);
        assert_eq!(cfg.notify.min_level, NotifyLevel::All);
        assert_eq!(cfg.notify.locale, NotifyLocale::Zh);
        assert_eq!(cfg.notify.timeout_secs, 15);
        assert_eq!(cfg.notify.max_retries, 2);
        assert_eq!(cfg.notify.retry_base_delay_secs, 2);
        assert!(!cfg.notify.notify_on_skip_battery);
        assert_eq!(cfg.notify.notify_on_verify, CommandNotifyPolicy::OnFailure);
        assert_eq!(cfg.notify.notify_on_doctor, CommandNotifyPolicy::OnFailure);
        assert!(!cfg.notify.has_any_channels());
        assert!(!cfg.notify.has_enabled_channels());

        let full_toml = format!(
            r#"{}
[notify]
enabled = true
min_level = "warning"
locale = "en"
timeout_secs = 20
max_retries = 3
retry_base_delay_secs = 5
proxy = "http://127.0.0.1:7890"
notify_on_skip_battery = true
notify_on_verify = "always"
notify_on_doctor = "never"

[[notify.telegram]]
name = "ops-tg"
enabled = true
min_level = "all"
bot_token = "123456:AA_test"
chat_id = "-100123"
message_thread_id = 42
api_base_url = "https://api.telegram.org"
proxy = "socks5://127.0.0.1:1080"
disable_notification = true

[[notify.feishu]]
name = "ops-feishu"
enabled = true
min_level = "warning"
webhook_url = "https://open.feishu.cn/open-apis/bot/v2/hook/abc"
secret = "sec1"
mention_all_on_error = true

[[notify.wecom]]
name = "ops-wecom"
enabled = true
min_level = "error"
webhook_url = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k1"
mention_all_on_error = true

[[notify.dingtalk]]
name = "ops-dt"
enabled = true
min_level = "critical"
webhook_url = "https://oapi.dingtalk.com/robot/send?access_token=t1"
secret = "SEC123"
mention_all_on_error = false

[[notify.webhook]]
name = "ops-wh"
enabled = true
url = "https://hooks.example.com/vault"
method = "PUT"
headers = {{ Authorization = "Bearer tok" }}
"#,
            base_alpine_toml()
        );
        let (cfg, report) = parse_and_validate_str(&full_toml, TargetOs::Alpine, false);
        assert!(report.is_ok(true), "full notify toml failed:\n{}", report.format_human());
        let cfg = cfg.unwrap();
        assert!(cfg.notify.enabled);
        assert_eq!(cfg.notify.min_level, NotifyLevel::Warning);
        assert_eq!(cfg.notify.locale, NotifyLocale::En);
        assert_eq!(cfg.notify.notify_on_verify, CommandNotifyPolicy::Always);
        assert_eq!(cfg.notify.notify_on_doctor, CommandNotifyPolicy::Never);
        assert!(cfg.notify.has_any_channels());
        assert!(cfg.notify.has_enabled_channels());
        assert_eq!(cfg.notify.telegram.len(), 1);
        assert_eq!(cfg.notify.telegram[0].message_thread_id, 42);
        assert_eq!(cfg.notify.feishu.len(), 1);
        assert_eq!(cfg.notify.wecom.len(), 1);
        assert_eq!(cfg.notify.dingtalk.len(), 1);
        assert_eq!(cfg.notify.webhook.len(), 1);
        assert_eq!(cfg.notify.webhook[0].method, WebhookMethod::Put);
    }

    #[test]
    fn test_notify_validation_bounds_required_urls_and_duplicate_names() {
        let bad_toml = format!(
            r#"{}
[notify]
enabled = true
timeout_secs = 2
max_retries = 6
retry_base_delay_secs = 0
proxy = "ftp://bad.proxy:1234"

[[notify.telegram]]
name = "Ops"
enabled = true
bot_token = ""
chat_id = ""
api_base_url = "ftp://api.telegram.org"

[[notify.feishu]]
name = "ops"
enabled = true
webhook_url = "not-a-url"

[[notify.wecom]]
enabled = false
webhook_url = ""

[[notify.dingtalk]]
enabled = true
webhook_url = ""

[[notify.webhook]]
enabled = true
url = "https://example.com/hook"
headers = {{ "Bad\r\nKey" = "val", "Content-Type" = "text/plain" }}
"#,
            base_alpine_toml()
        );
        let (_, rep) = parse_and_validate_str(&bad_toml, TargetOs::Alpine, false);
        for field in [
            "notify.timeout_secs",
            "notify.max_retries",
            "notify.retry_base_delay_secs",
            "notify.proxy",
            "notify.telegram[0].bot_token",
            "notify.telegram[0].chat_id",
            "notify.telegram[0].api_base_url",
            "notify.feishu[0].name",
            "notify.feishu[0].webhook_url",
            "notify.dingtalk[0].webhook_url",
            "notify.webhook[0].headers",
        ] {
            assert!(
                rep.diagnostics
                    .iter()
                    .any(|d| d.severity == Severity::Error && d.field == field),
                "expected Error on {field}, got:\n{}",
                rep.format_human()
            );
        }
        // Disabled wecom channel with empty webhook_url must not produce required-field Error
        assert!(
            !rep.diagnostics
                .iter()
                .any(|d| d.severity == Severity::Error && d.field == "notify.wecom[0].webhook_url"),
            "disabled channel must not error on empty webhook_url:\n{}",
            rep.format_human()
        );

        // Upper bounds
        let upper_toml = format!(
            r#"{}
[notify]
enabled = false
timeout_secs = 121
retry_base_delay_secs = 31
"#,
            base_alpine_toml()
        );
        let (_, upper_rep) = parse_and_validate_str(&upper_toml, TargetOs::Alpine, false);
        assert!(upper_rep.diagnostics.iter().any(|d| d.severity == Severity::Error && d.field == "notify.timeout_secs"));
        assert!(upper_rep.diagnostics.iter().any(|d| d.severity == Severity::Error && d.field == "notify.retry_base_delay_secs"));
    }

    #[test]
    fn test_notify_validation_warnings() {
        // 1. Channels configured but notify.enabled = false -> Warn
        let disabled_toml = format!(
            r#"{}
[notify]
enabled = false

[[notify.wecom]]
webhook_url = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k1"
"#,
            base_alpine_toml()
        );
        let (_, rep1) = parse_and_validate_str(&disabled_toml, TargetOs::Alpine, false);
        assert!(!rep1.has_errors());
        assert!(
            rep1.diagnostics.iter().any(|d| d.severity == Severity::Warn && d.field == "notify.enabled"),
            "expected warn on notify.enabled:\n{}",
            rep1.format_human()
        );

        // 2. notify.enabled = true with no enabled channels -> Warn
        let empty_enabled_toml = format!(
            r#"{}
[notify]
enabled = true

[[notify.wecom]]
enabled = false
webhook_url = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k1"
"#,
            base_alpine_toml()
        );
        let (_, rep2) = parse_and_validate_str(&empty_enabled_toml, TargetOs::Alpine, false);
        assert!(!rep2.has_errors());
        assert!(
            rep2.diagnostics.iter().any(|d| d.severity == Severity::Warn && d.field == "notify.enabled"),
            "expected warn when enabled=true with no active channels:\n{}",
            rep2.format_human()
        );

        // 3. Plaintext http:// to non-localhost warns, localhost / 127.0.0.1 does not
        let http_toml = format!(
            r#"{}
[notify]
enabled = true

[[notify.webhook]]
name = "remote-plain"
url = "http://hooks.example.com/notify"

[[notify.webhook]]
name = "local-plain"
url = "http://127.0.0.1:8080/notify"

[[notify.webhook]]
name = "localhost-plain"
url = "http://localhost/notify"
"#,
            base_alpine_toml()
        );
        let (_, rep3) = parse_and_validate_str(&http_toml, TargetOs::Alpine, false);
        assert!(!rep3.has_errors(), "{}", rep3.format_human());
        assert!(rep3.diagnostics.iter().any(|d| d.severity == Severity::Warn && d.field == "notify.webhook[0].url"));
        assert!(!rep3.diagnostics.iter().any(|d| d.field == "notify.webhook[1].url"));
        assert!(!rep3.diagnostics.iter().any(|d| d.field == "notify.webhook[2].url"));
    }

    #[test]
    fn test_notify_proxy_rejects_unsupported_https_and_socks5h_schemes() {
        for bad_proxy in ["https://proxy.example.com:8443", "socks5h://127.0.0.1:1080"] {
            let toml_str = format!(
                r#"{}
[notify]
enabled = true
proxy = "{bad_proxy}"

[[notify.telegram]]
bot_token = "123:ABC"
chat_id = "999"
proxy = "{bad_proxy}"
"#,
                base_alpine_toml()
            );
            let (_, rep) = parse_and_validate_str(&toml_str, TargetOs::Alpine, false);
            assert!(
                rep.diagnostics.iter().any(|d| d.severity == Severity::Error && d.field == "notify.proxy"),
                "proxy '{bad_proxy}' must be rejected by config check:\n{}",
                rep.format_human()
            );
            assert!(
                rep.diagnostics.iter().any(|d| d.severity == Severity::Error && d.field == "notify.telegram[0].proxy"),
                "telegram proxy '{bad_proxy}' must be rejected by config check:\n{}",
                rep.format_human()
            );
        }
        // Supported schemes: http:// and socks5:// pass
        for ok_proxy in ["http://127.0.0.1:7890", "socks5://127.0.0.1:1080"] {
            let toml_str = format!(
                r#"{}
[notify]
enabled = true
proxy = "{ok_proxy}"

[[notify.webhook]]
url = "https://example.com/hook"
"#,
                base_alpine_toml()
            );
            let (_, rep) = parse_and_validate_str(&toml_str, TargetOs::Alpine, false);
            assert!(!rep.has_errors(), "supported proxy '{ok_proxy}' must pass:\n{}", rep.format_human());
        }

        // Invalid port and ASCII control char in webhook header value must be rejected
        let bad_port_and_ctrl = format!(
            r#"{}
[notify]
enabled = true

[[notify.webhook]]
url = "https://example.com:badport/hook"
headers = {{ X-Custom = "ok\u0007bell" }}
"#,
            base_alpine_toml()
        );
        let (_, rep_bad) = parse_and_validate_str(&bad_port_and_ctrl, TargetOs::Alpine, false);
        assert!(rep_bad.diagnostics.iter().any(|d| d.severity == Severity::Error && d.field == "notify.webhook[0].url"));
        assert!(rep_bad.diagnostics.iter().any(|d| d.severity == Severity::Error && d.field == "notify.webhook[0].headers"));
    }

    #[cfg(unix)]
    #[test]
    fn test_notify_unix_config_permissions_enforced() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let pw = tmp.path().join("restic.key");
        std::fs::write(&pw, "secret-key\n").unwrap();
        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o600)).unwrap();

        let cfg_path = tmp.path().join("config.toml");
        let raw = format!(
            r#"
[backup]
mode = "full-system"

[repository]
local_repo = "{}/repo"
meta_dir = "{}/meta"
password_file = "{}"

[cloud]
enabled = false

[notify]
enabled = false

[[notify.telegram]]
enabled = false
bot_token = "12345:SECRET"
chat_id = "999"
"#,
            tmp.path().display(),
            tmp.path().display(),
            pw.display()
        );
        std::fs::write(&cfg_path, &raw).unwrap();
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let (_, rep644) = load_and_validate(&cfg_path, TargetOs::Alpine);
        assert!(
            rep644.diagnostics.iter().any(|d| d.severity == Severity::Error && d.field == "config_file"),
            "0644 config with notify channel must error:\n{}",
            rep644.format_human()
        );

        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (_, rep600) = load_and_validate(&cfg_path, TargetOs::Alpine);
        assert!(
            !rep600.diagnostics.iter().any(|d| d.severity == Severity::Error && d.field == "config_file"),
            "0600 config with notify channel should pass:\n{}",
            rep600.format_human()
        );
    }
}
