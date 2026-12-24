# alpine-vault 内置消息通知系统设计文档

- **日期**：2026-12-24
- **状态**：待审批
- **目标**：为 `alpine-vault` 设计并实现纯 Rust、零外部运行时依赖的内置消息通知子系统，支持 Telegram、飞书、企业微信、钉钉与通用 Webhook，在备份成功、过程告警、中断异常及定期巡检异常时发出高可读、可立即据此补救的诊断通知。

---

## 1. 背景与动机

目前 `alpine-vault` 仅提供 `[hooks]`（`on_success_cmd` / `on_warning_cmd` / `on_failure_cmd`），通过 `sh -c` 传递 5 个环境变量。在实际无人值守自动备份场景下存在明显短板：

1. **配置门槛高**：用户必须自己编写、维护并调试不同平台的 `curl` 通知脚本（含加签、JSON 转义、长度截断与代理处理），Alpine 精简系统还不自带 `curl`。
2. **上下文不足以直接补救**：现有 `LastRunReport` 与钩子环境变量未记录**具体中断于哪个 Stage（Stage 1–6）**、**静默服务是否全部恢复成功**，也未区分“完全干净成功”与“成功但伴随过程告警（非 Restic 退出码 3）”。收到失败消息后往往仍需登录服务器翻日志才能知道数据是否已落盘、服务是否还停着、该执行哪条恢复命令。
3. **巡检闭环缺失**：`verify` 与 `doctor` 目前无通知触发，若定时巡检发现远端镜像哈希损坏、长期未备份或崩溃遗留停服服务，容易静默漏报。

---

## 2. 目标、非目标与反目标

### 2.1 目标（Goals）
- **五类内置渠道**：原生支持 **Telegram、飞书（Feishu）、企业微信（WeCom）、钉钉（DingTalk）** 与 **通用 Webhook**（可兜底 Slack、ntfy、PushDeer 或自建 WhatsApp 桥接等）。
- **四命令覆盖**：接入 `backup`、`sync`、`verify`、`doctor`；其中 `backup`/`sync` 默认全量按级别推送，`verify`/`doctor` 默认仅在异常时推送（可配置），并支持命令行临时开关。
- **精细级别过滤**：定义四级严重度（`success` / `warning` / `error` / `critical`），支持全局默认级别与每个渠道独立的级别过滤（如日常成功只发飞书，失败同时推送 Telegram + 钉钉 + 企微）。
- **自包含可补救内容**：单条通知即明确展示主机、任务、严重度、耗时、**中断 Stage**、**本地快照是否已生成**、**服务恢复状态**、错误原因、带阶段标记的过程告警列表，以及**可直接复制执行的补救建议命令**。
- **连通性验证**：新增 `alpine-vault notify test` 子命令，配置完成后可一键验证各渠道鉴权、加签、代理与送达情况。
- **无缝兼容**：完全保留现有 `[hooks]` 行为，内置通知与 `[hooks]` 可独立或同时启用；`last-run-*.json` 字段扩展向后兼容旧文件。
- **零外部依赖与静态编译**：保持纯 Rust 静态 musl 二进制特性（`Dockerfile.musl` 无需 OpenSSL/C 动态库，目标主机无需安装 `curl` 或额外 CA 证书包）。

### 2.2 非目标（Non-Goals）
- **不做原生 WhatsApp**：Meta 官方 Cloud API 要求商业账号且超过 24 小时客服窗口强制使用预审模板，无法承载动态报错与补救命令；非官方自建桥接运维成本过高。若后续确有需求，可通过通用 Webhook 对接外部桥接。
- **不做 `@指定成员`**：仅在飞书、企业微信、钉钉上提供可选的失败时 `@所有人` 开关（`mention_all_on_error`，默认 `false`）。
- **不做持久后台重发队列 / 守护进程**：通知在命令结束时以有界超时和有限重试尽力投递，不引入后台常驻进程。
- **不做双向交互机器人**：仅单向告警推送，不监听群消息远程触发备份。

### 2.3 反目标（Anti-Goals）
- **严禁通知拖垮备份主流程**：通知发送失败、超时或网络不可达绝不能改变 `backup`/`sync`/`verify`/`doctor` 的退出码，绝不能阻塞 `ServiceGuard::resume()` 拉起业务服务或拖延排他锁释放。
- **严禁泄露凭证**：Bot Token、Webhook Key/Access Token、加签 Secret、自定义 Authorization Header 严禁出现在日志（`tracing`）、`stderr`、错误链、`last-run-*.json` 或 `notify test` 输出中。
- **严禁截断掉补救建议**：超长报错或大量告警必须先截断正文与列表，始终保留核心状态（快照/服务状态）与底部补救命令。

---

## 3. 架构方案对比与选型

在传输层实现上评估了 3 种方案：

| 方案 | 实现方式 | 权衡分析 | 结论 |
|---|---|---|---|
| **方案 A：同步轻量纯 Rust HTTP 客户端（`ureq` + `rustls` + `webpki-roots`）** | 使用纯同步 `ureq` + 纯 Rust TLS（`rustls` + 内置 `webpki-roots`）+ 纯 Rust `hmac`/`base64`；多渠道用 `std::thread::scope` 并发扇出；抽象 `HttpTransport` trait 用于离线单测 | 与现有纯同步代码架构完全契合；零 C/OpenSSL 依赖，完美保持 `Dockerfile.musl` 静态编译；目标 Alpine 无需装 `curl` 或 CA 包；凭证全在内存不落命令行；二进制体积仅增约 1.5–2.5 MiB | **已选定** |
| **方案 B：异步 HTTP 客户端（`reqwest` + `tokio` + `rustls`）** | 引入 `tokio` 异步运行时与 `reqwest` | 仅为结束时发几条 Webhook 引入庞大异步生态，二进制增重 4–6 MiB，编译显著变慢，架构过度设计 | 放弃 |
| **方案 C：外部调用宿主机 `curl`** | 通过 `CommandRunner` 管道调用 `curl` | Alpine 最小镜像默认无 `curl`，破坏单二进制开箱即用定位；代理、加签、重试、响应体解析与防 `ps` 泄密实现脆弱 | 放弃 |

**选型结果**：采用 **方案 A**。

---

## 4. 关键约束

1. **静态 musl 编译**：新增 Rust 依赖（`ureq`、`hmac`、`base64`，以及 `rustls` + `webpki-roots`）必须为纯 Rust 实现，不得启用 OpenSSL / `native-tls` / `ring` 以外不兼容 musl 的原生依赖；`Dockerfile.musl` 构建命令与静态链接验证（`ldd` 报静态链接）必须继续通过。
2. **配置文件权限安全**：延续 `src/config.rs` 中对敏感配置的强制权限策略——当配置文件定义了任意 `[notify]` 渠道时，Unix 平台 `config check` 强制要求配置文件不可被组/其他用户可读（须 `0600`），与现有 `db_dumps` / `hooks` 规则一致。
3. **无网络/断网环境容错**：`local-mirror` 模式明确支持断网完成本地快照。断网时通知请求必将失败，重试与超时必须有严格上界，防止进程长时间卡死。
4. **优雅响应终止信号**：收到 `SIGINT`/`SIGTERM` 时，备份仍需尽力发出一条中断告警，但应自动缩短单次超时并关闭重试（详见第 8.3 节），避免拖延关机/停止。

---

## 5. 配置设计（`[notify]`）

在 `src/config.rs` 的 `Config` 结构体新增 `#[serde(default)] pub notify: NotifyConfig`（继续保持 `#[serde(deny_unknown_fields)]`）。

### 5.1 TOML 结构示例

```toml
[notify]
enabled = true                         # 总开关（默认 false）
min_level = "all"                      # 全局默认最低级别: "all" | "warning" | "error" | "critical"
locale = "zh"                          # 通知语言: "zh"（默认）| "en"
timeout_secs = 15                      # 单次 HTTP 请求超时（秒，默认 15，范围 3..=120）
max_retries = 2                        # 可重试错误的最大重试次数（默认 2，范围 0..=5）
retry_base_delay_secs = 2              # 指数退避基础间隔（秒，默认 2，范围 1..=30）
proxy = ""                             # 可选全局 HTTP/HTTPS 代理（如 "http://127.0.0.1:7890"）
notify_on_skip_battery = false         # 电池供电跳过备份时是否发送 warning 通知（默认 false）
notify_on_verify = "on_failure"        # verify 通知策略: "never" | "on_failure"（默认）| "always"
notify_on_doctor = "on_failure"        # doctor 通知策略: "never" | "on_failure"（默认）| "always"

[[notify.telegram]]
name = "ops-tg"                        # 可选渠道名称（用于日志与 notify test --channel，默认 "telegram[0]"）
enabled = true                         # 单渠道开关（默认 true）
min_level = "all"                      # 可选，覆盖全局 min_level
bot_token = "123456789:AA..."          # 必填
chat_id = "-1001234567890"             # 必填（支持个人/群组/频道 ID）
message_thread_id = 0                  # 可选，超级群组 Topic ID（0 表示不指定）
api_base_url = "https://api.telegram.org" # 可选，支持反代或自建 Bot API 入口
proxy = ""                             # 可选，覆盖全局 proxy
disable_notification = false           # 可选，静默推送（仅对 success/warning 生效；error/critical 始终响铃）

[[notify.feishu]]
name = "ops-feishu"
enabled = true
min_level = "all"
webhook_url = "https://open.feishu.cn/open-apis/bot/v2/hook/xxxx"
secret = ""                            # 可选，开启签名校验时填写
mention_all_on_error = false           # 可选，error/critical 时 @所有人（默认 false）

[[notify.wecom]]
name = "ops-wecom"
enabled = true
min_level = "warning"
webhook_url = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxxx"
mention_all_on_error = false           # 可选，error/critical 时 @所有人（默认 false）

[[notify.dingtalk]]
name = "ops-dingtalk"
enabled = true
min_level = "error"
webhook_url = "https://oapi.dingtalk.com/robot/send?access_token=xxxx"
secret = ""                            # 可选，加签密钥（通常以 SEC 开头）
mention_all_on_error = false           # 可选，error/critical 时 @所有人（默认 false）

[[notify.webhook]]
name = "custom-webhook"
enabled = true
min_level = "error"
url = "https://example.com/hooks/alpine-vault"
method = "POST"                        # "POST"（默认）| "PUT"
headers = { Authorization = "Bearer xxx" } # 可选自定义请求头（BTreeMap<String, String>）
```

### 5.2 校验规则（`alpine-vault config check`）
- **Layer 1（语法）**：`deny_unknown_fields` 拒绝拼写错误；枚举仅接受合法值。
- **Layer 2（语义 Error）**：
  - `timeout_secs` 须在 `3..=120`；`max_retries` 须在 `0..=5`；`retry_base_delay_secs` 须在 `1..=30`。
  - 同一配置文件内所有显式指定的渠道 `name` 不可重复（大小写不敏感去重）。
  - 对每个 `enabled = true` 的渠道检查必填项非空（Telegram：`bot_token`/`chat_id`；飞书/企微/钉钉：`webhook_url`；通用 Webhook：`url`）。
  - URL 语法校验：`webhook_url` / `url` / `api_base_url` / `proxy` 必须为合法 `http://` 或 `https://` URL（`proxy` 也可支持 `socks5://` 若传输层启用，否则明确限定 `http://`/`https://`）。
  - 自定义 `headers` 的 key 不可包含换行/非法字符，且不覆盖 `Content-Type`（若用户未设置则默认 `application/json; charset=utf-8`）。
  - **Unix 权限强制**：若任意渠道数组非空（含 `enabled = false` 的已填渠道，因文件已包含凭证），`config.toml` 在 Unix 上不可被组/其他用户可读（`(mode & 0o044) != 0` 报 Error，提示 `chmod 600`）。
- **Layer 3（警告 Warning）**：
  - 配置了至少一个渠道但 `notify.enabled = false` → Warning（提示开关未开启）。
  - `notify.enabled = true` 但无任何 `enabled = true` 的渠道 → Warning。
  - 非本地地址（非 `localhost`/`127.0.0.1`/`::1`）使用了明文 `http://` Webhook/API URL → Warning（提示凭证可能明文传输）。

---

## 6. 事件模型、严重度与阶段上下文采集

### 6.1 严重度与级别过滤

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotifySeverity {
    Success,   // 干净完成，无警告
    Warning,   // 部分成功 / 成功但伴随过程告警 / 电池跳过（启用时）
    Error,     // 备份/同步/校验/巡检失败中断，但业务服务已恢复且无高危残留
    Critical,  // 高危：静默服务未能拉起、direct-cloud FUSE 断连中止、doctor 检出遗留停服或仓库损坏
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotifyLevel {
    #[default]
    All,       // >= Success
    Warning,   // >= Warning
    Error,     // >= Error
    Critical,  // >= Critical
}
```

过滤规则：渠道有效级别 = `channel.min_level.unwrap_or(notify.min_level)`；当 `event.severity >= effective_level` 时发送。

### 6.2 `LastRunReport` 与 `BackupProgress` 扩展

为支持精准的阶段定位与服务状态汇报，在 `src/backup.rs` 的 `BackupProgress` 和 `LastRunReport` 中向后兼容地新增以下字段（全部标注 `#[serde(default)]`，保证旧 `last-run-*.json` 可正常反序列化，且**不改变**现有 `LastRunReport.status` 的枚举字符串，以免破坏现有测试和 `doctor` 逻辑）：

- `host_id: Option<String>`：通过既有 `resolve_host_id()` 解析的稳定主机标识。
- `failed_stage: Option<String>`：在进入每个 Stage 前更新 `progress.current_stage`，若该 Stage 返回 `Err`，记录到 `failed_stage`：
  - `"stage1_preflight"`（预检与加锁）
  - `"stage2_inventory"`（系统与容器清点）
  - `"stage3_quiesce"`（数据库导出与服务静默）
  - `"stage4_restic_backup"`（Restic 加密快照）
  - `"stage5_forget_prune_check"`（留存清理与仓库校验）
  - `"stage6_cloud_sync"`（CloudDrive2 云端同步）
- `services_resumed: Option<bool>`：
  - 未停止任何服务 → `None`
  - 停止了服务且 `ServiceGuard::resume()` 成功 → `Some(true)`
  - `ServiceGuard::resume()` 失败，或 Stage 1 遗留停服自动恢复失败 → `Some(false)`
- `service_resume_error: Option<String>`：记录具体未拉起的服务与错误摘要。
- `mount_lost: bool`（内部字段，可不落盘或 `#[serde(default)]`）：标记 `direct-cloud` 期间是否因 FUSE 挂载消失/设备号变化而强制中止。
- **过程告警阶段标注**：在 `execute_backup_stages()` 中 `progress.warnings.push(...)` 时统一附带阶段前缀（如 `[Stage 3] ...`、`[Stage 4] ...`），使通知里的告警列表天然可定位来源阶段。

### 6.3 统一通知事件（`NotificationEvent`）

```rust
pub struct NotificationEvent {
    pub command: NotifyCommand,              // Backup | Sync | Verify | Doctor | Test
    pub severity: NotifySeverity,
    pub host_id: String,
    pub source_os: TargetOs,
    pub storage_mode: StorageMode,
    pub status_label: String,                // 如 "success" / "partial_success" / "failure" / "skipped-battery"
    pub started_at: String,                  // RFC3339
    pub finished_at: String,                 // RFC3339
    pub duration_secs: u64,
    pub failed_stage: Option<String>,
    pub completed_stages: Vec<String>,       // 按阶段顺序，来自 stages_ms
    pub snapshot_id: Option<String>,
    pub local_snapshot_safe: Option<bool>,   // local-mirror 下 snapshot_id.is_some() => Some(true)
    pub services_resumed: Option<bool>,
    pub service_resume_error: Option<String>,
    pub cloud_sync_status: Option<String>,
    pub uploaded_files: usize,
    pub uploaded_bytes: u64,
    pub deleted_files: usize,
    pub error: Option<String>,
    pub warnings: Vec<String>,
    pub check_items: Vec<NotifyCheckItem>,   // 用于 doctor 7 项检查 / verify 差异摘要
    pub remediations: Vec<String>,           // 由补救引擎生成
    pub is_test: bool,
}
```

### 6.4 各命令的严重度判定规则

| 命令 | 条件 | 严重度 | 触发时机控制 |
|---|---|---|---|
| **`backup`** | `services_resumed == Some(false)` 或 `mount_lost == true` | `Critical` | 默认开启（`--no-notify` / `--dry-run` 跳过） |
| **`backup`** | 其他阶段失败（含信号中断） | `Error` | 同上 |
| **`backup`** | 成功，但 `partial_backup == true` 或 `!warnings.is_empty()` | `Warning` | 同上 |
| **`backup`** | 电池供电跳过（`skipped-battery`） | `Warning` | 仅当 `notify.notify_on_skip_battery == true` |
| **`backup`** | 干净成功（`warnings.is_empty() && !partial_backup`） | `Success` | 同上 |
| **`sync`** | 同步失败 | `Error` | 默认开启（`--no-notify` / `--dry-run` 跳过） |
| **`sync`** | 同步成功且关联报告 `partial_backup == true` 或有警告 | `Warning` | 同上 |
| **`sync`** | 同步成功且无警告 | `Success` | 同上 |
| **`verify`** | `direct-cloud` 校验期间挂载丢失、`restic check` 本身执行返回非零（仓库完整性失败），或 `mirror_diff.hash_mismatched` 非空（远端 SHA-256 损坏） | `Critical` | 按 `notify_on_verify`（默认 `on_failure`），可用 `--notify` / `--no-notify` 覆盖 |
| **`verify`** | 前置运行失败（如 `restic` 缺失、本地锁占用、校验前挂载离线），或 `mirror_diff` 存在 `missing_on_remote` / `size_mismatched`，或 `defer_delete == false` 时存在 `extra_on_remote` | `Error` | 同上 |
| **`verify`** | 校验通过且镜像按 `is_clean_with_defer_delete(cfg.cloud.defer_delete)` 判定干净（含 `defer_delete == true` 且仅有 `extra_on_remote` 的情况；该情形与 CLI 退出码 `0` 一致，若触发发送会在正文中提示远端待清理文件数与 `sync --prune-remote`） | `Success` | 仅 `notify_on_verify = "always"` 或命令行 `--notify` |
| **`doctor`** | `last_run` 检出遗留 `quiesced-services-*.json`（服务可能仍处于停机状态），或 `cloud` 检出本地与远端 `config` SHA-256 不一致 / 跨机 `mirror-owner` 归属冲突 | `Critical` | 按 `notify_on_doctor`（默认 `on_failure`），可用 `--notify` / `--no-notify` 覆盖 |
| **`doctor`** | 任意其他检查项 `ok == false`（含 Check 5 `repository` 未初始化/跳过/访问失败、Check 1 配置校验错误、磁盘不足、挂载离线、备份过期等） | `Error` | 同上 |
| **`doctor`** | 全部 7 项通过 | `Success` | 仅 `notify_on_doctor = "always"` 或命令行 `--notify` |

> **边界与优先级约定（设计者默认决策，审阅时可调整）**：
> 1. **`verify` 与 `defer_delete = true` 一致性**：默认 `cloud.defer_delete = true` 时，仅有 `extra_on_remote` 与 `alpine-vault verify` 的 `CLEAN`（退出码 `0`）保持一致，判为 `Success`（不在 `on_failure` 下误报 `Error`）；仅当 `defer_delete = false` 时将 `extra_on_remote` 判为 `Error`。
> 2. **`Critical` 判定确定性**：`doctor` 与 `verify` 均采用结构化条件区分 `Critical` 与 `Error`（避免脆弱的 stderr 文本猜测）：`doctor` 需在内部保留检出遗留停服及远端 `config` 哈希/归属冲突的标记（不改变 `DoctorCheck` 现有 JSON 结构）；`verify` 区分“前置检查失败（`Error`）”与“`restic check` 失败 / 校验中途挂载丢失 / 远端哈希损坏（`Critical`）”。
> 3. **`--notify` 的作用域**：`verify --notify` / `doctor --notify` 仅将本次运行的策略覆盖为 `"always"`（即成功也进入分发器），**仍遵守** `[notify].enabled` 总开关及各渠道自身的 `min_level`（避免把常规 `Success` 推给只设了 `min_level = "critical"` 的紧急告警群；若因 `enabled = false` 或无渠道匹配级别导致未发送，在日志中明确提示）。而 `notify test` 专用于测试连通性，会绕过渠道 `min_level`（但仍要求 `notify.enabled = true`，否则返回退出码 `2`）。
> 4. **`doctor` 配置解析失败**：`doctor` 在 Check 1（`config` TOML 解析失败）中止时，由于无法读取 `[notify]` 配置，自然跳过通知；若 TOML 成功解析出 `Config` 且存在 Layer 2/3 配置错误，而 `[notify]` 本身已启用且目标渠道字段有效，则仍发送 `doctor` 失败通知，第一时间告知配置异常。

---

## 7. 补救建议引擎（`src/notify/remediation.rs`）

根据结构化状态与错误/告警特征，按优先级去重生成 1–4 条可执行补救建议（支持 `zh` / `en`）：

| 触发条件（按优先级排序） | 生成的补救建议（中文示例） |
|---|---|
| `services_resumed == Some(false)` 或 `doctor` 检出遗留停服文件 | **最高优先**：立即执行 `alpine-vault recover-services` 拉起停服服务，并用 `docker ps` / `rc-status` / `brew services list` 确认业务恢复 |
| `mount_lost == true` 或错误含 FUSE/mount/`st_dev`/探针超时 | 检查 CloudDrive2 进程及挂载点 `<mount_root>`；若为 `local-mirror` Stage 6 失败，挂载恢复后执行 `alpine-vault sync` 补传（本地快照未受影响） |
| 错误含 `mirror-owner` / 跨机归属冲突 | 检查各主机 `cloud.target_repo` 是否误共享同一目录；`local-mirror` 下每台主机必须使用独立远端目录 |
| 错误含 `FileLock` / `already locked` / `repository is already locked` | 确认无其他 `alpine-vault` 实例正在运行；若为上次崩溃遗留锁，执行 `alpine-vault unlock` |
| 错误含 `min_free_space_gib` / `ENOSPC` / `No space left` | 清理本地仓库或 `meta_dir` 所在分区空间，或调整保留策略 / 开启 `exclude_docker_overlay2` 后重试 |
| macOS 且错误含 `Operation not permitted` / `TCC` / `permission denied` | 检查「系统设置 → 隐私与安全性 → 完全磁盘访问权限」中 `/usr/local/bin/alpine-vault` 授权（本地重编译会令旧授权失效，需移除后重新添加） |
| `failed_stage == "stage3_quiesce"` 且错误涉及 `db_dumps` / 超时 | 检查数据库运行状态与导出命令权限；大库可适当调大 `quiesce.dump_timeout_secs` |
| `failed_stage == "stage1_preflight"` 且错误含 `not initialized` | 先执行 `alpine-vault init` 初始化仓库，再重试备份 |
| `partial_backup == true` | 核对告警中列出的跳过文件路径；本次已自动跳过 `prune` 防止误删历史版本，修复权限/锁定文件后建议手动重跑一次 `alpine-vault backup` |
| `verify` 发现 `hash_mismatched` / `size_mismatched` / `missing_on_remote` | 执行 `alpine-vault sync --verify-existing` 自动重传修复损坏或缺失的云端文件 |
| `verify` 仅发现 `extra_on_remote`（`defer_delete = false` 时报 `Error`；`defer_delete = true` 时在发送 `Success` 报告时附带提示） | 在 CloudDrive2 确认后台上传队列清空后，执行 `alpine-vault sync --prune-remote` 清理远端旧块 |
| `doctor` 检查项失败 | 针对失败的检查项名（`config`/`restic`/`docker`/`disk_space`/`repository`/`cloud`/`last_run`）输出对应排查命令（如 `alpine-vault config check` / `alpine-vault backup`） |
| 未命中任何特定规则的兜底 | 查看运行日志或执行 `alpine-vault -v <command>` 复现详情，并运行 `alpine-vault doctor` 做全量体检 |

---

## 8. 渠道适配与投递机制

### 8.1 五大渠道协议规范

1. **Telegram（`src/notify/telegram.rs`）**
   - 端点：`POST {api_base_url}/bot{bot_token}/sendMessage`
   - 格式：`parse_mode = "HTML"`（对所有动态字段严格转义 `&`/`<`/`>`，规避 MarkdownV2 易错转义问题），`disable_web_page_preview = true`；若 `message_thread_id > 0` 则附带该字段；`disable_notification = true` 仅在 `severity <= Warning` 时生效（`Error`/`Critical` 始终强提醒）。
   - 成功判定：HTTP 2xx 且响应 JSON `ok == true`；否则提取 `description`。
   - 长度上限：截断至 `<= 3800` 字符（Telegram 限制 4096）。

2. **飞书（`src/notify/feishu.rs`）**
   - 端点：`POST {webhook_url}`
   - 加签（当 `secret` 非空）：`timestamp = 当前 Unix 秒（字符串）`，`sign = base64(HMAC-SHA256(key = "{timestamp}\n{secret}", data = ""))`，放入 JSON 顶层 `timestamp` 与 `sign` 字段。
   - 格式：`msg_type = "interactive"` 飞书卡片（`header.template` 按严重度着色：`Success -> green`，`Warning -> orange`，`Error -> red`，`Critical -> carmine`）；正文使用 `markdown` 模块分节展示状态摘要、错误与告警、补救命令；当 `mention_all_on_error = true` 且 `severity >= Error` 时在卡片内容顶部插入 `<at id=all></at>`。
   - 成功判定：HTTP 2xx 且响应 JSON `code == 0` 或 `StatusCode == 0`（飞书加签失败仍返回 HTTP 200，必须检查业务码）。
   - 长度上限：正文控制在 `<= 6000` 字节。

3. **企业微信（`src/notify/wecom.rs`）**
   - 端点：`POST {webhook_url}`
   - 格式：`msg_type = "markdown"`，使用企微支持的标题、引用块与着色标签（`<font color="info|warning|comment">`）。
   - `@所有人` 处理：由于企业微信 Webhook 的 `markdown` 消息类型不支持 `mentioned_list`，当 `mention_all_on_error = true` 且 `severity >= Error` 时，在主 `markdown` 消息发送成功后追加发送一条极简 `text` 提醒消息（`mentioned_list: ["@all"]`），既保留完整排版又确保群内强提醒触达。
   - 成功判定：HTTP 2xx 且响应 JSON `errcode == 0`。
   - 长度上限：严格按 UTF-8 字节截断至 `<= 3800` 字节（企微限制 4096 字节）。

4. **钉钉（`src/notify/dingtalk.rs`）**
   - 端点：`POST {webhook_url}`；若 `secret` 非空，追加查询参数 `&timestamp={timestamp_ms}&sign={url_encode(sign)}`（若 URL 无 `?` 则用 `?`），其中 `timestamp_ms` 为 Unix 毫秒，`sign = base64(HMAC-SHA256(key = secret, data = "{timestamp_ms}\n{secret}"))`。
   - 格式：`msg_type = "markdown"`（`markdown.title` + `markdown.text`）；当 `mention_all_on_error = true` 且 `severity >= Error` 时设置 `at: { isAtAll: true }` 并在正文头部加入 `@所有人`。
   - 成功判定：HTTP 2xx 且响应 JSON `errcode == 0`。
   - 长度上限：正文控制在 `<= 4000` 字节。

5. **通用 Webhook（`src/notify/webhook.rs`）**
   - 端点：`POST` 或 `PUT` 到 `url`，附加用户自定义 `headers`（默认 `Content-Type: application/json; charset=utf-8`）。
   - Payload：稳定、带版本号的结构化 JSON（`schema_version: 1`），同时提供机器字段（`event` 全量字段）与预渲染的可读 `title` / `summary_text`（供 ntfy/桥接服务直接使用，无需二次拼接）。
   - 成功判定：HTTP 2xx。

### 8.2 统一截断策略（保护补救命令）
所有文本格式化器共用统一的预算裁剪函数：
1. 固定保留：标题、核心状态行（主机/任务/阶段/耗时/快照状态/服务状态）、补救建议段落。
2. 剩余预算优先分配给 `error`（单条错误上限约 800 字符，超长保留头尾或头部加截断提示）和 `warnings`（最多展示前 10 条，单条上限 240 字符，超出附带 `... 其余 N 条告警请查看日志或 last-run.json`）。
3. 严格按 UTF-8 字符边界截断，不产生乱码或破坏 HTML/Markdown 标签闭合。

### 8.3 并发投递、重试、信号与安全
- **并发扇出**：`Notifier::dispatch(&event)` 使用标准库 `std::thread::scope` 为每个匹配渠道派生短生命周期线程并发发送，单渠道慢/挂不影响其他渠道。
- **重试策略**：仅对网络错误、连接/读取超时、HTTP 429 与 HTTP 5xx 按 `retry_base_delay_secs * 2^attempt`（可被终止信号中断的 `interruptible_sleep`）重试；HTTP 4xx（非 429）与平台业务错误码（如 Token 无效、签名错误）立即失败不重试。
- **终止信号（`SIGINT`/`SIGTERM`）处理**：
  - 若 `crate::lock::is_shutdown_requested()` 为 `true`：对 `Error`/`Critical` 事件仍尝试发送（使用 `timeout_secs.min(10)` 且 `max_retries = 0`），确保“备份被信号中断”的告警能尽快发出且最多等待 10 秒。
- **脱敏**：定义统一 `redact_url()` 工具函数，抹去 URL 中的 `bot<token>` 与所有 query 参数值（如 `key=***`、`access_token=***`）；日志与错误输出严禁打印任何 `secret` / `bot_token` / `headers` 值。
- **非侵入性**：所有通知调用封装为不向上冒泡错误的 `dispatch_best_effort(...)`（除 `notify test` 外），失败仅记录 `tracing::warn!`。

---

## 9. CLI 与模块布局

### 9.1 新增与变更的 CLI 接口
1. **新增子命令 `notify test`**：
   ```sh
   alpine-vault notify test [-c <config>] [--channel <name>] [--level <success|warning|error|critical>]
   ```
   - 构造一条带 `[TEST]` 标识的模拟事件（支持通过 `--level` 预览不同严重度的卡片颜色、告警列表与补救建议排版；`notify test` 默认忽略渠道 `min_level` 限制直接向目标启用渠道发送，除非用户显式只想测某个渠道用 `--channel <name>`）。
   - 输出每个渠道的发送结果（成功/失败、耗时 ms、脱敏后的错误原因）。
   - 退出码：全部成功 `0`；任一渠道失败 `1`；配置无效、未启用或未找到匹配渠道 `2`。
2. **既有命令新增可选开关**：
   - `backup` / `sync`：新增 `--no-notify`（临时静默本次运行）。
   - `verify` / `doctor`：新增 `--notify`（强制发送本次结果，含成功）与 `--no-notify`（强制静默，与 `--notify` 互斥 `conflicts_with`）。

### 9.2 模块结构
```text
src/
  notify/
    mod.rs          # NotificationEvent, NotifySeverity, HttpTransport trait, UreqTransport, Notifier fan-out & retry, redact_url
    format.rs       # 中/英双语文案、阶段名称映射、安全截断与统一文本构建
    remediation.rs  # 规则化补救建议引擎（覆盖 backup/sync/verify/doctor 常见故障）
    telegram.rs     # Telegram Bot API HTML 格式化与响应校验
    feishu.rs       # 飞书交互卡片 + HMAC-SHA256 加签 + 业务码校验
    wecom.rs        # 企业微信 Markdown + 失败时可选 @all 文本补发 + 业务码校验
    dingtalk.rs     # 钉钉 Markdown + HMAC-SHA256 毫秒加签 + 业务码校验
    webhook.rs      # 通用 Webhook JSON (schema_version = 1) + 自定义 Header
  config.rs         # NotifyConfig 及各渠道配置结构、Layer 1/2/3 校验、0600 权限覆盖、示例模板更新
  backup.rs         # BackupProgress/LastRunReport 阶段与服务恢复上下文采集、backup/sync/verify 接入通知
  doctor.rs         # doctor 7 项检查结果转 NotificationEvent 并按策略触发通知
  cli.rs            # `notify test` 子命令与 `--notify`/`--no-notify` 参数
```

同步更新：`Cargo.toml`、`config.alpine.example.toml`、`config.macos.example.toml`、`docs/CONFIG.md`、`README.md`。

---

## 10. 测试策略

1. **离线 Mock 单元测试（无需外网）**：
   - 通过 `HttpTransport` trait 注入 `MockTransport`，覆盖全部 5 个渠道：
     - 请求 URL、HTTP 方法、Headers、JSON Body 结构与转义（含 HTML 特殊字符、UTF-8 多字节字符截断）。
     - 飞书（秒级 `"{ts}\n{secret}"` 空消息）与钉钉（毫秒级 `"{ts}\n{secret}"`）HMAC-SHA256 签名算法测试向量校验。
     - 企业微信 `mention_all_on_error = true` 时在 `Error`/`Critical` 下触发双发（Markdown + `@all` Text），`Warning`/`Success` 下仅单发。
     - 平台业务错误码（HTTP 200 但 `code != 0` / `errcode != 0` / `ok == false`）正确识别为失败且不盲目重试。
     - 5xx / 429 / 传输超时触发指数退避重试，4xx 立即中止；凭证脱敏确保错误字符串与日志不泄露 Token/Secret。
2. **补救引擎与严重度分类单测**：覆盖服务恢复失败（`Critical`）、Stage 6 断网（保留本地快照）、锁冲突、磁盘不足、macOS TCC、部分成功、`verify` 哈希损坏、`doctor` 遗留停服等全部分支。
3. **配置校验单测**：覆盖 `[notify]` 参数越界、重名渠道、缺必填项、明文 `http://` 告警、Unix `0644` 权限报错、`0600` 通过。
4. **端到端集成测试（MockRunner + MockTransport）**：验证 `backup` 各阶段失败/部分成功/成功、`sync`、`verify`、`doctor` 与 `notify test` 的完整触发路径，以及通知失败不影响主流程退出码。

---

## 11. 留给实现阶段决定的细节

以下细节可在编写计划与实现时依据实际环境直接拍板，无需再反问需求方：
- `ureq` 具体主版本号（如 `2.x` 或 `3.x`）及对应 `rustls` + `webpki-roots` feature 组合，以与当前 Rust 1.89 工具链及 `Dockerfile.musl` 静态编译完全兼容为准。
- 飞书交互卡片（`elements` 数组）与 Telegram HTML 内部具体排版微调（如 emoji/分割线风格），只要保证信息项齐全且视觉清晰。
- `format_bytes` / `format_duration` 的人类可读格式化辅助函数实现细节。
- `MockTransport` 的具体内部数据结构与测试辅助构造方法。
