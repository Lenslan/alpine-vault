# alpine-vault 消息通知系统配置与接入指南

本文档详细介绍 `alpine-vault` 内置消息通知系统（`[notify]`）的全部配置参数、严重度分级路由机制，以及在 **Telegram、飞书、企业微信、钉钉** 与 **通用 Webhook** 上获取接入凭证与 URL 的具体操作步骤。

> **安全前置要求**：只要在 `config.toml` 中配置了任意 `[[notify.*]]` 渠道或 `[notify].proxy`（即使 `enabled = false`），Unix（Alpine Linux / macOS）下 `alpine-vault config check` 会强制要求配置文件权限为 **`0600`**（不可被组或其他用户读取），以防 Bot Token / Webhook 密钥泄露：
>
> ```sh
> # Alpine Linux
> sudo chmod 600 /etc/alpine-vault/config.toml
>
> # macOS
> chmod 600 ~/.config/alpine-vault/config.toml
> ```

---

## 一、全局 `[notify]` 参数说明

```toml
[notify]
enabled = true                   # 总开关（默认 false，必须设为 true 才会发送）
min_level = "all"                # 全局默认最低级别: "all" | "warning" | "error" | "critical"
locale = "zh"                    # 通知语言: "zh"（中文，默认）| "en"（英文）
timeout_secs = 15                # 单次 HTTP 超时秒数（默认 15，范围 3..=120）
max_retries = 2                  # 网络错误/超时/HTTP 429/5xx 最大重试次数（默认 2，范围 0..=5）
retry_base_delay_secs = 2        # 指数退避基础间隔秒数（默认 2，范围 1..=30）
proxy = ""                       # 可选全局代理，支持 http://、socks5://、socks4://、socks4a://、socks://
notify_on_skip_battery = false   # 电池供电跳过备份时是否发 warning 通知（默认 false）
notify_on_verify = "on_failure"  # verify 通知策略: "never" | "on_failure"（默认）| "always"
notify_on_doctor = "on_failure"  # doctor 通知策略: "never" | "on_failure"（默认）| "always"
```

### 1.1 事件严重度与 `min_level` 路由规则

`alpine-vault` 将所有通知事件分为 4 个严重度（递增顺序：`success` < `warning` < `error` < `critical`）：

| 严重度 | 典型触发场景 |
|---|---|
| `success` | `backup` / `sync` 干净完成且无任何过程告警；`verify` / `doctor` 全部通过（仅在 `"always"` 或 `--notify` 下发送） |
| `warning` | `backup` / `sync` 部分成功（`partial_success`，Restic 退出码 3）；成功但伴随过程告警（如未静默运行中容器卷、Docker 不可达、未覆盖 bind-mount）；电池供电跳过（需开启 `notify_on_skip_battery = true`） |
| `error` | 任意阶段失败中断（如锁冲突、空间不足、挂载离线、数据库导出失败），但已停止的业务服务均已恢复；`verify` 发现远端缺失/大小不一致；`doctor` 常规检查失败 |
| `critical` | 需立即人工介入的高危故障：静默服务未能拉起或崩溃回滚遗留 `quiesced-services` 文件、`direct-cloud` 备份/校验中途 FUSE 挂载丢失、`verify` 检出远端 SHA-256 哈希损坏或 `restic check` 失败、`doctor` 检出遗留停服或本地与远端仓库 `config` SHA-256 / 跨机归属冲突 |

每个渠道均支持以下 3 个通用可选字段：
- `name`：渠道别名（用于日志与 `alpine-vault notify test --channel <name>`，全局唯一、不区分大小写；留空默认按索引命名为如 `telegram[0]`）
- `enabled`：单渠道开关（默认 `true`）
- `min_level`：单渠道最低通知级别（留空时继承 `[notify].min_level`）

### 1.2 非侵入与容错保障
- 通知始终在**静默服务恢复完毕且本地排他文件锁释放之后**并发执行；发送失败或断网仅记录脱敏 `WARN` 日志，**绝不改变主命令退出码**。
- 收到 `SIGINT` / `SIGTERM` 时，`error` / `critical` 告警仍会尝试发送，但单次超时自动收敛至 `<= 10` 秒并关闭重试，确保快速退出。
- 保留 `[hooks]` 完全兼容，内置 `[notify]` 与 `[hooks]` 可单独或同时使用。

---

## 二、Telegram（`[[notify.telegram]]`）

Telegram 使用 Bot API `sendMessage`（`parse_mode = "HTML"`）发送，动态文本自动做 HTML 转义，长度控制在 3800 字符以内并始终优先保留核心状态与底部补救建议。

### 2.1 配置参数

```toml
[[notify.telegram]]
name = "ops-tg"                           # 可选：渠道名称
enabled = true                            # 可选：默认 true
min_level = "all"                         # 可选：覆盖全局 min_level
bot_token = "123456789:AAHxxxxxxxxxxx"    # 【必填】Bot Token
chat_id = "-1001234567890"                # 【必填】个人/群组/频道 Chat ID（字符串）
message_thread_id = 0                     # 可选：开启了 Topics 的超级群组话题 ID（0 表示不指定）
api_base_url = "https://api.telegram.org" # 可选：自定义反代地址（直连受限时使用）
proxy = ""                                # 可选：覆盖全局 proxy（支持 http:// 或 socks5://）
disable_notification = false              # 可选：true 时仅对 success/warning 静默，error/critical 始终响铃
```

### 2.2 如何获取参数

1. **获取 `bot_token`**：
   - 在 Telegram 搜索官方机器人 **`@BotFather`**（认准蓝勾认证）并打开对话。
   - 发送 `/newbot`，依次输入机器人显示名称与以 `bot` 结尾的唯一用户名。
   - 创建完成后，`@BotFather` 返回的 `123456789:AAH...` 即为 `bot_token`。
2. **获取 `chat_id`**：
   - **发给个人**：搜索刚创建的机器人，点击 **Start** 发送一条任意消息（如 `hi`）。
   - **发给群组**：将机器人拉入目标群聊并发送一条消息（若群开启隐私模式，建议 `@你的机器人 hi`）。
   - 在浏览器或终端访问（将 `<BOT_TOKEN>` 替换为真实 Token）：
     ```text
     https://api.telegram.org/bot<BOT_TOKEN>/getUpdates
     ```
   - 在返回的 JSON 中定位 `"chat": { "id": ... }`：
     - 个人对话为正数，例如 `"123456789"`；
     - 普通群组为负数，例如 `"-987654321"`；
     - 超级群组 / 频道以 `-100` 开头，例如 `"-1001234567890"`。
3. **获取 `message_thread_id`（可选，仅超级群 Topic 使用）**：
   - 在目标 Topic 中发一条消息后，在 `getUpdates` JSON 中查看 `"message_thread_id": 42`；
   - 或右键复制该 Topic 内任意消息链接 `https://t.me/c/1234567890/42/99`，中间的数字 `42` 即为 `message_thread_id`。
4. **网络受限地区接入方式（二选一）**：
   - 设置代理：`proxy = "http://127.0.0.1:7890"` 或 `proxy = "socks5://127.0.0.1:1080"`（注意：`ureq 2.x` 不支持 `https://` 与 `socks5h://` 代理协议）；
   - 设置反代：`api_base_url = "https://tg-api.yourdomain.com"`（无需尾部斜杠）。

---

## 三、飞书（`[[notify.feishu]]`）

飞书使用**交互式卡片（`interactive`）**展示，顶栏按严重度自动着色：`success`（绿色 `green`）、`warning`（橙色 `orange`）、`error`（红色 `red`）、`critical`（紫红色 `carmine`）。

### 3.1 配置参数

```toml
[[notify.feishu]]
name = "ops-feishu"                                                                     # 可选
enabled = true                                                                          # 可选：默认 true
min_level = "all"                                                                       # 可选
webhook_url = "https://open.feishu.cn/open-apis/bot/v2/hook/xxxxxxxx-xxxx-xxxx-xxxx-xx" # 【必填】
secret = ""                                                                             # 可选：开启签名校验时填写
mention_all_on_error = false                                                            # 可选：error/critical 时卡片内 @所有人
```

### 3.2 如何获取参数

1. 在飞书客户端进入接收告警的群聊（个人使用可自建 1~2 人运维群）。
2. 点击群右上角 **「设置（齿轮）」→「群机器人」→「添加机器人」→「自定义机器人」**。
3. 填写机器人名称（如 `alpine-vault`）并完成添加。
4. 复制页面给出的 **Webhook 地址** 填入 `webhook_url`。
5. **安全设置（推荐二选一）**：
   - **签名校验（推荐）**：勾选「签名校验」，复制生成的密钥填入 `secret`（工具会在每次请求及重试时自动计算秒级 `timestamp` 与 `HMAC-SHA256` 签名）。
   - **自定义关键词**：如不启用签名校验，可勾选「自定义关键词」并添加 `alpine-vault`（所有通知标题固定包含 `[alpine-vault]`），此时 `secret` 留空。

---

## 四、企业微信（`[[notify.wecom]]`）

企业微信使用 `markdown` 消息发送（严格控制在 3800 UTF-8 字节内，防止超 4096 字节上限被拒）。由于企业微信 `markdown` 类型不支持 `mentioned_list`，开启 `mention_all_on_error = true` 且发生 `error`/`critical` 时，工具会在主 Markdown 消息成功发送后追加一条极简 `@all` 文本消息以触发群内强提醒。

### 4.1 配置参数

```toml
[[notify.wecom]]
name = "ops-wecom"                                                                        # 可选
enabled = true                                                                            # 可选：默认 true
min_level = "warning"                                                                     # 可选
webhook_url = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxxxxxxx-xxxx-xxxx"   # 【必填】
mention_all_on_error = false                                                              # 可选：error/critical 时追加 @所有人 文本提醒
```

### 4.2 如何获取参数

1. 打开企业微信客户端，进入目标**内部群**（注意：外部群不支持添加群机器人）。
2. 点击群右上角 **「…」→「添加群机器人」→「新创建一个机器人」**。
3. 输入名称（如 `alpine-vault`）并点击添加。
4. 复制生成的 **Webhook 地址**（含 `key=...`）填入 `webhook_url`。

---

## 五、钉钉（`[[notify.dingtalk]]`）

钉钉使用 `markdown` 消息发送（正文控制在 4000 字节内）；启用 `secret` 时每次请求及重试均自动生成毫秒级 `timestamp` 与 RFC 3986 URL 编码后的 `HMAC-SHA256` 签名。

### 5.1 配置参数

```toml
[[notify.dingtalk]]
name = "ops-dingtalk"                                                               # 可选
enabled = true                                                                      # 可选：默认 true
min_level = "error"                                                                 # 可选
webhook_url = "https://oapi.dingtalk.com/robot/send?access_token=xxxxxxxxxxxxxxxx"  # 【必填】
secret = "SECxxxxxxxxxxxxxxxxxxxxxxxx"                                              # 可选：选择「加签」安全设置时必填
mention_all_on_error = false                                                        # 可选：error/critical 时置 isAtAll = true 并 @所有人
```

### 5.2 如何获取参数

1. 打开钉钉电脑版客户端，进入目标群聊。
2. 点击群右上角 **「群设置（齿轮）」→「机器人」→「添加机器人」→「自定义（通过 Webhook 接入自定义服务）」**。
3. 填写机器人名字（如 `alpine-vault`）。
4. **安全设置（推荐「加签」）**：
   - **加签（推荐）**：勾选「加签」，复制以 `SEC` 开头的密钥填入 `secret`。
   - **自定义关键词**：如改用关键词校验，填入 `alpine-vault` 并将 `secret` 留空。
5. 点击完成，复制 **Webhook 地址**（含 `access_token=...`）填入 `webhook_url`。

---

## 六、通用 Webhook（`[[notify.webhook]]`）

通用 Webhook 向任意 HTTP/HTTPS 接口推送带版本号的结构化 JSON，可用于接入 **ntfy、PushDeer、Bark、Gotify、Slack、Discord 桥接、自建 WhatsApp 桥接（如 WAHA）** 或自建告警网关。

### 6.1 配置参数

```toml
[[notify.webhook]]
name = "custom-webhook"                                          # 可选
enabled = true                                                   # 可选：默认 true
min_level = "error"                                              # 可选
url = "https://example.com/hooks/alpine-vault"                   # 【必填】目标 URL
method = "POST"                                                  # 可选："POST"（默认）| "PUT"
headers = { Authorization = "Bearer xxx", X-Source = "nas-01" }  # 可选：自定义 HTTP 请求头
```

- 不允许在 `headers` 中设置 `Content-Type`（工具固定发送 `application/json; charset=utf-8`）。
- 请求头名若包含 `auth`、`token`、`secret`、`key`、`pass`、`cookie`、`cred`、`sig`（大小写不敏感），其值在日志与错误输出中会自动脱敏为 `***`。

### 6.2 JSON Payload 结构（`schema_version = 1`）

```json
{
  "schema_version": 1,
  "title": "🔴 [alpine-vault] 备份失败 | alpine-nas (Alpine Linux)",
  "summary_text": "预渲染纯文本摘要（含主机、任务、阶段、快照、服务状态、错误原因、过程告警与补救建议）",
  "event": {
    "command": "backup",
    "severity": "error",
    "host_id": "alpine-nas",
    "source_os": "alpine",
    "storage_mode": "local-mirror",
    "status_label": "failure",
    "started_at": "2026-12-24T03:00:00Z",
    "finished_at": "2026-12-24T03:04:18Z",
    "duration_secs": 258,
    "failed_stage": "stage6_cloud_sync",
    "completed_stages": [
      "stage1_preflight",
      "stage2_inventory",
      "stage3_quiesce",
      "stage4_restic_backup",
      "stage5_forget_prune_check"
    ],
    "snapshot_id": "a1b2c3d4",
    "local_snapshot_safe": true,
    "services_resumed": true,
    "service_resume_error": null,
    "cloud_sync_status": "failure",
    "uploaded_files": 0,
    "uploaded_bytes": 0,
    "deleted_files": 0,
    "error": "stage 6 CloudDrive2 mount health check failed: ...",
    "warnings": ["[Stage 3] ..."],
    "check_items": [],
    "remediations": [
      "检查 CloudDrive2 进程及挂载点 `/mnt/clouddrive`；挂载恢复后执行 `alpine-vault sync` 补传（本地快照未受影响）"
    ],
    "is_test": false
  }
}
```

---

## 七、多渠道分级路由完整示例

常见实践：**飞书收日常全量报告，Telegram / 钉钉仅在失败或严重故障时告警**：

```toml
[notify]
enabled = true
min_level = "all"
locale = "zh"
notify_on_verify = "on_failure"
notify_on_doctor = "on_failure"

[[notify.feishu]]
name = "daily-feishu"
min_level = "all"
webhook_url = "https://open.feishu.cn/open-apis/bot/v2/hook/xxxx"
secret = "your-feishu-secret"
mention_all_on_error = true

[[notify.telegram]]
name = "urgent-tg"
min_level = "error"
bot_token = "123456789:AA..."
chat_id = "-1001234567890"
proxy = "http://127.0.0.1:7890"

[[notify.wecom]]
name = "ops-wecom"
min_level = "critical"
webhook_url = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxxx"
mention_all_on_error = true
```

---

## 八、校验、测试与常用命令

```sh
# 1. 收紧配置文件权限
chmod 600 /etc/alpine-vault/config.toml

# 2. 校验配置（检查语法、必填字段、URL/端口/代理协议、重名渠道与 0600 权限）
alpine-vault config check

# 3. 向全部已启用渠道发送 [TEST] 测试通知（notify test 会绕过单渠道 min_level）
alpine-vault notify test

# 4. 指定单个渠道并预览不同严重度的展示效果与补救建议
alpine-vault notify test --channel daily-feishu --level warning
alpine-vault notify test --channel urgent-tg --level error
alpine-vault notify test --channel ops-wecom --level critical

# 5. 日常命令的临时通知开关
alpine-vault backup --no-notify   # 本次备份静默，不发通知
alpine-vault sync --no-notify     # 本次同步静默，不发通知
alpine-vault verify --notify      # 即使校验全部通过也发送报告（仍遵守 enabled 与渠道 min_level）
alpine-vault doctor --notify      # 即使巡检全绿也发送报告（仍遵守 enabled 与渠道 min_level）
alpine-vault doctor --no-notify   # 本次巡检强制静默
```

### 常见排查要点
- **`notify test` 返回退出码 2**：检查 `notify.enabled` 是否为 `true`，或 `--channel` 名称是否与配置中的 `name`（或默认名如 `feishu[0]`）一致且该渠道 `enabled = true`。
- **飞书报 `code 19021` / 钉钉报 `errcode 310000`**：通常是 `secret` 填错或本机系统时间偏差过大导致签名时间窗校验失败，请核对密钥并同步本机 NTP 时间。
- **Telegram 连接超时**：确认目标主机能否访问 `api.telegram.org`，否则配置 `proxy`（`http://` 或 `socks5://`）或 `api_base_url` 反代。
- **非本机明文 `http://` 警告**：`config check` 会对非 `localhost`/`127.0.0.1`/`::1` 的 `http://` 地址发出 `WARN` 提示；生产环境请优先使用 `https://`。
