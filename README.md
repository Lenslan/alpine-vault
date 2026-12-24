# alpine-vault

面向 Alpine Linux 与 macOS 的跨平台加密增量备份与灾难恢复工具，专为 **CloudDrive2 / 百度网盘** 挂载场景优化。

## 核心特性

- **标准 Restic 加密去重仓库**：100% 兼容官方 `restic` 客户端，无厂商锁定，支持随时纯 `restic` 应急逃生。
- **6 阶段一致性备份管道**：配置校验与排他文件锁 → 系统/Docker/Homebrew 资产清点 → 数据库逻辑导出与 OpenRC/Brew/Docker 静默停止（RAII 守卫确保异常也立即拉起服务）→ Restic 快照 → 保留策略清理与抽样校验 → CloudDrive2 四阶段原子增量同步。
- **FUSE / 网盘安全同步**：挂载点健康探针校验（每主机独立探针文件 + `st_dev` 校验）、直接顺序流式拷贝 + FUSE 安全 flush/sync、先上传 Pack 再更新快照元数据、关键元数据（`config`/`keys/*`/`snapshots/*`）强制 SHA-256 校验与常规 Pack 首尾边界回读 / 可选全量 SHA-256 校验（校验失败立即清理损坏目标文件）、指数退避重试与可选限速。
- **双模式灾难恢复**：
  - `restore-alpine`：Alpine → Alpine 物理机全盘 1:1 恢复（自动重写 `/etc/fstab` UUID、重建 `mkinitfs` 并修复 UEFI/BIOS GRUB 或 extlinux）。
  - `restore-macos`：Alpine → macOS 跨平台迁移 / macOS → macOS 换机还原（自动导入 Docker 命名卷、重映射 `docker-compose.macos.yml`、Apple Silicon `--force-amd64` 支持、生成 `MIGRATION_REPORT.md`）。

---

## 安装

### Alpine Linux（静态 musl 二进制）

1. 在构建机通过 `Dockerfile.musl` 编译无动态库依赖的静态二进制：

```sh
# x86_64
docker buildx build --platform linux/amd64 --output type=local,dest=./dist -f Dockerfile.musl .

# aarch64
docker buildx build --platform linux/arm64 --output type=local,dest=./dist -f Dockerfile.musl .
```

2. 将产物复制到 Alpine 主机并安装运行时依赖 `restic`（要求 `restic >= 0.16.0`，推荐 `>= 0.17.0` 以支持 `--group-by host,tags` 父快照分组；`0.16.x` 会自动兼容降级）：

```sh
apk add --no-cache restic
install -m 0755 ./dist/alpine-vault /usr/local/bin/alpine-vault
```

### macOS

```sh
brew install restic    # 要求 >= 0.16.0，推荐 >= 0.17.0
cargo build --release --locked
sudo install -m 0755 target/release/alpine-vault /usr/local/bin/alpine-vault
```

---

## 快速上手

### 1. 生成配置模板

```sh
# Alpine Linux（默认路径 /etc/alpine-vault/config.toml；加 --force 可覆盖已有文件）
sudo alpine-vault init --write-example

# macOS（默认路径 ~/.config/alpine-vault/config.toml，会自动将模板中的 /Users/admin 替换为当前 $HOME）
alpine-vault init --write-example
```

也可以直接参考仓库根目录下的 `config.alpine.example.toml` 与 `config.macos.example.toml`。如手动复制模板文件，请确保配置文件权限至少收紧为 `0600`（当配置了 `db_dumps` 或 `hooks` 时，`config check` 会强制要求非组/其他用户可读，且配置文件与密钥文件的所有祖先目录均不可被组/其他用户写入）。

### 2. 生成强加密密钥并收紧权限

```sh
# Alpine Linux
sudo mkdir -p /etc/alpine-vault
sudo sh -c 'umask 077 && openssl rand -base64 48 > /etc/alpine-vault/restic.key'
sudo chmod 600 /etc/alpine-vault/restic.key

# macOS
mkdir -p ~/.config/alpine-vault
(umask 077; openssl rand -base64 48 > ~/.config/alpine-vault/restic.key)
chmod 600 ~/.config/alpine-vault/restic.key
```

> **重要**：请立即将该密钥文件离线备份到密码管理器或打印保存。丢失密钥将无法解密任何备份快照。

### 3. 校验配置（三层诊断）

编辑配置文件（填写 `include_paths`、`cloud.mount_root`、`cloud.target_repo`、需静默的服务或数据库导出命令等），然后执行：

```sh
alpine-vault config check
# 严格模式（警告也视为错误，退出码 2）或 JSON 输出：
alpine-vault config check --strict
alpine-vault config check --json
```

退出码约定：`0` = 成功，`2` = 配置校验失败，`1` = 运行时或健康检查失败。

### 4. 初始化仓库

```sh
alpine-vault init
```

在 `local-mirror` 模式下，如果 CloudDrive2 已在线，会自动将初始仓库元数据同步到云端目录；若云端暂未挂载，可后续执行 `alpine-vault sync`。

### 5. 执行备份与日常巡检

```sh
# 预演备份计划（不停止服务、不修改数据）
alpine-vault backup --dry-run

# 执行完整 6 阶段备份
alpine-vault backup

# 仅执行本地备份、跳过云端同步
alpine-vault backup --skip-sync

# 跳过 Stage 5 保留策略清理与数据重打包（适合大仓库或 direct-cloud 延后维护）
alpine-vault backup --skip-prune

# 手动增量同步到 CloudDrive2（支持 --dry-run 预演；在 defer_delete 模式下执行 --prune-remote 前，请先在 CloudDrive2 确认后台上传队列已完全清空）
alpine-vault sync --dry-run
alpine-vault sync
alpine-vault sync --prune-remote

# 对大小相同的远端既有文件补做 SHA-256 校验，发现损坏时自动重新上传修复（大仓库支持 --subset 1/20 或 10% 分桶轮换；不支持字节数格式）
alpine-vault sync --verify-existing
alpine-vault sync --verify-existing --subset 1/20

# 清理因上次异常中断遗留的 Restic 仓库陈旧锁（对应 restic unlock；必要时可加 --force 跳过本地 FileLock 检查）
alpine-vault unlock
alpine-vault unlock --force

# 独立拉起上次异常中断后遗留的静默停止服务（不触发完整备份；同时按配置清理遗留明文敏感元数据与临时卷归档）
alpine-vault recover-services

# 7 项健康检查：配置、restic 版本、docker、磁盘空间、仓库状态、云端挂载/镜像归属/快照对齐、last-run 新鲜度与残留检查（支持 --json）
alpine-vault doctor

# 查看本地或云端快照列表（云端查询自动附加 --no-cache 与 --no-lock）
alpine-vault list
alpine-vault list --cloud

# 校验 Restic 数据块完整性与云端镜像一致性（支持 N/M 轮换桶抽样，如 1/20..20/20，以及百分比或字节量如 10% / 2G）
alpine-vault verify
alpine-vault verify --subset 10%
alpine-vault verify --subset 1/20

# 强制对远端全部文件（含所有 pack）执行全量 SHA-256 校验（不抽样，即使配置为默认的 verify_mode = "size" 也会覆盖为 SHA-256）
alpine-vault verify --full-hash

# 全局选项：使用 -c / --config 指定非默认配置文件，使用 -v / --verbose（或 RUST_LOG=debug）开启详细调试日志
alpine-vault -v backup -c /path/to/config.toml
```

### 6. 关键配置项说明

> **重要警告（多机 `local-mirror` 路径隔离）**：在 `storage_mode = "local-mirror"` 模式下，**每一台主机必须使用各自独立的 `cloud.target_repo` 子目录**（例如 `.../backups/alpine-nas/repo` 与 `.../backups/macbook-pro/repo`），**严禁**让多台 `local-mirror` 主机共享同一个 `cloud.target_repo`！因为镜像同步会将远端目录与本机仓库对齐（清理远端多出的旧 pack/快照文件），共享目录会导致主机之间互相删除彼此的备份数据（工具也会在远端写入 `.alpine-vault-mirror-owner` 标记并在 `doctor` / `sync` 时阻断跨机冲突）。如需多主机写入同一个 Restic 仓库，仅可使用 `direct-cloud` 模式并配合各机独立的 `repository.host_id` / `repository.retention_tag`。

- **`cloud.verify_mode`（默认 `"size"`）**：在 CloudDrive2 / 百度网盘 FUSE 挂载场景下，写入后立即读回可能命中 CloudDrive2 本地上传缓存而非真正从云端回读，且日常对全量 pack 做 SHA-256 校验会触发网盘大量下载流量与限速。因此推荐日常同步使用 `verify_mode = "size"`（同步时仍会对 `config`/`keys/*`/`snapshots/*` 强制执行全量 SHA-256 校验，并对所有 Pack 执行关闭后首尾 4 KiB 边界回读与设备 ID `st_dev` 核验）。定期巡检时，可用 `alpine-vault verify --subset 1/20` 抽样核查本地 Restic 数据块与远端 `config` SHA-256/文件大小，配合 `alpine-vault sync --verify-existing --subset 1/20` 分桶对远端既有 Pack 做 SHA-256 抽样修复，或直接执行 `alpine-vault verify --full-hash` 对远端做全量 SHA-256 深度核查。
- **`cloud.defer_delete`（默认 `true`）**：默认开启，常规同步仅做增量上传，跳过 Batch 3/4 远端清理；**务必先在 CloudDrive2 客户端/Web 控制台确认后台上传队列已完全清空**后，再执行 `alpine-vault sync --prune-remote` 安全清理远端旧数据块，避免误删仍在异步上传中的新索引/Pack 依赖。另外强烈建议在 CloudDrive2 **卸载状态下**对底层空挂载目录执行 `chmod 000 /mnt/clouddrive`，从操作系统层杜绝穿透写入本地盘。
- **`cloud.bandwidth_limit_mbps` / `bandwidth_limit_kbps`、`io_timeout_secs`、`flush_timeout_secs`、`write_probe`**：支持按 MiB/s 或更细粒度的 KiB/s（`bandwidth_limit_kbps > 0` 时优先生效）对 FUSE 同步限速；`io_timeout_secs`（默认 `60` 秒）与 `flush_timeout_secs`（默认 `0` 自动缩放）控制 FUSE 探针与关闭刷盘看门狗超时；`write_probe`（默认 `true`）通过覆写每主机独立的固定探针文件 `.alpine-vault-probe-<host_hash8>` 验证 FUSE 可写性。
- **`cloud.wait_for_mount_secs`**：在系统刚开机或 macOS 刚唤醒时自动轮询等待 CloudDrive2 FUSE 挂载点就绪的超时秒数，避免定时备份在网盘重连前过早失败。
- **`backup.skip_on_battery`**：笔记本或移动设备使用电池供电时自动跳过常规备份（同时支持 **macOS** 通过 `pmset -g batt` 检测，以及 **Linux** 通过 `/sys/class/power_supply/*` 检测，并自动忽略鼠标/键盘等外设电池），避免耗电或中途合盖休眠，接通电源后再执行。**注意（周调度提醒）**：若配合每周一次（如周日 03:00）的 `launchd` / `crond` 定时任务，触发时恰好处于电池供电会导致当周备份被跳过、需等到下一周；如笔记本夜间常不插电，建议改为更频繁的定时（如每日）或插电后手动执行 `alpine-vault backup`。
- **`backup.export_docker_volumes`**：计划执行 **Alpine → macOS 跨平台迁移** 时，建议将 Alpine 配置改为 `export_docker_volumes = "always"`，通过未压缩 `.tar` 归档完整保留 Linux 卷内 UID/GID 属主与大小写敏感文件名。另外，macOS 默认排除列表已自动跳过 Docker Desktop、OrbStack、Colima、Rancher Desktop / Lima 活体虚拟机镜像，以及 `Library/CloudStorage`、`Xcode/DerivedData`、`CoreSimulator` 等大体积缓存目录。
- **`backup.docker_helper_image`（默认 `"alpine:latest"`）**：导出 Docker 命名卷时使用的轻量辅助容器镜像；在中国大陆镜像加速或离线内网环境下，可将其修改为内部可拉取的镜像地址（例如 `docker_helper_image = "registry.local/library/alpine:3.20"`），`restore-macos` 同样支持通过 `--helper-image` 覆盖。
- **`quiesce.stop_openrc_services` / `stop_brew_services` / `stop_docker_containers` 依赖顺序**：静默停止阶段严格按数组**正序停止**、结束（含异常回滚）时按**逆序拉起**；请将上层应用服务写在数据库服务**之前**（例如 `["nginx", "app", "postgresql"]`），确保先停应用再停数据库、先起数据库再起应用。
- **`quiesce.dump_timeout_secs`（默认 `1800` 秒）**：控制 `[[quiesce.db_dumps]]` 逻辑数据库导出命令的单条超时时间；如果生产数据库体积较大（数十 GB 以上），请适当调大该值以免导出被提前中断。
- **`repository.host_id`**：推荐为每台机器设置固定标识（如 `"alpine-nas"` / `"macbook-pro"`），避免 macOS 切换网络导致动态 `hostname` 变化使 Restic 丢失父快照或留存策略失效；共享多主机仓库恢复时可在 `restore-alpine` / `restore-macos` 中指定 `--host <HOST>` 精确解析 `--snapshot latest`。
- **`repository.retention_tag`（默认 `"alpine-vault"`）**：当同一台主机上维护多套备份配置且共用同一个仓库时，可为每套配置指定独立的 `retention_tag`（例如 `"alpine-vault-system"` 与 `"alpine-vault-media"`），将 `restic forget --prune` 的保留策略作用域严格隔离，避免互相清理彼此的快照。
- **`repository.state_file`**：可选显式指定 `last-run` JSON 状态文件路径；留空时默认按配置仓库路径哈希隔离为 `last-run-<hash12>.json`，避免同机多套备份配置互相覆盖状态。
- **`repository.gomaxprocs` / `gogc` / `gomemlimit` / `restic_timeout_secs`**：可选向 `restic` 传递 Go 运行时调优环境变量（`GOMAXPROCS` 限制 CPU 线程数、`GOGC` 如 `20` 降低堆内存峰值、`GOMEMLIMIT` 如 `"512MiB"` / `"1GiB"` 设置软内存上限），适合低配 NAS 或业务繁忙主机；`restic_timeout_secs`（默认 `0` 无限制，非零需 `>= 60`）可为单条 Restic 命令设置硬超时。
- **`[hooks]` 告警通知钩子（`on_success_cmd` / `on_warning_cmd` / `on_failure_cmd`）**：`backup` 与 `sync` 结束后自动通过 `sh -c` 触发对应钩子（超时由 `hooks.timeout_secs` 控制，默认 `60` 秒）。当备份以 `partial_success`（Restic 退出码 3 且未遗漏关键元数据/顶层路径）结束时，若配置了 `on_warning_cmd` 则触发它，否则回退触发 `on_success_cmd`（同时 `doctor` Check 7 会将 `partial_success` 标记为 `[FAIL]` 以防静默漏备）。钩子进程自动获得以下环境变量：`ALPINE_VAULT_COMMAND`（`backup` / `sync`）、`ALPINE_VAULT_STATUS`（`success` / `partial_success` / `failure`）、`ALPINE_VAULT_SNAPSHOT_ID`、`ALPINE_VAULT_ERROR`、`ALPINE_VAULT_WARNINGS`（错误与告警文本各截断至 32 KiB 以内）。
- **恢复加速与空间清理（`restore-macos`）**：从 CloudDrive2 / FUSE 挂载恢复时可通过 `--cache-dir <DIR>` 指定本地 SSD Restic 缓存目录显著提速；导入 Docker 命名卷完成后可通过 `--cleanup-archives` 自动清理 `<dest>/meta/docker/volume_archives/` 释放双倍磁盘占用。

---

## 定时任务与日志轮转

### Alpine Linux（crond + logrotate）

仓库在 `deploy/` 下提供了每周日凌晨 03:00 的默认模板（在命令行内联 `umask 077;` 与 `PATH=/usr/local/sbin:...`，确保 `/var/log/alpine-vault.log` 以 `0600` 权限创建且兼容精简 BusyBox `crond`）：

```sh
# 安装 cron 定时任务（自动去重避免重复插入；使用 restart 确保运行中的 BusyBox crond 重新加载 /etc/crontabs/root）
grep -q "alpine-vault backup" /etc/crontabs/root || \
  grep -v '^#' deploy/alpine-vault.cron | grep -v '^$' >> /etc/crontabs/root
rc-update add crond default
rc-service crond restart

# 安装 logrotate 配置（每周轮转，保留 8 份压缩日志）
apk add --no-cache logrotate
install -m 0644 deploy/logrotate-alpine-vault /etc/logrotate.d/alpine-vault
```

### macOS（launchd LaunchAgent + newsyslog）

```sh
# 1. 安装 launchd 定时任务（直接以 alpine-vault 为入口以保证 macOS TCC 权限归属清晰）
mkdir -p ~/Library/LaunchAgents ~/Library/Logs
sed "s|YOUR_USERNAME|$USER|g" deploy/com.alpine-vault.backup.plist \
  > ~/Library/LaunchAgents/com.alpine-vault.backup.plist
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.alpine-vault.backup.plist
launchctl list | grep com.alpine-vault.backup

# 2. 安装 newsyslog 日志轮转（每周三 04:00 轮转，错开周日 03:00 备份窗口，权限 0600，保留 8 份 gzip 压缩日志）
sed "s|YOUR_USERNAME|$USER|g" deploy/newsyslog-alpine-vault.conf \
  | sudo tee /etc/newsyslog.d/alpine-vault.conf > /dev/null
sudo chmod 644 /etc/newsyslog.d/alpine-vault.conf
sudo newsyslog -nv -f /etc/newsyslog.d/alpine-vault.conf
```

> **macOS 权限、签名与休眠说明**：
> - **TCC 完全磁盘访问权限（Full Disk Access）与本地重编译重新授权**：`plist` 直接以 `/usr/local/bin/alpine-vault` 作为入口（而非外层包裹 `caffeinate`），避免 TCC 权限归属错判。如备份 `~/Documents`、`~/Desktop`、`~/Downloads`，请在「系统设置 → 隐私与安全性 → 完全磁盘访问权限」中为 `/usr/local/bin/alpine-vault` 授权。**注意**：每次在本地通过 `cargo build --release` 重新编译替换未进行正式开发者签名的二进制时，其 ad-hoc 代码签名 CDHash 会发生变化，macOS TCC 会使旧授权静默失效，需在「完全磁盘访问权限」中移除并重新添加（或关闭再开启）`/usr/local/bin/alpine-vault`。
> - **无头（Headless）Mac mini 服务器请使用 `LaunchDaemon`（与 `HOME` / `brew services` 作用域说明）**：`~/Library/LaunchAgents/` 下的 `LaunchAgent` 仅在对应图形用户会话处于登录状态时才会触发；如果 Mac mini 作为无显示器服务器运行且重启后无人自动登录 GUI，请将 plist 安装到系统级 `/Library/LaunchDaemons/com.alpine-vault.backup.plist`，添加 `<key>UserName</key><string>YOUR_USERNAME</string>`，并务必在 `EnvironmentVariables` 中显式设置 `<key>HOME</key><string>/Users/YOUR_USERNAME</string>`（避免 `HOME` 为空或落入 `/var/root` 导致 Docker context 与 Restic 默认缓存失联），然后通过 `sudo launchctl bootstrap system /Library/LaunchDaemons/com.alpine-vault.backup.plist` 加载。**注意**：`brew services` 默认将用户级服务运行在图形用户会话域（`gui/$(id -u)`）中，系统级 `LaunchDaemon` 在无 GUI 登录时可能无法通过 `quiesce.stop_brew_services` 启停用户域 `brew services`；如需静默用户级 Homebrew 服务请保持使用 `LaunchAgent`，无头服务器推荐将数据库等后台服务部署为系统级 LaunchDaemon 或 Docker 容器。模板已启用 `LowPriorityIO` 与 `ProcessType=Background` 降低对前台响应的影响。
> - **日志权限**：macOS `newsyslog` 轮转模板默认以 `0600` 创建与轮转 `~/Library/Logs/alpine-vault.log`（首次手动创建或已有旧日志时建议执行 `chmod 600 ~/Library/Logs/alpine-vault.log`）；Alpine `deploy/alpine-vault.cron` 默认内联 `umask 077;` 以确保 `/var/log/alpine-vault.log` 权限为 `0600`。
> - **防休眠与断网兜底**：`alpine-vault` 会在备份期间于内部派生 `/usr/bin/caffeinate -is -w <pid>` 绑定自身 PID 防止空闲与接通电源时的系统休眠（注意：笔记本使用电池合盖仍会休眠）。若唤醒瞬间 CloudDrive2 尚未重连，`local-mirror` 模式仍会先完成本地快照，稍后执行 `alpine-vault sync` 补传并自动刷新对应的 `last-run` 状态文件。

日志默认输出至 `~/Library/Logs/alpine-vault.log`。

---

## 大容量场景：`direct-cloud` 直写模式

默认的 `storage_mode = "local-mirror"` 会在本地保留一份完整 Restic 仓库再增量同步到网盘，恢复速度最快且支持断网备份；但如果待备份数据较大、本机剩余磁盘空间不足以存放双份仓库，可切换为 `direct-cloud` 模式：

```toml
[repository]
storage_mode = "direct-cloud"
local_repo = ""
meta_dir = "/var/backups/alpine-vault/meta"
cache_dir = "/var/cache/alpine-vault"     # 强烈建议指定本地 SSD 缓存目录以加速 Restic 索引读取
password_file = "/etc/alpine-vault/restic.key"
pack_size_mib = 128                       # 增大 pack 体积以减少网盘 FUSE 小文件 I/O
auto_prune = false                        # 强烈建议在 direct-cloud 下关闭自动 prune，避免 FUSE 长时间重打包
host_id = "alpine-nas"                    # 共享/直写仓库建议固定 host_id（否则自动 prune 会被拒绝）

[cloud]
enabled = true
mount_root = "/mnt/clouddrive"
target_repo = "/mnt/clouddrive/BaiduNetdisk/backups/alpine-vault/repo"
```

在 `direct-cloud` 模式下，Restic 会先通过挂载健康检查，再将加密 Pack 直接写入 `cloud.target_repo`，跳过本地仓库空间检查与 Stage 6 镜像同步；Stage 4/5 期间后台 `DirectCloudMountMonitor` 会持续监控 FUSE 挂载存活（真实卸载立即中止防穿透本地盘，瞬时超时优雅退出以释放锁），且 Stage 5 的 `restic check` 仅执行元数据校验（`--no-lock`，避免每次备份拉取大量云端数据）。另外 `direct-cloud` 模式不建议配置 `quiesce.stop_*` 停服（以免长时间上传导致业务长时间不可用；优先使用 `before_stop` 逻辑数据库导出，若确需停服请设置有限的 `repository.restic_timeout_secs`）。

---

## 灾难恢复与跨平台迁移

完整的物理机 1:1 恢复、Alpine → macOS 跨平台迁移、macOS 换机还原以及纯 `restic` 应急逃生手册请参阅：

- [docs/RESTORE.md](docs/RESTORE.md)
