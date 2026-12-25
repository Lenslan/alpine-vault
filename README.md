# alpine-vault

面向 Alpine Linux 与 macOS 的跨平台加密增量备份与灾难恢复工具，专为 **CloudDrive2 / 百度网盘** 挂载场景优化。

## 核心特性

- **标准 Restic 加密去重仓库**：100% 兼容官方 `restic` 客户端，无厂商锁定，支持随时纯 `restic` 应急逃生。
- **6 阶段一致性备份管道**：配置校验与排他文件锁 → 系统/Docker/Homebrew 资产清点 → 数据库逻辑导出与 OpenRC/Brew/Docker 静默停止（RAII 守卫确保异常也立即拉起服务）→ Restic 快照 → 保留策略清理与抽样校验 → CloudDrive2 四阶段原子增量同步。
- **FUSE / 网盘安全同步**：挂载点健康探针校验（每主机独立探针文件 + `st_dev` 校验）、直接顺序流式拷贝 + FUSE 安全 flush/sync、先上传 Pack 再更新快照元数据、关键元数据（`config`/`keys/*`/`snapshots/*`）强制 SHA-256 校验与常规 Pack 首尾边界回读 / 可选全量 SHA-256 校验（校验失败立即清理损坏目标文件）、指数退避重试与可选限速。
- **内置多渠道诊断告警通知**：纯 Rust 零外部依赖内置推送至 **Telegram、飞书、企业微信、钉钉** 与 **通用 Webhook**，支持分级路由（`all`/`warning`/`error`/`critical`）与一键测试（`alpine-vault notify test`）；覆盖 `backup`/`sync`/`verify`/`doctor`，单条通知即包含阶段定位、本地快照安全性、静默服务恢复状态、过程告警与可执行补救命令。
- **双模式灾难恢复**：
  - `restore-alpine`：Alpine → Alpine 物理机全盘 1:1 恢复（自动重写 `/etc/fstab` UUID、重建 `mkinitfs` 并修复 UEFI/BIOS GRUB 或 extlinux）。
  - `restore-macos`：Alpine → macOS 跨平台迁移 / macOS → macOS 换机还原（自动导入 Docker 命名卷、重映射 `docker-compose.macos.yml`、Apple Silicon `--force-amd64` 支持、生成 `MIGRATION_REPORT.md`）。

---

## 工作原理、预期效果与运行影响

### 1. 工具具体会执行什么操作？

执行 `alpine-vault backup` 时，工具会按顺序运行以下 6 个阶段：

1. **Stage 1 — 预检与加锁**
   - 执行三层配置与文件/祖先目录权限校验、检查 `restic` 可用性、核验权限（Linux `full-system` 须 root，macOS 自动预检 TCC 受保护目录）以及本地剩余磁盘空间（`min_free_space_gib`）。
   - 获取本地排他文件锁防止并发冲突；若检测到上次 `SIGKILL`/断电遗留的停服状态文件（WAL），先清理残留临时归档再自动拉起遗留服务。
   - macOS 下自动派生 `caffeinate` 防止空闲/插电休眠；`direct-cloud` 模式下先对 CloudDrive2 FUSE 挂载做健康探针校验。
2. **Stage 2 — 系统与容器资产清点**
   - 将当前主机与服务清单写入本地 `meta_dir`（权限自动收紧为 `0700`/`0600`），作为每次快照的恢复说明书：
     - **Alpine / Linux**：采集 `apk-world.txt`、`disks.json`（分区/UUID/引导器信息）、OpenRC 服务与 crontab（`host-services.json`）。
     - **macOS**：导出 `Brewfile`、`brew services` 与 `launchd` 清单。
     - **Docker（跨平台）**：批量 `docker inspect` 生成可重建容器的 `docker/docker-compose.generated.yml`、网络配置与命名卷清单，并汇总为 `manifest.json` 和 `system.json`。
3. **Stage 3 — 数据库逻辑导出与服务静默**
   - 先执行 `when = "before_stop"` 的 `[[quiesce.db_dumps]]` 逻辑热备导出（stdout 流式直写 `0600` 文件）。
   - 若需导出 Docker 命名卷，会在停服前预先拉取辅助镜像并先导出**未被待停容器占用**的命名卷 `.tar`，尽量压缩停服时长。
   - 按配置正序停止 `stop_docker_containers` → `stop_openrc_services` → `stop_brew_services`（每次停服前先落盘 WAL 记录，并由 RAII 守卫确保无论成功或异常都按严格逆序重启）。
   - 在停服窗口内执行 `when = "while_stopped"` 的逻辑导出及已停容器对应命名卷的 `.tar` 导出。
4. **Stage 4 — Restic 加密增量快照与立即恢复服务**
   - 调用官方 `restic backup` 对系统（`full-system`，启用 `--one-file-system` 并自动发现本地独立磁盘挂载点）或指定目录（`directories`）连同 `meta_dir` 一起生成 AES-256 加密、内容分块去重、Zstd 压缩的快照；自动排除虚拟文件系统、本地仓库、密钥文件、网盘挂载点及平台缓存/虚拟机镜像。
   - **快照完成（或出错）后立即删除本地临时卷归档和明文敏感元数据，并立即按逆序拉起所有已停止的服务与容器**，不等待后续 Stage 5/6。
5. **Stage 5 — 保留策略清理与仓库校验**
   - 按 `[repository.retention]` 执行 `restic forget --prune`（按 `host_id` 与 `retention_tag` 隔离作用域；若本次为 `partial_success` 或关闭 `auto_prune` 则跳过）。
   - 执行 `restic check` 做数据块抽样校验（`direct-cloud` 下仅做 `--no-lock` 元数据校验）。
6. **Stage 6 — CloudDrive2 四阶段安全增量同步（仅 `local-mirror`）**
   - 校验 FUSE 挂载点存活、设备 ID（`st_dev`）及远端 `.alpine-vault-mirror-owner` 主机归属标记。
   - 按原子安全顺序分批同步：**Batch 1** 上传 `config`/`keys/*`/`data/*` → **Batch 2** 上传 `index/*`/`snapshots/*`（关键元数据强制 SHA-256 校验，普通 Pack 校验文件大小、关闭后首尾 4 KiB 边界回读及 `st_dev`）；仅当所有上传成功且允许清理（`defer_delete = false` 或手动 `sync --prune-remote`）时，再执行 **Batch 3** 删旧 `snapshots/*`/`index/*` → **Batch 4** 删旧 `data/*`/`keys/*`。
   - 写入 `last-run-<hash12>.json` 运行报告，触发 `[hooks]` 自定义命令，并按 `[notify]` 配置并发推送多渠道诊断通知。

其余子命令则分别覆盖日常运维与灾备恢复：`sync`（手动补传/分桶 SHA-256 修复/远端旧块清理）、`verify`（本地校验 + 远端镜像一致性核查）、`doctor`（7 项只读健康巡检）、`notify test`（测试通知渠道连通性与不同严重度排版）、`list`（查看本地/云端快照）、`unlock`（清理 Restic 陈旧锁）、`recover-services`（独立拉起异常遗留停服服务），以及 `restore-alpine` / `restore-macos`（灾难恢复与跨平台迁移）。

### 2. 会达到什么样的效果？

- **客户端强加密 + 增量去重**：云端网盘仅存放 Restic AES-256 密文数据包，不泄露任何明文文件或目录结构；首次全量后，后续每次备份仅增量写入和上传变化的数据块。
- **业务与数据库一致性**：结合逻辑 SQL 导出（`db_dumps`）和可选的短暂停服窗口，避免热拷贝运行中数据库导致物理文件撕裂，同时为跨架构迁移（如 x86_64 → Apple Silicon）保留可直接导入的逻辑备份。
- **本地 + 云端双保险（默认 `local-mirror`）**：本机保留可快速恢复的完整去重仓库，网盘保留异地容灾副本；即使备份时网盘断连，本地快照仍可正常完成，稍后补传即可。
- **端到端可恢复且无厂商锁定**：
  - Alpine 整机故障时，通过 Live ISO + `restore-alpine` 实现全盘 1:1 还原、自动重写 `/etc/fstab` 新 UUID 与 Btrfs 子卷并重建 `mkinitfs`/GRUB/extlinux 引导；
  - 迁往 macOS 或 Mac 换机时，通过 `restore-macos` 自动还原数据、导入 Docker 命名卷、生成路径重映射后的 `docker-compose.macos.yml`、`Brewfile` 与分步收尾手册 `MIGRATION_REPORT.md`；
  - 即使未来没有 `alpine-vault`，仅凭官方 `restic` 和离线保管的 `restic.key` 即可在任意平台解密恢复全部数据。
- **状态可观测与防静默漏备**：每次备份/同步沉淀结构化 `last-run` 状态报告，结合 `doctor` / `verify` 定期巡检、内置 `[notify]` 多渠道诊断告警与 `[hooks]` 钩子，及时发现空间不足、部分文件漏备（`partial_success`）、网盘偏移或遗留停服问题，并直接给出可执行补救命令。

### 3. 执行期间会存在什么样的影响？

| 影响维度 | 具体表现与持续阶段 | 缓解与控制方式 |
|---|---|---|
| **服务短暂中断** | 仅当配置了 `quiesce.stop_*` 时发生，持续于 **Stage 3（停服导出）+ Stage 4（Restic 快照）**；快照结束立即拉起，**不包含** Stage 5 清理与 Stage 6 云端上传（增量快照一般为数秒至数分钟）。 | 仅用 `before_stop` `db_dumps` 不配 `stop_*` 可实现**零停服**；仅将有状态数据库/强依赖容器列入 `stop_*`。**注意**：`direct-cloud` 模式下 Stage 4 直接写网盘，配置 `stop_*` 会造成长时间停机，不建议在 `direct-cloud` 下停服。 |
| **本地磁盘空间占用** | `local-mirror` 下本机需存放一份去重压缩后的完整仓库；Stage 3 导出 `db_dumps` 和未压缩 Docker 卷 `.tar` 会临时占用 `meta_dir` 所在分区约等于被导出库/卷大小的空间（Stage 4 结束后立即删除释放）。 | 预留足够本地空间并合理设置 `min_free_space_gib`；空间确实不足时，可启用 `exclude_docker_overlay2 = true`、通过 `exclude_docker_volumes` 排除缓存卷，或切换 `storage_mode = "direct-cloud"`。 |
| **CPU、内存与磁盘 I/O** | Stage 4（文件遍历、分块哈希与 Zstd 压缩）与 Stage 5（`prune` 重打包、`check` 校验）会产生较高的本地磁盘读 I/O 与 CPU/内存开销。 | 配置 `repository.gomaxprocs`、`gogc`、`gomemlimit` 限制资源峰值；安排在业务低峰（如凌晨 03:00）运行；macOS `launchd` 模板已默认启用 `LowPriorityIO` 和 `Background`。 |
| **网络上行与网盘队列** | Stage 6 同步（或 `direct-cloud` Stage 4）会持续向 CloudDrive2 / 百度网盘写入加密 Pack，可能占满上行带宽或使 CloudDrive2 后台上传队列积压。 | 通过 `cloud.bandwidth_limit_mbps` / `bandwidth_limit_kbps` 限速；保持 `verify_mode = "size"` 与 `defer_delete = true` 减少网盘回读流量和异步删除竞争。 |
| **并发互斥与电源行为** | 同一配置下通过本地排他锁阻止同时运行多个 `backup`/`sync`/`verify`/`unlock`/`recover-services` 实例；macOS 备份/同步/校验/恢复期间会阻止系统空闲与插电休眠。 | 避免重复叠加调度；笔记本可设 `backup.skip_on_battery = true` 防止电池供电时触发备份。 |
| **异常中断处理** | 遇 `Ctrl-C`/`SIGTERM` 或阶段失败时，先释放临时卷归档/明文敏感文件再逆序重启服务；即使遭遇 `SIGKILL`/断电，落盘的 `quiesced-services-*.json` 也会在 `doctor` 中报警。 | 运行 `alpine-vault recover-services` 可独立拉起遗留停服服务；遇陈旧仓库锁可执行 `alpine-vault unlock`。 |

---

## 安装

### Alpine Linux（静态 musl 二进制）

`alpine-vault` 为纯 Rust 实现（无 C/OpenSSL 动态库依赖），可任选以下两种方式之一编译静态 musl 二进制：

1. **编译二进制（二选一）**

- **方式 A：直接使用 `cargo` 编译**（在已安装 Rust 的 Alpine 主机本机编译，或在已配好 musl 交叉链接器如 `musl-tools` / `zig` / `cargo-zigbuild` 的 Linux / macOS / Windows 开发机交叉编译）：

```sh
# 1) 如尚未安装对应 musl target，先通过 rustup 添加（x86_64 或 aarch64 二选一）
rustup target add x86_64-unknown-linux-musl
# rustup target add aarch64-unknown-linux-musl

# 2) 编译静态二进制（显式传入 --target，使 RUSTFLAGS 仅作用于目标二进制而不影响宿主机 proc-macro）
cargo build --release --locked --target x86_64-unknown-linux-musl

# 产物路径：target/x86_64-unknown-linux-musl/release/alpine-vault
# （若已安装 cargo-zigbuild，也可免手配链接器直接交叉编译：
#   RUSTFLAGS="-C target-feature=+crt-static" cargo zigbuild --release --locked --target x86_64-unknown-linux-musl）
```

- **方式 B：通过 `Dockerfile.musl` 容器编译**（无需在构建机配置交叉链接器，也无需在目标 Alpine 主机安装 Rust 工具链）：

```sh
# x86_64
docker buildx build --platform linux/amd64 --output type=local,dest=./dist -f Dockerfile.musl .

# aarch64
docker buildx build --platform linux/arm64 --output type=local,dest=./dist -f Dockerfile.musl .
```

2. **部署到 Alpine 主机**并安装运行时依赖 `restic`（要求 `restic >= 0.16.0`，推荐 `>= 0.17.0` 以支持 `--group-by host,tags` 父快照分组；`0.16.x` 会自动兼容降级）：

```sh
apk add --no-cache restic
# 将上面得到的静态二进制（如 ./dist/alpine-vault 或 target/x86_64-unknown-linux-musl/release/alpine-vault）安装到 PATH：
install -m 0755 ./alpine-vault /usr/local/bin/alpine-vault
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

也可以直接参考仓库根目录下的 `config.alpine.example.toml` 与 `config.macos.example.toml`。如手动复制模板文件，请确保配置文件权限至少收紧为 `0600`（当配置了 `db_dumps`、`hooks` 或 `[notify]` 通知渠道/代理时，`config check` 会强制要求非组/其他用户可读，且配置文件与密钥文件的所有祖先目录均不可被组/其他用户写入）。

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

# 一键测试通知渠道连通性与不同严重度排版（支持按渠道名称过滤；backup/sync 支持 --no-notify，verify/doctor 支持 --notify / --no-notify）
alpine-vault notify test
alpine-vault notify test --channel ops-feishu --level error
alpine-vault doctor --notify

# 全局选项：使用 -c / --config 指定非默认配置文件，使用 -v / --verbose（或 RUST_LOG=debug）开启详细调试日志
alpine-vault -v backup -c /path/to/config.toml
```

### 6. 关键配置项说明

完整的全量参数含义、默认值、校验规则与典型场景组合请参阅 [docs/CONFIG.md](docs/CONFIG.md)，以下为部署前最需留意的要点：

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
- **`[notify]` 内置消息通知系统（Telegram / 飞书 / 企业微信 / 钉钉 / 通用 Webhook）**：无需安装 `curl` 或编写外部脚本，支持全局与单渠道独立设置通知级别（`all` / `warning` / `error` / `critical`）、中文/英文切换、HTTP/SOCKS5 代理、飞书/钉钉 HMAC-SHA256 加签与失败时可选 `@所有人`，并自动生成带阶段定位和补救命令的诊断消息；配置渠道后须保持 `config.toml` 为 `0600` 权限，可用 `alpine-vault notify test` 验证连通性（完整参数见 [docs/CONFIG.md](docs/CONFIG.md)）。
- **`[hooks]` 告警通知钩子（`on_success_cmd` / `on_warning_cmd` / `on_failure_cmd`）**：`backup` 与 `sync` 结束后自动通过 `sh -c` 触发对应钩子（超时由 `hooks.timeout_secs` 控制，默认 `60` 秒）。当备份以 `partial_success`（Restic 退出码 3 且未遗漏关键元数据/顶层路径）结束时，若配置了 `on_warning_cmd` 则触发它，否则回退触发 `on_success_cmd`（同时 `doctor` Check 7 会将 `partial_success` 标记为 `[FAIL]` 以防静默漏备）。钩子进程自动获得以下环境变量：`ALPINE_VAULT_COMMAND`（`backup` / `sync`）、`ALPINE_VAULT_STATUS`（`success` / `partial_success` / `failure`）、`ALPINE_VAULT_SNAPSHOT_ID`、`ALPINE_VAULT_ERROR`、`ALPINE_VAULT_WARNINGS`（错误与告警文本各截断至 32 KiB 以内）。
- **恢复加速与空间清理（`restore-macos`）**：从 CloudDrive2 / FUSE 挂载恢复时可通过 `--cache-dir <DIR>` 指定本地 SSD Restic 缓存目录显著提速；导入 Docker 命名卷完成后可通过 `--cleanup-archives` 自动清理 `<dest>/meta/docker/volume_archives/` 释放双倍磁盘占用。

---

## 内置消息通知系统（Telegram / 飞书 / 企业微信 / 钉钉 / Webhook）

`alpine-vault` 内置纯 Rust 零外部依赖的消息通知子系统（目标主机无需安装 `curl` 或额外 CA 证书包，完全兼容 `Dockerfile.musl` 静态编译），覆盖 `backup`、`sync`、`verify` 与 `doctor` 四个命令：

- **支持渠道**：原生内置 **Telegram（HTML）**、**飞书（着色交互卡片 + HMAC-SHA256 加签）**、**企业微信（Markdown + 失败时可选 `@all` 文本强提醒）**、**钉钉（Markdown + 毫秒级 HMAC-SHA256 加签）** 与 **通用 Webhook（`schema_version = 1` 结构化 JSON + 自定义 Header）**。
- **四级严重度与按渠道路由**：支持 `success` < `warning`（部分备份成功 / 成功但带过程告警 / 电池跳过）< `error`（中断失败）< `critical`（静默服务未能拉起、FUSE 断连中止、`verify` 哈希损坏或 `restic check` 失败、`doctor` 检出遗留停服或远端仓库冲突）；全局与每个渠道均可独立设置 `min_level = "all" | "warning" | "error" | "critical"`。
- **自包含可补救内容**：单条通知即清晰标出主机、任务、耗时、**中断于哪个 Stage**、**本地快照是否已安全落盘**、**静默服务是否全部恢复**、错误原因、带 `[Stage N]` 前缀的过程告警列表，以及按优先级生成的可直接复制执行的**补救建议命令**（如 `alpine-vault recover-services` / `sync` / `unlock` / `sync --verify-existing`）。
- **容错与安全**：通知发送在释放排他锁与恢复业务服务之后并发执行，发送失败仅记录脱敏告警日志，**绝不影响主流程退出码**；收到 `SIGINT`/`SIGTERM` 时自动缩短超时并停用重试；配置任意通知渠道或代理后须保持 `config.toml` 为 `0600` 权限。

### 快速配置示例

```toml
[notify]
enabled = true
min_level = "all"                         # 全局默认最低级别: "all" | "warning" | "error" | "critical"
locale = "zh"                             # 通知语言: "zh"（默认）| "en"
notify_on_verify = "on_failure"           # verify 通知策略: "never" | "on_failure" | "always"
notify_on_doctor = "on_failure"           # doctor 通知策略: "never" | "on_failure" | "always"

# 日常成功与告警推送到飞书卡片
[[notify.feishu]]
name = "ops-feishu"
min_level = "all"
webhook_url = "https://open.feishu.cn/open-apis/bot/v2/hook/xxxx"
secret = "your-feishu-secret"             # 可选：群机器人安全设置开启签名校验时填写
mention_all_on_error = true               # error/critical 时卡片内 @所有人

# 仅在失败或严重故障时同时推送到 Telegram
[[notify.telegram]]
name = "ops-tg"
min_level = "error"
bot_token = "123456789:AA..."
chat_id = "-1001234567890"
proxy = "http://127.0.0.1:7890"           # 可选：支持 http:// 与 socks5://
```

配置完成后可用以下命令验证连通性与不同严重度排版（各平台 Token / Webhook 获取步骤与完整参数见 [docs/NOTIFY.md](docs/NOTIFY.md) 与 [docs/CONFIG.md](docs/CONFIG.md)）：

```sh
# 向所有已启用渠道发送 [TEST] 测试通知
alpine-vault notify test

# 仅测试指定渠道，并预览 critical 严重度的告警样式与补救建议
alpine-vault notify test --channel ops-feishu --level critical

# 单次运行临时开关：backup/sync 可静默；verify/doctor 可强制在成功时也推送（仍遵守 enabled 与各渠道 min_level）
alpine-vault backup --no-notify
alpine-vault verify --notify
alpine-vault doctor --notify
```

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
