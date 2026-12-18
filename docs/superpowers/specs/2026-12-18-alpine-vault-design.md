# `alpine-vault` 设计规格文档

- **日期**：2026-12-18
- **状态**：已确认（v3：含跨平台 macOS 备份/还原与大规模数据扩展能力）
- **目标**：打造一套跨平台（Alpine Linux + macOS）加密增量自动备份与灾备恢复工具，经由 CloudDrive2 挂载的百度网盘实现异地容灾。既可在当前物理机 Alpine（`sys` 模式 `ext4`）上实现**全系统快照与 1:1 还原**，也能在换机至 macOS 时**一键迁移恢复容器与数据**，并在迁移到 macOS 后**继续原生运行，对 macOS 系统进行每周自动加密备份与后续换机还原**。

---

## 1. 背景与核心约束

| 维度 | 现状与约束 |
|---|---|
| 当前源系统 | 物理机 Alpine Linux，`sys` 模式安装，根文件系统 `ext4` |
| 未来目标系统 | 可能继续使用 Alpine Linux，也可能更换为 macOS（Intel / Apple Silicon）并长期使用 |
| 数据规模 | 约 100GB 数据，当前硬盘剩余空间约 300GB |
| 工作负载 | 混合模式 Docker（部分 `docker-compose`，部分手动 `docker run`）+ 宿主机原生服务（Alpine OpenRC / macOS Homebrew & launchd）与数据库（可接受短暂一致性停服） |
| 备份目标 | 百度网盘，通过 CloudDrive2 FUSE/网络挂载至本地路径 |
| 频率与留存 | 每周自动增量备份 1 次，保留最近 1 个月（至少 4 份快照） |
| 安全要求 | 客户端强加密（AES-256），防止明文泄露与网盘误删/和谐 |
| 恢复矩阵 | 1) **Alpine → Alpine**：全盘 1:1 还原；2) **Alpine → macOS**：跨平台容器/卷/数据一键迁移；3) **macOS → macOS**：新 Mac 数据、Docker 容器/卷与 Homebrew 软件一键还原 |

**关键工程挑战**：
1. **CloudDrive2 FUSE 不可靠性**：直接在网盘挂载点运行备份仓库的锁、随机写与 `prune` 容易因限速/断流导致仓库损坏或停服时间失控。
2. **Linux 与 macOS 系统差异**：
   - Alpine 可直接备份整个 `/` 和 `/var/lib/docker/volumes`；
   - macOS 具有 APFS 签名系统卷（SSV）与 SIP 保护，不应全盘备份 `/`，而应以指定目录 + `Brewfile`/launchd 元数据为主；且 macOS 上的 Docker 卷运行在 Linux 虚拟机内部（Docker Desktop / OrbStack / Colima），必须通过容器卷导出机制才能被宿主机备份。

---

## 2. 总体架构与技术选型

采用 **「Rust 跨平台单二进制编排工具 (`alpine-vault`) + 官方 `restic` 底层引擎 + 原生安全 CloudDrive2 同步」** 架构：

- **实现语言**：Rust（Edition 2021），同一套代码编译出：
  - Alpine 静态二进制（`x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl`，可在 Alpine 宿主机和 Alpine Live ISO 救援环境中零依赖运行）；
  - macOS 原生二进制（`aarch64-apple-darwin` / `x86_64-apple-darwin`）。
- **底层备份引擎**：调用官方 `restic` 二进制（Alpine `apk add restic`，macOS `brew install restic`），获得成熟的 AES-256 加密、内容分块去重、zstd 压缩和完整性校验；且极端情况下任意机器仅用官方 `restic` 即可直接恢复网盘数据。
- **弹性存储架构（应对 100GB → 1TB+ 数据增长）**：
  1. **默认 `local-mirror` 模式（本地镜像 + 增量同步）**：在短暂静默窗口内极速完成本地增量快照、留存清理与校验，服务恢复后由 Rust 原生同步引擎增量上传至 CloudDrive2，最稳、停服最短。
  2. **大容量 `direct-cloud` 模式（直写云端 + 本地元数据缓存）**：当数据规模超过本地可用余量时，可切换为 Restic 直写 CloudDrive2（配合本地 `--cache-dir` 元数据缓存与 `128MiB` 大块），实现本地零仓库副本；也可通过 `-c <config>` 将“核心系统/数据库（`local-mirror`）”与“大体积冷数据（`direct-cloud`）”拆分为两份配置分别调度。

### 2.1 数据流总览

```text
[平台自适应元数据采集] ──► meta/
  ├─ Alpine: apk / OpenRC / 分区与引导 / crontabs
  ├─ macOS : Brewfile / brew services / launchd plists / crontabs
  └─ 通用  : docker inspect -> docker-compose.generated.yml / volumes / networks
                                   │
[RAII ServiceGuard 停服] ──► [数据库逻辑导出 -> meta/db_dumps/]
  ├─ Docker 容器 (通用)        [Docker Named Volumes 归档 (macOS / directories 模式)]
  ├─ OpenRC 服务 (Alpine)
  └─ Brew 服务   (macOS)
                                   │
                                   ▼
                        [restic backup (本地仓库)]
                                   │
[RAII ServiceGuard 立即恢复服务] ◄──┘  (停服窗口仅限本地增量写入耗时)
                                   │
                                   ▼
                        [restic forget --prune & check]
                                   │
                                   ▼
                        [Rust 原生 CloudDrive2 增量同步]
                        (跨平台挂载健康探针 -> 跳过 locks/ -> 先新块 -> 再索引快照 -> 后删旧块)
```

---

## 3. 模块划分与接口边界

项目按职责拆分为独立模块，外部命令调用全部抽象在 `CommandRunner` trait 之后，保证全套单元与集成测试可在任意开发机（Windows/Linux/macOS）无特权运行。

| 模块 | 文件路径 | 核心职责 | 关键依赖 |
|---|---|---|---|
| CLI 入口 | `src/cli.rs`, `src/main.rs` | 子命令路由、参数解析（`clap`）、日志初始化、退出码映射 | 各业务模块 |
| 平台检测 | `src/platform.rs` | 运行时 OS 识别（`Alpine` / `Linux` / `MacOS`）、默认排除路径与挂载检测策略分发 | `std::env` |
| 配置与校验 | `src/config.rs` | TOML 反序列化（`deny_unknown_fields`）、语法/语义/平台适配深度检查、结构化诊断报告 | `serde`, `toml` |
| 系统命令抽象 | `src/runner.rs` | `CommandRunner` trait、`RealRunner` 实现与测试用 `MockRunner` | `std::process` |
| 互斥锁与信号 | `src/lock.rs`, `src/signal.rs` | 跨平台排他锁文件（防止定时任务重叠）、`SIGINT`/`SIGTERM` 安全退出 | `fs2`, `ctrlc` |
| 平台与 Docker 采集 | `src/inventory/` | Alpine 采集（`apk`/OpenRC/磁盘/引导）、macOS 采集（`Brewfile`/launchd/`sw_vers`）、Docker `inspect` 反向生成 `docker-compose.generated.yml` 与卷归档 | `runner`, `serde_json`, `serde_yaml` |
| 一致性静默 | `src/quiesce.rs` | 跨平台 `ServiceGuard` RAII 守卫（支持 Docker 容器、OpenRC 服务、macOS `brew services`）+ 数据库逻辑导出钩子 | `runner`, `config` |
| Restic 封装 | `src/repo.rs` | `init`、`backup`、`forget --prune`、`check`、`snapshots`、`restore` 封装（通过 `RESTIC_PASSWORD_FILE` 传密） | `runner`, `config` |
| CloudDrive2 同步 | `src/cloud_sync.rs` | 跨平台挂载健康检测（Linux `/proc/mounts`、macOS `mount` 解析 + 探测写入）、Restic 仓库安全排序增量同步、校验与指数退避重试 | `sha2`, `walkdir` |
| Alpine 恢复 | `src/restore_alpine.rs` | 根分区 1:1 还原、虚拟挂载点重建、`/etc/fstab` UUID 自动修复、`chroot` 重建 GRUB/extlinux 与 `mkinitfs` | `repo`, `runner` |
| macOS 恢复 | `src/restore_macos.rs` | 兼容 **Alpine→macOS** 与 **macOS→macOS**：按需提取、Docker 卷导入（支持宿主卷目录与 `.tar` 归档）、compose 路径重映射、Homebrew 恢复指引与 `MIGRATION_REPORT.md` | `repo`, `inventory`, `runner` |
| 健康检查 | `src/doctor.rs` | 整合配置检查、依赖工具检查、磁盘余量（`statvfs`）、CloudDrive2 挂载状态与本地/云端快照对齐检测 | `config`, `repo`, `cloud_sync` |

---

## 4. TOML 配置规范与配置文件检查（`config check`）

### 4.1 配置文件结构

Alpine 默认路径 `/etc/alpine-vault/config.toml`，macOS 推荐路径 `~/.config/alpine-vault/config.toml`（均可通过 `-c <path>` 指定）。

```toml
[backup]
mode = "full-system"                      # Alpine: "full-system" | "directories"；macOS 仅支持 "directories"
include_paths = []                        # 需要备份的绝对路径列表（macOS 下至少指定 1 项，如业务目录、配置目录）
extra_excludes = []                       # 额外排除规则（glob 或路径）
exclude_docker_overlay2 = false           # 仅 Alpine full-system 生效；数据量大时可设 true 跳过可重新拉取的镜像层
export_docker_volumes = "auto"            # "auto" | "always" | "never"
                                          # "auto": Alpine full-system 下为 false（已含 /var/lib/docker），
                                          #         macOS 或 directories 模式下自动导出为未压缩 tar 供 Restic 去重
exclude_docker_volumes = []               # 跳过 tar 导出的超大 Docker Named Volume 名称列表
min_free_space_gib = 20                   # 本地仓库所在分区的最小可用空间安全阈值

[repository]
storage_mode = "local-mirror"             # "local-mirror"（本地仓库+同步网盘）| "direct-cloud"（直写网盘，零本地副本）
local_repo = "/var/backups/alpine-vault/repo"
meta_dir = "/var/backups/alpine-vault/meta"
cache_dir = ""                            # 可选：Restic 本地元数据缓存目录（direct-cloud 模式推荐指定本地 SSD 路径）
password_file = "/etc/alpine-vault/restic.key"
pack_size_mib = 64                        # 4..=128，默认 64MiB（大容量/direct-cloud 推荐 128MiB）
compression = "auto"                      # "auto" | "off" | "max"
prune_max_unused = "10%"                  # 传给 restic prune --max-unused，防止大规模仓库每周重打包导致网盘重复上传
check_read_subset = "5%"                  # 每次备份后抽样校验比例（如 "5%"、"1%"、"2G"）

[repository.retention]
keep_last = 4
keep_weekly = 4
keep_monthly = 1

[cloud]
enabled = true
mount_root = "/mnt/clouddrive"            # CloudDrive2 根挂载点（macOS 通常在 /Volumes/... 或 ~/CloudDrive）
target_repo = "/mnt/clouddrive/BaiduNetdisk/backups/alpine-vault/repo"
verify_mode = "sha256"                    # "size" | "sha256"（TB 级大数据推荐 "size" 避免回读网盘流量）
bandwidth_limit_mbps = 0                  # 上传限速（MB/s，0 表示不限速；大数据量下建议限速防止占满宽带）
max_retries = 3
retry_base_delay_secs = 5

[quiesce]
stop_openrc_services = []                 # Alpine 原生服务，如 ["mariadb", "postgresql", "nginx"]
stop_brew_services = []                   # macOS Homebrew 服务，如 ["postgresql@16", "redis", "nginx"]
stop_docker_containers = []               # 跨平台 Docker 容器，如 ["postgres-main", "redis"]
command_timeout_secs = 300

# 可选：数据库逻辑导出命令，输出文件自动放入 meta_dir/db_dumps/
[[quiesce.db_dumps]]
name = "mysql-all"
command = "mysqldump --all-databases --single-transaction"
output_filename = "mysql-all.sql"
when = "before_stop"                      # "before_stop" | "while_stopped"

[hooks]
on_success_cmd = ""                       # 可选成功通知命令
on_failure_cmd = ""                       # 可选失败告警命令（环境变量注入错误上下文）
```

### 4.2 TOML 配置文件检查器设计

提供独立子命令 `alpine-vault config check [-c <path>] [--strict] [--json]`，并在 `doctor` 及所有核心命令启动前自动运行基础校验。

**检查分为 3 层，输出带严重级别（`ERROR` / `WARN`）与修复建议的结构化诊断报告**：

1. **语法与 Schema 层（`ERROR`）**
   - 文件可读性与合法 TOML 语法解析，精确定位出错行号、列号与片段。
   - 所有配置结构体启用 `#[serde(deny_unknown_fields)]`，拼写错误字段（如 `keep_week`、`local_path`）直接报错，杜绝静默忽略。
   - 枚举值合法性校验（`mode`、`export_docker_volumes`、`storage_mode`、`compression`、`verify_mode`、`when`）。
2. **路径与语义一致性层（`ERROR`）**
   - 所有核心路径（`meta_dir`、`password_file`、`include_paths`，以及启用的 `local_repo`、`cache_dir`、`cloud.mount_root`、`cloud.target_repo`）必须为非空绝对路径。
   - **存储模式一致性校验**：
     - `storage_mode = "direct-cloud"` 时，`cloud.enabled` 必须为 `true`；
     - `storage_mode = "local-mirror"` 时，`local_repo` 必须非空。
   - **防循环套娃与路径冲突检测**：
     - `meta_dir` 与 `local_repo`（及 `cache_dir`）不得相同或互为父子目录；
     - `cloud.enabled = true` 时，`cloud.target_repo` 必须位于 `cloud.mount_root` 之下，且不得与 `local_repo` 或 `meta_dir` 相同或互为父子目录；
     - `mode = "directories"` 时，`include_paths` 不能为空。
   - **平台适配规则校验**：
     - 在 macOS 上配置 `mode = "full-system"` 直接报 `ERROR`（提示 macOS 受 APFS SSV/SIP 保护，请使用 `mode = "directories"`）。
   - **参数范围校验**：
     - `pack_size_mib` 必须在 `4..=128` 范围内；
     - `retention` 至少保留 1 份快照（`keep_last + keep_weekly + keep_monthly >= 1`）；
     - `cloud.max_retries >= 1`、`quiesce.command_timeout_secs >= 10`；
     - `prune_max_unused` 匹配合法 Restic 比例/容量格式（如 `10%`、`unlimited`、`500M`、`2G`）；
     - `check_read_subset` 匹配合法 Restic 比例/容量格式（如 `5%`、`1/20`、`2G`）；
     - `quiesce.db_dumps` 中 `name`、`command`、`output_filename` 均不能为空，`output_filename` 不得包含路径穿越（`..`、`/`、`\`），且 `name`/`output_filename` 不可重复；
     - `stop_openrc_services`、`stop_brew_services`、`stop_docker_containers` 中不得包含空字符串。
3. **运行时环境与安全层（`ERROR` / `WARN`，`--strict` 将 `WARN` 提升为失败）**
   - `password_file` 存在且非空（`ERROR`）；Unix（Alpine 与 macOS）下检查权限是否为 `0600`（若对同组或其他用户可读则报 `ERROR`）。
   - 跨平台服务配置提醒：macOS 上配置了非空 `stop_openrc_services` 报 `WARN`；Linux 上配置了非空 `stop_brew_services` 报 `WARN`。
   - `include_paths` 中配置的路径是否存在（不存在报 `WARN`）。
   - 服务/容器列表中是否存在重复条目（`WARN`）。
   - `cloud.enabled = true` 时检测 `cloud.mount_root` 是否存在（不存在报 `WARN`）。

**退出码**：`0` = 通过；`2` = 配置校验失败。

---

## 5. 备份流水线详细设计（`alpine-vault backup`）

支持选项：`--skip-sync`（仅本地备份）、`--dry-run`（校验并打印执行计划不实际修改）。

### 阶段 1：预检与互斥锁
- 运行配置检查（语法 + 语义 + 平台规则 + 密钥权限）。
- 获取跨平台排他锁文件：Linux 优先 `/run/alpine-vault.lock`（不可写时回退至 `<local_repo>.lock`），macOS 默认使用 `<local_repo>.lock`（无需 root 权限）。
- 校验 `restic` 可执行、本地仓库已初始化、本地仓库所在分区剩余空间 ≥ `min_free_space_gib`。
- **不在此阶段因 CloudDrive2 离线而中止**：确保本地加密快照优先落盘。

### 阶段 2：平台自适应与 Docker 混合模式全景采集
每次备份前清空并重新生成 `meta_dir` 内容：

- **通用元数据**：
  - `meta/system.json`：`source_os`（`"alpine"` | `"linux"` | `"macos"`）、主机名、CPU 架构（`uname -m`）、系统版本与内核信息。
  - `meta/manifest.json`：`schema_version = 1`、`source_os`、`arch`、备份模式、`include_paths`、各元数据文件索引。
- **Alpine 专属采集**（运行于 Alpine 时）：
  - `meta/apk-world.txt`：`/etc/apk/world` 与 `apk info -v` 完整包列表；
  - `meta/openrc-services.json`：`rc-status -a` 运行态与 `rc-update show` 自启级别；
  - `meta/disks.json`：`blkid` UUID、挂载点映射、`/etc/fstab` 副本与引导类型（UEFI/BIOS、GRUB/extlinux）；
  - `meta/host-services.json`：非默认 OpenRC 服务、`/etc/crontabs/*`、`/etc/local.d/*`。
- **macOS 专属采集**（运行于 macOS 时）：
  - `meta/Brewfile`：执行 `brew bundle dump --force --file=<meta>/Brewfile`（完整记录 Homebrew Formulae、Casks、Taps，支持新 Mac 一键装回）；
  - `meta/brew-services.json`：`brew services list` 输出及运行状态；
  - `meta/launchd-services.json`：扫描 `~/Library/LaunchAgents`、`/Library/LaunchAgents`、`/Library/LaunchDaemons` 用户自定义 plist 路径与标签；
  - `meta/host-services.json`：汇总 Brew 服务、用户 launchd 项与 `crontab -l`。
- **Docker 混合模式采集**（Alpine 与 macOS 完全通用，若本机未运行 Docker 则记录并跳过）：
  - `meta/docker/containers-inspect.json`：所有容器（含已停止容器）的完整 `docker inspect` JSON；
  - `meta/docker/volumes.json` 与 `meta/docker/networks.json`：所有 Named Volumes 与自定义网络元数据；
  - `meta/docker/compose-files-index.json`：从容器 label `com.docker.compose.project.config_files` 提取的原始 compose 文件路径；
  - **`meta/docker/docker-compose.generated.yml`**：由 Rust 确定性反向生成，覆盖 `docker-compose` 与手动 `docker run` 容器（完整保留 `image`、`container_name`、`restart`、`entrypoint`、`command`、`working_dir`、`user`、`environment`、`ports`、`volumes`、`networks`/`network_mode`、`privileged`、`cap_add`、`devices`、`extra_hosts`、`labels`）。

### 阶段 3：一致性静默、逻辑导出与 Docker 卷归档
- 执行 `when = "before_stop"` 的 `db_dumps`（热备），输出到 `meta_dir/db_dumps/<output_filename>`。
- 创建跨平台 `ServiceGuard`：
  1. 按顺序停止 `stop_docker_containers` 中**当前处于运行态**的容器；
  2. Alpine 下按顺序停止 `stop_openrc_services` 中**当前处于 `started`** 的服务；
  3. macOS 下按顺序停止 `stop_brew_services` 中**当前处于 `started`** 的服务。
- 执行 `when = "while_stopped"` 的 `db_dumps`（冷备）。
- **Docker Named Volumes 归档**（当 `export_docker_volumes = "always"`，或 `"auto"` 且处于 macOS / `directories` 模式时）：
  - 在静默期内将每个不在 `exclude_docker_volumes` 中的 Named Volume 通过轻量只读容器导出为**未压缩 tar 文件** `meta/docker/volume_archives/<vol_name>.tar`（解决 macOS Docker VM 隔离、APFS 大小写不敏感和 Linux 属主权限丢失问题，且未压缩 tar 可被 Restic 良好分块去重与 zstd 压缩）。
  - `restic backup` 完成后立即清理 `meta/docker/volume_archives/` 临时归档文件，避免大卷长期占用本地磁盘。
- **RAII 保障**：`ServiceGuard::drop` 按严格反序先拉起宿主机服务（OpenRC / Brew），再拉起原运行态 Docker 容器；同时注册 `SIGINT`/`SIGTERM` 处理器确保中断时也能完整触发恢复。

### 阶段 4：Restic 增量快照与立刻恢复服务
- 确定目标写入仓库：`local-mirror` 模式写入 `repository.local_repo`；`direct-cloud` 模式先执行挂载健康探针后直接写入 `cloud.target_repo`（若配置 `cache_dir` 则传入 `--cache-dir`）。
- 构造平台自适应排除列表：
  - **Alpine 排除**：`/proc`、`/sys`、`/dev`、`/run`、`/tmp`、`/mnt`、`/media`、`/lost+found`、`/var/cache/apk`（以及可选的 `/var/lib/docker/overlay2`、`/var/lib/docker/buildkit`）；
  - **macOS 排除**：`**/Library/Caches`、`**/.Trash`、`**/.DS_Store`、`**/Library/Application Support/MobileSync`、`/Volumes`、`/private/tmp`、`/private/var/vm`；
  - **通用排除**：`repository.local_repo`、`repository.cache_dir`、`cloud.mount_root`、`cloud.target_repo` + `backup.extra_excludes`。
- 调用 `restic backup`：
  - `mode = "full-system"`（仅 Alpine）：备份 `/`（带 `--one-file-system`）+ `include_paths` + `meta_dir`；
  - `mode = "directories"`（Alpine 或 macOS）：备份 `include_paths` + `meta_dir`；
  - 统一附加 `--compression <compression>`、`--pack-size <pack_size_mib>`、`--tag alpine-vault`、`--tag <source_os>`、`--tag <mode>`。
- **快照命令一返回，立即 `drop(service_guard)` 恢复全部数据库与服务**，随后清理临时 `meta/docker/volume_archives/` 目录。

### 阶段 5：留存策略与抽样校验
- 执行 `restic forget --keep-last N --keep-weekly N --keep-monthly N --prune --max-unused <prune_max_unused>`（防止大仓库频繁重打包引发网盘无效重传）。
- 执行 `restic check --read-data-subset=<check_read_subset>`。

### 阶段 6：CloudDrive2 安全增量同步（仅 `local-mirror` 模式执行，也可由 `alpine-vault sync` 单独触发）
1. **跨平台挂载健康探针**：
   - Linux：解析 `/proc/mounts`，确认 `cloud.mount_root` 已独立挂载且非根设备；
   - macOS：解析 `mount` 输出（确认 `cloud.mount_root` 或其祖先路径为独立挂载点，非根 APFS 系统卷）；
   - 通用活性检测：尝试列举 `cloud.target_repo` 并在其下执行轻量 `.alpine-vault-probe` 写入与删除测试。
   - 探测失败则立即报错退出并触发 `on_failure_cmd`，严禁误写本地磁盘。
2. **目录扫描、断点续传与安全依赖排序**（严格跳过 `locks/` 目录）：
   - **天然断点续传与残缺块修复**：远端已存在且文件大小与本地一致的不可变文件直接跳过；若远端存在同名但**大小不一致**的残缺文件（上次上传中断遗留），自动加入上传队列覆盖重传。
   - **Batch 1**：上传缺失或大小不匹配的 `config`、`keys/*`、`data/*`；
   - **Batch 2**：上传缺失或大小不匹配的 `index/*`、`snapshots/*`；
   - **Batch 3**：删除远端过期 `snapshots/*`、`index/*`；
   - **Batch 4**：删除远端已被 `prune` 回收的 `data/*`、`keys/*`。
3. **顺序限速拷贝、校验与退避重试**：
   - 逐文件顺序拷贝，若配置 `bandwidth_limit_mbps > 0` 则按令牌桶/分块节流控制写入速率；
   - 写入后按 `verify_mode`（`size` 或 `sha256`）校验远端文件；
   - 失败按指数退避重试 `max_retries` 次；若 Batch 1/2 存在失败，**禁止执行 Batch 3/4 删除操作**，确保云端仓库始终可恢复。

### 状态记录与通知钩子
- 写入 `last-run.json`（时间、源平台、阶段耗时、快照 ID、上传字节数、状态/错误）；
- 按结果执行 `hooks.on_success_cmd` / `hooks.on_failure_cmd`。

---

## 6. 跨平台恢复详细设计

### 6.1 Alpine 物理机全盘 1:1 恢复（`alpine-vault restore-alpine`）

适用场景：**Alpine → Alpine**（原硬盘损坏或更换同架构物理机）。

**命令接口**：
`alpine-vault restore-alpine --repo <path> --password-file <file> --target <mount_dir> [--snapshot latest|<id>] [--meta-dir /var/backups/alpine-vault/meta] [--boot-disk /dev/sdX] [--efi-dir /mnt/target/boot/efi] [--skip-bootloader] [--dry-run] [--yes]`

**执行步骤**：
1. 校验目标挂载点已挂载，读取快照 `meta/system.json`，确认 `source_os == "alpine"` 且架构与当前 Live 环境一致；打印恢复计划并确认（不自动分区/格盘）。
2. `restic restore <snapshot> --target <target>` 1:1 还原完整根文件系统。
3. 重建 `<target>/{proc,sys,dev,run,tmp,mnt,media}`（`tmp` 设 `1777`）。
4. 自动修复 `<target>/etc/fstab`（备份为 `fstab.alpine-vault.bak`，将已挂载分区的旧 UUID 替换为 `blkid` 检测到的新 UUID）。
5. 使用 RAII `MountGuard` 绑定挂载 `/dev`、`/proc`、`/sys` 进入 `chroot`，执行 `mkinitfs` 并按引导方式自动重装 GRUB（UEFI/BIOS）或 extlinux。
6. 输出完成摘要并提醒检查新机器网卡名 `/etc/network/interfaces`。

### 6.2 macOS 恢复与迁移（`alpine-vault restore-macos`）

同时支持 **Alpine → macOS 跨平台迁移** 与 **macOS → macOS 换机还原**（依据快照 `meta/manifest.json` 中的 `source_os` 自动适配）。

**命令接口**：
`alpine-vault restore-macos --repo <path> --password-file <file> --dest <dir> [--snapshot latest|<id>] [--meta-dir <path>] [--force-amd64] [--no-start] [--dry-run]`

**执行步骤**：
1. 先提取快照中的 `meta/` 到 `<dest>/meta/`（若未显式传入 `--meta-dir`，默认检查 `/var/backups/alpine-vault/meta` 或通过 `restic ls` 定位 `manifest.json`）。
2. **计算需要提取的路径集合**：
   - 所有容器使用的宿主机 bind-mount 源路径；
   - `manifest.json` 记录的 `include_paths`；
   - 若源快照为 **Alpine**：额外提取 `/var/lib/docker/volumes` 与 `/etc`（配置参考）；
   - 若源快照为 **macOS**：`meta/docker/volume_archives/*.tar` 与 `meta/Brewfile` 已随 `meta/` 提取。
3. 调用 `restic restore <snapshot> --target <dest>/fs --include ...` 按需提取。
4. **Docker Named Volumes 自动导入**：
   - 优先从 `meta/docker/volume_archives/<vol>.tar` 导入（macOS 备份与 `directories` 模式）；
   - 若无 `.tar` 归档且存在 `<dest>/fs/var/lib/docker/volumes/<vol>/_data`（Alpine `full-system` 模式），则从该目录导入；
   - 自动在当前 macOS Docker 中创建同名卷并完整还原数据与权限。
5. **生成 `<dest>/docker-compose.macos.yml`**：
   - 将所有非 `/var/run/docker.sock` 的 bind-mount 源路径重写为 `<dest>/fs<原路径>`；
   - 标注 Linux 特有不兼容项（如 `/dev/...` 物理设备、`network_mode: host` 差异）；
   - 检测跨架构（源 `x86_64` → 目标 `arm64`）并支持 `--force-amd64` 注入 `platform: linux/amd64`。
6. **自动拉起容器**（除非 `--no-start` 或 `--dry-run`）：执行 `docker compose -f <dest>/docker-compose.macos.yml up -d`。
7. **生成 `<dest>/MIGRATION_REPORT.md`**：
   - **当源为 Alpine 时**：输出业务路径映射、Docker 状态、OpenRC/crontab 原生服务清单、数据库 SQL dump 路径、以及常见 `apk` → `brew install` 参考映射命令。
   - **当源为 macOS 时**：输出业务路径映射、Docker 状态、原 Homebrew 服务与 `launchd` plist 清单、数据库 SQL dump 路径，并直接提供一键恢复全部软件与应用的命令：`brew bundle --file=<dest>/meta/Brewfile`。

---

## 7. CLI 命令总览

| 子命令 | 用途 | 支持平台 |
|---|---|---|
| `alpine-vault init [-c config] [--write-example]` | 校验密钥、初始化本地与云端仓库（`--write-example` 按当前 OS 生成对应示例配置） | Alpine / macOS |
| `alpine-vault config check [-c config] [--strict] [--json]` | TOML 语法、Schema、路径冲突、平台规则、安全权限深度检查 | Alpine / macOS |
| `alpine-vault backup [-c config] [--skip-sync] [--dry-run]` | 执行完整 6 阶段备份流水线 | Alpine / macOS |
| `alpine-vault sync [-c config] [--dry-run]` | 单独执行本地仓库到 CloudDrive2 的安全增量同步 | Alpine / macOS |
| `alpine-vault verify [-c config] [--subset 10%]` | 校验本地仓库完整性并核对云端文件清单与校验和 | Alpine / macOS |
| `alpine-vault list [-c config] [--cloud]` | 列出本地或云端仓库的历史快照 | Alpine / macOS |
| `alpine-vault doctor [-c config]` | 全面体检（配置检查、依赖工具、磁盘余量、挂载状态、本地/云端对齐） | Alpine / macOS |
| `alpine-vault restore-alpine ...` | Alpine Live ISO 下的全盘 1:1 恢复与引导修复 | Alpine |
| `alpine-vault restore-macos ...` | macOS 下的跨平台迁移（Alpine→macOS）与换机还原（macOS→macOS） | macOS |

---

## 8. 调度、构建与运维交付物

- **Alpine 定时调度**：`deploy/alpine-vault.cron`（每周日 `03:00`）+ `deploy/logrotate-alpine-vault`。
- **macOS 定时调度**：`deploy/com.alpine-vault.backup.plist`（`launchd` LaunchAgent，每周日 `03:00`，若当时 Mac 处于休眠，唤醒后自动补跑）。
- **双平台示例配置**：`config.alpine.example.toml` 与 `config.macos.example.toml`。
- **跨平台构建**：`Dockerfile.musl`（构建 Alpine `x86_64` / `aarch64` 静态二进制）；macOS 可在目标机直接 `cargo build --release` 或通过 GitHub Actions 产出 universal/arm64 二进制。
- **灾备恢复手册**：`docs/RESTORE.md`（覆盖 Alpine→Alpine、Alpine→macOS、macOS→macOS 以及纯官方 `restic` 应急逃生流程）。
- **安全规范**：密钥仅通过 `RESTIC_PASSWORD_FILE` 环境变量传递，绝不写入命令行参数或日志；关键操作均支持 `--dry-run`。

---

## 9. 测试策略

所有核心逻辑通过 `CommandRunner` 抽象在开发机直接跑通 `cargo test`：

1. **`config` 检查器测试**：非法 TOML、未知字段拼写错误、相对路径、路径嵌套冲突、`direct-cloud` 与 `cloud.enabled` 冲突、macOS 下禁止 `full-system`、跨平台服务配置警告、`pack_size_mib` 越界、`prune_max_unused` / `check_read_subset` 格式错误、保留策略为 0、`db_dumps` 路径穿越与重复名、密钥权限过宽、`--strict` 模式。
2. **Docker Compose 反向生成测试**：解析混合模式 `docker inspect` JSON，验证镜像、环境变量、端口、bind/named 卷、自定义网络、特权/设备与重启策略还原准确。
3. **跨平台 RAII `ServiceGuard` 测试**：覆盖 Docker 容器 + Alpine OpenRC 服务 + macOS `brew services`，验证正常退出、中途失败与部分服务原本停止 3 种场景。
4. **CloudDrive2 同步引擎端到端测试**：验证跳过 `locks/`、Batch 1→2→3→4 顺序、大小不一致残缺文件自动覆盖重传、SHA-256 与 size 校验、失败退避重试与禁止提前删旧，以及 Linux `/proc/mounts` 与 macOS `mount` 输出解析。
5. **Alpine `fstab` 修复测试**：多分区 UUID 替换、保留注释与原文件备份。
6. **macOS 双场景恢复测试**：验证 **Alpine→macOS**（bind-mount 重映射、`apk→brew` 映射报告、跨架构 `platform: linux/amd64`）与 **macOS→macOS**（`Brewfile` 一键恢复指引、`.tar` 卷归档优先导入）。
