# alpine-vault 多轮代码审查与修复记录

---

## 第 1 轮代码审查与修复（2026-12-23）

本轮以干净上下文启动 3 路独立子 Agent 按子系统全量审阅，聚焦**稳定性（跨平台与依赖异常处理）**、**安全性（数据完整性、本地磁盘与内容安全）**与**极端负载性能**，全部 39 项明确问题均已修复、补充回归单测，并经独立复核子 Agent（含 Linux 交叉检查 `x86_64-unknown-linux-gnu`、`clippy -D warnings`、`cargo test` 283/283）二次确认通过。

### 子系统 A（CLI / Config / Platform / Lock / Runner / Quiesce）

| 编号 | 级别 | 维度 | 位置 | 问题描述与修复内容 |
|---|---|---|---|---|
| **A1** | P1 | 稳定性 | `src/cli.rs` | 交互式 `restore-alpine` 在 `Type YES` 提示前已安装自定义 `SIGINT`/`SIGTERM` 处理器，导致 `BufRead::read_line` 在 `EINTR` 下无限重试、Ctrl-C 挂死，且 `best_effort_resolve_snapshot_info` 吞掉中断错误。修复：将交互式 `restore-alpine` 的信号处理器延迟至 `YES` 确认之后安装，并在快照解析后检查 `is_shutdown_requested()`。 |
| **A2** | P1 | 稳定性 / 安全 / 性能 | `src/runner.rs` | `stream_stderr(true)` 无上限输出每行 stderr 到日志，在 macOS TCC 失效或 FUSE 故障风暴下可单次写满本地磁盘日志分区。修复：在 `read_bounded_stderr_into` 增加单命令流式日志上限（4096 行 / 2 MiB / 单行 4 KiB UTF-8 安全截断），超限后仅发一次告警，继续排空管道至 EOF 并保留 4 MiB 滚动尾与高优先级错误。 |
| **A3** | P2 | 安全性 | `src/runner.rs`, `src/quiesce.rs` | `RealRunner::run_to_file` 跟随符号链接且截断已有宽松权限文件时不收紧 `0600`；`run_db_dumps` 未对 `out_dir` 设置 `0700`。修复：`run_to_file` 先通过 `symlink_metadata` 拒绝符号链接与非常规文件，打开后在 Unix 下无条件 `set_permissions(0o600)`；`run_db_dumps` 在 Unix 下将 `out_dir` 设为 `0o700`。 |
| **A4** | P2 | 稳定性 / 安全 | `src/quiesce.rs` | macOS `ServiceGuard` 遇到 `brew services list` 处于 `error` 状态（`launchd KeepAlive` 可能持续崩溃重启）仅告警跳过，存在快照撕裂数据库风险；且 `error -15` 负信号退出码被误解析为 `user`。修复：`error` 状态直接 fail-fast 报错并回滚；退出码解析兼容可选前导 `-`。 |
| **A5** | P2 | 稳定性 / 安全 | `src/quiesce.rs` | `write_quiesced_state` 持久化 WAL 原子 rename 后未 `fsync` 父目录，掉电场景下可能丢失目录项。修复：Unix 下 `persist` 成功后打开 `parent_dir` 执行 `sync_all()`。 |
| **A6** | P2 | 性能 / 稳定性 | `src/runner.rs` | `join_pipe_reader_with_timeout` 对已完成管道先 `snapshot()` 克隆、再 `String::from_utf8_lossy().into_owned()` 产生 3 倍峰值内存拷贝。修复：新增 `SharedPipeBuffer::take()` 与零拷贝 `bytes_into_utf8_lossy(Vec<u8>)`。 |
| **A7** | P2 | 安全性 | `src/config.rs` | 配置文件与密钥文件的符号链接未校验链接自身 UID，且 `check_unix_parent_dir_security` 仅校验直接父目录未遍历祖先目录。修复：校验符号链接 UID（拒绝非当前有效 UID 且非 root 的链接），并向上递归遍历全部祖先目录至 `/`，校验每一级目录权限与属主。 |
| **A8** | P2 | 稳定性 / 性能 | `src/platform.rs` | macOS 默认排除缺少 Colima 与 Rancher Desktop 的活体 Lima VM 磁盘镜像，备份用户主目录时会重复快照数十至上百 GB 镜像。修复：在 `TargetOs::MacOs` 默认排除中添加 `**/.colima/_lima`、`**/.lima`、`**/Library/Application Support/rancher-desktop/lima`。 |
| **A9** | P3 | 稳定性 | `src/quiesce.rs` | `run_db_dumps` 未在探测 `pipefail` 前检查 `is_shutdown_requested()`，中断时误报缺少 `pipefail`。修复：在循环开头检查 `is_shutdown_requested()`。 |
| **A10** | P3 | 安全性 | `src/cli.rs`, `README.md` | 密钥生成示例存在创建后到 `chmod 600` 间的全局可读时间窗。修复：统一改为 `(umask 077; openssl rand -base64 48 > ...)`。 |

### 子系统 B（Backup / Repo / CloudSync / Doctor / Inventory）

| 编号 | 级别 | 维度 | 位置 | 问题描述与修复内容 |
|---|---|---|---|---|
| **B1** | P1 | 安全性 | `src/cloud_sync.rs` | 默认 `verify_mode = "size"` 下 FUSE 静默忽略 `fsync` 并将错误推迟到 `close(2)`（`drop(File)` 丢弃返回值），且关键元数据（`config`/`keys/*`/`snapshots/*`）未做 SHA-256 校验，上传后 `stat` 未核验 `st_dev`。修复：对 `config`/`keys/*`/`snapshots/*` 强制启用 SHA-256 校验；`VerifyMode::Size` 下无条件执行首尾 4 KiB 边界回读校验；上传后 `stat` 校验 `st_dev` 并在设备 ID 失配时立即失败不重试。 |
| **B2** | P1 | 安全性 | `src/backup.rs` | Stage 4 未校验 `total_files_processed == Some(0)`；退出码 3 且未解析出 `error_paths` 时绕过关键路径检查直接放行；macOS APFS 下关键路径比对区分大小写。修复：拒绝 0 文件快照；退出码 3 且 `error_paths` 为空时拒绝部分备份；macOS 下统一大小写折叠比对。 |
| **B3** | P1 | 稳定性 / 性能 | `src/backup.rs` | `DirectCloudMountMonitor` 将 FUSE 高负载瞬时 `GETATTR` 超时与真实卸载同等处理，直接 `SIGKILL` `restic` 留下陈旧排他锁，且每 2 秒派生一次 watchdog 线程。修复：拆分为 3 态 `MountProbeStatus`（`Alive`/`Unmounted`/`TimedOut`），仅 `Unmounted` 触发立即 `SIGKILL`，`TimedOut` 发优雅 `SIGTERM` 让 `restic` 释放锁；Linux 下保持每 2 秒无阻塞读 `/proc/mounts`，每 10 秒执行一次 `fs::metadata` 探测。 |
| **B4** | P1 | 性能 / 稳定性 | `src/inventory/docker_compose.rs` | 导出 50 GB+ 未压缩 Docker 卷 `.tar` 前后未检查磁盘剩余空间，易触发宿主机 ENOSPC。修复：在每个卷导出前检查 `out_dir` 可用空间安全下限（`< 2 GiB` 立即中止并提示配置 `backup.exclude_docker_volumes`）。 |
| **B5** | P1 | 稳定性 / 安全 | `src/inventory/system.rs` | 批量 `docker inspect` 失败时只要整个 stderr 包含 `"no such object"` 就接受部分 stdout，掩盖同批次内其他容器的真实守护进程/存储错误。修复：仅当 stderr **每一条**非空行均为容器消失错误时才接受部分结果，否则回退逐容器 `docker inspect` 并对非消失错误报错。 |
| **B6** | P1 | 稳定性 | `src/cloud_sync.rs` | CloudDrive2 异步上传队列下受保护文件（`config`/`keys/*`）的 `fs::rename` 无重试，易因瞬时 `EBUSY`/`EIO` 导致整次同步失败。修复：增加带心跳刷新与取消检查的有界退避重试循环（遇到 `Unsupported`/`AlreadyExists` 仍立即失败以保护原文件）。 |
| **B7** | P2 | 安全性 | `src/backup.rs` | macOS `/etc` <-> `/private/etc` 别名缺失，若备份 `/etc` 且密钥在 `/private/etc/...` 下可能导致加密密钥被纳入快照。修复：在 `macos_private_counterpart_alias` 补全 `/etc` <-> `/private/etc`。 |
| **B8** | P2 | 稳定性 | `src/repo.rs` | 同机多配置并发 `alpine-vault verify` 共享父目录/缓存目录时，`sweep_stale_check_tmpdirs` 会误删另一配置正在使用的 `restic check` `TMPDIR`。修复：按归一化 `repo_path` 的 12 位 SHA-256 哈希隔离前缀 `.alpine-vault-check-tmp-<hash12>-`。 |
| **B9** | P2 | 性能 / 稳定性 | `src/cloud_sync.rs` | FUSE 远端扫描对每个文件依次调用 `entry.file_type()` 和 `entry.metadata()`，在 `DT_UNKNOWN` FUSE 上触发双倍 `FUSE_GETATTR`，且遍历中未校验 `st_dev`。修复：单次调用 `entry.metadata()`（Unix `lstat`）同时获取类型、大小与 `st_dev` 并全程校验。 |
| **B10** | P2 | 稳定性 | `src/doctor.rs` | `doctor` Check 6 未校验 `.alpine-vault-mirror-owner`，会漏报必然在 Stage 6 / `sync` 失败的镜像归属冲突。修复：在 `local-mirror` 模式下通过 `run_with_timeout` 校验 `.alpine-vault-mirror-owner`。 |
| **B11** | P2 | 稳定性 / 安全 | `src/cloud_sync.rs` | 只读挂载探针未校验 `dir_to_read` 的 `st_dev == dev_id`；`write_probe` 回退删除前未校验符号链接与 `st_dev`。修复：只读探针返回前校验 `st_dev`；回退 unlink 前使用 `symlink_metadata` 校验非符号链接且 `st_dev` 一致。 |
| **B12** | P2/P3 | 稳定性 / 性能 | `src/backup.rs`, `src/inventory/system.rs` | 修复 4 项边缘问题：macOS TCC 预检直接调用 `fs::read_dir` 避免 `is_dir()` 吞掉 `EPERM` 并支持 APFS 大小写不敏感匹配；macOS 未覆盖 Docker bind 挂载改用 `path_under_for_os`；Linux 电池检测补充 `USB_PD_DRP`/`USB_DCP`/`USB_CDP`/`USB_ACA` 及 `Charging`/`Full` 状态判断；多批次 `docker inspect` 改用紧凑 JSON 降低内存峰值。 |

### 子系统 C（Alpine 与 macOS 灾难恢复）

| 编号 | 级别 | 维度 | 位置 | 问题描述与修复内容 |
|---|---|---|---|---|
| **C1** | P0 | 安全性 / 稳定性 | `src/restore_alpine.rs` | 无分区表整盘（如 `/dev/vda`）或无法解析父盘的堆叠设备使 `resolve_physical_parent_disks` 返回空，`--boot-disk` 归属校验被静默跳过，存在覆盖无关磁盘 MBR 风险。修复：整盘块设备返回自身；若 `/` 或 `/boot` 存在挂载源但无法解析任何物理父盘，拒绝写入 `--boot-disk`。 |
| **C2** | P0 | 稳定性 | `src/restore_alpine.rs` | 恢复到 Btrfs 子卷（如 `subvol=@`）时 `/etc/fstab` 与引导参数丢失 `subvol=` 导致内核 panic，且未匹配的 `fstype=auto` 条目被忽略。修复：`is_real_disk_fs` 纳入 `"auto"`；从 `findmnt` / `/proc/mounts` 提取活跃 Btrfs `subvol=` 并注入重写后的 `/etc/fstab`、`/etc/default/grub` 与 extlinux 配置（精确词边界防 `@` 与 `@home` 前缀冲突，兼容双引号/单引号/无引号赋值）。 |
| **C3** | P0 | 稳定性 / 安全 | `src/restore_alpine.rs` | `restore-alpine` 未校验 `manifest.backup_mode == FullSystem`，误用 `directories` 模式快照会覆写目标盘并在数小时后 chroot 崩溃。修复：在 Stage 0 预检（`--dry-run` 返回与全量提取前）校验 `manifest.json` 必须为 `full-system`。 |
| **C4** | P1 | 稳定性 | `src/restore_macos.rs` | 短语法卷字符串 `split_once(':')` 会破坏容器目标路径中的 `:`；`--dest` 位于 Docker Desktop 默认 File Sharing 目录外时无提示。修复：`strip_short_syntax_bind_propagation` 改为 `rsplit_once(':')` 且仅在尾部全部为已知 Docker 挂载选项时拆分；`--dest` 位于默认共享目录外时发出明确告警。 |
| **C5** | P1 | 安全性 / 稳定性 | `src/restore_alpine.rs` | 宿主机 root 解压 Docker 卷 `.tar` 缺少 `tar_path` 符号链接检查与 tar-slip 路径穿越校验。修复：通过 `symlink_metadata` 拒绝符号链接；新增纯 Rust 流式（`Seek` O(entries)）`validate_tar_archive_safety`，完整支持 PAX `size`/`path`/`linkpath`（含 `>= 8 GiB` 文件）与 GNU LongName/LongLink，拒绝绝对路径、`..` 穿越、设备节点、硬链穿越符号链接、符号链接写穿越、压缩魔数伪装及整数溢出。 |
| **C6** | P1 | 稳定性 / 安全 | `src/restore_alpine.rs` | 上次 `restore-alpine` 若在 chroot 阶段因 SIGKILL/OOM 崩溃，重试时未检测残留的 `<target>/{dev,proc,sys,run}` 绑定挂载，导致 `restic restore` 写入 Live ISO 的活动 `/dev`/`/run`。修复：恢复前扫描 `/proc/mounts` 发现残留 chroot 挂载立即中止并给出卸载命令。 |
| **C7** | P1 | 稳定性 | `src/restore_alpine.rs` | `mkinitfs` 特征推导遗漏 `hd*`/`xvd*` 与 `/boot` 的 DM 栈；`/lib/modules` 为空时直接执行无参 `mkinitfs` 误用 Live ISO 内核版本；未挂载原系统独立 `/boot` 分区无提醒。修复：补全 `hd`/`xvd` 与 `/boot` DM 推导；`/lib/modules` 存在且无内核目录时明确中止；预检 `disks.json` 提示未挂载的独立 `/boot`。 |
| **C8** | P1 | 稳定性 | `src/restore_alpine.rs` | 快照引导类型元数据缺失时，UEFI 环境下仍可能回退选择 BIOS 专用 `Extlinux`；未支持 `/boot/syslinux/extlinux.conf`。修复：将 UEFI + `Extlinux` 拒绝检查后移至 `choice` 确定之后；支持 `/boot/syslinux/extlinux.conf` 探测、重写、安装及 `mkinitfs` 特征扫描。 |
| **C9** | P1 | 安全性 | `src/restore_macos.rs` | `<dest>` 与 `<dest>/fs` 未校验符号链接与非空无关目录即执行 `chmod 0700` 与 `restic restore`。修复：在预检阶段新增 `validate_restore_dest_and_fs_eligible` 拒绝符号链接、非目录以及非前次恢复产物的非空 `<dest>/fs`。 |
| **C10** | P1 | 稳定性 / 安全 | `src/restore_macos.rs` | 卷缺失 `.tar` 且无 `_data` 时静默创建空卷并继续 `docker compose up -d`（可能初始化空白数据库）；卷导入中途失败未生成迁移报告。修复：记录 `empty_volumes`、写入告警并跳过自动 `compose up`；卷导入失败时尽力写出 `docker-compose.macos.yml` 与 `MIGRATION_REPORT.md`。 |
| **C11** | P1 | 稳定性 / 安全 | `src/restore_macos.rs` | 固定 `$STAGE` 目录名可能与归档内同名目录冲突；`use_direct_overwrite` 清空 `/dst` 前未校验 `vm_avail + existing_vol_bytes >= required * 1.05`。修复：改用按 PID+序号唯一的 `$STAGE`；单容器合并探测 `df -Pk` 与 `du -sk`，空间不足时在清空 `/dst` 前中止。 |
| **C12** | P1 | 安全性 | `src/restore_macos.rs` | 同文件系统 O(1) `fs::rename` 快路径绕过 `copy_dir_recursive` 权限收紧，导致 `db_dumps/` 与 `docker/` 明文敏感文件保留快照原权限。修复：新增 `tighten_restored_meta_permissions` 在 `move_dir_into_place` 后无条件递归收紧 `0700`/`0600`（跳过符号链接）。 |
| **C13** | P2 | 稳定性 | `src/restore_alpine.rs` | Alpine Live ISO `mdev` 下 `/dev/mapper/*` 常为独立块设备节点而非指向 `/dev/dm-*` 的符号链接，仅比对路径会导致 BusyBox `blkid` UUID 解析失败。修复：在 `parse_busybox_blkid_uuid_for_device` 补充 Unix 块设备 `st_rdev` 比对。 |
| **C14** | P2 | 性能 | `src/restore_macos.rs`, `src/restore_alpine.rs` | `--dry-run` 未设置 `--no-cache` 污染用户默认缓存；磁盘空间检查滞后于多 GB `meta/` 提取；`restic find` 查询常见 `manifest.json` 易超出 16 MiB 上限。修复：`--dry-run` 默认启用 `--no-cache`；空间检查前移至 `meta/` 提取前；`restic find` 优先检索稀有文件 `system.json`。 |
| **C15** | P2 | 稳定性 | `src/restore_macos.rs` | `has_linux_incompatible_compose_warnings` 遗漏卷中 `/dev/...` 绑定挂载告警。修复：纳入 `"bind-mounts Linux device path"` 判定以阻止自动拉起不兼容容器。 |
| **C16** | P3 | 性能 | `src/cli.rs`, `src/restore_alpine.rs` | 交互式 `YES` 确认固化快照 ID 后触发二次 `restic snapshots --json` FUSE 往返。修复：将已解析的 `meta_dir:` 标签透传至 `run_restore_alpine_with_tuning_and_tag`。 |
| **C17** | P2 | 稳定性 | `src/restore_alpine.rs` | `rewrite_boot_cmdline_extra_uuids` 未处理带引号的 `cryptroot="UUID=..."`/`resume='UUID=...'`，且未提醒核查 `/etc/crypttab`。修复：补齐引号解析并检测活动 `/etc/crypttab` 条目输出提醒。 |

---

## 第 2 轮代码审查与修复（2026-12-23）

本轮以全新干净上下文重新启动 3 路独立子 Agent 全面审阅（不读取 `problem.md` 或 git 历史），**三路均未发现 P0 严重缺陷**，共识别出 15 项明确问题（4 项 P1、6 项 P2、5 项 P3）。全部 15 项问题及复核发现的 4 项细节加固均已修复、补充回归测试，并经独立复核子 Agent（`cargo test` 284/284、本机及 Linux 目标 `x86_64-unknown-linux-gnu` 的 `cargo clippy -- -D warnings` 全部零警告）二次确认通过。

### 子系统 A（CLI / Config / Platform / Lock / Runner / Quiesce）

| 编号 | 级别 | 维度 | 位置 | 问题描述与修复内容 |
|---|---|---|---|---|
| **R2-A1** | P2 | 安全性 | `src/config.rs` | 仅当配置文件或密钥文件自身为符号链接时才审计 `canonicalize` 后的祖先目录，若父级或祖先目录为符号链接（如 `/etc/alpine-vault -> /home/u/cfg`）会绕过不可信祖先属主/可写性校验。修复：无条件对 `config_file` 与 `repository.password_file` 执行 `canonicalize`，当真实父目录与词法父目录不同时即递归审计真实祖先链。 |
| **R2-A2** | P2 | 极端性能 | `src/runner.rs` | `push_rolling_tail` 在滚动截断后对每个 8 KiB chunk 都扫描整个 4 MiB `VecDeque` 寻找 `\n`，遇到无换行或 `\r` 进度条 stderr 会退化为 `O(N * 4 MiB)` CPU 扫描。修复：改为在 `BoundedStderrState` 记录 `truncated: bool`（且精确区分 `data.len() == limit && tail.is_empty()` 不误标截断），仅在 `snapshot()` 读出时单次跳过首段残行。 |
| **R2-A3** | P3 | 稳定性 | `src/cli.rs` | 在 `umask 0002`（UPG）环境下 `init --write-example` 创建多层新目录时仅对直接父目录 `chmod 0700`，新建的中间祖先目录保留 `0775` 导致紧接着的 `config check` 失败。修复：创建前收集所有缺失的祖先目录并在 `create_dir_all` 后自顶向下逐一收紧为 `0700`。 |
| **R2-A4** | P3 | 稳定性 | `src/cli.rs` | `best_effort_resolve_snapshot_info` 未拦截空 `--snapshot ""`，`s.id.starts_with("")` 会误匹配仓库最老快照并在确认提示中展示。修复：在构造 `ResticRepo` 与调用 `restic` 前即检测 `target.is_empty()` 并直接返回 `None`。 |

### 子系统 B（Backup / Repo / CloudSync / Doctor / Inventory）

| 编号 | 级别 | 维度 | 位置 | 问题描述与修复内容 |
|---|---|---|---|---|
| **R2-B1** | P1 | 稳定性 | `src/repo.rs` | `restic backup --group-by` 在 Restic `0.17.0` 才引入，但 Alpine 3.19/3.20 与 Ubuntu 24.04 默认为 `0.16.x`（且 `doctor` 接受 `>= 0.16.0`），导致停服后 Stage 4 因 `unknown flag: --group-by` 失败。修复：`ResticRepo::backup` 检测到 `unknown flag` + `--group-by` 时记录告警并自动不带 `--group-by` 重试，保持 `0.16.x` 兼容。 |
| **R2-B2** | P1 | 稳定性 | `src/inventory/docker_compose.rs` | `is_tar_live_change_warning` 仅放行 GNU tar 汇总行 `"exiting with failure status due to previous errors"`，拒绝默认 `alpine:latest` 中 BusyBox tar 的 `"error exit delayed from previous errors"`，导致非静默卷活体导出遇临时文件消失即中止整次备份。修复：将 `"error exit delayed from previous errors"` 纳入良性汇总白名单（同时继续严格拒绝所有真实错误行）。 |
| **R2-B3** | P2 | 稳定性 / 安全 | `src/cloud_sync.rs` | 写探针内容仅包含 `pid`，同进程多阶段探针（`direct-cloud` 单次最多 3 次）或容器 PID 1 多次运行时，若 FUSE 缓存陈旧或 `close(2)` 静默丢弃写入，读回旧内容会误判可写。修复：在探针内容中嵌入单调递增 `AtomicU64` 序号与 Unix 纳秒时间戳，确保每次探针必须往返唯一字节。 |
| **R2-B4** | P3 | 安全性 | `src/cloud_sync.rs` | `copy_and_verify_file_with_dev` 在删除旧 `dst`/暂存文件前未校验已取元数据中的 `st_dev`，且在 `unexpected filesystem device id` 错误清理路径仍执行 `fs::remove_file`。修复：复用已取 `Metadata` 校验 `st_dev`；清理时遇设备 ID 失配直接跳过删除，否则二次确认非符号链接且 `st_dev` 匹配后再删。 |
| **R2-B5** | P3 | 稳定性 | `src/inventory/docker_compose.rs`, `src/restore_macos.rs` | `is_docker_socket_path` 仅识别 `/var/run/docker.sock` 与 `/run/docker.sock`，遗漏 macOS Docker Desktop/OrbStack/Colima/Rancher Desktop 运行时 socket 路径。修复：在两处统一识别 `~/.docker/run/docker.sock`、`~/.orbstack/run/docker.sock`、`~/.colima/.../docker.sock`、`~/.rd/docker.sock` 及 `/run/{host,guest}-services/docker.sock`。 |

### 子系统 C（Alpine 与 macOS 灾难恢复）

| 编号 | 级别 | 维度 | 位置 | 问题描述与修复内容 |
|---|---|---|---|---|
| **R2-C1** | P1 | 安全性 / 数据安全 | `src/restore_alpine.rs`, `src/restore_macos.rs` | UEFI 或 `--skip-bootloader` 恢复省略 `--boot-disk` 时，`restore-alpine` 未检查 `--target` 与本地 `--repo`/`--password-file` 路径重叠及底层块设备重叠，误将可写 U 盘仓库挂载点作为 `--target` 会覆盖备份仓库；`restore-macos` 也未拦截 `--dest` 与 `--repo`/`--password-file`/`--cache-dir` 重叠。修复：两处均无条件拦截路径重叠（`restore-macos` 先按当前目录解析相对路径再比对），`restore-alpine` 同步核验目标 `/` 与本地 `--repo` 的挂载源设备与 `st_rdev`。 |
| **R2-C2** | P1 | 稳定性 | `src/restore_alpine.rs` | 将 Btrfs 子卷快照（`subvol=@`）恢复到未建子卷的顶层 Btrfs（`subvol=/`）时，`/etc/fstab` 与引导配置残留 `subvol=@` 导致重启无法挂载 `/`；且剔除引导参数时不能误删 `compress=zstd`/`ssd` 等其他 Btrfs 选项。修复：在 `mount_subvols` 中将观察到的顶层 Btrfs 显式记为 `""`，仅剥离 `subvol=`/`subvolid=`/`subvolrootid=` 并保留其余 Btrfs 参数（同时兼容传统测试调用语义）。 |
| **R2-C3** | P2 | 安全性 | `src/restore_alpine.rs` | `validate_tar_archive_safety` 盲目跳过全局 PAX 头（`'g'`）且对非数据条目（`'1'`/`'2'`/`'5'`/`'6'`）按 `size` 跳过数据块，允许通过全局 PAX 覆盖或非零 `size` 隐藏恶意 tar 头绕过校验；另 `parse_pax_records` 缺少 `rec_len <= sp_off + 1` 防切片越界。修复：解析 `'g'` 头并拒绝设置 `path`/`linkpath`/`size`；拒绝非数据条目的非零 `size`；加固 `parse_pax_records` 长度边界检查。 |
| **R2-C4** | P2 | 极端性能 / 稳定性 | `src/restore_macos.rs` | `probe_docker_volume_space` 在 20 秒超时内无条件执行 `du -sk /dst` 且使用匿名容器，50 GB+ 数十万文件卷必然超时并泄漏后台容器、同时丢弃 O(1) `df -Pk` 结果退回 2 倍暂存触发 ENOSPC。修复：拆分为命名容器 O(1) `df -Pk /dst` 快检 + 仅在空间吃紧时运行带长超时和异常清理的命名容器 `du -sk /dst`，即使 `du` 失败也保留 `df` 结果避免 2x ENOSPC。 |
| **R2-C5** | P2 | 稳定性 | `src/restore_alpine.rs` | 在 systemd 救援 ISO（根挂载默认 `MS_SHARED`）上使用静态 musl 二进制执行 `restore-alpine` 时，嵌套绑定 `/dev/pts` 与 `efivars` 及退出时 `umount` 会反向传播卸载宿主 PTY/efivars。修复：绑定 `/dev` 与 `/sys` 后立即尽力执行 `mount --make-private <dst>` 隔离传播（兼容无此参数的 BusyBox）。 |
| **R2-C6** | P3 | 性能 / 正确性 | `src/restore_alpine.rs`, `src/restore_macos.rs` | `parse_findmnt_pairs` 先剥离 `[subvol]` 导致 `findmnt` 路径提取 Btrfs 子卷失效；`restore-macos` 非覆盖恢复也会遍历整个 `_data` 目录树计算大小。修复：新增 `parse_findmnt_btrfs_subvols` 在剥离前提取 `[/@...]`；将 `recursive_dir_size_bytes` 延迟到 `volume_exists && overwrite_volumes` 分支内执行。 |

---

## 第 3 轮代码审查与修复（2026-12-23）

本轮以全新干净上下文重新启动 3 路独立子 Agent 全面审阅（不读取 `problem.md` 或 git 历史），其中子系统 B 已达到 0 个 P0/P1/P2，全仓库仅剩 5 项问题（0 项 P0、1 项 P1、2 项 P2、2 项 P3）。全部 5 项问题均已修复、补充回归测试，并经独立复核子 Agent（`cargo test` 284/284、本机及 Linux 目标 `x86_64-unknown-linux-gnu` 的 `cargo clippy -- -D warnings` 全部零警告）二次确认通过。

| 编号 | 级别 | 维度 | 位置 | 问题描述与修复内容 |
|---|---|---|---|---|
| **R3-A1** | P2 | 稳定性 | `src/runner.rs` | `send_pgid_signal` 先尝试 `kill -s TERM -- -<pgid>`；在 Alpine BusyBox `/bin/kill` 中 `--` 报错 `bad pid '--'` 但仍继续对 `-<pgid>` 发出第 1 次 `SIGTERM` 并退出码 1，触发回退 `kill -TERM -<pgid>` 发出第 2 次 `SIGTERM`，导致 Restic 将第 2 次信号视为立即中止、跳过 10s 优雅释放锁窗口。修复：改为优先执行 `kill -<SIG> -<pgid>`（BusyBox/BSD/util-linux 一次发单次信号成功；GNU coreutils 在参数解析阶段报错 0 信号后再回退 `kill -s <SIG> -- -<pgid>`），并同步修正 `sh -c` 回退顺序。 |
| **R3-B1** | P3 | 稳定性 / 资源卫生 | `src/cloud_sync.rs` | `scan_repo_files_with_heartbeat_opts` 在 FUSE 扫描超时返回后，后台 `av-fuse-scan` 线程未设置独立 `cancelled: Arc<AtomicBool>` 取消标记。修复：将 `cancelled` 贯穿传入 `scan_repo_files_recursive_with_progress`、`read_dir_with_retry`、`retry_fuse_entry_op`，在超时/中断/断连时立即置位取消。 |
| **R3-B2** | P3 | 极端性能 | `src/backup.rs` | macOS `direct-cloud` 模式下 `DirectCloudMountMonitor::start` 每 2 秒派生一次 `fs::metadata` watchdog 线程（每小时 ~1800 次）。修复：为 macOS 对齐与 Linux 相同的 10 秒元数据探针节奏（`tick_count % 5 != 1`），同时保持 2 秒停止响应。 |
| **R3-C1** | P1 | 安全性 / 数据安全 | `src/restore_alpine.rs` | `validate_tar_archive_safety` 与 Alpine Live ISO 默认 BusyBox `tar` 存在两处解析差异：（1）遇到单个 512B 全零块即提前结束校验，而 BusyBox `tar` 需连续 2 个零块才算 EOF，允许在单零块后隐藏恶意条目；（2）PAX `'x'` 头通过 `.or_else()` 遮蔽 ustar/GNU 路径与大小，而 BusyBox `tar` 忽略 PAX `'x'`，允许用良性 PAX `path=ok.txt` 掩盖恶意 ustar 路径或用非法的 PAX `size` 造成偏移错位。修复：要求连续 2 个全零块才结束并拒绝单零块后出现非零头；无条件消费并校验全部 PAX / GNU `L`/`K` / ustar 候选路径与硬链目标；仅允许合法 `>= 8 GiB` 文件的 PAX `size` 覆盖（`hdr_size == 0 && pax_sz > 0o77_777_777_777`），并在检测到该覆盖时拒绝回退 BusyBox `tar`（提示 `apk add tar`）。 |
| **R3-C2** | P2 | 稳定性 | `src/restore_macos.rs` | `remap_compose_for_macos` 仅将 `/run/docker.sock` 归一化为 `/var/run/docker.sock`，遗漏 macOS 跨机/跨运行时迁移时的 `~/.orbstack/run/docker.sock`、`~/.docker/run/docker.sock`、`~/.colima/.../docker.sock`、`~/.rd/docker.sock` 等用户/运行时专属路径。修复：在短语法与长语法卷重映射中，将所有匹配 `is_docker_socket_path` 且非 `/var/run/docker.sock` 的路径统一归一化为 `/var/run/docker.sock`。 |


