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
