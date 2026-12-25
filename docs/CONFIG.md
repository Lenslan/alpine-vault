# alpine-vault 配置文件参数参考手册

本文档说明 `alpine-vault` TOML 配置文件（默认路径：Alpine Linux `/etc/alpine-vault/config.toml`、macOS `~/.config/alpine-vault/config.toml`）中全部参数的含义、默认值、校验约束与典型应用场景。

可先通过 `alpine-vault init --write-example` 生成对应平台的配置模板，或直接参考仓库根目录下的 `config.alpine.example.toml` 与 `config.macos.example.toml`，编辑后务必执行 `alpine-vault config check` 校验。

## 通用约束与安全规则

- **严格字段校验（`deny_unknown_fields`）**：配置文件中不允许出现未知字段名或拼写错误，枚举值严格区分有效选项。
- **仅支持绝对路径**：TOML 不会自动展开 `~`，所有路径字段（如 `include_paths`、`local_repo`、`meta_dir`、`password_file`）均须填写完整绝对路径。
- **路径隔离原则**：`local_repo`、`meta_dir`、`cache_dir`、`password_file`、`state_file` 之间不得互相包含或重叠，且均不得位于 `cloud.mount_root`（FUSE 网盘挂载目录）或系统虚拟文件系统（`/proc`、`/sys`、`/dev`、`/run`）之下；`cloud.target_repo` 必须严格位于 `cloud.mount_root` 的子目录内。
- **Unix 文件与目录权限**：
  - `repository.password_file` 必须为常规文件、非空，且权限须收紧为 `0600`（root 运行时须由 root 拥有）；
  - 配置文件本身不可被组/其他用户写入，若配置了 `[[quiesce.db_dumps]]`、`[hooks]` 或任意 `[notify]` 通知渠道，同样强制要求权限 `0600`（不可被组/其他用户读取）；
  - 配置文件与密钥文件的所有祖先目录均不可被组/其他用户写入（无 sticky bit 时报错），且须由当前有效 UID 或 root 拥有。

---

## 一、`[backup]` — 备份范围与策略

| 参数 | 默认值 / 可选值 | 含义 | 应用场景 |
|---|---|---|---|
| `mode` | `"full-system"`<br>(`"full-system"` \| `"directories"`) | 备份模式：`full-system` 备份整个 `/`（开启 `--one-file-system`）；`directories` 仅备份 `include_paths` 列出的目录。 | Alpine 物理机全盘灾备选 `"full-system"`；macOS（受 APFS SSV/SIP 保护，强制仅支持）或 Linux 仅备业务目录选 `"directories"`。 |
| `include_paths` | `[]` | 需备份的绝对路径列表。`directories` 模式下至少填 1 项；`full-system` 模式下可用于补充默认排除目录之外的额外路径。macOS 下禁止填入 `/` 或 `/System`。 | macOS 备份 `["/Users/alice/Documents", "/Users/alice/Projects"]`；Linux 定向备份业务数据盘。 |
| `extra_excludes` | `[]` | 额外的 Restic 排除规则（路径或通配符，如 `*.log`、`/data/tmp`）。校验阶段会拒绝意外覆盖 `include_paths` 或 `meta_dir` 关键产物的规则。 | 跳过大体积缓存、构建产物（`node_modules`、`target`）、可重新下载的影音/ISO 文件。 |
| `exclude_docker_overlay2` | `false` | 仅 Linux 生效；设为 `true` 时排除 `{docker_root}/overlay2` 和 `buildkit`。 | 仓库容量紧张、镜像均可从公网/私服重新 `docker pull` 时开启，可大幅缩小快照体积（全盘恢复后用 `docker-compose.generated.yml` 重建容器即可，数据卷不受影响）。 |
| `export_docker_volumes` | `"auto"`<br>(`"auto"` \| `"always"` \| `"never"`) | 是否将 Docker 命名卷导出为未压缩 `.tar` 存进 `meta_dir/docker/volume_archives/`。`"auto"` 在 macOS 或 `directories` 模式下自动导出，在 Alpine `full-system` 下直接备原生 `_data`。 | **计划 Alpine → macOS 跨平台迁移时务必设为 `"always"`**（保留 Linux UID/GID 与大小写敏感文件名）；不使用 Docker 或已通过逻辑 dump 备完可设 `"never"`。 |
| `exclude_docker_volumes` | `[]` | 不参与备份/导出的 Docker 命名卷名称列表（Alpine `full-system` 下也会自动排除其磁盘目录）。 | 跳过可重建的大体积缓存卷（如构建缓存、临时转码卷、测试卷）。 |
| `docker_helper_image` | `"alpine:latest"` | 导出 Docker 命名卷时运行的轻量辅助容器镜像（停服前会自动预拉取）。 | 国内网络受限或离线内网环境改为内部镜像源，如 `"registry.local/library/alpine:3.20"`。 |
| `min_free_space_gib` | `20` | 备份前检查 `local_repo`（仅 `local-mirror`）、`meta_dir` 与 `cache_dir`（若配置）所在分区的最低剩余空间（GiB）；设为 `0` 禁用检查。 | 防止空间不足（ENOSPC）导致备份或数据库重启卡死；小盘机器可适当调小（如 `5`），大数据库/大卷主机建议调大。 |
| `auto_discover_mounts` | `true` | 仅 Linux `full-system` 生效；解析 `/proc/self/mountinfo` 自动把独立挂载的本地磁盘分区/Btrfs 子卷（如 `/boot`、`/boot/efi`、`/home`、`/var/lib/docker`、`/var/lib/docker/volumes`）加入备份，自动过滤 NFS/SMB/FUSE/bind-mount。 | 多分区 Alpine 服务器保持 `true` 避免 `--one-file-system` 漏备 `/boot` 或独立数据盘；若只想手动精确控制分区可设为 `false`。 |
| `auto_include_docker_binds` | `false` | 仅 `directories` 模式生效；自动把容器使用但未包含在 `include_paths` 中的宿主机 bind-mount 目录加入备份（自动过滤 `/`、虚拟文件系统、仓库/网盘等危险路径）。 | 容器多、bind-mount 分散、不想逐一维护 `include_paths` 时开启；若希望严格白名单控制保持 `false`（未覆盖路径会发告警提示）。 |
| `include_anonymous_docker_volumes` | `false` | 是否连同未被容器挂载的 64 位十六进制匿名 Docker 卷一并导出。 | 一般保持 `false` 避免备份孤儿卷；仅在明确有老容器依赖未挂载匿名卷时设为 `true`。 |
| `cleanup_sensitive_meta_after_backup` | `true` | Restic 快照完成后立即删除本地 `meta_dir` 中的明文 `db_dumps/`、`docker/containers-inspect.json` 和 `docker/docker-compose.generated.yml`（临时 `volume_archives/*.tar` 无论开关如何都会清理）。 | 生产环境强烈建议保持 `true`，防止数据库明文 SQL 和容器环境变量密钥残留在宿主机磁盘；仅调试排查时临时改 `false`。 |
| `max_backup_age_days` | `8`（须 `>= 1`） | `alpine-vault doctor` 检查 `last-run` 状态文件的新鲜度阈值（天）。 | 每周备份一次默认 `8` 天留 1 天缓冲；若改为每日备份建议设为 `2`。 |
| `skip_on_battery` | `false` | 检测到设备使用电池供电时跳过本次备份（支持 macOS `pmset -g batt` 与 Linux `/sys/class/power_supply/*`，自动忽略无线鼠标/键盘等外设电池）。 | MacBook / Linux 笔记本建议开启以防耗电或合盖中断；台式机/服务器保持 `false`。注意配合周定时任务时若触发瞬间未插电会跳过整周。 |

---

## 二、`[repository]` 与 `[repository.retention]` — 仓库、Restic 调优与留存

| 参数 | 默认值 / 可选值 | 含义 | 应用场景 |
|---|---|---|---|
| `storage_mode` | `"local-mirror"`<br>(`"local-mirror"` \| `"direct-cloud"`) | `local-mirror`：先备份到本地仓库再增量同步到网盘；`direct-cloud`：Restic 直接读写云端 FUSE 挂载目录，不留本地仓库副本。 | 本地空间充足选 `"local-mirror"`（停服最短、恢复最快、支持断网）；备份数据远超本地剩余空间（如 1TB+）选 `"direct-cloud"`。 |
| `local_repo` | `""` | 本地 Restic 仓库绝对路径。`local-mirror` 必填，`direct-cloud` 可留空。 | 指向本机独立备份盘或大容量分区，不能位于 `cloud.mount_root` 内。 |
| `meta_dir` | 必填 | 存放单次备份元数据清单（`manifest.json`、`system.json`、`Brewfile`、临时 `db_dumps`、`volume_archives`）的本地目录，每次备份均会纳入快照。 | 放在本地持久磁盘上（如 `/var/backups/alpine-vault/meta`），不要放在 FUSE 网盘或与其他路径重叠。 |
| `cache_dir` | `""` | 显式指定 Restic 本地缓存目录（留空则使用 Restic 默认缓存路径）。 | **`direct-cloud` 强烈建议指向本地 SSD**，大幅减少从网盘回读索引；服务账户运行时也可避免缓存写入小容量 `/tmp`。 |
| `password_file` | 必填 | Restic 加密密钥文件绝对路径（Unix 下强制要求权限 `0600`）。 | 存放高强度随机密钥（如 `/etc/alpine-vault/restic.key`），务必离线另存一份。 |
| `pack_size_mib` | `64`（`4..=128`） | Restic 数据包目标大小（MiB）。 | 百度网盘/CloudDrive2 场景推荐 `64`（默认）或 `128`（`direct-cloud` 或百 GB 以上大仓库），显著减少网盘小文件数量与 API 限流。 |
| `compression` | `"auto"`<br>(`"auto"` \| `"off"` \| `"max"`) | Restic Zstd 压缩策略：`auto` 自动跳过已压缩格式；`off` 不压缩；`max` 最高压缩比。 | 日常推荐 `"auto"` 兼顾速度与体积；低配 CPU 且数据多为视频/图片可设 `"off"`；上行带宽极窄且文本/SQL 占比极高可设 `"max"`。 |
| `prune_max_unused` | `"10%"` | 传给 `restic forget --prune --max-unused` 的未用数据容忍上限（`"unlimited"`、`<0..=100>%` 或 `<N><B\|K\|M\|G\|T>`）。 | 默认 `"10%"` 平衡空间回收与重打包开销；`direct-cloud` 下若确需 prune 可放宽至 `"25%"` 或 `"unlimited"` 减少网盘重写流量。 |
| `check_read_subset` | `"5%"` | 传给 `restic check --read-data-subset` 的数据校验比例（如 `"5%"`、`"1/20"`、`"2G"`）。 | 默认每次抽查 `5%`；大仓库可改用轮换桶 `"1/20"` 配合定时 `verify` 分批覆盖全库。 |
| `allow_partial_backup` | `true` | 是否允许 Restic 返回退出码 `3`（部分文件读取失败但快照已成功生成）。即使为 `true`，若处理 0 文件、未解析出错误路径、或失败路径属于 `meta_dir`/顶层 `include_paths` 仍会硬失败；接受后状态记为 `partial_success` 并跳过 Stage 5 `prune`。 | 活跃系统备份（偶有瞬时消失的临时文件/无权限 socket）建议保持 `true`；对完整性零容忍的静态数据归档可设 `false`。 |
| `auto_prune` | `true` | 是否在 Stage 5 自动执行 `restic forget --prune`。 | `local-mirror` 保持 `true` 自动控容；**`direct-cloud` 强烈建议设 `false`**（否则 `config check` 会告警），改由维护窗口手动 prune。 |
| `check_after_backup` | `true` | 是否在 Stage 5 执行 `restic check`（注：`direct-cloud` 下只做轻量元数据检查，不拉取数据块）。 | 默认 `true` 及时发现本地仓库损坏；超大仓库若想缩短每次备份耗时可设 `false`，改由独立定期执行 `alpine-vault verify`。 |
| `state_file` | `""` | 显式指定 `last-run` JSON 状态文件路径；留空时自动按仓库路径哈希隔离为 `<meta_dir>/../last-run-<hash12>.json`。 | 绝大多数情况留空即可；仅当外部监控脚本需要固定路径读取状态时手动指定。 |
| `host_id` | `""` | 显式指定 Restic `--host` 标识（不可含空白；macOS 留空时默认取 `scutil --get LocalHostName`）。 | **强烈建议多机共享仓库或 DHCP 易变主机名的机器显式固定**（如 `"alpine-nas"`），防止父快照断链或 `forget` 策略失效。 |
| `retention_tag` | `""`（生效为 `"alpine-vault"`） | 隔离 `restic forget --prune` 作用域的 Restic `--tag`（不可含空白）。 | 同一台机器拆分多份配置文件共用同一个 Restic 仓库时（如系统盘一份、媒体盘一份），各配独立 tag 防止互相误删快照。 |
| `restic_timeout_secs` | `0`（`0` 或 `>= 60`） | 单条 Restic 命令的硬超时秒数（`0` 表示不限制）。 | 正常备份留 `0` 避免大首次备份被误杀；`direct-cloud` 若同时配置了停服静默，建议设有限上限（如 `14400`）防止 FUSE 假死导致业务无限停服。 |
| `gomaxprocs` | `0` | 透传给 `restic` 的 `GOMAXPROCS` CPU 线程上限（`0` = 使用全部核）。 | 低配 NAS 或与线上业务混部时设为 `1` 或 `2`，避免备份压缩抢占业务 CPU。 |
| `gogc` | `0` | 透传给 `restic` 的 Go `GOGC` 垃圾回收百分比（`0` = Go 默认 `100`）。 | 1–2 GiB 小内存 VPS/NAS 备份百万级小文件时可设为 `20`，显著压低堆内存峰值（以少量 CPU 换内存）。 |
| `gomemlimit` | `""` | 透传给 `restic` 的 Go `GOMEMLIMIT` 软内存上限（如 `"512MiB"`、`"1GiB"`）。 | 配合 `gogc` 用于内存受限主机防止 Restic 触发 Linux OOM Killer。 |
| `[repository.retention]`<br>`keep_last` / `keep_weekly` / `keep_monthly` | `4` / `4` / `1`（三者之和须 `>= 1`） | 保留策略：保留最近 N 份、最近 N 周各 1 份、最近 N 月各 1 份快照。 | 周备场景默认 `4 / 4 / 1` 覆盖 1 个月以上；日备场景可调为 `keep_last = 7, keep_weekly = 4, keep_monthly = 3`。 |

---

## 三、`[cloud]` — CloudDrive2 / FUSE 网盘同步与保护

| 参数 | 默认值 / 可选值 | 含义 | 应用场景 |
|---|---|---|---|
| `enabled` | `true` | 是否启用云端同步/云端仓库。`direct-cloud` 模式必须为 `true`。 | 仅做本地硬盘/NAS 备份、暂不接网盘时设为 `false`。 |
| `mount_root` | `""` | CloudDrive2 FUSE 挂载根目录（如 Alpine `/mnt/clouddrive`、macOS `/Volumes/CloudDrive`）。 | 用于挂载点存活、设备 ID（`st_dev`）变化及防本地盘穿透写入校验。 |
| `target_repo` | `""` | 网盘上的目标仓库目录，**必须严格位于 `mount_root` 的子目录下**。 | **`local-mirror` 模式下每台主机必须配置各自独立子目录**（如 `.../backups/alpine-nas/repo`），严禁多机共享。 |
| `verify_mode` | `"size"`<br>(`"size"` \| `"sha256"`) | 同步/校验时的验证模式。`size`：关键元数据（`config`/`keys/*`/`snapshots/*`）仍强制全量 SHA-256，普通 Pack 核验大小 + 关闭后首尾 4 KiB 边界回读 + `st_dev`；`sha256`：每个文件上传后均全量回读做 SHA-256。 | CloudDrive2/百度网盘推荐保持 `"size"`（避免触发大量回读下载限速与缓存误判），再定期用 `sync --verify-existing --subset 1/20` 或 `verify --full-hash` 深度核验；高速局域网挂载（如 NFS/SMB 本地直连）可设 `"sha256"`。 |
| `bandwidth_limit_mbps` | `0` | 同步上传限速（MiB/s，`0` = 不限速）。 | 家宽上行带宽有限、避免备份跑满带宽影响上网/远程 SSH 时设置（如 `5` 表示 ~5 MiB/s）。 |
| `bandwidth_limit_kbps` | `0` | 细粒度上传限速（KiB/s，`0` = 禁用；**非零时优先覆盖 `bandwidth_limit_mbps`**）。 | 需要低于 1 MiB/s 限速（如 `500` 表示 ~500 KiB/s，适配小水管上行或规避网盘风控）时使用。 |
| `max_retries` | 代码 `3` / 模板 `5`（须 `>= 1`） | 单个文件同步失败或探针瞬时 I/O 报错的最大重试次数。 | 网盘/FUSE 波动较频繁时保持 `5` 或调高至 `8`。 |
| `retry_base_delay_secs` | 代码 `5` / 模板 `10`（须 `<= 3600`） | 指数退避重试的基础等待秒数。 | 触发网盘 429 限流时适当调大（如 `10`–`30` 秒）给网盘冷却窗口。 |
| `io_timeout_secs` | `60`（须 `>= 5`） | FUSE 挂载探针、目录扫描和流式拷贝单段 I/O 的看门狗超时（秒）。 | 防止 CloudDrive2 FUSE 陷入内核 `D` 状态导致备份永久挂死；慢速网盘可适当调大至 `120`。 |
| `flush_timeout_secs` | `0`（`0` 或 `>= io_timeout_secs`） | FUSE 文件 `flush/sync/close` 阶段显式看门狗超时（`0` 表示按文件大小和限速自动缩放）。 | 极少数 FUSE 实现在 `close(2)` 时才同步上传大 Pack（64–128 MiB），若自动估算仍超时可显式设大（如 `600`）。 |
| `defer_delete` | `true` | 为 `true` 时常规同步只做增量上传，跳过 Batch 3/4 远端旧文件删除；需人工确认 CloudDrive2 后台上传队列清空后运行 `alpine-vault sync --prune-remote`。 | **CloudDrive2 / 百度网盘强烈建议保持 `true`**，防止删掉仍在异步上传队列中的新索引所依赖的旧数据块。 |
| `post_upload_settle_secs` | `0` | 执行远程删除（`defer_delete = false` 或 `--prune-remote` 且本次有新上传）前，在上传与删除之间的静默等待秒数。 | 若关闭 `defer_delete` 且希望给 FUSE 本地缓存留出异步刷盘时间，可设如 `300`；开启 `defer_delete = true` 时一般保持 `0`。 |
| `wait_for_mount_secs` | `0` | 开机或休眠唤醒时若网盘挂载尚未就绪，自动轮询等待的最大秒数（`0` = 立即失败）。 | 笔记本唤醒或重启后紧接着触发定时备份的场景（如设 `120`–`300`），避免 CloudDrive2 还没挂载完就报错。 |
| `write_probe` | `true` | 挂载健康检查时是否覆写每主机独立的固定探针文件 `.alpine-vault-probe-<hash8>` 并回读验证 FUSE 可写性（无回收站垃圾堆积）。 | 默认 `true` 最可靠；仅当目标网盘限制极严、希望减少写操作次数时设为 `false`（仅做只读探针）。 |

---

## 四、`[quiesce]` 与 `[[quiesce.db_dumps]]` — 服务静默与数据库逻辑导出

| 参数 | 默认值 / 约束 | 含义 | 应用场景 |
|---|---|---|---|
| `stop_openrc_services` | `[]` | 备份前按**正序停止**、备份后（含异常/中断）按**逆序拉起**的 Alpine/Linux OpenRC 服务列表（macOS 自动忽略并告警）。支持自动识别级联停止的依赖服务并按序拉起。 | 有本地运行且需冷备一致性的服务时配置，**上层应用写在前、底层数据库写在后**，例如 `["nginx", "postgresql"]`。 |
| `stop_brew_services` | `[]` | 同上，面向 macOS `brew services` 服务列表（Linux 自动忽略并告警）。 | macOS 上运行了 Homebrew 安装的 PostgreSQL/Redis/MariaDB 时配置，例如 `["nginx", "postgresql@16", "redis"]`。（注：无头服务器使用系统级 `LaunchDaemon` 时无法操控用户 GUI 域的 `brew services`） |
| `stop_docker_containers` | `[]` | 备份前按正序 `docker stop`、完成后按逆序 `docker start` 的容器名或 ID 列表（其挂载的命名卷会在停服窗口内导出，非静默卷则提前在停服前导出以缩短停服时间）。 | 运行了有状态数据库容器（如 `["app", "postgres-main", "redis"]`）且需要文件系统级/卷归档级一致性时配置。 |
| `command_timeout_secs` | `300`（须 `>= 10`） | 启停服务、拉取辅助镜像等普通静默命令的超时秒数。 | 常规服务 `300` 足够；若某些服务优雅关闭很慢可适当调大（建议大于 `docker_stop_timeout_secs + 30`）。 |
| `dump_timeout_secs` | `1800`（须 `>= 10`） | 单条 `[[quiesce.db_dumps]]` 逻辑导出命令的超时秒数。 | 默认 30 分钟；数十 GB 以上大库逻辑导出耗时更长时需调大（如 `7200`）。 |
| `docker_stop_timeout_secs` | `60`（须 `>= 5`） | 传给 `docker stop -t <secs>` 的优雅停机等待时间。 | 数据库容器落盘较慢时调大（如 `120`），避免被 Docker 强杀 `SIGKILL`。 |
| `volume_export_timeout_secs` | `1800`（`0` 或 `>= 10`） | 单个 Docker 命名卷 `.tar` 导出的超时秒数（`0` = 不限时）。 | 单卷达到数十至上百 GB 时按磁盘吞吐调大或设为 `0`。 |
| `[[quiesce.db_dumps]]`<br>`name` / `command` / `output_filename` / `when` | `when` 默认 `"before_stop"`<br>(`"before_stop"` \| `"while_stopped"`) | 逻辑数据库导出任务数组，stdout 流式写入 `meta_dir/db_dumps/<output_filename>`（权限 `0600`）。`before_stop` 在停服前执行（适合 `mysqldump --single-transaction`、`pg_dumpall` 等热备）；`while_stopped` 在停服后执行（适合停服后 `sqlite3 .dump` 等）。 | **跨架构迁移（如 x86_64 → Apple Silicon）或跨数据库主版本灾备强烈推荐配置**，避免物理数据文件不兼容。注意：密码请放 `0600` 的 `~/.my.cnf`/`~/.pgpass` 中而不要明文写在 `command` 里；也不要在 `command` 里 `\| gzip`（Restic 自带 Zstd，未压缩 SQL 去重率更高）。 |

---

## 五、`[hooks]` — 备份与同步通知钩子

`backup` 和 `sync` 执行完毕后，通过 `sh -c` 运行对应命令，并自动注入 5 个环境变量：

- `ALPINE_VAULT_COMMAND`：`backup` 或 `sync`
- `ALPINE_VAULT_STATUS`：`success`、`partial_success` 或 `failure`
- `ALPINE_VAULT_SNAPSHOT_ID`：本次备份生成的快照 ID（若有）
- `ALPINE_VAULT_ERROR`：失败原因详情（截断至 32 KiB 以内）
- `ALPINE_VAULT_WARNINGS`：告警列表，多条按换行拼接（截断至 32 KiB 以内）

| 参数 | 默认值 / 约束 | 含义 | 应用场景 |
|---|---|---|---|
| `on_success_cmd` | `""` | 备份或同步完全成功（`status = "success"`）时执行的命令。 | 推送成功心跳（如 Healthchecks.io / Uptime Kuma / Telegram / 企业微信 webhook）。 |
| `on_warning_cmd` | `""` | 备份部分成功（`status = "partial_success"`，即 Restic 退出码 3）时执行的告警命令；留空时回退调用 `on_success_cmd`（且 `config check` 会发出提醒）。 | 当开启 `allow_partial_backup = true` 时，强烈建议单独配置告警通知，及时发现部分文件读取失败或 macOS 权限失效。 |
| `on_failure_cmd` | `""` | 备份或同步失败（`status = "failure"`）时执行的告警命令（忽略外部中断信号以确保告警发出）。 | 推送高优先级故障告警，携带 `$ALPINE_VAULT_ERROR` 快速定位原因。 |
| `timeout_secs` | `60`（须 `>= 5`） | 单条钩子命令的执行超时秒数。 | 防止通知接口网络不可达拖住整个备份进程退出；一般 `30`–`60` 秒即可。 |

---

## 六、`[notify]` — 内置多渠道消息通知系统

> 各平台（Telegram / 飞书 / 企业微信 / 钉钉 / 通用 Webhook）获取 Bot Token、Chat ID、Webhook URL 与加签密钥的分步操作指南请参阅 [docs/NOTIFY.md](NOTIFY.md)。

`alpine-vault` 内置纯 Rust 零外部依赖的消息通知系统（无需宿主机安装 `curl` 或 CA 包），覆盖 `backup`、`sync`、`verify` 与 `doctor` 四个命令，支持并发推送至 **Telegram、飞书、企业微信、钉钉** 与 **通用 Webhook**，并自动携带阶段定位、本地快照状态、静默服务恢复状态、过程告警与可执行补救命令。通知失败仅记警告日志，**绝不影响主流程退出码或阻塞服务恢复**。

> **安全要求**：一旦配置文件中填写了任意 `[[notify.*]]` 渠道（即使 `enabled = false`），Unix 下 `config check` 会强制要求配置文件权限为 `0600`（避免 Bot Token / Webhook 密钥泄露）。

### 6.1 全局参数（`[notify]`）

| 参数 | 默认值 / 可选值 | 含义 |
|---|---|---|
| `enabled` | `false` | 通知系统总开关。 |
| `min_level` | `"all"`<br>(`"all"` \| `"warning"` \| `"error"` \| `"critical"`) | 全局默认最低推送严重度，可被单渠道 `min_level` 覆盖。事件严重度：`success` < `warning`（部分成功/含过程告警/电池跳过）< `error`（失败中断）< `critical`（静默服务未能拉起 / FUSE 断连中止 / `verify` 哈希损坏或 `restic check` 失败 / `doctor` 遗留停服或远端仓库身份冲突）。 |
| `locale` | `"zh"`（`"zh"` \| `"en"`） | 通知正文及补救建议语言。 |
| `timeout_secs` | `15`（`3..=120`） | 单次 HTTP 请求超时秒数（收到终止信号时自动收敛至 `<= 10` 秒）。 |
| `max_retries` | `2`（`0..=5`） | 针对网络超时 / HTTP 429 / 5xx 的最大重试次数（平台业务错误码或 4xx 不重试；终止信号期间关闭重试）。 |
| `retry_base_delay_secs` | `2`（`1..=30`） | 指数退避重试基础间隔（秒）。 |
| `proxy` | `""` | 可选全局代理（支持 `http://`、`socks5://`、`socks4://`、`socks4a://`、`socks://`）。 |
| `notify_on_skip_battery` | `false` | 因电池供电跳过备份时是否发送 `warning` 通知。 |
| `notify_on_verify` | `"on_failure"`<br>(`"never"` \| `"on_failure"` \| `"always"`) | `alpine-vault verify` 通知策略（命令行可用 `--notify` / `--no-notify` 临时覆盖；`defer_delete = true` 下仅存在 `extra_on_remote` 视为 `success` 不在 `on_failure` 刷屏）。 |
| `notify_on_doctor` | `"on_failure"`<br>(`"never"` \| `"on_failure"` \| `"always"`) | `alpine-vault doctor` 通知策略（命令行可用 `--notify` / `--no-notify` 临时覆盖）。 |

### 6.2 渠道配置数组

所有渠道均支持可选 `name`（用于日志与 `notify test --channel <name>`，全局唯一、大小写不敏感）、`enabled`（默认 `true`）和 `min_level`（覆盖全局 `min_level`）：

- **`[[notify.telegram]]`**：`bot_token`、`chat_id`（必填）、`message_thread_id`（可选，超群 Topic ID）、`api_base_url`（默认 `"https://api.telegram.org"`，支持自建反代）、`proxy`（可选，覆盖全局 `proxy`）、`disable_notification`（默认 `false`，仅对 `success`/`warning` 生效，`error`/`critical` 始终响铃）。
- **`[[notify.feishu]]`**：`webhook_url`（必填）、`secret`（可选，自动计算 HMAC-SHA256 签名）、`mention_all_on_error`（默认 `false`，`error`/`critical` 时在卡片中 `@所有人`）。使用交互式卡片按严重度自动着色（绿/橙/红/紫红）。
- **`[[notify.wecom]]`**：`webhook_url`（必填）、`mention_all_on_error`（默认 `false`；开启时在 `error`/`critical` 主 Markdown 消息之后追加一条 `@all` 文本强提醒）。
- **`[[notify.dingtalk]]`**：`webhook_url`（必填）、`secret`（可选，自动拼接毫秒级 `timestamp` 与 URL 编码后的 HMAC-SHA256 `sign`）、`mention_all_on_error`（默认 `false`，`error`/`critical` 时置 `at.isAtAll = true`）。
- **`[[notify.webhook]]`**：`url`（必填）、`method`（`"POST"` 默认或 `"PUT"`）、`headers`（可选自定义 Header 键值表，不可覆盖 `Content-Type`）。发送 `schema_version = 1` 的结构化 JSON（含 `title`、`summary_text` 与完整 `event` 字段），可灵活对接 Slack、ntfy、PushDeer 或自建 WhatsApp 桥接。

### 6.3 分级路由配置示例与连通性测试

```toml
[notify]
enabled = true
min_level = "all"
locale = "zh"

# 日常成功与告警发飞书卡片
[[notify.feishu]]
name = "daily-feishu"
min_level = "all"
webhook_url = "https://open.feishu.cn/open-apis/bot/v2/hook/xxxx"
secret = "your-feishu-secret"
mention_all_on_error = true

# 仅在失败或严重故障时同时轰炸 Telegram
[[notify.telegram]]
name = "alert-tg"
min_level = "error"
bot_token = "123456789:AA..."
chat_id = "-1001234567890"
proxy = "http://127.0.0.1:7890"
```

配置完成后可用以下命令一键测试连通性与告警排版：

```sh
alpine-vault notify test
alpine-vault notify test --channel daily-feishu --level critical
```

---

## 七、典型场景配置要点速查

1. **Alpine 物理机全盘灾备（兼顾未来迁 macOS）**
   - `backup.mode = "full-system"`、`export_docker_volumes = "always"`、`repository.storage_mode = "local-mirror"`、`repository.host_id = "alpine-nas"`、`cloud.verify_mode = "size"`、`cloud.defer_delete = true`；数据库配 `[[quiesce.db_dumps]]`（`when = "before_stop"`）。
2. **MacBook 日常开发机备份**
   - `backup.mode = "directories"`、`skip_on_battery = true`、`cloud.wait_for_mount_secs = 180`、`repository.host_id = "my-macbook"`，并将 `hooks.on_warning_cmd` 与 `on_failure_cmd` 接入告警通知。
3. **大容量冷数据（本地存不下双份仓库）**
   - `repository.storage_mode = "direct-cloud"`、`local_repo = ""`、`cache_dir = "/var/cache/alpine-vault"`（本地 SSD）、`pack_size_mib = 128`、`auto_prune = false`、`host_id = "alpine-nas"`，不配置 `quiesce.stop_*`。
4. **低配 1–2 GiB 内存小主机 / 低带宽上行**
   - `repository.gomaxprocs = 2`、`gogc = 20`、`gomemlimit = "512MiB"`、`cloud.bandwidth_limit_kbps = 500`。
