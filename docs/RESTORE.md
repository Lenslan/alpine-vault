# alpine-vault 灾难恢复与跨平台迁移手册

本文档面向真实故障与换机场景，提供可直接执行的恢复步骤。开始前请确保你持有离线保管的 Restic 加密密钥文件（如 `restic.key`），且已确认其权限为 `0600`。

---

## 1. Alpine → Alpine 物理机全盘 1:1 灾难恢复

适用于原 Alpine Linux 物理机硬盘损坏、系统崩溃或整机更换同架构新硬件后的 1:1 还原。

### 1.1 启动 Live ISO 并准备工具

1. 使用 Alpine Linux Standard / Extended Live ISO（与源系统架构一致，如 `x86_64` 或 `aarch64`）启动目标机器。
2. 配置网络、启用 Alpine `community` 仓库（`restic` 位于 `community` 仓库），并安装 `restic` 及磁盘/挂载工具：

```sh
setup-interfaces -a && rc-service networking start
setup-apkrepos -1
sed -i '/community/s/^#//' /etc/apk/repositories && apk update
apk add --no-cache restic tar util-linux findmnt lsblk blkid e2fsprogs dosfstools parted
# 按需安装可选文件系统/卷管理/UEFI 工具：
# apk add --no-cache btrfs-progs xfsprogs lvm2 cryptsetup efibootmgr
```

3. 将静态编译的 `alpine-vault` 二进制与离线密钥 `restic.key` 拷贝至 `/root/`：

```sh
chmod +x /root/alpine-vault
chmod 600 /root/restic.key
```

### 1.2 分区、格式化并挂载目标磁盘

以下以 UEFI 机器、目标盘 `/dev/sda`（EFI 分区 `/dev/sda1` + 根分区 `/dev/sda2`）为例；若为传统 BIOS 机器，按需划分 `/boot`（可选）与 `/` 即可。

```sh
# 1. 创建分区（示例：GPT + 512MiB EFI + 剩余空间作为 ext4 根分区）
parted -s /dev/sda mklabel gpt \
  mkpart ESP fat32 1MiB 513MiB \
  set 1 esp on \
  mkpart primary ext4 513MiB 100%

# 2. 格式化
mkfs.vfat -F32 /dev/sda1
mkfs.ext4 -F /dev/sda2

# 3. 挂载目标根目录与 EFI 分区
mkdir -p /mnt/target
mount /dev/sda2 /mnt/target
mkdir -p /mnt/target/boot/efi
mount /dev/sda1 /mnt/target/boot/efi
```

> 安全与引导兼容性提示：
> - `restore-alpine` 会强制检查 `--target` 是否为真实挂载点（防止误写入 Live ISO 内存 `tmpfs`）、是否残留上次异常中断遗留的 chroot 虚拟挂载（`dev`/`proc`/`sys`/`run`），并无条件拒绝 `--target` 与本地 `--repo`/`--password-file` 路径或底层块设备重叠（即使在 UEFI 或 `--skip-bootloader` 未传 `--boot-disk` 时亦然）；`--boot-disk` 必须为目标系统所在整盘块设备（如 `/dev/sda`，拒绝分区路径与 `--repo` 所在磁盘）。
> - Stage 0 预检会校验快照的 `manifest.json` 必须为 `backup_mode = "full-system"`，防止误用 `directories` 模式快照覆盖目标系统盘。
> - UEFI 模式下必须提前挂载 FAT32 EFI 系统分区（ESP，如 `/mnt/target/boot/efi`）；若 ESP 未实际挂载，`restore-alpine` 会直接中止，防止将 GRUB 误装进根文件系统。
> - **BIOS + `extlinux` 兼容性**：较新的 `e2fsprogs` 默认为 `ext4` 开启 `64bit`、`orphan_file`、`metadata_csum_seed` 特性，部分 syslinux/extlinux 版本无法直接引导。若使用 BIOS `extlinux`，建议使用 `mkfs.ext4 -O ^64bit,^orphan_file,^metadata_csum_seed -F /dev/sdaX` 格式化 `/boot`（或 `/`）。同时支持 `/boot/extlinux.conf` 与 `/boot/syslinux/extlinux.conf`。
> - **BIOS + GPT + GRUB**：在传统 BIOS 固件下使用 GPT 分区表安装 GRUB（`--target=i386-pc`）时，必须额外预留一个 **1 MiB** 的 `bios_grub` 分区（例如 `parted -s /dev/sda mkpart primary 1MiB 2MiB set 1 bios_grub on`），供 GRUB 写入 `core.img`。

### 1.3 挂载 Restic 仓库（CloudDrive2 或 U 盘）

- **方式 A（推荐，速度快）**：将已从百度网盘下载好仓库目录的移动硬盘/U 盘以只读方式挂载至 `/mnt/usb`（`restore-alpine` 与 `restore-macos` 均默认向 `restic` 传入 `--no-lock`，原生支持 `mount -o ro` 只读介质，不会尝试向仓库写入锁文件）：

```sh
mkdir -p /mnt/usb
mount -o ro /dev/sdb1 /mnt/usb
# 仓库路径示例：/mnt/usb/alpine-vault/repo
```

- **方式 B（直接挂载 CloudDrive2）**：在 Live 环境中启动 CloudDrive2 并挂载至 `/mnt/clouddrive`，仓库路径为 `/mnt/clouddrive/BaiduNetdisk/backups/alpine-vault/repo`。

### 1.4 预检与正式恢复

1. 先执行 `--dry-run` 验证快照来源、架构匹配、目标挂载点 UUID 与 `fstab` 改写预览：

```sh
/root/alpine-vault restore-alpine \
  --repo /mnt/usb/alpine-vault/repo \
  --password-file /root/restic.key \
  --target /mnt/target \
  --snapshot latest \
  --dry-run
```

2. 确认无误后执行正式恢复（不带 `--yes` 时会打印计划并要求手动输入大写的 `YES` 确认）：

- **UEFI + GRUB 机器**：

```sh
/root/alpine-vault restore-alpine \
  --repo /mnt/usb/alpine-vault/repo \
  --password-file /root/restic.key \
  --target /mnt/target \
  --efi-dir /mnt/target/boot/efi
```

- **BIOS + GRUB 或 extlinux 机器**（需指定 `--boot-disk` 写入 MBR/引导扇区；BIOS GRUB 会显式使用 `--target=i386-pc` 安装）：

```sh
/root/alpine-vault restore-alpine \
  --repo /mnt/usb/alpine-vault/repo \
  --password-file /root/restic.key \
  --target /mnt/target \
  --boot-disk /dev/sda
```

- **自定义元数据目录与跳过引导修复**：若原机备份修改了 `repository.meta_dir`，工具会优先根据快照的 `meta_dir:` 标签自动定位，必要时也可通过 `--meta-dir <DIR>` 显式指定（默认 `/var/backups/alpine-vault/meta`）；如采用复杂堆叠存储或希望自行配置引导器，可附加 `--skip-bootloader` 跳过 chroot `mkinitfs` 与引导修复。
- **自动注释未匹配的旧盘/Swap 条目**：如果新机器不再挂载原系统的某些额外数据盘或 swap 分区，可附加 `--comment-unmatched-fstab`，让 `restore-alpine` 自动注释掉 `/etc/fstab` 中未在目标机器上匹配到的块设备磁盘与 swap 条目，防止重启时卡在挂载检查。
- **低内存 Live ISO 与大卷空间优化**：在 1–2 GiB 内存的救援环境恢复百万文件快照时，可附加 `--gogc 20 --gomemlimit 512MiB`（以及可选 `--gomaxprocs 2`）降低 Restic 堆内存峰值；恢复含大型 Docker 卷归档的快照时，建议附加 `--cleanup-archives` 在每卷解压成功后立即删除对应 `.tar` 释放磁盘空间（必要时可用 `--volume-timeout-secs` 控制单卷超时）；LUKS / 休眠恢复环境可通过 `--cryptroot-uuid <UUID>` 与 `--resume-uuid <UUID>` 自动更新引导内核参数（若存在活动 `/etc/crypttab`，重启前请按恢复提示核对其中 UUID）。
- **`exclude_docker_overlay2 = true` 恢复说明**：若原机备份时启用了 `exclude_docker_overlay2 = true` 跳过 Docker 镜像层，全盘恢复重启后若容器报缺层错误，请使用恢复后的 `<meta_dir>/docker/docker-compose.generated.yml` 重新拉取镜像并重建容器（命名卷数据完整保留）。
- **多主机共享仓库**：若多个主机共用同一个 Restic 仓库（例如 `direct-cloud` 模式），请附加 `--host <HOST>`（例如 `--host alpine-prod-01`），使 `--snapshot latest` 精确解析为该主机的最新快照而非仓库内其他主机的快照。
  > **注意**：在 `local-mirror` 模式下，**切勿**让多台主机共享同一个 `cloud.target_repo` 目录（每台 `local-mirror` 主机必须配置各自独立的云端仓库子目录），否则镜像同步的远端清理会互相删除其他主机的快照数据。

> `restore-alpine` 会自动完成：
> - 全程以 `--no-lock` 只读方式访问 Restic 仓库（支持 `mount -o ro` 只读 U 盘/移动硬盘），并在预检阶段仅提取 KB 级 `system.json` / `manifest.json` / `disks.json` 元数据，绝不把数 GB 的 `volume_archives` 或 `db_dumps` 解压进 Live ISO 内存 `/tmp`；
> - 在目标磁盘上创建临时 Restic 缓存目录（`<target>/.alpine-vault-restic-cache`，恢复结束后自动清理），避免在大容量还原时将索引缓存写入 Live ISO 内存 `tmpfs` 导致 RAM OOM；
> - 全盘文件还原，并重建 `/proc /sys /dev /run /tmp(1777) /mnt /media`；
> - 自动检测并解压 Docker 命名卷 `.tar` 归档：若备份时启用了 `export_docker_volumes = "always"` 导致 `<docker_root>/volumes/<vol>/_data` 缺失或为空，会在纯 Rust 路径穿越与头部安全校验通过后，将 `<meta_dir>/docker/volume_archives/<vol>.tar` 提取回对应的 `_data` 目录（任一归档校验或解压失败将立即中止，避免数据库以空卷启动；含 `>= 8 GiB` 单文件的 PAX 归档需安装 GNU `tar`，即 `apk add tar`）；
> - 备份原 `fstab` 至 `/mnt/target/etc/fstab.alpine-vault.bak` 并按新分区 UUID（含 `/proc/swaps` 活动 swap 分区）、文件系统类型与活跃 Btrfs `subvol=` 子卷（若从 Btrfs 子卷快照恢复到顶层 Btrfs `subvol=/`，自动剥离残留 `subvol=` 并保留 `compress=zstd` 等其余参数）重写 `/mnt/target/etc/fstab` 与引导内核参数（配合 `--comment-unmatched-fstab` 可自动注释未匹配的旧盘/swap）；
> - 在 chroot 内重建各内核 `mkinitfs` 并修复 GRUB / extlinux 引导（支持 `/boot/extlinux.conf` 与 `/boot/syslinux/extlinux.conf`）；其中 UEFI 模式下会强制验证 ESP 已挂载，除写入常规 NVRAM 引导项外还会额外执行 `grub-install --removable` 安装回退引导文件（`\EFI\BOOT\BOOTX64.EFI` / `BOOTAA64.EFI`），BIOS GRUB 模式下显式传入 `--target=i386-pc` 防止在 UEFI Live ISO 环境下误判引导目标。

### 1.5 重启前检查与网卡核对

1. 检查改写后的 `/mnt/target/etc/fstab`（特别是未自动匹配的 swap 或额外数据盘）：

```sh
cat /mnt/target/etc/fstab
```

2. 若更换了不同型号网卡，检查并按需调整 `/mnt/target/etc/network/interfaces` 中的网卡名（如 `eth0` / `enp*`）。
3. 卸载并重启（Alpine Live ISO 默认 BusyBox `umount` 不支持 `-R`，请按挂载层级显式卸载）：

```sh
umount /mnt/target/boot/efi 2>/dev/null || true
umount /mnt/target/boot 2>/dev/null || true
umount /mnt/target
reboot
```

---

## 2. Alpine → macOS 跨平台迁移恢复

适用于将 Alpine Linux 服务器上的业务数据、Docker 容器/命名卷与数据库备份迁移至 Mac（Intel 或 Apple Silicon）接管运行。

### 2.1 在 macOS 上准备依赖

1. 安装 `restic` 与 Docker 运行时（Docker Desktop 或 OrbStack）：

```sh
brew install restic
# 安装并启动 Docker Desktop 或 OrbStack 后确认守护进程可用：
docker info
```

2. 准备好加密密钥文件并设置权限：

```sh
chmod 600 ~/.config/alpine-vault/restic.key
```

3. 确认 Restic 仓库路径（CloudDrive2 挂载路径如 `/Volumes/CloudDrive/BaiduNetdisk/backups/alpine-vault/repo`，或外接移动硬盘路径）。

### 2.2 预览与执行跨平台恢复

1. 预检恢复范围与兼容性警告（不改动目标目录与 Docker）：

```sh
alpine-vault restore-macos \
  --repo /Volumes/CloudDrive/BaiduNetdisk/backups/alpine-vault/repo \
  --password-file ~/.config/alpine-vault/restic.key \
  --dest ~/alpine-restore \
  --snapshot latest \
  --dry-run
```

2. 执行恢复：

```sh
# Intel Mac，或所有镜像均已提供 arm64 多架构版本：
alpine-vault restore-macos \
  --repo /Volumes/CloudDrive/BaiduNetdisk/backups/alpine-vault/repo \
  --password-file ~/.config/alpine-vault/restic.key \
  --dest ~/alpine-restore

# Apple Silicon (M1/M2/M3/M4) 且部分 Alpine 容器仅有 amd64 镜像时，加入 --force-amd64：
alpine-vault restore-macos \
  --repo /Volumes/CloudDrive/BaiduNetdisk/backups/alpine-vault/repo \
  --password-file ~/.config/alpine-vault/restic.key \
  --dest ~/alpine-restore \
  --force-amd64
```

常用高级选项与注意事项：

- `--host <HOST>`：当多台主机共用同一个 Restic 仓库时，指定源主机名过滤快照，确保 `--snapshot latest` 精确解析为目标主机的最新快照。
- `--meta-dir <DIR>`：可选显式指定快照内元数据目录路径（默认通过快照 `meta_dir:` 标签自动发现，无需手动填写）。
- `--cache-dir <DIR>`：指定本地 SSD 上的 Restic 缓存目录（如 `--cache-dir ~/Library/Caches/alpine-vault`），从 CloudDrive2 / FUSE 挂载恢复时可大幅加速元数据与索引读取。
- `--cleanup-archives`：在所有 Docker 命名卷成功导入后自动删除 `<dest>/meta/docker/volume_archives/` 目录，释放临时 `.tar` 归档占用的额外磁盘空间。
- `--no-start`：仅恢复文件、导入命名卷并生成 `docker-compose.macos.yml`，不自动执行 `docker compose up -d`，便于先审阅配置。
- `--helper-image <IMAGE>`：指定导入 Docker 命名卷所用的辅助镜像（默认 `alpine:latest`）；在国内网络或离线环境下可替换为私有镜像源（如 `--helper-image registry.local/alpine:3.20`）。
- `--overwrite-volumes`：默认情况下若目标 macOS Docker 中已存在同名命名卷，工具会中止导入以防误覆盖现有数据；确认需要清空并覆盖旧卷时再显式传入该参数。
- `--volume-timeout-secs <SECS>`：可选控制单个 Docker 命名卷导入/校验的超时秒数（默认 `0` 表示不限制）。
- `--gogc <N>` / `--gomemlimit <LIMIT>` / `--gomaxprocs <N>`：可选向 `restic` 传递 Go 运行时内存与并发限制参数（如 `--gogc 20 --gomemlimit 1GiB --gomaxprocs 4`），适合小内存设备或限制后台恢复资源占用。
- `--include <PATH>`（可重复指定）：追加需要从快照提取到 `<dest>/fs` 的额外路径（例如 `--include /data/custom --include /var/lib/myapp`）。对于 Alpine 全盘快照，`restore-macos` 已会自动提取 `/etc`、Docker bind-mount 源路径，以及常见业务目录 `/srv`、`/opt`、`/var/www`、`/home`。
- **目标目录安全与共享目录要求**：`--dest` 必须为独立的专用目录（禁止 `/`、`~`、系统目录、含 `:` 的路径，以及与 `--repo`/`--password-file`/`--cache-dir` 重叠的路径），且 `<dest>/fs` 须为空目录或前次恢复目录；还原后的 `<dest>` 与 `<dest>/meta`（含 `db_dumps/`、`docker/`）会自动收紧为 `0700`/`0600`。如 `--dest` 位于 Docker Desktop 默认 File Sharing 目录（`/Users`、`/Volumes`、`/tmp`、`/private`、`/var/folders`）之外，工具会发出提示，需在 Docker Desktop 中先放行对应路径再启动容器。
- **跨架构与自动启动安全保护**：`--force-amd64` 仅允许用于 `x86_64`/`amd64` 源快照；若检测到跨架构迁移（如 Alpine `x86_64` → Apple Silicon `arm64`）但未传 `--force-amd64`，或 `docker-compose.macos.yml` 包含 Linux 专属设备透传/`macvlan`/`ipvlan` 网络，或存在无备份数据而创建为空的命名卷，工具会自动跳过 `docker compose up -d` 并将详细原因写入 `MIGRATION_REPORT.md`，防止数据库误启动损坏数据。
- **APFS 大小写不敏感提示**：macOS 默认 APFS 卷不区分文件名大小写；若原 Linux 的 `/etc`、`/srv`、`/opt`、`/var/www` 或 `/home` 中存在仅大小写不同的同名文件，提取到默认 APFS 卷可能互相覆盖。如业务依赖区分大小写，请先创建大小写敏感的 APFS 卷并将 `--dest` 指向该卷。

### 2.3 阅读迁移报告并完成原生服务与数据库恢复

恢复完成后，打开 `~/alpine-restore/MIGRATION_REPORT.md`，按报告逐项收尾：

1. **Docker 容器**：
   - 工具已自动导入命名卷（优先从 `meta/docker/volume_archives/*.tar`，回退至 `fs/var/lib/docker/volumes/*/_data`）并生成路径重映射后的 `~/alpine-restore/docker-compose.macos.yml`；各类 Linux/macOS Docker socket 路径（如 `/run/docker.sock`、`~/.orbstack/run/docker.sock`、`~/.docker/run/docker.sock`、`~/.colima/.../docker.sock`、`~/.rd/docker.sock`）会自动归一化为 `/var/run/docker.sock`（同时兼容 OrbStack / Docker Desktop / Colima 跨运行时迁移）。
   - 留意报告中的兼容性警告（如 `network_mode: host`、`/dev/...` 设备透传、`macvlan`/`ipvlan` 网络、`/var/run/docker.sock`、本地构建镜像）。
   - 手动启动或重建：`docker compose -f ~/alpine-restore/docker-compose.macos.yml up -d`。
2. **原生服务与软件包**：
   - 按报告中根据 `apk-world.txt` 自动映射的 `brew install ...` 命令安装 macOS 替代软件。
   - 参考 `~/alpine-restore/fs/etc` 中的原配置（Nginx、PostgreSQL、MariaDB、定时任务等）迁移到本地 Homebrew 服务。
3. **数据库逻辑备份（SQL Dump，跨架构迁移强烈推荐）**：
   - 当从 Alpine `x86_64` 迁移至 Apple Silicon `arm64`（或其他跨架构/跨主版本组合）时，直接复用底层二进制数据卷（尤其是 PostgreSQL、MySQL/MariaDB 的物理数据文件）可能因架构页格式或 glibc/musl 排序规则差异导致启动失败或索引损坏。此时请优先使用 `~/alpine-restore/meta/db_dumps/` 中的逻辑 SQL 导出文件在新数据库实例中导入重建：

```sh
# MySQL / MariaDB
mysql -u root -p < ~/alpine-restore/meta/db_dumps/mysql-all.sql

# PostgreSQL
psql -U postgres -f ~/alpine-restore/meta/db_dumps/postgres-all.sql

# SQLite
sqlite3 ~/restored.db < ~/alpine-restore/meta/db_dumps/app.sql
```

---

## 3. macOS → macOS 新 Mac 换机还原

当需要把一台 Mac 的 `alpine-vault` 备份还原到新 Mac 时，同样使用 `restore-macos` 子命令（工具会自动识别 `source_os = macos`）：

```sh
# 1. 恢复业务目录、元数据（含 Brewfile）以及 Docker 命名卷和 Compose 服务
alpine-vault restore-macos \
  --repo /Volumes/CloudDrive/BaiduNetdisk/backups/macos-vault/repo \
  --password-file ~/.config/alpine-vault/restic.key \
  --dest ~/macos-restore

# 2. 一键恢复原机的 Homebrew Formulae / Casks / Taps
brew bundle --file="$HOME/macos-restore/meta/Brewfile"
```

随后打开 `~/macos-restore/MIGRATION_REPORT.md`：
- 将 `~/macos-restore/fs/Users/...` 中恢复的工作目录核对并移回目标位置；
- 按报告中的 `brew services start ...` 与 `launchd` 清单恢复后台服务。

---

## 4. 极端应急逃生（无 `alpine-vault` 二进制）

`alpine-vault` 使用 100% 标准的 Restic 仓库格式存储，不引入任何私有加密或专有封装。即使未来完全没有 `alpine-vault` 可执行文件，仅用官方 `restic` 客户端与你的 `restic.key` 即可在任意 Linux / macOS / Windows 机器上解密还原百度网盘仓库。

### 4.1 查看快照列表

> **只读介质与低内存 Live ISO 提示**：从只读移动硬盘（`mount -o ro`）或 CloudDrive2 FUSE 挂载执行纯 `restic` 应急恢复时，建议始终附加 `--no-lock` 避免向只读/不稳定介质写锁；在 Alpine Live ISO 环境下，请附加 `--cache-dir <目标磁盘上的临时目录>`（或 `--no-cache`）避免 Restic 将索引缓存写入内存 `tmpfs` 导致 OOM。

```sh
export RESTIC_REPOSITORY="/mnt/clouddrive/BaiduNetdisk/backups/alpine-vault/repo"
# macOS 路径示例：export RESTIC_REPOSITORY="/Volumes/CloudDrive/BaiduNetdisk/backups/alpine-vault/repo"
export RESTIC_PASSWORD_FILE="/path/to/restic.key"

restic --no-lock --no-cache snapshots
```

### 4.2 浏览快照文件并定向提取

```sh
# 列出最新快照中的所有路径（可搭配 grep 查找特定文件）
restic --no-lock --no-cache ls latest | grep -E "manifest\.json|db_dumps|Brewfile"

# 仅还原元数据目录（含清单、生成的 docker-compose.generated.yml、数据库 SQL dump、Brewfile）
restic --no-lock --no-cache restore latest --target ./emergency-meta \
  --include /var/backups/alpine-vault/meta

# 定向还原指定业务目录或配置文件
restic --no-lock --cache-dir ./restic-cache restore latest --target ./emergency-data \
  --include /etc \
  --include /srv/app
```

### 4.3 完整还原整个快照

```sh
mkdir -p ./emergency-full ./restic-cache
restic --no-lock --cache-dir ./restic-cache restore latest --target ./emergency-full
rm -rf ./restic-cache
```

> 应急还原后，可在 `./emergency-meta/var/backups/alpine-vault/meta/` 中查阅 `manifest.json`、`system.json`、`host-services.json`、`apk-world.txt`、`Brewfile`、`db_dumps/` 与 `docker/docker-compose.generated.yml` 以辅助人工重建环境。
