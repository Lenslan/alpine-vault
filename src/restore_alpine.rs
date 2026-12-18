use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use tracing::{error, info, warn};

use crate::inventory::SystemInfo;
use crate::platform::{normalize_posix_path, path_is_same_or_under, TargetOs};
use crate::repo::ResticRepo;
use crate::runner::{CommandRunner, CommandSpec};

#[derive(Debug, Clone)]
pub struct AlpineRestoreOptions {
    pub repo: String,
    pub password_file: String,
    pub target: PathBuf,
    pub snapshot: String,
    pub meta_dir: String,
    pub boot_disk: Option<String>,
    pub efi_dir: Option<PathBuf>,
    pub skip_bootloader: bool,
    pub dry_run: bool,
    pub yes: bool,
}

#[derive(Debug, Clone)]
pub struct AlpineRestoreSummary {
    pub snapshot: String,
    pub target: PathBuf,
    pub fstab_notes: Vec<String>,
    pub bootloader_repaired: bool,
    pub dry_run: bool,
}

fn is_pseudo_fs(fstype: &str) -> bool {
    matches!(
        fstype.to_ascii_lowercase().as_str(),
        "tmpfs" | "proc" | "sysfs" | "devpts" | "swap"
    )
}

fn is_real_disk_fs(fstype: &str) -> bool {
    matches!(
        fstype.to_ascii_lowercase().as_str(),
        "ext4" | "ext3" | "ext2" | "xfs" | "btrfs" | "vfat" | "fat32" | "f2fs"
    )
}

fn split_line_and_ending(raw: &str) -> (&str, &str) {
    if let Some(body) = raw.strip_suffix("\r\n") {
        (body, "\r\n")
    } else if let Some(body) = raw.strip_suffix('\n') {
        (body, "\n")
    } else {
        (raw, "")
    }
}

/// Rewrites `/etc/fstab` block device specs to `UUID=<new>` for all mountpoints present in
/// `mount_uuids`, preserving blank lines, comments, and column formatting verbatim.
pub fn rewrite_fstab_uuids(
    original_fstab: &str,
    mount_uuids: &HashMap<String, String>,
) -> (String, Vec<String>) {
    let mut output = String::with_capacity(original_fstab.len() + 128);
    let mut notes = Vec::new();

    for raw_line in original_fstab.split_inclusive('\n') {
        let (line, ending) = split_line_and_ending(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            output.push_str(raw_line);
            continue;
        }

        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() < 2 {
            output.push_str(raw_line);
            continue;
        }

        let spec = tokens[0];
        let mountpoint = tokens[1];
        let fstype = tokens.get(2).copied().unwrap_or("");

        if is_pseudo_fs(fstype) && !mount_uuids.contains_key(mountpoint) {
            output.push_str(raw_line);
            continue;
        }

        if let Some(new_uuid) = mount_uuids.get(mountpoint) {
            let leading_len = line.len() - line.trim_start().len();
            let first_end = leading_len + spec.len();
            let leading = &line[..leading_len];
            let rest = &line[first_end..];
            output.push_str(leading);
            output.push_str("UUID=");
            output.push_str(new_uuid);
            output.push_str(rest);
            output.push_str(ending);
            notes.push(format!("updated {mountpoint}: {spec} -> UUID={new_uuid}"));
        } else {
            if (spec.starts_with("UUID=") || spec.starts_with("/dev/")) && is_real_disk_fs(fstype)
            {
                notes.push(format!(
                    "unmatched partition in fstab (verify manually): {mountpoint} ({spec})"
                ));
            }
            output.push_str(raw_line);
        }
    }

    (output, notes)
}

/// Replaces any `root=UUID=<token>` argument in `APPEND` lines of `extlinux.conf`
/// with `root=UUID=<new_root_uuid>`, preserving all other lines and boot flags verbatim.
pub fn rewrite_extlinux_root_uuid(conf: &str, new_root_uuid: &str) -> String {
    let mut output = String::with_capacity(conf.len() + 64);

    for raw_line in conf.split_inclusive('\n') {
        let (line, ending) = split_line_and_ending(raw_line);
        let trimmed = line.trim_start();
        let is_append = trimmed
            .split_whitespace()
            .next()
            .is_some_and(|kw| kw.eq_ignore_ascii_case("APPEND"));

        if !is_append || !line.contains("root=UUID=") {
            output.push_str(raw_line);
            continue;
        }

        let mut rewritten = String::with_capacity(line.len() + new_root_uuid.len());
        let mut cursor = 0usize;
        let bytes = line.as_bytes();
        let needle = "root=UUID=";

        while let Some(rel_idx) = line[cursor..].find(needle) {
            let abs_idx = cursor + rel_idx;
            let preceded_by_ws = abs_idx == 0 || bytes[abs_idx - 1].is_ascii_whitespace();
            let val_start = abs_idx + needle.len();
            let val_end = line[val_start..]
                .find(char::is_whitespace)
                .map(|off| val_start + off)
                .unwrap_or(line.len());

            if preceded_by_ws {
                rewritten.push_str(&line[cursor..val_start]);
                rewritten.push_str(new_root_uuid);
                cursor = val_end;
            } else {
                rewritten.push_str(&line[cursor..val_start]);
                cursor = val_start;
            }
        }
        rewritten.push_str(&line[cursor..]);
        output.push_str(&rewritten);
        output.push_str(ending);
    }

    output
}

/// Parses `findmnt -rno TARGET,UUID` (or `TARGET,SOURCE`) output lines under `target_root`,
/// stripping `target_root` so `<target_root>` becomes `"/"`, `<target_root>/boot` becomes `"/boot"`, etc.
pub fn parse_findmnt_pairs(output: &str, target_root: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let norm_root = normalize_posix_path(target_root);
    if norm_root.is_empty() {
        return map;
    }

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(raw_target) = parts.next() else {
            continue;
        };
        let Some(raw_val) = parts.next() else {
            continue;
        };
        if raw_val.is_empty() || raw_val == "-" {
            continue;
        }

        let norm_target = normalize_posix_path(raw_target);
        if !path_is_same_or_under(&norm_target, &norm_root) {
            continue;
        }

        let rel_mount = if norm_target == norm_root {
            "/".to_string()
        } else if norm_root == "/" {
            norm_target
        } else {
            norm_target
                .strip_prefix(&norm_root)
                .unwrap_or(&norm_target)
                .to_string()
        };

        map.insert(rel_mount, raw_val.to_string());
    }

    map
}

/// RAII guard that bind-mounts `/dev`, `/proc`, `/sys` (and UEFI `efivars` when applicable)
/// into a chroot target and unmounts them in reverse order on drop.
pub struct ChrootMountGuard<'a> {
    runner: &'a dyn CommandRunner,
    mounted: Vec<PathBuf>,
}

impl<'a> ChrootMountGuard<'a> {
    pub fn mount(runner: &'a dyn CommandRunner, target: &Path, is_uefi: bool) -> Result<Self> {
        let mut guard = Self {
            runner,
            mounted: Vec::new(),
        };

        let mut mounts: Vec<(&str, &str)> = vec![
            ("/dev", "dev"),
            ("/proc", "proc"),
            ("/sys", "sys"),
        ];
        if is_uefi && Path::new("/sys/firmware/efi/efivars").exists() {
            mounts.push(("/sys/firmware/efi/efivars", "sys/firmware/efi/efivars"));
        }

        for (src, rel_dst) in mounts {
            let dst = target.join(rel_dst);
            fs::create_dir_all(&dst).with_context(|| {
                format!(
                    "failed to create chroot bind mount directory '{}'",
                    dst.display()
                )
            })?;
            let dst_str = dst.to_string_lossy().into_owned();
            let spec = CommandSpec::new("mount").args(["--bind", src, &dst_str]);
            let out = runner
                .run(&spec)
                .with_context(|| format!("failed to execute `mount --bind {src} {dst_str}`"))?;
            if !out.success() {
                bail!(
                    "mount --bind {src} {dst_str} failed (exit {}): {}",
                    out.status_code,
                    out.stderr.trim()
                );
            }
            guard.mounted.push(dst);
        }

        Ok(guard)
    }

    pub fn mounted_paths(&self) -> &[PathBuf] {
        &self.mounted
    }
}

impl Drop for ChrootMountGuard<'_> {
    fn drop(&mut self) {
        for dst in self.mounted.iter().rev() {
            let dst_str = dst.to_string_lossy().into_owned();
            let spec = CommandSpec::new("umount").arg(&dst_str);
            match self.runner.run(&spec) {
                Ok(out) if out.success() => {}
                Ok(out) => {
                    error!(
                        path = %dst_str,
                        exit_code = out.status_code,
                        stderr = %out.stderr.trim(),
                        "failed to unmount chroot bind mount"
                    );
                }
                Err(err) => {
                    error!(
                        path = %dst_str,
                        error = %err,
                        "error executing umount for chroot bind mount"
                    );
                }
            }
        }
    }
}

fn join_snapshot_rel_path(base: &Path, snapshot_posix_path: &str) -> PathBuf {
    let norm = normalize_posix_path(snapshot_posix_path);
    let trimmed = norm.trim_start_matches('/');
    let mut out = base.to_path_buf();
    for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
        out.push(seg);
    }
    out
}

fn resolve_and_load_system_info(
    repo: &ResticRepo<'_>,
    snapshot: &str,
    meta_dir: &str,
    staging: &Path,
) -> Result<(SystemInfo, PathBuf)> {
    let trimmed_meta = meta_dir.trim();
    if !trimmed_meta.is_empty() {
        let norm_meta = normalize_posix_path(trimmed_meta);
        if let Err(err) = repo.restore(snapshot, staging, std::slice::from_ref(&norm_meta)) {
            warn!(
                meta_dir = %norm_meta,
                error = %err,
                "initial metadata restore failed; falling back to `restic ls` discovery"
            );
        } else {
            let candidate_dir = join_snapshot_rel_path(staging, &norm_meta);
            let candidate_file = candidate_dir.join("system.json");
            if candidate_file.is_file() {
                let raw = fs::read_to_string(&candidate_file).with_context(|| {
                    format!("failed to read '{}'", candidate_file.display())
                })?;
                let info: SystemInfo = serde_json::from_str(&raw).with_context(|| {
                    format!("failed to parse '{}'", candidate_file.display())
                })?;
                return Ok((info, candidate_dir));
            }
            let direct_file = staging.join("system.json");
            if direct_file.is_file() {
                let raw = fs::read_to_string(&direct_file)
                    .with_context(|| format!("failed to read '{}'", direct_file.display()))?;
                let info: SystemInfo = serde_json::from_str(&raw)
                    .with_context(|| format!("failed to parse '{}'", direct_file.display()))?;
                return Ok((info, staging.to_path_buf()));
            }
        }
    }

    let paths = repo
        .ls_paths(snapshot)
        .context("failed to list snapshot paths while searching for system.json")?;
    let Some(system_json_path) = paths
        .into_iter()
        .find(|p| p.ends_with("/system.json") || p == "/system.json")
    else {
        bail!(
            "could not find `system.json` in snapshot '{snapshot}' (checked meta_dir '{meta_dir}' and `restic ls`)"
        );
    };

    let discovered_meta_dir = system_json_path
        .rsplit_once('/')
        .map(|(dir, _)| if dir.is_empty() { "/" } else { dir })
        .unwrap_or("/");

    repo.restore(snapshot, staging, &[discovered_meta_dir.to_string()])
        .with_context(|| {
            format!(
                "failed to restore discovered metadata directory '{discovered_meta_dir}' from snapshot '{snapshot}'"
            )
        })?;

    let extracted_dir = join_snapshot_rel_path(staging, discovered_meta_dir);
    let extracted_file = extracted_dir.join("system.json");
    let raw = fs::read_to_string(&extracted_file).with_context(|| {
        format!(
            "failed to read extracted system metadata '{}'",
            extracted_file.display()
        )
    })?;
    let info: SystemInfo = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse '{}'", extracted_file.display()))?;
    Ok((info, extracted_dir))
}

fn query_target_mount_uuids(
    runner: &dyn CommandRunner,
    target: &Path,
) -> HashMap<String, String> {
    let target_str = target.to_string_lossy().into_owned();

    if let Ok(out) = runner.run(&CommandSpec::new("findmnt").args(["-rno", "TARGET,UUID"])) {
        if out.success() {
            let pairs = parse_findmnt_pairs(&out.stdout, &target_str);
            if !pairs.is_empty() {
                return pairs;
            }
        }
    }

    // Fallback: resolve devices via `findmnt -rno TARGET,SOURCE` and look up UUIDs with `blkid`.
    let mut resolved = HashMap::new();
    if let Ok(out) = runner.run(&CommandSpec::new("findmnt").args(["-rno", "TARGET,SOURCE"])) {
        if out.success() {
            let sources = parse_findmnt_pairs(&out.stdout, &target_str);
            for (mountpoint, dev) in sources {
                if !dev.starts_with("/dev/") {
                    continue;
                }
                if let Ok(blk) =
                    runner.run(&CommandSpec::new("blkid").args(["-s", "UUID", "-o", "value", &dev]))
                {
                    let uuid = blk.stdout.trim();
                    if blk.success() && !uuid.is_empty() {
                        resolved.insert(mountpoint, uuid.to_string());
                    }
                }
            }
        }
    }
    resolved
}

fn run_checked_chroot(runner: &dyn CommandRunner, target: &Path, args: &[&str]) -> Result<()> {
    let target_str = target.to_string_lossy().into_owned();
    let mut cmd_args = Vec::with_capacity(args.len() + 1);
    cmd_args.push(target_str.as_str());
    cmd_args.extend_from_slice(args);

    let spec = CommandSpec::new("chroot").args(cmd_args.iter().copied());
    let out = runner
        .run(&spec)
        .with_context(|| format!("failed to execute `chroot {} {}`", target_str, args.join(" ")))?;
    if !out.success() {
        bail!(
            "chroot {} {} failed (exit {}): {}",
            target_str,
            args.join(" "),
            out.status_code,
            out.stderr.trim()
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BootloaderChoice {
    UefiGrub,
    BiosGrub,
    Extlinux,
}

fn detect_bootloader_choice(
    system_info: &SystemInfo,
    opts: &AlpineRestoreOptions,
    mount_uuids: &HashMap<String, String>,
) -> Result<(BootloaderChoice, bool)> {
    let is_uefi = if opts.efi_dir.is_some() || mount_uuids.contains_key("/boot/efi") {
        true
    } else if let Some(ref bl) = system_info.bootloader {
        if bl.firmware.eq_ignore_ascii_case("uefi") {
            true
        } else if bl.firmware.eq_ignore_ascii_case("bios") {
            false
        } else {
            Path::new("/sys/firmware/efi").exists()
        }
    } else {
        Path::new("/sys/firmware/efi").exists()
    };

    let kind_hint = system_info
        .bootloader
        .as_ref()
        .map(|b| b.kind.to_ascii_lowercase())
        .unwrap_or_default();

    let has_extlinux = opts.target.join("boot/extlinux.conf").exists()
        || opts.target.join("etc/update-extlinux.conf").exists();
    let has_grub = opts.target.join("boot/grub/grub.cfg").exists()
        || opts.target.join("etc/default/grub").exists()
        || opts.efi_dir.is_some();

    let choice = match kind_hint.as_str() {
        "grub" => {
            if is_uefi {
                BootloaderChoice::UefiGrub
            } else {
                BootloaderChoice::BiosGrub
            }
        }
        "extlinux" => BootloaderChoice::Extlinux,
        _ => {
            if has_extlinux && !is_uefi {
                BootloaderChoice::Extlinux
            } else if has_grub {
                if is_uefi {
                    BootloaderChoice::UefiGrub
                } else {
                    BootloaderChoice::BiosGrub
                }
            } else if has_extlinux {
                BootloaderChoice::Extlinux
            } else {
                bail!(
                    "unable to determine bootloader kind from snapshot metadata or '{}'; \
                     re-run with `--skip-bootloader` and install the bootloader manually",
                    opts.target.display()
                );
            }
        }
    };

    Ok((choice, is_uefi))
}

fn resolve_efi_chroot_path(opts: &AlpineRestoreOptions) -> String {
    let Some(ref efi_dir) = opts.efi_dir else {
        return "/boot/efi".to_string();
    };
    let efi_norm = normalize_posix_path(&efi_dir.to_string_lossy());
    let target_norm = normalize_posix_path(&opts.target.to_string_lossy());
    if efi_norm == target_norm {
        return "/boot/efi".to_string();
    }
    if path_is_same_or_under(&efi_norm, &target_norm) && target_norm != "/" {
        if let Some(rel) = efi_norm.strip_prefix(&target_norm) {
            if rel.starts_with('/') {
                return rel.to_string();
            }
        }
    }
    if efi_norm.starts_with('/') {
        efi_norm
    } else {
        format!("/{efi_norm}")
    }
}

/// Performs a 1:1 full-disk Alpine Linux restore into a mounted target root filesystem,
/// rewriting `/etc/fstab` UUIDs and repairing `mkinitfs` + GRUB/extlinux inside chroot.
pub fn run_restore_alpine(
    runner: &dyn CommandRunner,
    opts: &AlpineRestoreOptions,
) -> Result<AlpineRestoreSummary> {
    if !opts.target.exists() || !opts.target.is_dir() {
        bail!(
            "restore target '{}' does not exist or is not a directory",
            opts.target.display()
        );
    }
    if !Path::new(&opts.password_file).exists() {
        bail!(
            "Restic password file '{}' does not exist",
            opts.password_file
        );
    }
    if !runner.which("restic") {
        bail!("restic binary not found in PATH");
    }

    let repo = ResticRepo::new(runner, &opts.repo, &opts.password_file, None);
    let meta_staging =
        tempfile::tempdir().context("failed to create temporary metadata staging directory")?;

    let (system_info, extracted_meta_dir) =
        resolve_and_load_system_info(&repo, &opts.snapshot, &opts.meta_dir, meta_staging.path())?;

    if !system_info.source_os.is_linux() {
        bail!(
            "snapshot '{}' was created on '{}' ({}); Alpine 1:1 full-disk restore only supports Alpine/Linux snapshots",
            opts.snapshot,
            system_info.source_os.as_str(),
            if system_info.source_os == TargetOs::MacOs {
                "use `restore-macos` for macOS snapshots"
            } else {
                "unsupported source OS"
            }
        );
    }

    let host_arch = runner
        .run(&CommandSpec::new("uname").arg("-m"))
        .ok()
        .filter(|o| o.success())
        .map(|o| o.stdout.trim().to_string())
        .filter(|s| !s.is_empty());

    if let Some(ref current_arch) = host_arch {
        let snap_arch = system_info.arch.trim();
        if !snap_arch.is_empty() && snap_arch != "unknown" && snap_arch != current_arch {
            bail!(
                "cross-architecture restore refused: snapshot architecture is '{}', but target host is '{}'",
                snap_arch,
                current_arch
            );
        }
    }

    let mount_uuids = query_target_mount_uuids(runner, &opts.target);

    if opts.dry_run {
        let mut preview_notes = Vec::new();
        let disks_json_path = extracted_meta_dir.join("disks.json");
        if let Ok(disks_raw) = fs::read_to_string(&disks_json_path) {
            if let Ok(disks_val) = serde_json::from_str::<serde_json::Value>(&disks_raw) {
                if let Some(orig_fstab) = disks_val.get("fstab").and_then(|v| v.as_str()) {
                    let (_, notes) = rewrite_fstab_uuids(orig_fstab, &mount_uuids);
                    preview_notes = notes;
                }
            }
        }
        if preview_notes.is_empty() {
            let mut sorted_mounts: Vec<(&String, &String)> = mount_uuids.iter().collect();
            sorted_mounts.sort_by_key(|(k, _)| *k);
            for (mp, uuid) in sorted_mounts {
                preview_notes.push(format!("detected target mount {mp} -> UUID={uuid}"));
            }
        }

        info!(
            snapshot = %opts.snapshot,
            target = %opts.target.display(),
            source_os = %system_info.source_os.as_str(),
            arch = %system_info.arch,
            "dry-run Alpine restore verified; target filesystem was not modified"
        );

        return Ok(AlpineRestoreSummary {
            snapshot: opts.snapshot.clone(),
            target: opts.target.clone(),
            fstab_notes: preview_notes,
            bootloader_repaired: false,
            dry_run: true,
        });
    }

    if !opts.yes {
        bail!("refusing to restore without confirmation (--yes)");
    }

    info!(
        snapshot = %opts.snapshot,
        target = %opts.target.display(),
        "restoring complete Alpine root filesystem"
    );
    repo.restore(&opts.snapshot, &opts.target, &[])
        .context("failed to restore root filesystem from Restic snapshot")?;

    // Recreate excluded virtual/runtime mountpoint directories.
    for rel in ["proc", "sys", "dev", "run", "tmp", "mnt", "media"] {
        let dir = opts.target.join(rel);
        fs::create_dir_all(&dir).with_context(|| {
            format!(
                "failed to create virtual mountpoint directory '{}'",
                dir.display()
            )
        })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let tmp_dir = opts.target.join("tmp");
        fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o1777)).with_context(|| {
            format!(
                "failed to set 01777 permissions on '{}'",
                tmp_dir.display()
            )
        })?;
    }

    // Back up and rewrite /etc/fstab with target partition UUIDs.
    let fstab_path = opts.target.join("etc").join("fstab");
    let fstab_notes = if fstab_path.is_file() {
        let backup_path = opts.target.join("etc").join("fstab.alpine-vault.bak");
        fs::copy(&fstab_path, &backup_path).with_context(|| {
            format!(
                "failed to back up '{}' to '{}'",
                fstab_path.display(),
                backup_path.display()
            )
        })?;
        let original = fs::read_to_string(&fstab_path)
            .with_context(|| format!("failed to read '{}'", fstab_path.display()))?;
        let (rewritten, notes) = rewrite_fstab_uuids(&original, &mount_uuids);
        fs::write(&fstab_path, rewritten)
            .with_context(|| format!("failed to write updated '{}'", fstab_path.display()))?;
        notes
    } else {
        vec![format!(
            "warning: '{}' not found after restore; verify partition mounts manually",
            fstab_path.display()
        )]
    };

    let mut bootloader_repaired = false;
    if !opts.skip_bootloader {
        let (choice, is_uefi) = detect_bootloader_choice(&system_info, opts, &mount_uuids)?;
        if choice == BootloaderChoice::BiosGrub
            && opts
                .boot_disk
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
        {
            bail!(
                "BIOS GRUB bootloader repair requires `--boot-disk` (e.g. `/dev/sda`); \
                 or pass `--skip-bootloader` to install manually"
            );
        }

        let chroot_guard = ChrootMountGuard::mount(runner, &opts.target, is_uefi)?;

        run_checked_chroot(runner, &opts.target, &["mkinitfs"])?;

        match choice {
            BootloaderChoice::UefiGrub => {
                let grub_target = if matches!(system_info.arch.as_str(), "aarch64" | "arm64") {
                    "arm64-efi"
                } else {
                    "x86_64-efi"
                };
                let efi_rel = resolve_efi_chroot_path(opts);
                let target_flag = format!("--target={grub_target}");
                let efi_flag = format!("--efi-directory={efi_rel}");
                run_checked_chroot(
                    runner,
                    &opts.target,
                    &[
                        "grub-install",
                        &target_flag,
                        &efi_flag,
                        "--bootloader-id=alpine",
                    ],
                )?;
                run_checked_chroot(
                    runner,
                    &opts.target,
                    &["grub-mkconfig", "-o", "/boot/grub/grub.cfg"],
                )?;
            }
            BootloaderChoice::BiosGrub => {
                let boot_disk = opts.boot_disk.as_deref().unwrap_or("").trim();
                run_checked_chroot(runner, &opts.target, &["grub-install", boot_disk])?;
                run_checked_chroot(
                    runner,
                    &opts.target,
                    &["grub-mkconfig", "-o", "/boot/grub/grub.cfg"],
                )?;
            }
            BootloaderChoice::Extlinux => {
                let extlinux_conf = opts.target.join("boot").join("extlinux.conf");
                if let Some(root_uuid) = mount_uuids.get("/") {
                    if extlinux_conf.is_file() {
                        let original = fs::read_to_string(&extlinux_conf).with_context(|| {
                            format!("failed to read '{}'", extlinux_conf.display())
                        })?;
                        let updated = rewrite_extlinux_root_uuid(&original, root_uuid);
                        fs::write(&extlinux_conf, updated).with_context(|| {
                            format!("failed to write '{}'", extlinux_conf.display())
                        })?;
                    }
                }
                run_checked_chroot(runner, &opts.target, &["extlinux", "--install", "/boot"])?;
            }
        }

        drop(chroot_guard);
        bootloader_repaired = true;
    }

    Ok(AlpineRestoreSummary {
        snapshot: opts.snapshot.clone(),
        target: opts.target.clone(),
        fstab_notes,
        bootloader_repaired,
        dry_run: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::BootloaderInfo;
    use crate::runner::{CommandOutput, MockRunner};

    #[test]
    fn test_rewrite_fstab_uuids_replaces_matched_and_preserves_comments() {
        let original = "\
# /etc/fstab: static file system information.
# <fs>                  <mountpoint>    <type>  <opts>          <dump/pass>

UUID=old-root-uuid      /               ext4    rw,relatime     0 1
UUID=old-boot-uuid\t/boot\t\text4\trw,relatime\t0 2
/dev/sda3               /data           xfs     defaults        0 2
tmpfs                   /tmp            tmpfs   nosuid,nodev    0 0
proc                    /proc           proc    defaults        0 0
UUID=old-swap-uuid      none            swap    sw              0 0
";

        let mut uuids = HashMap::new();
        uuids.insert("/".to_string(), "new-root-1111".to_string());
        uuids.insert("/boot".to_string(), "new-boot-2222".to_string());

        let (rewritten, notes) = rewrite_fstab_uuids(original, &uuids);

        assert!(rewritten.starts_with("# /etc/fstab: static file system information.\n"));
        assert!(rewritten.contains("UUID=new-root-1111      /               ext4    rw,relatime     0 1\n"));
        assert!(rewritten.contains("UUID=new-boot-2222\t/boot\t\text4\trw,relatime\t0 2\n"));
        // Unmatched real disk fs preserved verbatim
        assert!(rewritten.contains("/dev/sda3               /data           xfs     defaults        0 2\n"));
        // Pseudo filesystems untouched and not flagged
        assert!(rewritten.contains("tmpfs                   /tmp            tmpfs   nosuid,nodev    0 0\n"));
        assert!(rewritten.contains("UUID=old-swap-uuid      none            swap    sw              0 0\n"));

        assert_eq!(notes.len(), 3);
        assert_eq!(notes[0], "updated /: UUID=old-root-uuid -> UUID=new-root-1111");
        assert_eq!(notes[1], "updated /boot: UUID=old-boot-uuid -> UUID=new-boot-2222");
        assert_eq!(
            notes[2],
            "unmatched partition in fstab (verify manually): /data (/dev/sda3)"
        );
    }

    #[test]
    fn test_rewrite_extlinux_root_uuid() {
        let conf = "\
DEFAULT menu.c32
PROMPT 0
TIMEOUT 30

LABEL lts
  MENU LABEL Linux lts
  LINUX vmlinuz-lts
  INITRD initramfs-lts
  APPEND root=UUID=old-1234-abcd modules=sd-mod,usb-storage,ext4 quiet rootfstype=ext4
";

        let updated = rewrite_extlinux_root_uuid(conf, "new-9999-beef");

        assert!(updated.contains(
            "  APPEND root=UUID=new-9999-beef modules=sd-mod,usb-storage,ext4 quiet rootfstype=ext4\n"
        ));
        assert!(!updated.contains("old-1234-abcd"));
        assert!(updated.contains("LINUX vmlinuz-lts\n"));
        assert!(updated.contains("INITRD initramfs-lts\n"));
    }

    #[test]
    fn test_parse_findmnt_pairs() {
        let raw = "\
/                    root-live-uuid
/mnt/target          aaaa-1111
/mnt/target/boot     bbbb-2222
/mnt/target/boot/efi cccc-3333
/mnt/target/proc     -
/mnt/target2         dddd-4444
/mnt/target/dev
";

        let parsed = parse_findmnt_pairs(raw, "/mnt/target/");
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed.get("/").map(String::as_str), Some("aaaa-1111"));
        assert_eq!(parsed.get("/boot").map(String::as_str), Some("bbbb-2222"));
        assert_eq!(
            parsed.get("/boot/efi").map(String::as_str),
            Some("cccc-3333")
        );
        assert!(!parsed.contains_key("/proc"));
    }

    #[test]
    fn test_chroot_mount_guard_unmounts_in_reverse_order() {
        let dir = tempfile::tempdir().unwrap();
        let mock = MockRunner::new();

        {
            let guard = ChrootMountGuard::mount(&mock, dir.path(), false).unwrap();
            assert_eq!(guard.mounted_paths().len(), 3);
        }

        let calls = mock.calls();
        assert_eq!(calls.len(), 6);
        // Mount order: /dev, /proc, /sys
        assert_eq!(calls[0].program, "mount");
        assert_eq!(calls[0].args[0], "--bind");
        assert_eq!(calls[0].args[1], "/dev");
        assert_eq!(calls[1].args[1], "/proc");
        assert_eq!(calls[2].args[1], "/sys");
        // Unmount order: sys, proc, dev (LIFO)
        assert_eq!(calls[3].program, "umount");
        assert!(calls[3].args[0].ends_with("sys"));
        assert_eq!(calls[4].program, "umount");
        assert!(calls[4].args[0].ends_with("proc"));
        assert_eq!(calls[5].program, "umount");
        assert!(calls[5].args[0].ends_with("dev"));
    }

    /// Runner wrapper that materializes a synthetic `system.json` when `restic restore` is called
    /// for metadata staging.
    struct RestoreMetaMockRunner {
        inner: MockRunner,
        system_info: SystemInfo,
        meta_dir_posix: String,
    }

    impl CommandRunner for RestoreMetaMockRunner {
        fn run(&self, spec: &CommandSpec) -> Result<CommandOutput> {
            let out = self.inner.run(spec)?;
            if spec.program == "restic"
                && spec.args.first().map(String::as_str) == Some("restore")
                && out.success()
            {
                if let Some(pos) = spec.args.iter().position(|a| a == "--target") {
                    if let Some(target_dir) = spec.args.get(pos + 1) {
                        let meta_path =
                            join_snapshot_rel_path(Path::new(target_dir), &self.meta_dir_posix);
                        fs::create_dir_all(&meta_path)?;
                        fs::write(
                            meta_path.join("system.json"),
                            serde_json::to_string_pretty(&self.system_info)?,
                        )?;
                    }
                }
            }
            Ok(out)
        }

        fn which(&self, program: &str) -> bool {
            self.inner.which(program)
        }
    }

    #[test]
    fn test_run_restore_alpine_rejects_macos_snapshot_and_cross_arch_and_requires_yes() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::create_dir_all(&target).unwrap();
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret").unwrap();

        let base_opts = AlpineRestoreOptions {
            repo: "/tmp/repo".into(),
            password_file: pw_file.to_string_lossy().into_owned(),
            target: target.clone(),
            snapshot: "latest".into(),
            meta_dir: "/var/backups/alpine-vault/meta".into(),
            boot_disk: None,
            efi_dir: None,
            skip_bootloader: true,
            dry_run: false,
            yes: true,
        };

        // 1. Rejects macOS snapshot
        let macos_runner = RestoreMetaMockRunner {
            inner: MockRunner::new(),
            system_info: SystemInfo {
                source_os: TargetOs::MacOs,
                hostname: "mac".into(),
                arch: "arm64".into(),
                os_release: "macOS 15".into(),
                kernel: "24.1".into(),
                bootloader: None,
            },
            meta_dir_posix: "/var/backups/alpine-vault/meta".into(),
        };
        let err = run_restore_alpine(&macos_runner, &base_opts).unwrap_err();
        assert!(err.to_string().contains("restore-macos"));

        // 2. Rejects cross-arch snapshot
        let cross_arch_inner = MockRunner::new();
        cross_arch_inner.push_response("uname -m", CommandOutput::ok("aarch64\n"));
        let cross_arch_runner = RestoreMetaMockRunner {
            inner: cross_arch_inner,
            system_info: SystemInfo {
                source_os: TargetOs::Alpine,
                hostname: "alpine".into(),
                arch: "x86_64".into(),
                os_release: "3.20".into(),
                kernel: "6.6".into(),
                bootloader: Some(BootloaderInfo {
                    firmware: "uefi".into(),
                    kind: "grub".into(),
                }),
            },
            meta_dir_posix: "/var/backups/alpine-vault/meta".into(),
        };
        let err = run_restore_alpine(&cross_arch_runner, &base_opts).unwrap_err();
        assert!(err.to_string().contains("cross-architecture"));

        // 3. Refuses without --yes when not dry-run
        let no_yes_inner = MockRunner::new();
        no_yes_inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        let no_yes_runner = RestoreMetaMockRunner {
            inner: no_yes_inner,
            system_info: SystemInfo {
                source_os: TargetOs::Alpine,
                hostname: "alpine".into(),
                arch: "x86_64".into(),
                os_release: "3.20".into(),
                kernel: "6.6".into(),
                bootloader: None,
            },
            meta_dir_posix: "/var/backups/alpine-vault/meta".into(),
        };
        let mut opts_no_yes = base_opts.clone();
        opts_no_yes.yes = false;
        let err = run_restore_alpine(&no_yes_runner, &opts_no_yes).unwrap_err();
        assert!(err.to_string().contains("without confirmation (--yes)"));

        // 4. Dry-run succeeds without --yes and does not mutate target
        let dry_inner = MockRunner::new();
        dry_inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        let dry_runner = RestoreMetaMockRunner {
            inner: dry_inner,
            system_info: SystemInfo {
                source_os: TargetOs::Alpine,
                hostname: "alpine".into(),
                arch: "x86_64".into(),
                os_release: "3.20".into(),
                kernel: "6.6".into(),
                bootloader: None,
            },
            meta_dir_posix: "/var/backups/alpine-vault/meta".into(),
        };
        let mut opts_dry = base_opts;
        opts_dry.yes = false;
        opts_dry.dry_run = true;
        let summary = run_restore_alpine(&dry_runner, &opts_dry).unwrap();
        assert!(summary.dry_run);
        assert!(!summary.bootloader_repaired);
        assert!(fs::read_dir(&target).unwrap().next().is_none());
    }

    #[test]
    fn test_run_restore_alpine_full_flow_uefi_arm64_and_extlinux() {
        let dir = tempfile::tempdir().unwrap();
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret").unwrap();

        // 1. UEFI + aarch64 GRUB flow
        let uefi_target = dir.path().join("uefi_target");
        fs::create_dir_all(uefi_target.join("etc")).unwrap();
        fs::write(
            uefi_target.join("etc/fstab"),
            "UUID=old-root / ext4 rw,relatime 0 1\n",
        )
        .unwrap();

        let uefi_inner = MockRunner::new();
        uefi_inner.push_response("uname -m", CommandOutput::ok("aarch64\n"));
        let target_posix = normalize_posix_path(&uefi_target.to_string_lossy());
        uefi_inner.push_response(
            "findmnt -rno TARGET,UUID",
            CommandOutput::ok(format!("{target_posix} new-arm-root-uuid\n")),
        );
        let uefi_runner = RestoreMetaMockRunner {
            inner: uefi_inner.clone(),
            system_info: SystemInfo {
                source_os: TargetOs::Alpine,
                hostname: "alpine-arm".into(),
                arch: "aarch64".into(),
                os_release: "3.20".into(),
                kernel: "6.6".into(),
                bootloader: Some(BootloaderInfo {
                    firmware: "uefi".into(),
                    kind: "grub".into(),
                }),
            },
            meta_dir_posix: "/var/backups/alpine-vault/meta".into(),
        };

        let uefi_opts = AlpineRestoreOptions {
            repo: "/tmp/repo".into(),
            password_file: pw_file.to_string_lossy().into_owned(),
            target: uefi_target.clone(),
            snapshot: "latest".into(),
            meta_dir: "/var/backups/alpine-vault/meta".into(),
            boot_disk: None,
            efi_dir: Some(uefi_target.join("boot/efi")),
            skip_bootloader: false,
            dry_run: false,
            yes: true,
        };
        let summary = run_restore_alpine(&uefi_runner, &uefi_opts).unwrap();
        assert!(summary.bootloader_repaired);
        assert!(!summary.dry_run);
        assert!(uefi_target.join("etc/fstab.alpine-vault.bak").is_file());
        assert_eq!(
            fs::read_to_string(uefi_target.join("etc/fstab")).unwrap(),
            "UUID=new-arm-root-uuid / ext4 rw,relatime 0 1\n"
        );
        for d in ["proc", "sys", "dev", "run", "tmp", "mnt", "media"] {
            assert!(uefi_target.join(d).is_dir());
        }
        let uefi_calls = uefi_inner.calls();
        assert!(uefi_calls
            .iter()
            .any(|c| c.program == "chroot" && c.args.contains(&"mkinitfs".to_string())));
        assert!(uefi_calls.iter().any(|c| {
            c.program == "chroot"
                && c.args.contains(&"grub-install".to_string())
                && c.args.contains(&"--target=arm64-efi".to_string())
                && c.args.contains(&"--efi-directory=/boot/efi".to_string())
        }));
        assert!(uefi_calls
            .iter()
            .any(|c| c.program == "chroot" && c.args.contains(&"grub-mkconfig".to_string())));
        assert!(uefi_calls.iter().any(|c| c.program == "umount"));

        // 2. Extlinux flow rewrites boot/extlinux.conf root UUID
        let ext_target = dir.path().join("ext_target");
        fs::create_dir_all(ext_target.join("boot")).unwrap();
        fs::create_dir_all(ext_target.join("etc")).unwrap();
        fs::write(
            ext_target.join("etc/fstab"),
            "UUID=old-root / ext4 defaults 0 1\n",
        )
        .unwrap();
        fs::write(
            ext_target.join("boot/extlinux.conf"),
            "LABEL lts\n  APPEND root=UUID=old-root quiet\n",
        )
        .unwrap();

        let ext_inner = MockRunner::new();
        ext_inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        let ext_target_posix = normalize_posix_path(&ext_target.to_string_lossy());
        ext_inner.push_response(
            "findmnt -rno TARGET,UUID",
            CommandOutput::ok(format!("{ext_target_posix} new-ext-root-uuid\n")),
        );
        let ext_runner = RestoreMetaMockRunner {
            inner: ext_inner.clone(),
            system_info: SystemInfo {
                source_os: TargetOs::Alpine,
                hostname: "alpine-bios".into(),
                arch: "x86_64".into(),
                os_release: "3.20".into(),
                kernel: "6.6".into(),
                bootloader: Some(BootloaderInfo {
                    firmware: "bios".into(),
                    kind: "extlinux".into(),
                }),
            },
            meta_dir_posix: "/var/backups/alpine-vault/meta".into(),
        };

        let ext_opts = AlpineRestoreOptions {
            repo: "/tmp/repo".into(),
            password_file: pw_file.to_string_lossy().into_owned(),
            target: ext_target.clone(),
            snapshot: "latest".into(),
            meta_dir: "/var/backups/alpine-vault/meta".into(),
            boot_disk: None,
            efi_dir: None,
            skip_bootloader: false,
            dry_run: false,
            yes: true,
        };
        let ext_summary = run_restore_alpine(&ext_runner, &ext_opts).unwrap();
        assert!(ext_summary.bootloader_repaired);
        assert_eq!(
            fs::read_to_string(ext_target.join("boot/extlinux.conf")).unwrap(),
            "LABEL lts\n  APPEND root=UUID=new-ext-root-uuid quiet\n"
        );
        assert!(ext_inner
            .calls()
            .iter()
            .any(|c| c.program == "chroot" && c.args.contains(&"extlinux".to_string())));
    }
}
