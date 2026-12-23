use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use tracing::{error, info, warn};

use crate::inventory::docker_compose::{sanitize_archive_stem, validate_docker_volume_name};
use crate::inventory::{Manifest, SystemInfo};
use crate::platform::{
    normalize_posix_path, path_is_same_or_under, unescape_proc_mount_field, TargetOs,
};
use crate::repo::{
    escape_restic_pattern, is_fatal_restic_repo_error, snapshot_info_meta_dir_tag, ResticRepo,
    ResticRuntimeTuning,
};
use crate::runner::{CommandRunner, CommandSpec};

const DEFAULT_META_DIR: &str = "/var/backups/alpine-vault/meta";

#[derive(Debug, Clone)]
pub struct AlpineRestoreOptions {
    pub repo: String,
    pub password_file: String,
    pub target: PathBuf,
    pub snapshot: String,
    pub host: Option<String>,
    pub meta_dir: String,
    pub boot_disk: Option<String>,
    pub efi_dir: Option<PathBuf>,
    pub skip_bootloader: bool,
    pub comment_unmatched_fstab: bool,
    pub cleanup_archives: bool,
    pub cryptroot_uuid: Option<String>,
    pub resume_uuid: Option<String>,
    pub volume_timeout_secs: u64,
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

fn is_virtual_pseudo_fs(fstype: &str) -> bool {
    matches!(
        fstype.to_ascii_lowercase().as_str(),
        "tmpfs" | "proc" | "sysfs" | "devpts"
    )
}

fn is_swap_fs(fstype: &str) -> bool {
    fstype.eq_ignore_ascii_case("swap")
}

fn is_real_disk_fs(fstype: &str) -> bool {
    matches!(
        fstype.to_ascii_lowercase().as_str(),
        "ext4" | "ext3" | "ext2" | "xfs" | "btrfs" | "vfat" | "fat32" | "f2fs" | "auto"
    )
}

fn is_block_device_spec(spec: &str) -> bool {
    spec.starts_with("UUID=")
        || spec.starts_with("PARTUUID=")
        || spec.starts_with("PARTLABEL=")
        || spec.starts_with("LABEL=")
        || spec.starts_with("/dev/")
}

fn normalize_fstab_mountpoint(mountpoint: &str) -> String {
    if mountpoint.starts_with('/') {
        normalize_posix_path(mountpoint)
    } else {
        mountpoint.trim().to_string()
    }
}

fn path_for_mount_match(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    normalize_posix_path(stripped)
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

fn token_spans(line: &str, max_tokens: usize) -> Vec<(usize, usize)> {
    let mut spans = Vec::with_capacity(max_tokens);
    let mut start: Option<usize> = None;
    for (idx, ch) in line.char_indices() {
        if ch.is_whitespace() {
            if let Some(s) = start.take() {
                spans.push((s, idx));
                if spans.len() == max_tokens {
                    return spans;
                }
            }
        } else if start.is_none() {
            start = Some(idx);
        }
    }
    if let Some(s) = start {
        spans.push((s, line.len()));
    }
    spans
}

/// Rewrites `/etc/fstab` block device specs to `UUID=<new>` for all mountpoints present in
/// `mount_uuids`, consumes active swap UUIDs from `swap_uuids` sequentially, synchronizes column 3
/// (`fstype`), and preserves/injects active Btrfs `subvol=<name>` mount options from `mount_subvols` (C2).
pub fn rewrite_fstab_with_swaps(
    original_fstab: &str,
    mount_uuids: &HashMap<String, String>,
    mount_fstypes: &HashMap<String, String>,
    swap_uuids: &[String],
    comment_unmatched: bool,
) -> (String, Vec<String>) {
    rewrite_fstab_with_swaps_and_subvols(
        original_fstab,
        mount_uuids,
        mount_fstypes,
        &HashMap::new(),
        swap_uuids,
        comment_unmatched,
    )
}

fn upsert_btrfs_subvol_opt(opts: &str, subvol: &str) -> String {
    let mut kept: Vec<&str> = opts
        .split(',')
        .map(str::trim)
        .filter(|tok| {
            !tok.is_empty() && !tok.starts_with("subvol=") && !tok.starts_with("subvolid=")
        })
        .collect();
    if kept.is_empty() {
        kept.push("defaults");
    }
    let mut out = kept.join(",");
    out.push_str(",subvol=");
    out.push_str(subvol);
    out
}

fn strip_btrfs_subvol_opt(opts: &str) -> String {
    let kept: Vec<&str> = opts
        .split(',')
        .map(str::trim)
        .filter(|tok| {
            !tok.is_empty() && !tok.starts_with("subvol=") && !tok.starts_with("subvolid=")
        })
        .collect();
    if kept.is_empty() {
        "defaults".to_string()
    } else {
        kept.join(",")
    }
}

pub fn rewrite_fstab_with_swaps_and_subvols(
    original_fstab: &str,
    mount_uuids: &HashMap<String, String>,
    mount_fstypes: &HashMap<String, String>,
    mount_subvols: &HashMap<String, String>,
    swap_uuids: &[String],
    comment_unmatched: bool,
) -> (String, Vec<String>) {
    let mut output = String::with_capacity(original_fstab.len() + 128);
    let mut notes = Vec::new();
    let mut swap_idx = 0usize;

    for raw_line in original_fstab.split_inclusive('\n') {
        let (line, ending) = split_line_and_ending(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            output.push_str(raw_line);
            continue;
        }

        let spans = token_spans(line, 4);
        if spans.len() < 2 {
            output.push_str(raw_line);
            continue;
        }

        let spec = &line[spans[0].0..spans[0].1];
        let mountpoint = &line[spans[1].0..spans[1].1];
        let unescaped_mp = unescape_proc_mount_field(mountpoint);
        let norm_mp = normalize_fstab_mountpoint(&unescaped_mp);
        let fstype = spans
            .get(2)
            .map(|&(s, e)| &line[s..e])
            .unwrap_or("");

        let matched_uuid: Option<&str> = if is_swap_fs(fstype) {
            if is_block_device_spec(spec) {
                let next = swap_uuids.get(swap_idx).map(String::as_str);
                if next.is_some() {
                    swap_idx += 1;
                }
                next
            } else {
                None
            }
        } else {
            mount_uuids
                .get(&norm_mp)
                .or_else(|| mount_uuids.get(mountpoint))
                .map(String::as_str)
        };
        let matched_fstype = mount_fstypes
            .get(&norm_mp)
            .or_else(|| mount_fstypes.get(mountpoint))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());

        let new_fstype =
            matched_fstype.filter(|&fs| spans.len() >= 3 && !fs.eq_ignore_ascii_case(fstype));
        let effective_fstype = new_fstype.unwrap_or(fstype);
        // `mount_subvols` stores `Some("")` or `Some("/")` when the target Btrfs mount was
        // explicitly observed at top-level `subvol=/` (so stale `subvol=@` is stripped),
        // `Some("@")` for a named subvolume, and `None` when subvol info was not queried (e.g.
        // legacy callers of `rewrite_fstab_uuids_and_fstypes` where existing options are preserved).
        let target_btrfs_subvol_state: Option<Option<&str>> =
            if effective_fstype.eq_ignore_ascii_case("btrfs") {
                mount_subvols.get(&norm_mp).map(|raw| {
                    let s = raw.trim().trim_start_matches('/');
                    (!s.is_empty()).then_some(s)
                })
            } else {
                None
            };
        let active_btrfs_subvol = target_btrfs_subvol_state.flatten();

        if is_virtual_pseudo_fs(fstype) && matched_uuid.is_none() && new_fstype.is_none() {
            output.push_str(raw_line);
            continue;
        }

        if matched_uuid.is_some() || new_fstype.is_some() {
            let mut cursor = 0usize;
            if let Some(new_uuid) = matched_uuid {
                output.push_str(&line[cursor..spans[0].0]);
                output.push_str("UUID=");
                output.push_str(new_uuid);
                cursor = spans[0].1;
                notes.push(format!("updated {norm_mp}: {spec} -> UUID={new_uuid}"));
            }
            if let Some(new_fs) = new_fstype {
                output.push_str(&line[cursor..spans[2].0]);
                output.push_str(new_fs);
                cursor = spans[2].1;
                notes.push(format!("updated {norm_mp} fstype: {fstype} -> {new_fs}"));

                if spans.len() >= 4 {
                    let old_opts = &line[spans[3].0..spans[3].1];
                    let safe_opts = if new_fs.eq_ignore_ascii_case("vfat") {
                        "defaults".to_string()
                    } else if let Some(subvol) = active_btrfs_subvol {
                        format!("defaults,relatime,subvol={subvol}")
                    } else {
                        "defaults,relatime".to_string()
                    };
                    output.push_str(&line[cursor..spans[3].0]);
                    output.push_str(&safe_opts);
                    cursor = spans[3].1;
                    notes.push(format!(
                        "reset {norm_mp} mount options ({old_opts} -> {safe_opts}) after fstype change ({fstype} -> {new_fs}); review advanced options (e.g. btrfs subvol=) manually"
                    ));
                }
            } else if let Some(subvol_opt) = target_btrfs_subvol_state {
                if spans.len() >= 4 {
                    let old_opts = &line[spans[3].0..spans[3].1];
                    let updated_opts = if let Some(subvol) = subvol_opt {
                        upsert_btrfs_subvol_opt(old_opts, subvol)
                    } else {
                        // R2-C2: Target Btrfs mount was observed at top-level `subvol=/`; strip
                        // stale `subvol=`/`subvolid=` so initramfs/localmount can mount cleanly.
                        strip_btrfs_subvol_opt(old_opts)
                    };
                    if updated_opts != old_opts {
                        output.push_str(&line[cursor..spans[3].0]);
                        output.push_str(&updated_opts);
                        cursor = spans[3].1;
                        notes.push(format!(
                            "updated {norm_mp} btrfs mount options ({old_opts} -> {updated_opts})"
                        ));
                    }
                }
            }
            output.push_str(&line[cursor..]);
            output.push_str(ending);
        } else if is_swap_fs(fstype) && is_block_device_spec(spec) {
            if comment_unmatched {
                output.push_str("# commented by alpine-vault (unmatched on target): ");
                output.push_str(raw_line);
                notes.push(format!(
                    "commented out unmatched swap partition in fstab: {norm_mp} ({spec})"
                ));
            } else {
                notes.push(format!(
                    "unmatched swap partition in fstab (verify manually): {norm_mp} ({spec})"
                ));
                output.push_str(raw_line);
            }
        } else if is_block_device_spec(spec) && is_real_disk_fs(fstype) {
            if comment_unmatched {
                output.push_str("# commented by alpine-vault (unmatched on target): ");
                output.push_str(raw_line);
                notes.push(format!(
                    "commented out unmatched partition in fstab: {norm_mp} ({spec})"
                ));
            } else {
                notes.push(format!(
                    "unmatched partition in fstab (verify manually): {norm_mp} ({spec})"
                ));
                output.push_str(raw_line);
            }
        } else {
            output.push_str(raw_line);
        }
    }

    (output, notes)
}

/// Rewrites `/etc/fstab` block device specs to `UUID=<new>` for all mountpoints present in
/// `mount_uuids`, synchronizes the 3rd (`fstype`) column (and resets column 4 mount options to
/// safe defaults) when `mount_fstypes` reports a different filesystem type on the restored target,
/// and optionally comments out unmatched real disk / swap block-device lines when
/// `comment_unmatched == true`, preserving blank lines, comments, and column formatting verbatim.
pub fn rewrite_fstab_with_options(
    original_fstab: &str,
    mount_uuids: &HashMap<String, String>,
    mount_fstypes: &HashMap<String, String>,
    comment_unmatched: bool,
) -> (String, Vec<String>) {
    let fallback_swaps: Vec<String> = mount_uuids.get("swap").into_iter().cloned().collect();
    rewrite_fstab_with_swaps(
        original_fstab,
        mount_uuids,
        mount_fstypes,
        &fallback_swaps,
        comment_unmatched,
    )
}

/// Rewrites `/etc/fstab` block device specs to `UUID=<new>` for all mountpoints present in
/// `mount_uuids`, and synchronizes the 3rd (`fstype`) column (and resets column 4 mount options to
/// safe defaults) when `mount_fstypes` reports a different filesystem type on the restored target,
/// preserving blank lines, comments, and column formatting verbatim.
pub fn rewrite_fstab_uuids_and_fstypes(
    original_fstab: &str,
    mount_uuids: &HashMap<String, String>,
    mount_fstypes: &HashMap<String, String>,
) -> (String, Vec<String>) {
    rewrite_fstab_with_options(original_fstab, mount_uuids, mount_fstypes, false)
}

/// Rewrites `/etc/fstab` block device specs to `UUID=<new>` for all mountpoints present in
/// `mount_uuids`, preserving blank lines, comments, and column formatting verbatim.
pub fn rewrite_fstab_uuids(
    original_fstab: &str,
    mount_uuids: &HashMap<String, String>,
) -> (String, Vec<String>) {
    rewrite_fstab_uuids_and_fstypes(original_fstab, mount_uuids, &HashMap::new())
}

/// Ensures every feature in `required_features` is present in the `features="..."` line of
/// `/etc/mkinitfs/mkinitfs.conf`, returning `(updated_conf, added_features)`.
pub fn ensure_mkinitfs_features(conf: &str, required_features: &[&str]) -> (String, Vec<String>) {
    let mut output = String::with_capacity(conf.len() + 64);
    let mut added = Vec::new();
    let mut updated_line = false;

    for raw_line in conf.split_inclusive('\n') {
        let (line, ending) = split_line_and_ending(raw_line);
        let trimmed = line.trim_start();
        if updated_line || trimmed.starts_with('#') || !trimmed.starts_with("features=") {
            output.push_str(raw_line);
            continue;
        }

        let leading_len = line.len() - trimmed.len();
        let leading = &line[..leading_len];
        let after_eq = &trimmed["features=".len()..];

        let (quote, inner, trailing) = if let Some(rest) = after_eq.strip_prefix('"') {
            if let Some(close) = rest.find('"') {
                ("\"", &rest[..close], &rest[close + 1..])
            } else {
                output.push_str(raw_line);
                continue;
            }
        } else if let Some(rest) = after_eq.strip_prefix('\'') {
            if let Some(close) = rest.find('\'') {
                ("'", &rest[..close], &rest[close + 1..])
            } else {
                output.push_str(raw_line);
                continue;
            }
        } else {
            ("", after_eq.trim_end(), "")
        };

        let mut features: Vec<String> = inner
            .split_whitespace()
            .map(ToString::to_string)
            .collect();
        for &req in required_features {
            let feat = req.trim();
            if feat.is_empty() {
                continue;
            }
            if !features.iter().any(|f| f == feat) {
                features.push(feat.to_string());
                added.push(feat.to_string());
            }
        }

        updated_line = true;
        if added.is_empty() {
            output.push_str(raw_line);
        } else {
            // L4: Wrap multi-word values in double quotes when the original line was unquoted
            // (`features=base` -> `features="base ext4"`) so Alpine's ash-sourced mkinitfs.conf stays valid.
            let out_quote = if quote.is_empty() && features.len() > 1 {
                "\""
            } else {
                quote
            };
            output.push_str(leading);
            output.push_str("features=");
            output.push_str(out_quote);
            output.push_str(&features.join(" "));
            output.push_str(out_quote);
            output.push_str(trailing);
            output.push_str(ending);
        }
    }

    (output, added)
}

fn is_root_device_token(val: &str) -> bool {
    val.starts_with("UUID=")
        || val.starts_with("PARTUUID=")
        || val.starts_with("PARTLABEL=")
        || val.starts_with("LABEL=")
        || val.starts_with("/dev/")
        || matches!(
            val.to_ascii_lowercase().as_str(),
            "tmpfs" | "rootfs" | "overlay" | "overlayfs"
        )
}

fn replace_root_uuid_tokens_in_line(line: &str, new_root_uuid: &str) -> String {
    let mut rewritten = String::with_capacity(line.len() + new_root_uuid.len() + 16);
    let mut cursor = 0usize;
    let bytes = line.as_bytes();
    let needle = "root=";

    while let Some(rel_idx) = line[cursor..].find(needle) {
        let abs_idx = cursor + rel_idx;
        let valid_boundary = abs_idx == 0
            || bytes[abs_idx - 1].is_ascii_whitespace()
            || matches!(bytes[abs_idx - 1], b'"' | b'\'' | b'=');
        let val_start = abs_idx + needle.len();

        if !valid_boundary {
            rewritten.push_str(&line[cursor..val_start]);
            cursor = val_start;
            continue;
        }

        let rest = &line[val_start..];
        if let Some(quote) = rest.chars().next().filter(|&c| c == '"' || c == '\'') {
            let inner_start = val_start + 1;
            if let Some(close_rel) = line[inner_start..].find(quote) {
                let inner_end = inner_start + close_rel;
                let inner = &line[inner_start..inner_end];
                // H14a: Also rewrite empty `root=""` in `/etc/update-extlinux.conf` when standalone.
                let is_standalone_empty = inner.is_empty()
                    && line[..abs_idx].trim().is_empty()
                    && line[inner_end + 1..].trim().is_empty();
                if (!inner.contains(char::is_whitespace) && is_root_device_token(inner))
                    || is_standalone_empty
                {
                    rewritten.push_str(&line[cursor..inner_start]);
                    rewritten.push_str("UUID=");
                    rewritten.push_str(new_root_uuid);
                    cursor = inner_end;
                    continue;
                }
            }
            rewritten.push_str(&line[cursor..val_start]);
            cursor = val_start;
            continue;
        }

        let val_end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\''))
            .map(|off| val_start + off)
            .unwrap_or(line.len());
        let val = &line[val_start..val_end];
        let is_standalone_empty = val.is_empty()
            && line[..abs_idx].trim().is_empty()
            && line[val_end..].trim().is_empty();

        if is_root_device_token(val) || is_standalone_empty {
            rewritten.push_str(&line[cursor..abs_idx]);
            rewritten.push_str("root=UUID=");
            rewritten.push_str(new_root_uuid);
            cursor = val_end;
        } else {
            rewritten.push_str(&line[cursor..val_start]);
            cursor = val_start;
        }
    }
    rewritten.push_str(&line[cursor..]);
    rewritten
}

fn replace_rootfstype_tokens_in_line(line: &str, new_root_fstype: &str) -> String {
    let mut rewritten = String::with_capacity(line.len() + new_root_fstype.len() + 8);
    let mut cursor = 0usize;
    let bytes = line.as_bytes();
    let needle = "rootfstype=";

    while let Some(rel_idx) = line[cursor..].find(needle) {
        let abs_idx = cursor + rel_idx;
        let valid_boundary = abs_idx == 0
            || bytes[abs_idx - 1].is_ascii_whitespace()
            || matches!(bytes[abs_idx - 1], b'"' | b'\'' | b'=');
        let val_start = abs_idx + needle.len();

        if !valid_boundary {
            rewritten.push_str(&line[cursor..val_start]);
            cursor = val_start;
            continue;
        }

        let rest = &line[val_start..];
        if let Some(quote) = rest.chars().next().filter(|&c| c == '"' || c == '\'') {
            let inner_start = val_start + 1;
            if let Some(close_rel) = line[inner_start..].find(quote) {
                let inner_end = inner_start + close_rel;
                let inner = &line[inner_start..inner_end];
                if !inner.is_empty() && !inner.contains(char::is_whitespace) {
                    rewritten.push_str(&line[cursor..inner_start]);
                    rewritten.push_str(new_root_fstype);
                    cursor = inner_end;
                    continue;
                }
            }
            rewritten.push_str(&line[cursor..val_start]);
            cursor = val_start;
            continue;
        }

        let val_end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\''))
            .map(|off| val_start + off)
            .unwrap_or(line.len());
        let val = &line[val_start..val_end];
        if !val.is_empty() {
            rewritten.push_str(&line[cursor..abs_idx]);
            rewritten.push_str("rootfstype=");
            rewritten.push_str(new_root_fstype);
            cursor = val_end;
        } else {
            rewritten.push_str(&line[cursor..val_start]);
            cursor = val_start;
        }
    }
    rewritten.push_str(&line[cursor..]);
    rewritten
}

fn append_fs_to_modules_tokens_in_line(line: &str, new_root_fstype: &str) -> String {
    let mut rewritten = String::with_capacity(line.len() + new_root_fstype.len() + 8);
    let mut cursor = 0usize;
    let bytes = line.as_bytes();
    let needle = "modules=";

    while let Some(rel_idx) = line[cursor..].find(needle) {
        let abs_idx = cursor + rel_idx;
        let valid_boundary = abs_idx == 0
            || bytes[abs_idx - 1].is_ascii_whitespace()
            || matches!(bytes[abs_idx - 1], b'"' | b'\'' | b'=');
        let val_start = abs_idx + needle.len();

        if !valid_boundary {
            rewritten.push_str(&line[cursor..val_start]);
            cursor = val_start;
            continue;
        }

        let rest = &line[val_start..];
        if let Some(quote) = rest.chars().next().filter(|&c| c == '"' || c == '\'') {
            let inner_start = val_start + 1;
            if let Some(close_rel) = line[inner_start..].find(quote) {
                let inner_end = inner_start + close_rel;
                let inner = &line[inner_start..inner_end];
                if !inner.contains(char::is_whitespace) {
                    let already_present = inner
                        .split(',')
                        .any(|m| m.trim().eq_ignore_ascii_case(new_root_fstype));
                    rewritten.push_str(&line[cursor..inner_end]);
                    if !already_present {
                        if !inner.is_empty() {
                            rewritten.push(',');
                        }
                        rewritten.push_str(new_root_fstype);
                    }
                    cursor = inner_end;
                    continue;
                }
            }
            rewritten.push_str(&line[cursor..val_start]);
            cursor = val_start;
            continue;
        }

        let val_end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\''))
            .map(|off| val_start + off)
            .unwrap_or(line.len());
        let val = &line[val_start..val_end];
        let already_present = val
            .split(',')
            .any(|m| m.trim().eq_ignore_ascii_case(new_root_fstype));
        rewritten.push_str(&line[cursor..val_end]);
        if !already_present {
            if !val.is_empty() {
                rewritten.push(',');
            }
            rewritten.push_str(new_root_fstype);
        }
        cursor = val_end;
    }
    rewritten.push_str(&line[cursor..]);
    rewritten
}

fn is_btrfs_only_mount_opt(opt: &str) -> bool {
    let lower = opt.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "compress"
            | "compress-force"
            | "space_cache"
            | "nospace_cache"
            | "clear_cache"
            | "autodefrag"
            | "noautodefrag"
            | "ssd"
            | "nossd"
            | "ssd_spread"
            | "datacow"
            | "nodatacow"
            | "datasum"
            | "nodatasum"
            | "degraded"
            | "treelog"
            | "notreelog"
            | "enospc_debug"
            | "noenospc_debug"
            | "usebackuproot"
    ) || lower.starts_with("subvol=")
        || lower.starts_with("subvolid=")
        || lower.starts_with("subvolrootid=")
        || lower.starts_with("compress=")
        || lower.starts_with("compress-force=")
        || lower.starts_with("space_cache=")
        || lower.starts_with("device=")
        || lower.starts_with("thread_pool=")
        || lower.starts_with("max_inline=")
        || lower.starts_with("metadata_ratio=")
        || lower.starts_with("rescue=")
        || lower.starts_with("fatal_errors=")
}

fn is_btrfs_subvol_mount_opt(opt: &str) -> bool {
    let lower = opt.trim().to_ascii_lowercase();
    lower.starts_with("subvol=")
        || lower.starts_with("subvolid=")
        || lower.starts_with("subvolrootid=")
}

fn strip_rootflags_in_line_with(line: &str, should_strip: fn(&str) -> bool) -> String {
    let mut rewritten = String::with_capacity(line.len());
    let mut cursor = 0usize;
    let bytes = line.as_bytes();
    let needle = "rootflags=";

    while let Some(rel_idx) = line[cursor..].find(needle) {
        let abs_idx = cursor + rel_idx;
        let valid_boundary = abs_idx == 0
            || bytes[abs_idx - 1].is_ascii_whitespace()
            || matches!(bytes[abs_idx - 1], b'"' | b'\'' | b'=');
        let val_start = abs_idx + needle.len();

        if !valid_boundary {
            rewritten.push_str(&line[cursor..val_start]);
            cursor = val_start;
            continue;
        }

        let rest = &line[val_start..];
        // M14c: Handle directly quoted `rootflags="subvol=@,compress=zstd"` or `'...'` tokens.
        if let Some(quote) = rest.chars().next().filter(|&c| c == '"' || c == '\'') {
            let inner_start = val_start + 1;
            if let Some(close_rel) = line[inner_start..].find(quote) {
                let inner_end = inner_start + close_rel;
                let inner = &line[inner_start..inner_end];
                if !inner.contains(char::is_whitespace) {
                    let mut removed_any = false;
                    let remaining: Vec<&str> = inner
                        .split(',')
                        .filter(|opt| {
                            if should_strip(opt) {
                                removed_any = true;
                                false
                            } else {
                                !opt.trim().is_empty()
                            }
                        })
                        .collect();
                    if removed_any {
                        if remaining.is_empty() {
                            let after_close = inner_end + 1;
                            rewritten.push_str(&line[cursor..abs_idx]);
                            if bytes
                                .get(after_close)
                                .is_some_and(|b| b.is_ascii_whitespace())
                            {
                                cursor = after_close + 1;
                            } else {
                                if rewritten.ends_with(' ') || rewritten.ends_with('\t') {
                                    rewritten.pop();
                                }
                                cursor = after_close;
                            }
                        } else {
                            rewritten.push_str(&line[cursor..inner_start]);
                            rewritten.push_str(&remaining.join(","));
                            cursor = inner_end;
                        }
                        continue;
                    }
                }
            }
            rewritten.push_str(&line[cursor..val_start]);
            cursor = val_start;
            continue;
        }

        let val_end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\''))
            .map(|off| val_start + off)
            .unwrap_or(line.len());
        let val = &line[val_start..val_end];

        let mut removed_any = false;
        let remaining: Vec<&str> = val
            .split(',')
            .filter(|opt| {
                if should_strip(opt) {
                    removed_any = true;
                    false
                } else {
                    !opt.trim().is_empty()
                }
            })
            .collect();

        if !removed_any {
            rewritten.push_str(&line[cursor..val_end]);
            cursor = val_end;
            continue;
        }

        if remaining.is_empty() {
            rewritten.push_str(&line[cursor..abs_idx]);
            // Avoid leaving double spaces or trailing space inside quotes when dropping the whole token.
            if bytes
                .get(val_end)
                .is_some_and(|b| b.is_ascii_whitespace())
            {
                cursor = val_end + 1;
            } else {
                if rewritten.ends_with(' ') || rewritten.ends_with('\t') {
                    rewritten.pop();
                }
                cursor = val_end;
            }
        } else {
            rewritten.push_str(&line[cursor..val_start]);
            rewritten.push_str(&remaining.join(","));
            cursor = val_end;
        }
    }

    rewritten.push_str(&line[cursor..]);
    rewritten
}

fn strip_btrfs_rootflags_in_line(line: &str) -> String {
    strip_rootflags_in_line_with(line, is_btrfs_only_mount_opt)
}

fn strip_btrfs_subvol_rootflags_in_line(line: &str) -> String {
    strip_rootflags_in_line_with(line, is_btrfs_subvol_mount_opt)
}

/// Replaces any `root=UUID=...`, `root=PARTUUID=...`, `root=LABEL=...`, or `root=/dev/...`
/// argument in `APPEND` lines of `extlinux.conf` with `root=UUID=<new_root_uuid>`, and when
/// `new_root_fstype` is `Some(fs)` also updates `rootfstype=<old>` to `rootfstype=<fs>`,
/// appends `,<fs>` to `modules=<list>` tokens if not already present, and strips Btrfs-only
/// `rootflags=subvol=...`/`subvolid=...` when `fs` is not `btrfs`.
pub fn rewrite_extlinux_root_and_fstype(
    conf: &str,
    new_root_uuid: &str,
    new_root_fstype: Option<&str>,
) -> String {
    let mut output = String::with_capacity(conf.len() + 64);
    let fs_opt = new_root_fstype.map(str::trim).filter(|s| !s.is_empty());

    for raw_line in conf.split_inclusive('\n') {
        let (line, ending) = split_line_and_ending(raw_line);
        let trimmed = line.trim_start();
        let is_append = trimmed
            .split_whitespace()
            .next()
            .is_some_and(|kw| kw.eq_ignore_ascii_case("APPEND"));

        if !is_append {
            output.push_str(raw_line);
            continue;
        }

        let needs_root = line.contains("root=");
        let needs_fs = fs_opt.is_some()
            && (line.contains("rootfstype=")
                || line.contains("modules=")
                || line.contains("rootflags="));
        if !needs_root && !needs_fs {
            output.push_str(raw_line);
            continue;
        }

        let mut updated = if needs_root {
            replace_root_uuid_tokens_in_line(line, new_root_uuid)
        } else {
            line.to_string()
        };
        if let Some(fs) = fs_opt {
            if updated.contains("rootfstype=") {
                updated = replace_rootfstype_tokens_in_line(&updated, fs);
            }
            if updated.contains("modules=") {
                updated = append_fs_to_modules_tokens_in_line(&updated, fs);
            }
            if !fs.eq_ignore_ascii_case("btrfs") && updated.contains("rootflags=") {
                updated = strip_btrfs_rootflags_in_line(&updated);
            }
        }
        output.push_str(&updated);
        output.push_str(ending);
    }

    output
}

/// Replaces any `root=UUID=...`, `root=PARTUUID=...`, `root=LABEL=...`, or `root=/dev/...`
/// argument in `APPEND` lines of `extlinux.conf` with `root=UUID=<new_root_uuid>`, preserving
/// all other lines and boot flags verbatim.
pub fn rewrite_extlinux_root_uuid(conf: &str, new_root_uuid: &str) -> String {
    rewrite_extlinux_root_and_fstype(conf, new_root_uuid, None)
}

/// Rewrites `root=...` references in `/etc/update-extlinux.conf` (ignoring comments), and when
/// `new_root_fstype` is `Some(fs)` also updates `rootfstype=<old>` and appends `,<fs>` to
/// `modules=<list>` tokens if not already present.
pub fn rewrite_update_extlinux_conf_root_and_fstype(
    conf: &str,
    new_root_uuid: &str,
    new_root_fstype: Option<&str>,
) -> String {
    let mut output = String::with_capacity(conf.len() + 64);
    let fs_opt = new_root_fstype.map(str::trim).filter(|s| !s.is_empty());

    for raw_line in conf.split_inclusive('\n') {
        let (line, ending) = split_line_and_ending(raw_line);
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            output.push_str(raw_line);
            continue;
        }
        let needs_root = line.contains("root=");
        let needs_fs = fs_opt.is_some()
            && (line.contains("rootfstype=")
                || line.contains("modules=")
                || line.contains("rootflags="));
        if !needs_root && !needs_fs {
            output.push_str(raw_line);
            continue;
        }

        let mut updated = if needs_root {
            replace_root_uuid_tokens_in_line(line, new_root_uuid)
        } else {
            line.to_string()
        };
        if let Some(fs) = fs_opt {
            if updated.contains("rootfstype=") {
                updated = replace_rootfstype_tokens_in_line(&updated, fs);
            }
            if updated.contains("modules=") {
                updated = append_fs_to_modules_tokens_in_line(&updated, fs);
            }
            if !fs.eq_ignore_ascii_case("btrfs") && updated.contains("rootflags=") {
                updated = strip_btrfs_rootflags_in_line(&updated);
            }
        }
        output.push_str(&updated);
        output.push_str(ending);
    }

    output
}

/// Rewrites `root=UUID=...`, `root=PARTUUID=...`, `root=LABEL=...`, or `root=/dev/...`
/// references in `/etc/update-extlinux.conf` (ignoring comments).
pub fn rewrite_update_extlinux_conf_root_uuid(conf: &str, new_root_uuid: &str) -> String {
    rewrite_update_extlinux_conf_root_and_fstype(conf, new_root_uuid, None)
}

/// Updates explicit `root=UUID=...`/`root=/dev/...` (when `new_root_uuid` is provided),
/// `rootfstype=<old>` -> `rootfstype=<fs>`, and appends `,<fs>` to `modules=...` (if not already
/// present) on non-comment `GRUB_CMDLINE_LINUX*` lines in `/etc/default/grub`, preserving all
/// other lines and comments verbatim.
pub fn rewrite_default_grub_root_and_fstype(
    conf: &str,
    new_root_uuid: Option<&str>,
    new_root_fstype: Option<&str>,
) -> String {
    let uuid_opt = new_root_uuid.map(str::trim).filter(|s| !s.is_empty());
    let fs_opt = new_root_fstype.map(str::trim).filter(|s| !s.is_empty());
    if uuid_opt.is_none() && fs_opt.is_none() {
        return conf.to_string();
    }

    let mut output = String::with_capacity(conf.len() + 64);
    for raw_line in conf.split_inclusive('\n') {
        let (line, ending) = split_line_and_ending(raw_line);
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            output.push_str(raw_line);
            continue;
        }
        let is_grub_cmdline = trimmed.split_once('=').is_some_and(|(key, _)| {
            let k = key.trim();
            k == "GRUB_CMDLINE_LINUX" || k.starts_with("GRUB_CMDLINE_LINUX_")
        });
        let needs_root = uuid_opt.is_some() && line.contains("root=");
        let needs_fs = fs_opt.is_some()
            && (line.contains("rootfstype=")
                || line.contains("modules=")
                || line.contains("rootflags="));
        if !is_grub_cmdline || (!needs_root && !needs_fs) {
            output.push_str(raw_line);
            continue;
        }

        let mut updated = line.to_string();
        if let Some(uuid) = uuid_opt {
            if updated.contains("root=") {
                updated = replace_root_uuid_tokens_in_line(&updated, uuid);
            }
        }
        if let Some(fs) = fs_opt {
            if updated.contains("rootfstype=") {
                updated = replace_rootfstype_tokens_in_line(&updated, fs);
            }
            if updated.contains("modules=") {
                updated = append_fs_to_modules_tokens_in_line(&updated, fs);
            }
            if !fs.eq_ignore_ascii_case("btrfs") && updated.contains("rootflags=") {
                updated = strip_btrfs_rootflags_in_line(&updated);
            }
        }
        output.push_str(&updated);
        output.push_str(ending);
    }

    output
}

/// Updates `rootfstype=<old>` -> `rootfstype=<new_root_fstype>` and appends `,<new_root_fstype>`
/// to `modules=...` (if not already present) on non-comment `GRUB_CMDLINE_LINUX*` lines in
/// `/etc/default/grub`, preserving all other lines and comments verbatim.
pub fn rewrite_default_grub_fstype(conf: &str, new_root_fstype: &str) -> String {
    rewrite_default_grub_root_and_fstype(conf, None, Some(new_root_fstype))
}

fn replace_key_device_spec_tokens_in_line(
    line: &str,
    key_prefix: &str,
    new_uuid: Option<&str>,
) -> (String, bool, bool) {
    let mut rewritten = String::with_capacity(line.len() + new_uuid.map_or(0, str::len) + 16);
    let mut cursor = 0usize;
    let bytes = line.as_bytes();
    let mut found = false;
    let mut replaced = false;

    while let Some(rel_idx) = line[cursor..].find(key_prefix) {
        let abs_idx = cursor + rel_idx;
        let valid_boundary = abs_idx == 0
            || bytes[abs_idx - 1].is_ascii_whitespace()
            || matches!(bytes[abs_idx - 1], b'"' | b'\'' | b'=');
        let val_start = abs_idx + key_prefix.len();

        if !valid_boundary {
            rewritten.push_str(&line[cursor..val_start]);
            cursor = val_start;
            continue;
        }

        let rest = &line[val_start..];
        let quote_char = rest.chars().next().filter(|&c| c == '"' || c == '\'');
        let inner_start = val_start + quote_char.map_or(0, char::len_utf8);
        let inner_rest = &line[inner_start..];
        let val_end = if let Some(q) = quote_char {
            inner_rest
                .find(|c: char| c == q || c.is_whitespace())
                .map(|off| inner_start + off)
                .unwrap_or(line.len())
        } else {
            inner_rest
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\''))
                .map(|off| inner_start + off)
                .unwrap_or(line.len())
        };
        let val = &line[inner_start..val_end];

        if !val.is_empty() && is_block_device_spec(val) {
            found = true;
            if let Some(replacement) = new_uuid {
                rewritten.push_str(&line[cursor..inner_start]);
                rewritten.push_str("UUID=");
                rewritten.push_str(replacement);
                cursor = val_end;
                replaced = true;
                continue;
            }
        }
        rewritten.push_str(&line[cursor..val_end]);
        cursor = val_end;
    }

    rewritten.push_str(&line[cursor..]);
    (rewritten, found, replaced)
}

/// Rewrites `cryptroot=<device-spec>` and `resume=<device-spec>` tokens (`UUID=`, `PARTUUID=`,
/// `PARTLABEL=`, `LABEL=`, `/dev/...`) on non-comment lines of bootloader configs
/// (`/etc/default/grub`, `/etc/update-extlinux.conf`, `/boot/extlinux.conf`).
/// When a replacement UUID is omitted while the token is present, emits an actionable warning note (M5).
pub fn rewrite_boot_cmdline_extra_uuids(
    conf: &str,
    cryptroot_uuid: Option<&str>,
    resume_uuid: Option<&str>,
) -> (String, Vec<String>) {
    let crypt_opt = cryptroot_uuid.map(str::trim).filter(|s| !s.is_empty());
    let resume_opt = resume_uuid.map(str::trim).filter(|s| !s.is_empty());

    let mut output = String::with_capacity(conf.len() + 64);
    let mut found_crypt = false;
    let mut replaced_crypt = false;
    let mut found_resume = false;
    let mut replaced_resume = false;

    for raw_line in conf.split_inclusive('\n') {
        let (line, ending) = split_line_and_ending(raw_line);
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            output.push_str(raw_line);
            continue;
        }

        let (after_crypt, fc, rc) =
            replace_key_device_spec_tokens_in_line(line, "cryptroot=", crypt_opt);
        found_crypt |= fc;
        replaced_crypt |= rc;

        let (after_resume, fr, rr) =
            replace_key_device_spec_tokens_in_line(&after_crypt, "resume=", resume_opt);
        found_resume |= fr;
        replaced_resume |= rr;

        output.push_str(&after_resume);
        output.push_str(ending);
    }

    let mut notes = Vec::new();
    if replaced_crypt {
        if let Some(new_uuid) = crypt_opt {
            notes.push(format!(
                "updated boot config cryptroot=... -> cryptroot=UUID={new_uuid}"
            ));
        }
    } else if found_crypt {
        notes.push(
            "boot config contains cryptroot=<device>; pass --cryptroot-uuid <LUKS_UUID> or verify manually before reboot"
                .to_string(),
        );
    }

    if replaced_resume {
        if let Some(new_uuid) = resume_opt {
            notes.push(format!(
                "updated boot config resume=UUID=... -> resume=UUID={new_uuid}"
            ));
        }
    } else if found_resume {
        notes.push(
            "boot config contains resume=UUID=...; pass --resume-uuid <SWAP_UUID> or verify manually"
                .to_string(),
        );
    }

    (output, notes)
}

/// Pure-Rust GPT partition table header detection checking LBA 0 for a valid UEFI Protective
/// or Hybrid MBR (`0x55 0xAA` signature at bytes `510..512` and partition type `0xEE` at
/// `450`/`466`/`482`/`498`) BEFORE accepting `"EFI PART"` at LBA 1 (`512..520` or 4Kn `4096..4104`),
/// preventing stale GPT headers left on re-partitioned DOS/MBR disks from mis-installing `gptmbr.bin` (H14c).
pub fn detect_gpt_magic(disk_path: &Path) -> Option<bool> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = fs::File::open(disk_path).ok()?;
    let mut lba0 = [0u8; 512];
    file.read_exact(&mut lba0).ok()?;
    let has_mbr_sig = lba0[510] == 0x55 && lba0[511] == 0xAA;
    let has_protective_ee = [450usize, 466, 482, 498]
        .iter()
        .any(|&off| lba0[off] == 0xEE);
    if !has_mbr_sig || !has_protective_ee {
        return Some(false);
    }

    let mut buf = [0u8; 8];
    file.read_exact(&mut buf).ok()?;
    if &buf == b"EFI PART" {
        return Some(true);
    }
    if file.seek(SeekFrom::Start(4096)).is_ok()
        && file.read_exact(&mut buf).is_ok()
        && &buf == b"EFI PART"
    {
        return Some(true);
    }
    Some(false)
}

fn extract_uuid_from_blkid_line(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = line[search_from..].find("UUID=") {
        let abs = search_from + rel;
        let valid_boundary = abs == 0
            || bytes[abs - 1].is_ascii_whitespace()
            || bytes[abs - 1] == b':';
        let after_eq = abs + "UUID=".len();
        if valid_boundary {
            let rest = &line[after_eq..];
            let val = if let Some(quoted) = rest.strip_prefix('"') {
                quoted.split_once('"').map(|(v, _)| v)
            } else if let Some(quoted) = rest.strip_prefix('\'') {
                quoted.split_once('\'').map(|(v, _)| v)
            } else {
                rest.split_whitespace().next()
            };
            if let Some(uuid) = val.map(str::trim).filter(|s| !s.is_empty()) {
                return Some(uuid.to_string());
            }
        }
        search_from = after_eq;
    }
    None
}

/// Parses `UUID="..."` or `UUID='...'` from BusyBox `blkid <dev>` output
/// (e.g. `/dev/sda2: UUID="abcd-1234" TYPE="ext4"`), ignoring `PARTUUID=`.
pub fn parse_busybox_blkid_uuid(output: &str) -> Option<String> {
    for line in output.lines() {
        if let Some(uuid) = extract_uuid_from_blkid_line(line) {
            return Some(uuid);
        }
    }
    None
}

/// Parses `UUID="..."` from BusyBox `blkid` output strictly matching `target_dev` when lines
/// carry `<device>:` prefixes (some BusyBox `blkid` builds ignore device/flag arguments and dump
/// every block device on the host; never steal a UUID from an unrelated disk such as a Live USB).
pub fn parse_busybox_blkid_uuid_for_device(output: &str, target_dev: &str) -> Option<String> {
    let norm_target = normalize_posix_path(target_dev);
    let canon_target = Path::new(target_dev)
        .exists()
        .then(|| fs::canonicalize(target_dev).ok())
        .flatten()
        .map(|p| path_for_mount_match(&p));
    #[cfg(unix)]
    let target_block_rdev: Option<u64> = {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        fs::metadata(target_dev)
            .ok()
            .filter(|m| m.file_type().is_block_device() && m.rdev() != 0)
            .map(|m| m.rdev())
    };

    let mut saw_prefixed_line = false;
    let mut bare_fallback: Option<String> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((prefix, rest)) = trimmed.split_once(':') {
            let dev_col = prefix.trim();
            if dev_col.starts_with('/') && !dev_col.contains(char::is_whitespace) {
                saw_prefixed_line = true;
                let norm_col = normalize_posix_path(dev_col);
                #[allow(unused_mut)]
                let mut matches_target = norm_col == norm_target
                    || canon_target.as_deref() == Some(norm_col.as_str())
                    || (Path::new(dev_col).exists()
                        && fs::canonicalize(dev_col)
                            .ok()
                            .map(|p| path_for_mount_match(&p))
                            .is_some_and(|c| {
                                c == norm_target || canon_target.as_deref() == Some(c.as_str())
                            }));
                // C13: On Alpine Live ISO with `mdev`, `/dev/mapper/vg0-root` is often a real
                // block device node (not a symlink to `/dev/dm-0`), so compare `st_rdev` too.
                #[cfg(unix)]
                if !matches_target {
                    if let Some(trdev) = target_block_rdev {
                        use std::os::unix::fs::{FileTypeExt, MetadataExt};
                        if fs::metadata(dev_col).ok().is_some_and(|m| {
                            m.file_type().is_block_device() && m.rdev() == trdev
                        }) {
                            matches_target = true;
                        }
                    }
                }
                if matches_target {
                    if let Some(uuid) = extract_uuid_from_blkid_line(rest) {
                        return Some(uuid);
                    }
                }
                continue;
            }
        }
        if bare_fallback.is_none() {
            bare_fallback = extract_uuid_from_blkid_line(trimmed);
        }
    }

    if saw_prefixed_line {
        None
    } else {
        bare_fallback
    }
}

/// Strips a trailing Btrfs subvolume bracket suffix emitted by `findmnt -no SOURCE`
/// (e.g. `"/dev/sda2[/@]"` -> `"/dev/sda2"`).
pub fn strip_findmnt_subvol_suffix(source: &str) -> &str {
    let trimmed = source.trim();
    if trimmed.ends_with(']') {
        if let Some(bracket_idx) = trimmed.rfind('[') {
            if bracket_idx > 0 {
                return &trimmed[..bracket_idx];
            }
        }
    }
    trimmed
}

/// Parses `/proc/swaps` content (skipping the header line) and returns active block device swap
/// paths starting with `/dev/`, deduplicated while preserving order.
pub fn parse_proc_swaps_devices(proc_swaps: &str) -> Vec<String> {
    let mut devices = Vec::new();
    for (idx, line) in proc_swaps.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if idx == 0 && trimmed.starts_with("Filename") {
            continue;
        }
        let Some(raw_filename) = trimmed.split_whitespace().next() else {
            continue;
        };
        let filename = unescape_proc_mount_field(raw_filename);
        // M14b: Skip ephemeral Live ISO swap devices (`/dev/zram*`, `/dev/loop*`) so random
        // in-memory zram UUIDs are never written into the restored persistent `/etc/fstab`.
        if filename.starts_with("/dev/")
            && !filename.starts_with("/dev/zram")
            && !filename.starts_with("/dev/loop")
            && !devices.contains(&filename)
        {
            devices.push(filename);
        }
    }
    devices
}

/// Returns the parent whole-disk path if `dev` is a partition device (e.g. `/dev/sda1` -> `/dev/sda`,
/// `/dev/nvme0n1p2` -> `/dev/nvme0n1`, `/dev/mmcblk0p1` -> `/dev/mmcblk0`), or `None` if `dev`
/// does not match a partition pattern.
fn strip_partition_suffix(dev: &str) -> Option<String> {
    let clean = strip_findmnt_subvol_suffix(dev);
    let name = clean.strip_prefix("/dev/")?;
    if name.is_empty() {
        return None;
    }

    // /dev/sd[a-z]+[0-9]+, /dev/vd[a-z]+[0-9]+, /dev/hd[a-z]+[0-9]+, /dev/xvd[a-z]+[0-9]+
    for prefix in ["xvd", "sd", "vd", "hd"] {
        if let Some(rest) = name.strip_prefix(prefix) {
            let letter_len = rest
                .bytes()
                .take_while(|b| b.is_ascii_lowercase())
                .count();
            if letter_len > 0 {
                let digits = &rest[letter_len..];
                if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Some(format!("/dev/{prefix}{}", &rest[..letter_len]));
                }
            }
            return None;
        }
    }

    // /dev/nvme[0-9]+n[0-9]+p[0-9]+
    if let Some(rest) = name.strip_prefix("nvme") {
        let d1_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if d1_len > 0 {
            let after_d1 = &rest[d1_len..];
            if let Some(after_n) = after_d1.strip_prefix('n') {
                let d2_len = after_n.bytes().take_while(|b| b.is_ascii_digit()).count();
                if d2_len > 0 {
                    let after_d2 = &after_n[d2_len..];
                    if let Some(after_p) = after_d2.strip_prefix('p') {
                        if !after_p.is_empty() && after_p.bytes().all(|b| b.is_ascii_digit()) {
                            return Some(format!(
                                "/dev/nvme{}n{}",
                                &rest[..d1_len],
                                &after_n[..d2_len]
                            ));
                        }
                    }
                }
            }
        }
        return None;
    }

    // /dev/mmcblk[0-9]+p[0-9]+, /dev/loop[0-9]+p[0-9]+, /dev/md[0-9]+p[0-9]+, /dev/nbd[0-9]+p[0-9]+, /dev/rbd[0-9]+p[0-9]+
    for prefix in ["mmcblk", "loop", "md", "nbd", "rbd"] {
        if let Some(rest) = name.strip_prefix(prefix) {
            let d1_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
            if d1_len > 0 {
                let after_d1 = &rest[d1_len..];
                if let Some(after_p) = after_d1.strip_prefix('p') {
                    if !after_p.is_empty() && after_p.bytes().all(|b| b.is_ascii_digit()) {
                        return Some(format!("/dev/{prefix}{}", &rest[..d1_len]));
                    }
                }
            }
            return None;
        }
    }

    None
}

/// Decodes hex escape sequences (`\xHH`, e.g. `\x20` for space) emitted by `findmnt -r`.
pub fn unescape_findmnt_raw_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out_bytes = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1] == b'x' {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 2..i + 4]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out_bytes.push(val);
                    i += 4;
                    continue;
                }
            }
        }
        out_bytes.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out_bytes).into_owned()
}

/// Resolves underlying physical whole-disk `/dev/<disk>` paths for a block device name
/// (including stacked LVM/LUKS `/dev/mapper/*`, `/dev/dm-*`, and RAID `/dev/md*`) by
/// recursively traversing `<sys_block_root>/<name>/slaves/*`.
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn resolve_sys_block_slaves_at(sys_block_root: &Path, dev_name: &str) -> Vec<String> {
    let mut disks = BTreeSet::new();
    let mut visited = BTreeSet::new();
    let mut stack = vec![dev_name.to_string()];

    while let Some(cur) = stack.pop() {
        if !visited.insert(cur.clone()) {
            continue;
        }
        let dev_path = format!("/dev/{cur}");
        if let Some(parent) = strip_partition_suffix(&dev_path) {
            if let Some(parent_name) = parent.strip_prefix("/dev/") {
                if parent_name.starts_with("md") || parent_name.starts_with("dm-") {
                    stack.push(parent_name.to_string());
                    continue;
                }
            }
            disks.insert(parent);
            continue;
        }
        let slaves_dir = sys_block_root.join(&cur).join("slaves");
        let mut found_slave = false;
        if let Ok(rd) = fs::read_dir(&slaves_dir) {
            for entry in rd.flatten() {
                let slave_name = entry.file_name().to_string_lossy().into_owned();
                if !slave_name.is_empty() {
                    found_slave = true;
                    stack.push(slave_name);
                }
            }
        }
        if !found_slave && !cur.starts_with("dm-") && !cur.starts_with("md") {
            disks.insert(dev_path);
        }
    }

    disks.into_iter().collect()
}

/// Decodes a Linux `st_rdev` value into `(major, minor)` device numbers using the standard Linux
/// kernel / glibc `gnu_dev_major` / `gnu_dev_minor` bit layout without `unsafe` or `libc` (H4 / L5).
#[allow(dead_code)]
fn decode_linux_rdev(rdev: u64) -> (u64, u64) {
    let major = ((rdev >> 8) & 0xfff) | ((rdev >> 32) & 0xffff_f000);
    let minor = (rdev & 0xff) | ((rdev >> 12) & 0xffff_ff00);
    (major, minor)
}

#[cfg(target_os = "linux")]
fn resolve_sysfs_block_name(dev_path: &str) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    if let Ok(meta) = fs::metadata(dev_path) {
        let (major, minor) = decode_linux_rdev(meta.rdev());
        if major > 0 {
            let link = PathBuf::from(format!("/sys/dev/block/{major}:{minor}"));
            if let Ok(canon) = fs::canonicalize(&link) {
                if let Some(name) = canon
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty())
                {
                    return Some(name.to_string());
                }
            }
        }
    }
    fs::canonicalize(dev_path)
        .ok()
        .and_then(|p| p.file_name().and_then(|n| n.to_str()).map(ToString::to_string))
}

/// Resolves all physical whole-disk parent `/dev/...` paths backing `dev` (handling both
/// direct partitions like `/dev/sda2` and stacked LVM/LUKS/MD devices via `/sys/dev/block` +
/// `/sys/block/*/slaves`, including Alpine `mdev` `/dev/mapper/*` device nodes) (H4).
fn resolve_physical_parent_disks(dev: &str) -> Vec<String> {
    let clean = strip_findmnt_subvol_suffix(dev);
    if !clean.starts_with("/dev/") {
        return Vec::new();
    }
    let resolved = if Path::new(clean).exists() {
        fs::canonicalize(clean)
            .ok()
            .map(|p| path_for_mount_match(&p))
            .unwrap_or_else(|| clean.to_string())
    } else {
        clean.to_string()
    };
    #[cfg(target_os = "linux")]
    if let Some(sys_name) = resolve_sysfs_block_name(&resolved) {
        if sys_name.starts_with("dm-") || sys_name.starts_with("md") {
            let sys_block = Path::new("/sys/block");
            if sys_block.join(&sys_name).join("slaves").is_dir() {
                let from_slaves = resolve_sys_block_slaves_at(sys_block, &sys_name);
                if !from_slaves.is_empty() {
                    return from_slaves;
                }
            }
        }
    }
    if let Some(parent) = strip_partition_suffix(&resolved) {
        #[cfg(target_os = "linux")]
        if let Some(parent_name) = parent.strip_prefix("/dev/") {
            if parent_name.starts_with("md") || parent_name.starts_with("dm-") {
                let sys_block = Path::new("/sys/block");
                if sys_block.join(parent_name).join("slaves").is_dir() {
                    let from_slaves = resolve_sys_block_slaves_at(sys_block, parent_name);
                    if !from_slaves.is_empty() {
                        return from_slaves;
                    }
                }
            }
        }
        return vec![parent];
    }
    #[cfg(target_os = "linux")]
    if let Some(base) = Path::new(&resolved).file_name().and_then(|n| n.to_str()) {
        let sys_block = Path::new("/sys/block");
        if sys_block.join(base).join("slaves").is_dir() {
            let from_slaves = resolve_sys_block_slaves_at(sys_block, base);
            if !from_slaves.is_empty() {
                return from_slaves;
            }
        }
    }
    // C1: Whole-disk unpartitioned block devices (e.g. `/dev/vda`, `/dev/sda` formatted directly)
    // have no partition suffix and no `/sys/block/*/slaves`; return the disk itself rather than
    // empty so `--boot-disk` ownership verification is never silently skipped.
    if let Some(base) = resolved.strip_prefix("/dev/") {
        if !base.is_empty()
            && !base.contains('/')
            && !base.starts_with("dm-")
            && !base.starts_with("md")
        {
            return vec![resolved];
        }
    }
    Vec::new()
}

fn parent_disk_from_partition(dev: &str) -> Option<String> {
    let clean = strip_findmnt_subvol_suffix(dev);
    if !clean.starts_with("/dev/") {
        return None;
    }
    let resolved = if Path::new(clean).exists() {
        fs::canonicalize(clean)
            .ok()
            .map(|p| path_for_mount_match(&p))
            .unwrap_or_else(|| clean.to_string())
    } else {
        clean.to_string()
    };
    strip_partition_suffix(&resolved)
}

#[cfg(any(test, all(target_os = "linux", not(test))))]
fn ensure_boot_disk_exists(path: &Path) -> Result<()> {
    if !path.exists() {
        bail!(
            "invalid --boot-disk '{}': block device does not exist (refusing to write bootloader MBR to a non-existent path)",
            path.display()
        );
    }
    Ok(())
}

/// Validates that `--boot-disk` specifies a whole-disk block device path under `/dev/`
/// (rejecting empty values, leading `-`, non-`/dev/` paths, and partition paths such as
/// `/dev/sda1`, `/dev/vda2`, `/dev/nvme0n1p1`, `/dev/mmcblk0p1`, `/dev/loop0p1`).
pub fn validate_boot_disk_path(boot_disk: &str) -> Result<()> {
    let trimmed = boot_disk.trim();
    if trimmed.is_empty() {
        bail!("invalid --boot-disk: block device path must not be empty");
    }
    if trimmed.starts_with('-') {
        bail!("invalid --boot-disk '{trimmed}': block device path must not start with '-'");
    }
    if !trimmed.starts_with("/dev/") || trimmed == "/dev/" || trimmed.contains("..") {
        bail!(
            "invalid --boot-disk '{trimmed}': must be a whole-disk block device under /dev/ (e.g. /dev/sda, /dev/nvme0n1)"
        );
    }
    if let Some(parent_disk) = strip_partition_suffix(trimmed) {
        bail!(
            "invalid --boot-disk '{trimmed}': appears to be a partition rather than a whole-disk block device (use '{parent_disk}' instead)"
        );
    }
    Ok(())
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
        let decoded_val = unescape_findmnt_raw_field(raw_val);
        let clean_val = strip_findmnt_subvol_suffix(&decoded_val);
        if clean_val.is_empty() || clean_val == "-" {
            continue;
        }

        let decoded_target = unescape_findmnt_raw_field(raw_target);
        let norm_target = normalize_posix_path(&decoded_target);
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

        map.insert(rel_mount, clean_val.to_string());
    }

    map
}

/// Parses `findmnt -rno TARGET,SOURCE` bracket suffixes (`[/@]` -> `"@"`) BEFORE stripping them
/// so Btrfs subvolumes are captured directly from `findmnt` without relying solely on `/proc/mounts` (R2-C6).
fn parse_findmnt_btrfs_subvols(output: &str, target_root: &str) -> HashMap<String, String> {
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
        let (Some(raw_target), Some(raw_val)) = (parts.next(), parts.next()) else {
            continue;
        };
        let decoded_val = unescape_findmnt_raw_field(raw_val);
        let Some(sv) = extract_findmnt_btrfs_subvol(&decoded_val) else {
            continue;
        };
        let decoded_target = unescape_findmnt_raw_field(raw_target);
        let norm_target = normalize_posix_path(&decoded_target);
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
        map.insert(rel_mount, sv);
    }
    map
}

/// Parses `/proc/mounts` lines under `target_root`, returning `relative_mountpoint -> device`
/// for block/device mounts (e.g. `/dev/sda2`) so Alpine Live ISOs without `findmnt` can resolve
/// target partition UUIDs via `blkid`.
pub fn parse_proc_mounts_under(proc_mounts: &str, target_root: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let norm_root = normalize_posix_path(target_root);
    if norm_root.is_empty() {
        return map;
    }

    for line in proc_mounts.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(raw_dev) = parts.next() else {
            continue;
        };
        let Some(raw_target) = parts.next() else {
            continue;
        };
        let dev = unescape_proc_mount_field(raw_dev);
        if !dev.starts_with('/') {
            continue;
        }

        let decoded_target = unescape_proc_mount_field(raw_target);
        let norm_target = normalize_posix_path(&decoded_target);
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

        map.insert(rel_mount, dev);
    }

    map
}

/// RAII guard that bind-mounts `/dev`, `/dev/pts` (when present), `/proc`, `/sys`,
/// `/run` (when present), and UEFI `efivars` (when applicable) into a chroot target and
/// unmounts them in reverse order on drop.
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

        let mut mounts: Vec<(&str, &str)> = vec![("/dev", "dev")];
        if Path::new("/dev/pts").exists() {
            mounts.push(("/dev/pts", "dev/pts"));
        }
        mounts.push(("/proc", "proc"));
        mounts.push(("/sys", "sys"));
        if is_uefi && Path::new("/sys/firmware/efi/efivars").exists() {
            mounts.push(("/sys/firmware/efi/efivars", "sys/firmware/efi/efivars"));
        }
        if Path::new("/run").exists() {
            mounts.push(("/run", "run"));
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
            let spec = CommandSpec::new("mount")
                .args(["-o", "bind", src, &dst_str])
                .timeout_secs(30);
            let out = runner
                .run(&spec)
                .with_context(|| format!("failed to execute `mount -o bind {src} {dst_str}`"))?;
            if !out.success() {
                bail!(
                    "mount -o bind {src} {dst_str} failed (exit {}): {}",
                    out.status_code,
                    out.stderr.trim()
                );
            }
            guard.mounted.push(dst);
            // R2-C5: On systemd-based rescue ISOs where `/` has `MS_SHARED` mount propagation,
            // isolate `/dev` and `/sys` before mounting nested `/dev/pts` and `efivars` so
            // subsequent `umount` on Drop cannot propagate back and detach the rescue host's mounts.
            if matches!(rel_dst, "dev" | "sys") {
                let priv_spec = CommandSpec::new("mount")
                    .args(["--make-private", &dst_str])
                    .timeout_secs(15);
                let _ = runner.run(&priv_spec);
            }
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
            let spec = CommandSpec::new("umount")
                .arg(&dst_str)
                .ignore_shutdown(true)
                .timeout_secs(30);
            let primary_ok = match self.runner.run(&spec) {
                Ok(out) if out.success() => true,
                Ok(out) => {
                    warn!(
                        path = %dst_str,
                        exit_code = out.status_code,
                        stderr = %out.stderr.trim(),
                        "failed to unmount chroot bind mount; retrying with lazy unmount (`umount -l`)"
                    );
                    false
                }
                Err(err) => {
                    warn!(
                        path = %dst_str,
                        error = %err,
                        "error executing umount for chroot bind mount; retrying with lazy unmount (`umount -l`)"
                    );
                    false
                }
            };

            if !primary_ok {
                let lazy_spec = CommandSpec::new("umount")
                    .args(["-l", &dst_str])
                    .ignore_shutdown(true)
                    .timeout_secs(30);
                match self.runner.run(&lazy_spec) {
                    Ok(out) if out.success() => {}
                    Ok(out) => {
                        error!(
                            path = %dst_str,
                            exit_code = out.status_code,
                            stderr = %out.stderr.trim(),
                            "failed to lazy-unmount chroot bind mount (`umount -l`)"
                        );
                    }
                    Err(err) => {
                        error!(
                            path = %dst_str,
                            error = %err,
                            "error executing lazy umount (`umount -l`) for chroot bind mount"
                        );
                    }
                }
            }
        }
    }
}

/// Safely joins an absolute snapshot POSIX path strictly inside `base`, rejecting relative paths
/// or any `.` / `..` components so snapshot metadata can never escape `base` onto the live host (C2).
fn join_snapshot_rel_path(base: &Path, snapshot_posix_path: &str) -> Result<PathBuf> {
    let raw = snapshot_posix_path.trim();
    if !raw.starts_with('/') {
        bail!(
            "snapshot path '{snapshot_posix_path}' must be an absolute POSIX path starting with '/'"
        );
    }
    let norm = normalize_posix_path(raw);
    if !norm.starts_with('/') {
        bail!("normalized snapshot path '{norm}' is not absolute");
    }
    let trimmed = norm.trim_start_matches('/');
    let mut out = base.to_path_buf();
    for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
        if seg == "." || seg == ".." {
            bail!("unsafe traversal segment '{seg}' in snapshot path '{snapshot_posix_path}'");
        }
        out.push(seg);
    }
    Ok(out)
}

/// Resolves an absolute snapshot POSIX path strictly confined inside `root`, remapping any
/// absolute symlink inside `root` (e.g. `/mnt/target/var/lib/docker -> /data/docker`) back onto
/// `<root>/data/docker` and rejecting relative symlinks escaping `root` or symlink cycles (C3).
fn resolve_path_confined_under_root(root: &Path, snapshot_posix_path: &str) -> Result<PathBuf> {
    let raw = snapshot_posix_path.trim();
    if !raw.starts_with('/') {
        bail!(
            "snapshot path '{snapshot_posix_path}' must be an absolute POSIX path starting with '/'"
        );
    }
    let norm = normalize_posix_path(raw);
    let mut pending: std::collections::VecDeque<String> = norm
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    let mut resolved_parts: Vec<String> = Vec::new();
    let mut symlink_hops = 0usize;
    const MAX_SYMLINK_HOPS: usize = 40;

    while let Some(seg) = pending.pop_front() {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if resolved_parts.pop().is_none() {
                bail!(
                    "symlink or path '{snapshot_posix_path}' escapes restore root '{}'",
                    root.display()
                );
            }
            continue;
        }
        let mut candidate = root.to_path_buf();
        for p in &resolved_parts {
            candidate.push(p);
        }
        candidate.push(&seg);

        if let Ok(meta) = fs::symlink_metadata(&candidate) {
            if meta.file_type().is_symlink() {
                symlink_hops += 1;
                if symlink_hops > MAX_SYMLINK_HOPS {
                    bail!(
                        "too many symlink levels resolving '{snapshot_posix_path}' under '{}'",
                        root.display()
                    );
                }
                let link_target = fs::read_link(&candidate).with_context(|| {
                    format!("failed to read symlink '{}'", candidate.display())
                })?;
                let target_str = link_target.to_string_lossy().replace('\\', "/");
                let mut new_segs: Vec<String> = Vec::new();
                if target_str.starts_with('/') {
                    // Confine absolute symlink targets strictly inside `root` (chroot semantics).
                    resolved_parts.clear();
                    let norm_target = normalize_posix_path(&target_str);
                    for s in norm_target
                        .trim_start_matches('/')
                        .split('/')
                        .filter(|s| !s.is_empty())
                    {
                        new_segs.push(s.to_string());
                    }
                } else {
                    for s in target_str.split('/').filter(|s| !s.is_empty()) {
                        new_segs.push(s.to_string());
                    }
                }
                for s in new_segs.into_iter().rev() {
                    pending.push_front(s);
                }
                continue;
            }
        }
        resolved_parts.push(seg);
    }

    let mut final_path = root.to_path_buf();
    for p in resolved_parts {
        final_path.push(p);
    }
    Ok(final_path)
}

/// Returns all non-root directories containing BOTH `<dir>/system.json` and `<dir>/manifest.json`,
/// prioritizing `DEFAULT_META_DIR` first (L3).
fn find_all_meta_dirs_with_markers(paths: &[String]) -> Vec<String> {
    let mut system_dirs = BTreeSet::new();
    let mut manifest_dirs = BTreeSet::new();

    for raw in paths {
        let p = normalize_posix_path(raw);
        if let Some(dir) = p.strip_suffix("/system.json") {
            if !dir.is_empty() && dir != "/" {
                system_dirs.insert(dir.to_string());
            }
        } else if let Some(dir) = p.strip_suffix("/manifest.json") {
            if !dir.is_empty() && dir != "/" {
                manifest_dirs.insert(dir.to_string());
            }
        }
    }

    let mut out = Vec::new();
    if system_dirs.contains(DEFAULT_META_DIR) && manifest_dirs.contains(DEFAULT_META_DIR) {
        out.push(DEFAULT_META_DIR.to_string());
    }
    for dir in system_dirs.intersection(&manifest_dirs) {
        if dir != DEFAULT_META_DIR {
            out.push(dir.clone());
        }
    }
    out
}

#[cfg(test)]
fn find_meta_dir_with_markers(paths: &[String]) -> Option<String> {
    find_all_meta_dirs_with_markers(paths).into_iter().next()
}

/// Returns ONLY the tiny KB-sized metadata files needed for Alpine restore validation and dry-run
/// preview (glob-escaped via `escape_restic_pattern` so paths containing `[`/`*`/`?` match
/// literally — H7) so multi-GB `volume_archives/` or `db_dumps/` are NEVER extracted into `/tmp`.
fn alpine_small_metadata_includes(meta_dir: &str) -> Vec<String> {
    let norm = normalize_posix_path(meta_dir);
    let prefix = if norm == "/" { "" } else { norm.as_str() };
    vec![
        escape_restic_pattern(&format!("{prefix}/system.json")),
        escape_restic_pattern(&format!("{prefix}/manifest.json")),
        escape_restic_pattern(&format!("{prefix}/disks.json")),
    ]
}

fn try_restore_and_load_system_info(
    repo: &ResticRepo<'_>,
    snapshot: &str,
    candidate_meta_dir: &str,
    staging: &Path,
) -> Result<Option<(SystemInfo, PathBuf, String)>> {
    let trimmed = candidate_meta_dir.trim();
    if !trimmed.starts_with('/') {
        return Ok(None);
    }
    let norm_meta = normalize_posix_path(trimmed);
    if norm_meta.is_empty() || norm_meta == "/" {
        return Ok(None);
    }
    let includes = alpine_small_metadata_includes(&norm_meta);
    if let Err(err) = repo.restore(snapshot, staging, &includes) {
        if is_fatal_restic_repo_error(&err) {
            return Err(err);
        }
        warn!(
            meta_dir = %norm_meta,
            error = %err,
            "metadata restore attempt failed; continuing discovery"
        );
        return Ok(None);
    }

    let parse_system_json = |file: &Path| -> Option<SystemInfo> {
        let raw = fs::read_to_string(file).ok()?;
        match serde_json::from_str::<SystemInfo>(&raw) {
            Ok(info) => Some(info),
            Err(err) => {
                warn!(
                    path = %file.display(),
                    error = %err,
                    "candidate system.json did not match alpine-vault SystemInfo schema; skipping candidate"
                );
                None
            }
        }
    };

    let candidate_dir = join_snapshot_rel_path(staging, &norm_meta)?;
    let candidate_file = candidate_dir.join("system.json");
    let candidate_manifest = candidate_dir.join("manifest.json");
    if candidate_file.is_file() && candidate_manifest.is_file() {
        if let Some(info) = parse_system_json(&candidate_file) {
            return Ok(Some((info, candidate_dir, norm_meta)));
        }
    }
    let direct_file = staging.join("system.json");
    if direct_file.is_file() {
        if let Some(info) = parse_system_json(&direct_file) {
            return Ok(Some((info, staging.to_path_buf(), norm_meta)));
        }
    }
    if candidate_file.is_file() {
        // Fallback when legacy snapshot only has system.json without manifest.json.
        if let Some(info) = parse_system_json(&candidate_file) {
            return Ok(Some((info, candidate_dir, norm_meta)));
        }
    }
    Ok(None)
}

#[cfg(test)]
fn resolve_and_load_system_info(
    repo: &ResticRepo<'_>,
    snapshot: &str,
    host: Option<&str>,
    meta_dir: &str,
    staging: &Path,
) -> Result<(SystemInfo, PathBuf, String)> {
    resolve_and_load_system_info_with_tag(repo, snapshot, host, meta_dir, staging, None, false)
}

fn resolve_and_load_system_info_with_tag(
    repo: &ResticRepo<'_>,
    snapshot: &str,
    host: Option<&str>,
    meta_dir: &str,
    staging: &Path,
    cached_meta_dir_tag: Option<&str>,
    tag_already_resolved: bool,
) -> Result<(SystemInfo, PathBuf, String)> {
    let mut tried = BTreeSet::new();
    let trimmed_meta = meta_dir.trim();
    let explicit_norm = (!trimmed_meta.is_empty() && trimmed_meta.starts_with('/'))
        .then(|| normalize_posix_path(trimmed_meta));
    let is_custom_explicit = explicit_norm
        .as_deref()
        .is_some_and(|p| p != DEFAULT_META_DIR);

    // 1. Custom explicit --meta-dir (overrides tag & default)
    if is_custom_explicit {
        if let Some(ref norm) = explicit_norm {
            if tried.insert(norm.clone()) {
                if let Some(found) = try_restore_and_load_system_info(repo, snapshot, norm, staging)?
                {
                    return Ok(found);
                }
            }
        }
    }

    // 2. O(1) snapshot tag `meta_dir:<path>` — reuses tag from initial snapshot resolution when
    //    available (L4) and is checked BEFORE default `/var/backups/alpine-vault/meta`.
    let tagged_meta = if tag_already_resolved {
        cached_meta_dir_tag.map(ToString::to_string)
    } else {
        repo.snapshot_meta_dir_tag_checked(snapshot, host)?
    };
    if let Some(tagged_meta) = tagged_meta {
        if tagged_meta.trim().starts_with('/') {
            let norm = normalize_posix_path(&tagged_meta);
            if tried.insert(norm.clone()) {
                if let Some(found) =
                    try_restore_and_load_system_info(repo, snapshot, &norm, staging)?
                {
                    return Ok(found);
                }
            }
        }
    }

    // 3. Default meta_dir (when not already tried above)
    if let Some(ref norm) = explicit_norm {
        if tried.insert(norm.clone()) {
            if let Some(found) = try_restore_and_load_system_info(repo, snapshot, norm, staging)? {
                return Ok(found);
            }
        }
    }

    // 4. Prefer `restic find` on `system.json` first (far rarer than `manifest.json`, which
    //    appears in every PWA/Node/Chrome directory and can overflow the 16 MiB JSON cap — C14),
    //    falling back to multi-pattern `manifest.json` + `system.json`.
    let mut find_candidates: Vec<String> = Vec::new();
    match repo.find_paths_multi(snapshot, &["system.json"]) {
        Ok(matches) => {
            for p in &matches {
                let norm = normalize_posix_path(p);
                if let Some(dir) = norm.strip_suffix("/system.json") {
                    if !dir.is_empty() && !find_candidates.iter().any(|d| d == dir) {
                        find_candidates.push(dir.to_string());
                    }
                }
            }
        }
        Err(err) if is_fatal_restic_repo_error(&err) => return Err(err),
        Err(_) => {}
    }
    if find_candidates.is_empty() {
        let mut found_paths = Vec::new();
        match repo.find_paths_multi(snapshot, &["manifest.json", "system.json"]) {
            Ok(matches) => found_paths.extend(matches),
            Err(err) if is_fatal_restic_repo_error(&err) => return Err(err),
            Err(_) => {}
        }
        find_candidates = find_all_meta_dirs_with_markers(&found_paths);
    }
    for candidate in find_candidates {
        let norm = normalize_posix_path(&candidate);
        if tried.insert(norm.clone()) {
            if let Some(found) = try_restore_and_load_system_info(repo, snapshot, &norm, staging)? {
                return Ok(found);
            }
        }
    }

    // 5. Final fallback: O(1) streaming `restic ls` filtered to metadata marker suffixes
    let paths = repo
        .ls_meta_marker_paths(snapshot)
        .context("failed to list snapshot paths while searching for alpine-vault metadata")?;
    for candidate in find_all_meta_dirs_with_markers(&paths) {
        let norm = normalize_posix_path(&candidate);
        if tried.insert(norm.clone()) {
            if let Some(found) = try_restore_and_load_system_info(repo, snapshot, &norm, staging)? {
                return Ok(found);
            }
        }
    }

    bail!(
        "could not find a metadata directory containing both `system.json` and `manifest.json` \
         in snapshot '{snapshot}' (checked meta_dir '{meta_dir}', snapshot tags, `restic find`, and `restic ls`)"
    )
}

fn resolve_device_uuid_via_blkid(runner: &dyn CommandRunner, dev: &str) -> Option<String> {
    let clean_dev = strip_findmnt_subvol_suffix(dev);
    if !clean_dev.starts_with("/dev/") {
        return None;
    }
    let from_util_linux = runner
        .run(
            &CommandSpec::new("blkid")
                .args(["-s", "UUID", "-o", "value", clean_dev])
                .timeout_secs(30),
        )
        .ok()
        .filter(|blk| blk.success())
        .and_then(|blk| {
            let trimmed = blk.stdout.trim();
            if trimmed.is_empty() {
                None
            } else if !trimmed.contains('=') && !trimmed.contains(char::is_whitespace) {
                Some(trimmed.to_string())
            } else {
                parse_busybox_blkid_uuid_for_device(trimmed, clean_dev)
            }
        });

    from_util_linux.or_else(|| {
        runner
            .run(&CommandSpec::new("blkid").arg(clean_dev).timeout_secs(30))
            .ok()
            .filter(|blk| blk.success())
            .and_then(|blk| parse_busybox_blkid_uuid_for_device(&blk.stdout, clean_dev))
    })
}

fn resolve_missing_uuids_via_blkid(
    runner: &dyn CommandRunner,
    sources: &HashMap<String, String>,
    uuids: &mut HashMap<String, String>,
) {
    for (mountpoint, dev) in sources {
        if uuids.contains_key(mountpoint) {
            continue;
        }
        if let Some(uuid) = resolve_device_uuid_via_blkid(runner, dev) {
            uuids.insert(mountpoint.clone(), uuid);
        }
    }
}

/// Parses `/proc/mounts` lines under `target_root`, returning `relative_mountpoint -> fstype`
/// for block/device mounts so Alpine Live ISOs without `findmnt` can synchronize fstab fstypes
/// and detect `mkinitfs` filesystem features.
fn parse_proc_mounts_fstypes_under(proc_mounts: &str, target_root: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let norm_root = normalize_posix_path(target_root);
    if norm_root.is_empty() {
        return map;
    }

    for line in proc_mounts.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(raw_dev) = parts.next() else {
            continue;
        };
        let Some(raw_target) = parts.next() else {
            continue;
        };
        let Some(raw_fstype) = parts.next() else {
            continue;
        };
        let dev = unescape_proc_mount_field(raw_dev);
        if !dev.starts_with('/') {
            continue;
        }

        let decoded_target = unescape_proc_mount_field(raw_target);
        let norm_target = normalize_posix_path(&decoded_target);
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

        if !raw_fstype.is_empty() {
            map.insert(rel_mount, raw_fstype.to_string());
        }
    }

    map
}

/// Extracts a non-root Btrfs subvolume name from a `findmnt -no SOURCE` bracket suffix
/// (e.g. `"/dev/sda2[/@]"` -> `Some("@")`, `"/dev/sda2[/@home]"` -> `Some("@home")`).
fn extract_findmnt_btrfs_subvol(source: &str) -> Option<String> {
    let trimmed = source.trim();
    if !trimmed.ends_with(']') {
        return None;
    }
    let idx = trimmed.rfind('[')?;
    let inner = trimmed[idx + 1..trimmed.len() - 1].trim();
    let cleaned = inner.trim_start_matches('/');
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

/// Parses active Btrfs `subvol=<val>` mount options under `target_root` from `/proc/mounts`.
fn parse_proc_mounts_btrfs_subvols_under(
    proc_mounts: &str,
    target_root: &str,
) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let norm_root = normalize_posix_path(target_root);
    for line in proc_mounts.lines() {
        let mut parts = line.split_whitespace();
        let (Some(_dev), Some(raw_mp), Some(fstype), Some(opts)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if !fstype.eq_ignore_ascii_case("btrfs") {
            continue;
        }
        let mp = crate::platform::unescape_proc_mount_field(raw_mp);
        let rel = if mp == norm_root {
            "/".to_string()
        } else if let Some(suffix) = mp.strip_prefix(&format!("{norm_root}/")) {
            format!("/{suffix}")
        } else {
            continue;
        };
        for tok in opts.split(',') {
            if let Some(sv) = tok.trim().strip_prefix("subvol=") {
                let cleaned = sv.trim().trim_start_matches('/');
                // Record `""` for top-level `subvol=/` so callers distinguish explicitly observed
                // top-level Btrfs mounts from absent subvol metadata (R2-C2).
                map.insert(rel.clone(), cleaned.to_string());
                break;
            }
        }
    }
    map
}

/// Detects stale chroot virtual bind mounts left under `target_root` (e.g. from a prior SIGKILL/OOM
/// crash during bootloader repair) so `restic restore` can never extract into the Live ISO's live
/// `/dev`, `/proc`, `/sys`, or `/run` (C6).
fn find_stale_chroot_mounts(proc_mounts: &str, target_root: &str) -> Vec<String> {
    let norm_root = normalize_posix_path(target_root);
    if norm_root.is_empty() || norm_root == "/" {
        return Vec::new();
    }
    let chroot_suffixes = [
        "/dev",
        "/dev/pts",
        "/proc",
        "/sys",
        "/sys/firmware/efi/efivars",
        "/run",
    ];
    let mut found = Vec::new();
    for line in proc_mounts.lines() {
        let mut parts = line.split_whitespace();
        let (Some(_dev), Some(raw_mp)) = (parts.next(), parts.next()) else {
            continue;
        };
        let mp = normalize_posix_path(&crate::platform::unescape_proc_mount_field(raw_mp));
        for suf in chroot_suffixes {
            let expected = format!("{norm_root}{suf}");
            if mp == expected && !found.contains(&mp) {
                found.push(mp.clone());
            }
        }
    }
    found
}

fn line_contains_exact_token(line: &str, token: &str) -> bool {
    let bytes = line.as_bytes();
    let mut start = 0usize;
    while let Some(off) = line[start..].find(token) {
        let abs = start + off;
        let end = abs + token.len();
        let before_ok = abs == 0
            || bytes[abs - 1].is_ascii_whitespace()
            || matches!(bytes[abs - 1], b'"' | b'\'' | b',' | b'=');
        let after_ok = end == bytes.len()
            || bytes[end].is_ascii_whitespace()
            || matches!(bytes[end], b'"' | b'\'' | b',');
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

/// Strips stale Btrfs `subvol=`/`subvolid=` tokens from `rootflags=` on non-comment boot cmdline
/// lines (`GRUB_CMDLINE_LINUX*`, `default_kernel_opts`, or `APPEND`) when restoring onto top-level
/// Btrfs (`subvol=/`) without a named subvolume (R2-C2).
fn strip_btrfs_rootflags_in_boot_conf(conf: &str) -> String {
    if !conf.contains("rootflags=") {
        return conf.to_string();
    }
    let mut output = String::with_capacity(conf.len());
    for raw_line in conf.split_inclusive('\n') {
        let (line, ending) = split_line_and_ending(raw_line);
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') || !line.contains("rootflags=") {
            output.push_str(raw_line);
            continue;
        }
        let is_grub = trimmed.split_once('=').is_some_and(|(k, _)| {
            let key = k.trim();
            key == "GRUB_CMDLINE_LINUX_DEFAULT" || key == "GRUB_CMDLINE_LINUX"
        });
        let is_update_ext = trimmed
            .split_once('=')
            .is_some_and(|(k, _)| k.trim() == "default_kernel_opts");
        let is_append = trimmed.len() > 6
            && trimmed[..6].eq_ignore_ascii_case("APPEND")
            && trimmed.as_bytes()[6].is_ascii_whitespace();
        if is_grub || is_update_ext || is_append {
            output.push_str(&strip_btrfs_subvol_rootflags_in_line(line));
            output.push_str(ending);
        } else {
            output.push_str(raw_line);
        }
    }
    output
}

/// Ensures `rootflags=subvol=<subvol>` is present on non-comment boot cmdline lines
/// (`GRUB_CMDLINE_LINUX*`, `default_kernel_opts`, or `APPEND`) when restoring `/` onto a Btrfs
/// subvolume (C2).
fn ensure_btrfs_rootflags_subvol(conf: &str, subvol: &str) -> String {
    let sv = subvol.trim().trim_start_matches('/');
    if sv.is_empty() {
        return conf.to_string();
    }
    let target_token = format!("rootflags=subvol={sv}");
    let mut output = String::with_capacity(conf.len() + 32);
    for raw_line in conf.split_inclusive('\n') {
        let (line, ending) = split_line_and_ending(raw_line);
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            output.push_str(raw_line);
            continue;
        }
        let is_grub = trimmed.split_once('=').is_some_and(|(k, _)| {
            let key = k.trim();
            key == "GRUB_CMDLINE_LINUX_DEFAULT" || key == "GRUB_CMDLINE_LINUX"
        });
        let is_update_ext = trimmed
            .split_once('=')
            .is_some_and(|(k, _)| k.trim() == "default_kernel_opts");
        let is_append = trimmed.len() > 6
            && trimmed[..6].eq_ignore_ascii_case("APPEND")
            && trimmed.as_bytes()[6].is_ascii_whitespace();
        if !is_grub && !is_update_ext && !is_append {
            output.push_str(raw_line);
            continue;
        }
        if line_contains_exact_token(line, &target_token) {
            output.push_str(raw_line);
            continue;
        }
        // Strip any stale btrfs subvol/subvolid options first (preserving compress=zstd/ssd), then inject `rootflags=subvol=<sv>`.
        let cleaned = if line.contains("rootflags=") {
            strip_btrfs_subvol_rootflags_in_line(line)
        } else {
            line.to_string()
        };
        let injected = if is_append {
            format!("{cleaned} {target_token}")
        } else if let Some(eq_idx) = cleaned.find('=') {
            let lhs = &cleaned[..=eq_idx];
            let rhs = cleaned[eq_idx + 1..].trim_end();
            let rhs_trim = rhs.trim_start();
            if let Some(quote) = rhs_trim.chars().next().filter(|&c| c == '"' || c == '\'') {
                if let Some(close_rel) = rhs_trim[1..].rfind(quote) {
                    let inner = &rhs_trim[1..1 + close_rel];
                    let trailing = &rhs_trim[1 + close_rel + 1..];
                    let sep = if inner.trim().is_empty() || inner.ends_with(' ') {
                        ""
                    } else {
                        " "
                    };
                    format!("{lhs}{quote}{inner}{sep}{target_token}{quote}{trailing}")
                } else {
                    format!("{cleaned} {target_token}")
                }
            } else if rhs_trim.is_empty() {
                format!("{lhs}\"{target_token}\"")
            } else {
                format!("{lhs}\"{rhs_trim} {target_token}\"")
            }
        } else {
            format!("{cleaned} {target_token}")
        };
        output.push_str(&injected);
        output.push_str(ending);
    }
    output
}

struct TargetMounts {
    uuids: HashMap<String, String>,
    fstypes: HashMap<String, String>,
    sources: HashMap<String, String>,
    subvols: HashMap<String, String>,
    pub swap_uuids: Vec<String>,
}

fn query_target_mounts(runner: &dyn CommandRunner, target: &Path) -> TargetMounts {
    let target_match = path_for_mount_match(target);
    let mut uuids = HashMap::new();
    let mut fstypes = HashMap::new();
    let mut sources = HashMap::new();
    let mut subvols = HashMap::new();
    let mut findmnt_worked = false;

    if let Ok(out) = runner.run(
        &CommandSpec::new("findmnt")
            .args(["-rno", "TARGET,UUID"])
            .timeout_secs(30),
    ) {
        if out.success() {
            findmnt_worked = true;
            uuids.extend(parse_findmnt_pairs(&out.stdout, &target_match));
        }
    }

    if let Ok(out) = runner.run(
        &CommandSpec::new("findmnt")
            .args(["-rno", "TARGET,SOURCE"])
            .timeout_secs(30),
    ) {
        if out.success() {
            findmnt_worked = true;
            subvols.extend(parse_findmnt_btrfs_subvols(&out.stdout, &target_match));
            sources.extend(parse_findmnt_pairs(&out.stdout, &target_match));
            resolve_missing_uuids_via_blkid(runner, &sources, &mut uuids);
        }
    }

    if let Ok(out) = runner.run(
        &CommandSpec::new("findmnt")
            .args(["-rno", "TARGET,FSTYPE"])
            .timeout_secs(30),
    ) {
        if out.success() {
            findmnt_worked = true;
            fstypes.extend(parse_findmnt_pairs(&out.stdout, &target_match));
        }
    }

    // Fallback for minimal Alpine Live ISOs where `findmnt` is not installed, and also capture
    // active Btrfs `subvol=` options from `/proc/mounts` (including top-level `subvol=/` -> `""`).
    let need_proc_subvols = fstypes.values().any(|f| f.eq_ignore_ascii_case("btrfs")) && subvols.is_empty();
    if !findmnt_worked || uuids.is_empty() || fstypes.is_empty() || sources.is_empty() || need_proc_subvols {
        if let Ok(proc_mounts) = fs::read_to_string("/proc/mounts") {
            let proc_sources = parse_proc_mounts_under(&proc_mounts, &target_match);
            for (k, v) in proc_sources {
                sources.entry(k).or_insert(v);
            }
            let proc_fstypes = parse_proc_mounts_fstypes_under(&proc_mounts, &target_match);
            for (k, v) in proc_fstypes {
                fstypes.entry(k).or_insert(v);
            }
            for (k, v) in parse_proc_mounts_btrfs_subvols_under(&proc_mounts, &target_match) {
                subvols.entry(k).or_insert(v);
            }
            resolve_missing_uuids_via_blkid(runner, &sources, &mut uuids);
        }
    }
    // For any target mount observed as `btrfs` without a `[/@subvol]` bracket or `/proc/mounts`
    // `subvol=` entry, explicitly record `""` (top-level `subvol=/`) so stale `subvol=@` options
    // from the source snapshot are stripped from `/etc/fstab` and boot configs (R2-C2).
    for (mp, fs_name) in &fstypes {
        if fs_name.eq_ignore_ascii_case("btrfs") {
            subvols.entry(mp.clone()).or_default();
        }
    }

    // Resolve all unique active swap partition UUIDs from /proc/swaps (in order) so multi-swap
    // fstab entries receive distinct UUIDs instead of duplicating the first one.
    let mut swap_uuids = Vec::new();
    if let Ok(proc_swaps) = fs::read_to_string("/proc/swaps") {
        for swap_dev in parse_proc_swaps_devices(&proc_swaps) {
            if let Some(swap_uuid) = resolve_device_uuid_via_blkid(runner, &swap_dev) {
                if !swap_uuids.contains(&swap_uuid) {
                    swap_uuids.push(swap_uuid);
                }
            }
        }
    }
    if let Some(first_swap) = swap_uuids.first() {
        uuids
            .entry("swap".to_string())
            .or_insert_with(|| first_swap.clone());
    }

    TargetMounts {
        uuids,
        fstypes,
        sources,
        subvols,
        swap_uuids,
    }
}

fn is_target_active_mountpoint(
    runner: &dyn CommandRunner,
    target: &Path,
    mount_uuids: &HashMap<String, String>,
) -> bool {
    if mount_uuids.contains_key("/") {
        return true;
    }

    let target_match = path_for_mount_match(target);
    if let Ok(proc_mounts) = fs::read_to_string("/proc/mounts") {
        if parse_proc_mounts_under(&proc_mounts, &target_match).contains_key("/") {
            return true;
        }
    }

    let target_str = target.to_string_lossy().into_owned();
    runner
        .run(
            &CommandSpec::new("mountpoint")
                .args(["-q", &target_str])
                .timeout_secs(30),
        )
        .map(|o| o.success())
        .unwrap_or(false)
}

fn compare_kernel_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let mut parts_a = a.split(['.', '-', '_']);
    let mut parts_b = b.split(['.', '-', '_']);
    loop {
        match (parts_a.next(), parts_b.next()) {
            (Some(pa), Some(pb)) => {
                let ord = match (pa.parse::<u64>(), pb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    _ => pa.cmp(pb),
                };
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (None, None) => return a.cmp(b),
        }
    }
}

fn enumerate_installed_kernel_versions(target: &Path) -> Vec<String> {
    let modules_dir = target.join("lib").join("modules");
    let mut valid_versions = Vec::new();
    let mut fallback_versions = Vec::new();
    if let Ok(entries) = fs::read_dir(&modules_dir) {
        for entry in entries.flatten() {
            if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !name.is_empty() && !name.starts_with('.') {
                    let entry_path = entry.path();
                    // H5: Prefer directories containing actual kernel modules (`kernel/` or
                    // `modules.dep`) so stale empty directories from old kernels never break
                    // `mkinitfs`; fall back to all non-hidden subdirs if none have markers.
                    if entry_path.join("kernel").is_dir() || entry_path.join("modules.dep").is_file()
                    {
                        valid_versions.push(name);
                    } else {
                        fallback_versions.push(name);
                    }
                }
            }
        }
    }
    let mut versions = if !valid_versions.is_empty() {
        valid_versions
    } else {
        fallback_versions
    };
    // H5: Sort numerically so the newest kernel runs `mkinitfs` last (writing the newest initramfs).
    versions.sort_by(|a, b| compare_kernel_versions(a, b));
    versions.dedup();
    versions
}

fn run_checked_chroot(runner: &dyn CommandRunner, target: &Path, args: &[&str]) -> Result<()> {
    let target_str = target.to_string_lossy().into_owned();
    let mut cmd_args = Vec::with_capacity(args.len() + 1);
    cmd_args.push(target_str.as_str());
    cmd_args.extend_from_slice(args);

    let spec = CommandSpec::new("chroot")
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .args(cmd_args.iter().copied())
        .timeout_secs(600);
    let out = runner.run(&spec).with_context(|| {
        format!(
            "failed to execute `chroot {} {}`",
            target_str,
            args.join(" ")
        )
    })?;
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
    target: &Path,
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

    let has_extlinux = target.join("boot/extlinux.conf").exists()
        || target.join("boot/syslinux/extlinux.conf").exists()
        || target.join("etc/update-extlinux.conf").exists();
    let has_grub = target.join("boot/grub/grub.cfg").exists()
        || target.join("etc/default/grub").exists()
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
                    target.display()
                );
            }
        }
    };

    // M6 / C8: Reject BIOS-only extlinux whenever UEFI firmware is active, including legacy
    // snapshots whose metadata had unknown/missing bootloader kind and fell back to file detection.
    if is_uefi && choice == BootloaderChoice::Extlinux {
        bail!(
            "UEFI firmware or EFI System Partition was detected, but BIOS-only 'extlinux' bootloader was resolved; \
             extlinux cannot be installed onto a UEFI EFI System Partition (boot in BIOS mode, omit --efi-dir and unmount /boot/efi, \
             or use --skip-bootloader to migrate to UEFI GRUB manually)"
        );
    }

    Ok((choice, is_uefi))
}

fn resolve_efi_chroot_path(opts: &AlpineRestoreOptions, canonical_target: &Path) -> String {
    let Some(ref efi_dir) = opts.efi_dir else {
        return "/boot/efi".to_string();
    };
    let efi_canon = fs::canonicalize(efi_dir).unwrap_or_else(|_| efi_dir.clone());
    let efi_norm = path_for_mount_match(&efi_canon);
    let target_norm = path_for_mount_match(canonical_target);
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

fn detect_bus_features_for_block_name(raw: &str) -> &'static [&'static str] {
    let name = strip_findmnt_subvol_suffix(raw);
    let name = name.strip_prefix("/dev/").unwrap_or(name);
    if name.starts_with("nvme") {
        &["nvme"]
    } else if name.starts_with("vd") {
        &["virtio"]
    } else if name.starts_with("xvd") {
        &["scsi", "virtio"]
    } else if name.starts_with("hd") {
        &["ata"]
    } else if name.starts_with("mmcblk") {
        &["mmc"]
    } else if name.starts_with("sd") {
        // SATA/AHCI, SCSI, and USB mass storage disks all appear as /dev/sd*.
        &["scsi", "ata", "usb"]
    } else {
        &[]
    }
}

fn push_unique_feature(features: &mut Vec<&'static str>, feat: &'static str) {
    if !features.contains(&feat) {
        features.push(feat);
    }
}

fn alpine_package_hint_for_mkinitfs_feature(feat: &str) -> &'static str {
    match feat {
        "btrfs" => "btrfs-progs",
        "xfs" => "xfsprogs",
        "lvm" => "lvm2",
        "cryptsetup" => "cryptsetup",
        "raid" => "mdadm",
        "f2fs" => "f2fs-tools",
        "ext4" => "e2fsprogs",
        _ => "mkinitfs",
    }
}

fn filter_available_mkinitfs_features(
    target: &Path,
    missing_features: &[String],
) -> (Vec<String>, Vec<String>) {
    let etc_dir = target.join("etc").join("mkinitfs").join("features.d");
    let usr_dir = target
        .join("usr")
        .join("share")
        .join("mkinitfs")
        .join("features.d");
    if !etc_dir.is_dir() && !usr_dir.is_dir() {
        return (missing_features.to_vec(), Vec::new());
    }
    let mut available = Vec::with_capacity(missing_features.len());
    let mut warnings = Vec::new();
    for feat in missing_features {
        let files_name = format!("{feat}.files");
        let modules_name = format!("{feat}.modules");
        let found_in_etc = etc_dir.is_dir()
            && (etc_dir.join(&files_name).exists() || etc_dir.join(&modules_name).exists());
        let found_in_usr = usr_dir.is_dir()
            && (usr_dir.join(&files_name).exists() || usr_dir.join(&modules_name).exists());
        if found_in_etc || found_in_usr {
            available.push(feat.clone());
        } else {
            let pkg = alpine_package_hint_for_mkinitfs_feature(feat);
            warnings.push(format!(
                "warning: mkinitfs feature '{feat}' is not installed in /etc/mkinitfs/features.d or \
                 /usr/share/mkinitfs/features.d; skipped adding it to /etc/mkinitfs/mkinitfs.conf \
                 (install '{pkg}' inside chroot via `apk add {pkg}`, add '{feat}' to \
                 /etc/mkinitfs/mkinitfs.conf, and re-run `mkinitfs`)"
            ));
        }
    }
    (available, warnings)
}

/// Inspects Linux `/sys/block/<dev>/dm/uuid` and recursively traverses `<dev>/slaves/*`
/// to reliably detect `lvm` (`LVM-*`), `cryptsetup` (`CRYPT-*`), and `raid` (`md*` including
/// partitioned `md*p*` slaves) even when `/` is mounted via `/dev/<vg>/<lv>`, `/dev/dm-*`,
/// or `/dev/md*` layered with LUKS/LVM (H14b).
#[cfg(any(test, target_os = "linux"))]
fn infer_dm_features_from_sys_block(sys_block_root: &Path, root_dev_name: &str) -> Vec<&'static str> {
    let mut features: Vec<&'static str> = Vec::new();
    let mut visited = BTreeSet::new();
    let mut stack = vec![root_dev_name.to_string()];

    while let Some(raw_cur) = stack.pop() {
        let cur = if let Some(parent) = strip_partition_suffix(&format!("/dev/{raw_cur}")) {
            parent
                .strip_prefix("/dev/")
                .unwrap_or(&raw_cur)
                .to_string()
        } else {
            raw_cur
        };
        if cur.is_empty() || !visited.insert(cur.clone()) {
            continue;
        }
        if cur.starts_with("md") {
            push_unique_feature(&mut features, "raid");
        }
        let dev_dir = sys_block_root.join(&cur);
        if let Ok(dm_uuid) = fs::read_to_string(dev_dir.join("dm").join("uuid")) {
            let upper = dm_uuid.trim().to_ascii_uppercase();
            if upper.starts_with("LVM-") {
                push_unique_feature(&mut features, "lvm");
            } else if upper.starts_with("CRYPT-") {
                push_unique_feature(&mut features, "cryptsetup");
            }
        }
        if let Ok(rd) = fs::read_dir(dev_dir.join("slaves")) {
            for entry in rd.flatten() {
                let slave = entry.file_name().to_string_lossy().into_owned();
                if slave.starts_with("dm-") || slave.starts_with("md") {
                    stack.push(slave);
                }
            }
        }
    }

    features
}

#[cfg(test)]
fn infer_mkinitfs_features(
    mount_sources: &HashMap<String, String>,
    mount_fstypes: &HashMap<String, String>,
    sys_block_names: &[String],
    crypttab_content: Option<&str>,
    boot_configs: &[&str],
    has_etc_lvm: bool,
) -> Vec<&'static str> {
    infer_mkinitfs_features_with_dm(
        mount_sources,
        mount_fstypes,
        sys_block_names,
        crypttab_content,
        boot_configs,
        has_etc_lvm,
        &[],
    )
}

fn infer_mkinitfs_features_with_dm(
    mount_sources: &HashMap<String, String>,
    mount_fstypes: &HashMap<String, String>,
    sys_block_names: &[String],
    crypttab_content: Option<&str>,
    boot_configs: &[&str],
    has_etc_lvm: bool,
    dm_sysfs_features: &[&'static str],
) -> Vec<&'static str> {
    let mut required_features: Vec<&'static str> = Vec::new();

    // Physical storage bus features: scan ALL mount sources AND /sys/block entries independently
    // so logical layers (/dev/mapper/*, /dev/md*, /dev/<vg>/<lv>, /dev/dm-*) never mask underlying buses.
    for dev in mount_sources.values() {
        for &bus in detect_bus_features_for_block_name(dev) {
            push_unique_feature(&mut required_features, bus);
        }
    }
    for blk_name in sys_block_names {
        for &bus in detect_bus_features_for_block_name(blk_name) {
            push_unique_feature(&mut required_features, bus);
        }
    }

    // Authoritative device-mapper sysfs features (`LVM-*` / `CRYPT-*` across stacked dm slaves).
    for &feat in dm_sysfs_features {
        push_unique_feature(&mut required_features, feat);
    }

    // Logical storage stack features (independent of physical bus detection).
    if let Some(root_dev_raw) = mount_sources.get("/") {
        let root_dev = strip_findmnt_subvol_suffix(root_dev_raw);
        if let Some(mapper_name) = root_dev.strip_prefix("/dev/mapper/") {
            let lower_name = mapper_name.to_ascii_lowercase();
            let looks_like_luks = lower_name == "root"
                || lower_name.contains("crypt")
                || lower_name.contains("luks");
            if looks_like_luks {
                push_unique_feature(&mut required_features, "cryptsetup");
            }
            // Only push `lvm` when `/etc/lvm` is present on target OR the mapper name looks like a
            // VG-LV pair (`-` separator) and is NOT a pure LUKS mapping.
            if has_etc_lvm || (mapper_name.contains('-') && !looks_like_luks) {
                push_unique_feature(&mut required_features, "lvm");
            }
        }
        if root_dev.starts_with("/dev/md") {
            push_unique_feature(&mut required_features, "raid");
        }
    }
    if let Some(crypttab) = crypttab_content {
        let has_active_crypttab = crypttab.lines().any(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with('#')
        });
        if has_active_crypttab {
            push_unique_feature(&mut required_features, "cryptsetup");
        }
    }
    let has_crypt_boot_param = boot_configs.iter().any(|conf| {
        conf.lines().any(|line| {
            let trimmed = line.trim();
            !trimmed.starts_with('#')
                && (trimmed.contains("cryptroot=") || trimmed.contains("cryptdm="))
        })
    });
    if has_crypt_boot_param {
        push_unique_feature(&mut required_features, "cryptsetup");
    }

    // Root filesystem feature.
    if let Some(root_fs) = mount_fstypes.get("/") {
        match root_fs.to_ascii_lowercase().as_str() {
            "btrfs" => push_unique_feature(&mut required_features, "btrfs"),
            "xfs" => push_unique_feature(&mut required_features, "xfs"),
            "ext4" | "ext3" | "ext2" => push_unique_feature(&mut required_features, "ext4"),
            "f2fs" => push_unique_feature(&mut required_features, "f2fs"),
            _ => {}
        }
    }

    required_features
}

fn verify_grub_target_dir(target: &Path, grub_target: &str) -> Result<()> {
    let grub_lib = target.join("usr").join("lib").join("grub");
    if grub_lib.is_dir() && !grub_lib.join(grub_target).is_dir() {
        bail!(
            "GRUB target directory '/usr/lib/grub/{grub_target}' is missing in target system; \
             install the matching package inside chroot (e.g. 'apk add grub-efi' or 'apk add grub-bios') \
             or pass --skip-bootloader"
        );
    }
    Ok(())
}

fn push_unique_notes(dest: &mut Vec<String>, notes: Vec<String>) {
    for note in notes {
        if !dest.contains(&note) {
            dest.push(note);
        }
    }
}

fn update_default_grub_for_target(
    target: &Path,
    mount_uuids: &HashMap<String, String>,
    mount_fstypes: &HashMap<String, String>,
    mount_subvols: &HashMap<String, String>,
    cryptroot_uuid: Option<&str>,
    resume_uuid: Option<&str>,
    fstab_notes: &mut Vec<String>,
) -> Result<()> {
    // H3: Confine `/etc/default/grub` resolution inside `target` so absolute symlinks in a
    // snapshot never read or modify the Live ISO host's `/etc/default/grub`.
    let default_grub_path = resolve_path_confined_under_root(target, "/etc/default/grub")?;
    if !default_grub_path.is_file() {
        return Ok(());
    }
    let original = fs::read_to_string(&default_grub_path)
        .with_context(|| format!("failed to read '{}'", default_grub_path.display()))?;
    let mut updated = original.clone();
    let root_uuid = mount_uuids.get("/").map(String::as_str);
    let root_fs = mount_fstypes.get("/").map(String::as_str);
    if root_uuid.is_some() || root_fs.is_some() {
        let after_root_and_fs =
            rewrite_default_grub_root_and_fstype(&updated, root_uuid, root_fs);
        if after_root_and_fs != updated {
            updated = after_root_and_fs;
            match (root_uuid, root_fs) {
                (Some(uuid), Some(fs)) => fstab_notes.push(format!(
                    "updated /etc/default/grub for root UUID={uuid} and filesystem '{fs}'"
                )),
                (Some(uuid), None) => fstab_notes.push(format!(
                    "updated /etc/default/grub for root UUID={uuid}"
                )),
                (None, Some(fs)) => fstab_notes.push(format!(
                    "updated /etc/default/grub for root filesystem '{fs}'"
                )),
                (None, None) => {}
            }
        }
    }
    if root_fs.is_some_and(|fs| fs.eq_ignore_ascii_case("btrfs")) {
        if let Some(raw_subvol) = mount_subvols.get("/") {
            let sv = raw_subvol.trim().trim_start_matches('/');
            if !sv.is_empty() {
                let after_subvol = ensure_btrfs_rootflags_subvol(&updated, sv);
                if after_subvol != updated {
                    updated = after_subvol;
                    fstab_notes.push(format!(
                        "updated /etc/default/grub with rootflags=subvol={sv}"
                    ));
                }
            } else {
                let after_strip = strip_btrfs_rootflags_in_boot_conf(&updated);
                if after_strip != updated {
                    updated = after_strip;
                    fstab_notes.push(
                        "stripped stale btrfs rootflags=subvol= from /etc/default/grub (target mounted at top-level subvol=/)"
                            .to_string(),
                    );
                }
            }
        }
    }
    let (after_extra, extra_notes) =
        rewrite_boot_cmdline_extra_uuids(&updated, cryptroot_uuid, resume_uuid);
    updated = after_extra;
    push_unique_notes(fstab_notes, extra_notes);

    if updated != original {
        fs::write(&default_grub_path, updated)
            .with_context(|| format!("failed to write '{}'", default_grub_path.display()))?;
    }
    Ok(())
}

fn is_remote_restic_repo_uri(path: &str) -> bool {
    let trimmed = path.trim();
    if let Some((scheme, _)) = trimmed.split_once(':') {
        if scheme.len() > 1
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
        {
            return true;
        }
    }
    false
}

fn resolve_path_mount_source(runner: &dyn CommandRunner, path: &str) -> Option<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || is_remote_restic_repo_uri(trimmed) {
        return None;
    }

    let resolved = if let Ok(canon) = fs::canonicalize(Path::new(trimmed)) {
        path_for_mount_match(&canon)
    } else if trimmed.starts_with('/') {
        normalize_posix_path(trimmed)
    } else {
        let joined = std::env::current_dir().ok()?.join(trimmed);
        path_for_mount_match(&joined)
    };
    if resolved.is_empty() {
        return None;
    }

    if let Ok(out) = runner.run(
        &CommandSpec::new("findmnt")
            .args(["-no", "SOURCE", "--target", &resolved])
            .timeout_secs(30),
    ) {
        if out.success() {
            let src = strip_findmnt_subvol_suffix(out.stdout.trim());
            // M3: If `findmnt` succeeded and reported a non-block source (e.g. tmpfs/fuse/nfs),
            // return `None` immediately instead of falling through to `/proc/mounts` and matching
            // an unrelated ancestor `/dev/*` mount!
            if src.starts_with("/dev/") {
                return Some(src.to_string());
            }
            return None;
        }
    }
    if let Ok(proc_mounts) = fs::read_to_string("/proc/mounts") {
        let norm_path = normalize_posix_path(&resolved);
        // M3: Find the longest matching mountpoint across ALL mounts (including tmpfs/fuse/nfs)
        // first, then return `Some(dev)` only if THAT deepest mount is a `/dev/*` block device.
        let mut best: Option<(usize, String)> = None;
        for line in proc_mounts.lines() {
            let mut parts = line.split_whitespace();
            let Some(raw_dev) = parts.next() else {
                continue;
            };
            let Some(raw_mp) = parts.next() else {
                continue;
            };
            let dev = unescape_proc_mount_field(raw_dev);
            let mp = normalize_posix_path(&unescape_proc_mount_field(raw_mp));
            if path_is_same_or_under(&norm_path, &mp) {
                let len = mp.len();
                if best.as_ref().is_none_or(|(best_len, _)| len >= *best_len) {
                    best = Some((len, dev));
                }
            }
        }
        if let Some((_, dev)) = best {
            if dev.starts_with("/dev/") {
                return Some(dev);
            }
        }
    }
    None
}

fn check_extlinux_ext4_features(
    runner: &dyn CommandRunner,
    mount_sources: &HashMap<String, String>,
    mount_fstypes: &HashMap<String, String>,
    fstab_notes: &mut Vec<String>,
) {
    let boot_mp = if mount_sources.contains_key("/boot") || mount_fstypes.contains_key("/boot") {
        "/boot"
    } else {
        "/"
    };
    let is_ext4 = mount_fstypes
        .get(boot_mp)
        .is_some_and(|fs| fs.eq_ignore_ascii_case("ext4"));
    if !is_ext4 {
        return;
    }
    let Some(raw_dev) = mount_sources.get(boot_mp) else {
        return;
    };
    let boot_dev = strip_findmnt_subvol_suffix(raw_dev);
    if !boot_dev.starts_with("/dev/") {
        return;
    }
    let Ok(out) = runner.run(
        &CommandSpec::new("dumpe2fs")
            .args(["-h", boot_dev])
            .timeout_secs(15),
    ) else {
        return;
    };
    if !out.success() {
        return;
    }
    let mut incompatible: Vec<&str> = Vec::new();
    for line in out.stdout.lines() {
        if let Some(rest) = line.trim().strip_prefix("Filesystem features:") {
            for feat in rest.split_whitespace() {
                if matches!(feat, "64bit" | "metadata_csum_seed" | "orphan_file")
                    && !incompatible.contains(&feat)
                {
                    incompatible.push(feat);
                }
            }
        }
    }
    if !incompatible.is_empty() {
        warn!(
            device = %boot_dev,
            mountpoint = %boot_mp,
            features = ?incompatible,
            "ext4 boot filesystem has syslinux/extlinux-incompatible features"
        );
        fstab_notes.push(format!(
            "warning: ext4 filesystem on '{boot_dev}' ({boot_mp}) has syslinux/extlinux-incompatible feature(s) [{}]; \
             if extlinux fails to boot, reformat the boot/root partition with `mkfs.ext4 -O ^64bit,^orphan_file,^metadata_csum_seed`",
            incompatible.join(", ")
        ));
    }
}

fn is_dir_missing_or_empty(dir: &Path) -> bool {
    if !dir.exists() {
        return true;
    }
    match fs::read_dir(dir) {
        Ok(mut rd) => rd.next().is_none(),
        Err(_) => true,
    }
}

fn is_tar_numeric_owner_unsupported(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    let mentions_flag = lower.contains("numeric-owner");
    let mentions_option_error = lower.contains("unrecognized option")
        || lower.contains("unknown option")
        || lower.contains("invalid option")
        || lower.contains("illegal option")
        || lower.contains("usage:");
    mentions_flag && mentions_option_error
}

/// Streams 512-byte tar headers (using `Seek` to skip file payloads in O(entries) time) and
/// rejects tar-slip hazards before extracting with host `tar` as root (C5 / R2-C3 / R3-C1).
/// Returns `Ok(true)` if the archive uses a legitimate `>= 8 GiB` PAX `size` override (which
/// requires GNU `tar` and must NOT fall back to BusyBox `tar`), or `Ok(false)` otherwise.
fn validate_tar_archive_safety(tar_path: &Path) -> Result<bool> {
    use std::collections::HashSet;
    use std::io::{Read, Seek, SeekFrom};

    fn parse_tar_octal(field: &[u8]) -> Option<u64> {
        if field.first() == Some(&0x80) {
            // GNU base-256 big-endian integer (reject values exceeding u64::MAX).
            let rest = &field[1..];
            if rest.len() > 8 && rest[..rest.len() - 8].iter().any(|&b| b != 0) {
                return None;
            }
            let mut val = 0u64;
            for &b in rest {
                val = (val << 8) | u64::from(b);
            }
            return Some(val);
        }
        let s = std::str::from_utf8(field)
            .ok()?
            .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
        if s.is_empty() {
            return Some(0);
        }
        u64::from_str_radix(s, 8).ok()
    }

    fn tar_header_checksum_valid(hdr: &[u8; 512]) -> bool {
        let Some(expected) = parse_tar_octal(&hdr[148..156]) else {
            return false;
        };
        let mut unsigned_sum: u64 = 0;
        let mut signed_sum: i64 = 0;
        for (i, &b) in hdr.iter().enumerate() {
            let eff = if (148..156).contains(&i) { b' ' } else { b };
            unsigned_sum += u64::from(eff);
            signed_sum += i64::from(eff as i8);
        }
        expected == unsigned_sum || (signed_sum >= 0 && expected == signed_sum as u64)
    }

    fn cstr_from_field(field: &[u8]) -> String {
        let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
        String::from_utf8_lossy(&field[..end]).into_owned()
    }

    fn parse_pax_records(data: &[u8]) -> (Option<String>, Option<String>, Option<u64>) {
        let mut path = None;
        let mut linkpath = None;
        let mut size = None;
        let mut pos = 0usize;
        while pos < data.len() {
            let Some(sp_off) = data[pos..].iter().position(|&b| b == b' ') else {
                break;
            };
            let len_str = std::str::from_utf8(&data[pos..pos + sp_off]).unwrap_or("");
            let Ok(rec_len) = len_str.parse::<usize>() else {
                break;
            };
            if rec_len <= sp_off + 1 || pos + rec_len > data.len() {
                break;
            }
            let record = &data[pos + sp_off + 1..pos + rec_len];
            let trimmed = record.strip_suffix(b"\n").unwrap_or(record);
            if let Some(eq_off) = trimmed.iter().position(|&b| b == b'=') {
                let key = &trimmed[..eq_off];
                let val = String::from_utf8_lossy(&trimmed[eq_off + 1..]).into_owned();
                if key == b"path" {
                    path = Some(val);
                } else if key == b"linkpath" {
                    linkpath = Some(val);
                } else if key == b"size" {
                    if let Ok(parsed_size) = val.trim().parse::<u64>() {
                        size = Some(parsed_size);
                    }
                }
            }
            pos += rec_len;
        }
        (path, linkpath, size)
    }

    fn normalize_tar_member_path(raw: &str) -> Result<String> {
        if raw.starts_with('/') {
            bail!("tar archive member '{raw}' uses an absolute path");
        }
        let mut parts: Vec<&str> = Vec::new();
        for seg in raw.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                bail!("tar archive member '{raw}' contains parent directory traversal ('..')");
            }
            parts.push(seg);
        }
        Ok(parts.join("/"))
    }

    fn path_traverses_symlink(
        norm_path: &str,
        seen_symlinks: &HashSet<String>,
        allow_exact_leaf: bool,
    ) -> Option<String> {
        if seen_symlinks.is_empty() || norm_path.is_empty() {
            return None;
        }
        let mut prefix = String::new();
        let segs: Vec<&str> = norm_path.split('/').collect();
        for (idx, seg) in segs.iter().enumerate() {
            if idx > 0 {
                prefix.push('/');
            }
            prefix.push_str(seg);
            let is_leaf = idx + 1 == segs.len();
            if (!is_leaf || !allow_exact_leaf) && seen_symlinks.contains(&prefix) {
                return Some(prefix);
            }
        }
        None
    }

    let mut file = fs::File::open(tar_path)
        .with_context(|| format!("failed to open tar archive '{}'", tar_path.display()))?;
    let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    if file_len < 512 {
        bail!(
            "refusing Docker volume archive '{}': file is smaller than a 512-byte uncompressed tar header ({file_len} bytes)",
            tar_path.display()
        );
    }

    let mut hdr = [0u8; 512];
    let mut pending_pax_path: Option<String> = None;
    let mut pending_pax_link: Option<String> = None;
    let mut pending_pax_size: Option<u64> = None;
    let mut pending_gnu_longname: Option<String> = None;
    let mut pending_gnu_longlink: Option<String> = None;
    let mut seen_symlinks: HashSet<String> = HashSet::new();
    let mut first_block = true;
    let mut consecutive_zero_blocks: u8 = 0;
    let mut saw_pax_size_override = false;
    const USTAR_MAX_OCTAL_SIZE: u64 = 0o77_777_777_777; // 8 GiB - 1

    loop {
        match file.read_exact(&mut hdr) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(err) => {
                return Err(anyhow::Error::new(err).context(format!(
                    "failed to read tar header in '{}'",
                    tar_path.display()
                )));
            }
        }
        // R3-C1: Require TWO consecutive 512-byte zero blocks for EOF (matching BusyBox `tar`
        // `get_header_tar.c`) so malicious headers hidden after a single zero block cannot bypass
        // pre-validation.
        if hdr.iter().all(|&b| b == 0) {
            consecutive_zero_blocks = consecutive_zero_blocks.saturating_add(1);
            if consecutive_zero_blocks >= 2 {
                break;
            }
            continue;
        }
        if consecutive_zero_blocks > 0 {
            bail!(
                "refusing Docker volume archive '{}': unexpected non-zero tar header after a zero block (potential BusyBox/GNU tar EOF parser differential)",
                tar_path.display()
            );
        }
        if !tar_header_checksum_valid(&hdr) {
            if first_block {
                let is_compressed = hdr.starts_with(&[0x1f, 0x8b])
                    || hdr.starts_with(b"BZh")
                    || hdr.starts_with(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])
                    || hdr.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]);
                if is_compressed {
                    bail!(
                        "refusing compressed Docker volume archive '{}': alpine-vault expects uncompressed tar archives so all headers can be safety-verified before root extraction",
                        tar_path.display()
                    );
                }
            }
            bail!(
                "corrupted or non-tar header checksum while pre-validating '{}'",
                tar_path.display()
            );
        }
        first_block = false;

        let hdr_size = parse_tar_octal(&hdr[124..136]).ok_or_else(|| {
            anyhow::anyhow!(
                "invalid tar entry size field while pre-validating '{}'",
                tar_path.display()
            )
        })?;
        let typeflag = hdr[156];

        if matches!(typeflag, b'x' | b'L' | b'K') {
            let padded_ext = hdr_size
                .checked_add(511)
                .map(|v| (v / 512) * 512)
                .ok_or_else(|| anyhow::anyhow!("tar extended header size overflow"))?;
            if hdr_size > 1024 * 1024 {
                bail!(
                    "tar extended header in '{}' exceeds 1 MiB safety limit",
                    tar_path.display()
                );
            }
            let mut ext_buf = vec![0u8; hdr_size as usize];
            file.read_exact(&mut ext_buf).with_context(|| {
                format!("failed to read tar extended header in '{}'", tar_path.display())
            })?;
            let rem = padded_ext.saturating_sub(hdr_size);
            if rem > 0 {
                let rem_i64 = i64::try_from(rem).context("tar extended header seek overflow")?;
                file.seek(SeekFrom::Current(rem_i64))?;
            }
            match typeflag {
                b'x' => {
                    let (p, lp, sz) = parse_pax_records(&ext_buf);
                    if p.is_some() {
                        pending_pax_path = p;
                    }
                    if lp.is_some() {
                        pending_pax_link = lp;
                    }
                    if sz.is_some() {
                        pending_pax_size = sz;
                    }
                }
                b'L' => {
                    pending_gnu_longname = Some(cstr_from_field(&ext_buf));
                }
                b'K' => {
                    pending_gnu_longlink = Some(cstr_from_field(&ext_buf));
                }
                _ => {}
            }
            continue;
        }

        // R3-C1: Only permit PAX `size` to differ from `hdr_size` for legitimate `>= 8 GiB` files
        // (`hdr_size == 0 && pax_sz > USTAR_MAX_OCTAL_SIZE`), preventing PAX size shadowing attacks
        // against BusyBox `tar` (which ignores PAX `'x'` headers).
        let size = match pending_pax_size.take() {
            Some(pax_sz) if pax_sz != hdr_size => {
                if hdr_size == 0 && pax_sz > USTAR_MAX_OCTAL_SIZE {
                    saw_pax_size_override = true;
                    pax_sz
                } else {
                    bail!(
                        "refusing Docker volume archive '{}': PAX size override ({pax_sz}) disagrees with ustar header size ({hdr_size}) on sub-8GiB entry",
                        tar_path.display()
                    );
                }
            }
            Some(pax_sz) => pax_sz,
            None => hdr_size,
        };
        let padded_size = size
            .checked_add(511)
            .map(|v| (v / 512) * 512)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "tar entry size overflow while pre-validating '{}'",
                    tar_path.display()
                )
            })?;
        let cur_pos = file.stream_position()?;
        if cur_pos.checked_add(padded_size).is_none_or(|end| end > file_len) {
            bail!(
                "tar entry payload size ({padded_size} bytes) exceeds archive length while pre-validating '{}'",
                tar_path.display()
            );
        }

        if typeflag == b'g' {
            // R2-C3: Inspect global PAX headers instead of blindly skipping them so a crafted
            // `'g'` header cannot inject global `path`, `linkpath`, or `size` defaults that bypass
            // path/link checks or desynchronize header offsets.
            if size > 1024 * 1024 {
                bail!(
                    "tar global PAX header in '{}' exceeds 1 MiB safety limit",
                    tar_path.display()
                );
            }
            if size > 0 {
                let mut ext_buf = vec![0u8; size as usize];
                file.read_exact(&mut ext_buf).with_context(|| {
                    format!(
                        "failed to read tar global PAX header in '{}'",
                        tar_path.display()
                    )
                })?;
                let (gp, glp, gsz) = parse_pax_records(&ext_buf);
                if gp.is_some() || glp.is_some() || gsz.is_some() {
                    bail!(
                        "refusing Docker volume archive '{}': global PAX header ('g') sets path/linkpath/size overrides",
                        tar_path.display()
                    );
                }
                let rem = padded_size.saturating_sub(size);
                if rem > 0 {
                    let rem_i64 =
                        i64::try_from(rem).context("tar global PAX header seek overflow")?;
                    file.seek(SeekFrom::Current(rem_i64))?;
                }
            }
            continue;
        }

        // R2-C3: Non-payload entry types (hardlink '1', symlink '2', directory '5', FIFO '6')
        // have 0 data bytes in GNU/BusyBox tar; reject non-zero `size` so hidden tar headers
        // cannot be smuggled inside skipped payload blocks.
        if matches!(typeflag, b'1' | b'2' | b'5' | b'6') && size != 0 {
            bail!(
                "refusing Docker volume archive '{}': non-regular entry (typeflag '{}') has non-zero size ({size} bytes)",
                tar_path.display(),
                typeflag as char
            );
        }

        // R3-C1: Unconditionally consume ALL path/linkname sources (PAX, GNU LongName/LongLink,
        // and ustar header) and validate EVERY non-empty candidate so a benign PAX `'x'` header
        // cannot shadow a malicious ustar/GNU path on BusyBox `tar` (which ignores PAX `'x'`).
        let pax_path = pending_pax_path.take();
        let gnu_path = pending_gnu_longname.take();
        let ustar_path = {
            let raw_name = cstr_from_field(&hdr[0..100]);
            let prefix = cstr_from_field(&hdr[345..500]);
            if prefix.is_empty() {
                raw_name
            } else {
                format!("{prefix}/{raw_name}")
            }
        };
        let pax_link = pending_pax_link.take();
        let gnu_link = pending_gnu_longlink.take();
        let ustar_link = cstr_from_field(&hdr[157..257]);

        let mut name_candidates: Vec<String> = Vec::with_capacity(3);
        for c in [pax_path, gnu_path, Some(ustar_path)].into_iter().flatten() {
            if !c.is_empty() && !name_candidates.contains(&c) {
                name_candidates.push(c);
            }
        }
        let primary_name = name_candidates
            .first()
            .cloned()
            .unwrap_or_default();

        if matches!(typeflag, b'3' | b'4') {
            bail!(
                "refusing Docker volume archive '{}': member '{primary_name}' is a character/block device node",
                tar_path.display()
            );
        }

        let mut norm_members: Vec<String> = Vec::with_capacity(name_candidates.len());
        for cand in &name_candidates {
            let norm_member = normalize_tar_member_path(cand).with_context(|| {
                format!(
                    "refusing unsafe Docker volume archive '{}'",
                    tar_path.display()
                )
            })?;
            // Reject any member whose ancestor prefix was an earlier symlink in the archive.
            if let Some(sym_prefix) = path_traverses_symlink(&norm_member, &seen_symlinks, true) {
                bail!(
                    "refusing Docker volume archive '{}': member '{cand}' traverses through symlink '{sym_prefix}'",
                    tar_path.display()
                );
            }
            if !norm_member.is_empty() {
                norm_members.push(norm_member);
            }
        }

        if typeflag == b'1' {
            // Hardlink target must stay inside the archive root AND must not traverse or alias a symlink.
            for cand_link in [pax_link, gnu_link, Some(ustar_link)].into_iter().flatten() {
                if cand_link.is_empty() {
                    continue;
                }
                let norm_link = normalize_tar_member_path(&cand_link).with_context(|| {
                    format!(
                        "refusing unsafe hardlink '{primary_name}' -> '{cand_link}' in Docker volume archive '{}'",
                        tar_path.display()
                    )
                })?;
                if let Some(sym_prefix) = path_traverses_symlink(&norm_link, &seen_symlinks, false)
                {
                    bail!(
                        "refusing Docker volume archive '{}': hardlink '{primary_name}' -> '{cand_link}' traverses symlink '{sym_prefix}'",
                        tar_path.display()
                    );
                }
            }
        } else if typeflag == b'2' {
            for nm in norm_members {
                seen_symlinks.insert(nm);
            }
        }

        if padded_size > 0 {
            let skip = i64::try_from(padded_size).context("tar payload seek overflow")?;
            file.seek(SeekFrom::Current(skip))?;
        }
    }

    Ok(saw_pax_size_override)
}

/// Restores Docker named volume `.tar` archives from `<target>/<meta_dir>/docker/volume_archives/`
/// into `<target>/<docker_root>/volumes/<vol>/_data` whenever the restored `_data` directory is
/// missing or empty (e.g. when `export_docker_volumes = "always"` excluded raw volume `_data` from
/// the Restic filesystem tree to avoid 2x backup storage).
fn restore_docker_volume_archives(
    runner: &dyn CommandRunner,
    canonical_target: &Path,
    meta_dir_posix: &str,
    volume_timeout_secs: Option<u64>,
    cleanup_archives: bool,
    fstab_notes: &mut Vec<String>,
) -> Result<()> {
    let target_meta_dir = resolve_path_confined_under_root(canonical_target, meta_dir_posix)?;
    let manifest_path = target_meta_dir.join("manifest.json");
    if !manifest_path.is_file() {
        return Ok(());
    }
    let manifest_raw = fs::read_to_string(&manifest_path).with_context(|| {
        format!(
            "failed to read restored manifest '{}'",
            manifest_path.display()
        )
    })?;
    let manifest: Manifest = serde_json::from_str(&manifest_raw).with_context(|| {
        format!(
            "failed to parse restored manifest '{}'",
            manifest_path.display()
        )
    })?;

    if manifest.named_volumes.is_empty() {
        return Ok(());
    }

    // C1: Resolve the full `{meta_dir}/docker/volume_archives` path confined under `canonical_target`
    // so symlinks at `docker` or `volume_archives` cannot escape into the Live ISO host filesystem.
    let norm_meta = normalize_posix_path(meta_dir_posix);
    let meta_prefix = if norm_meta == "/" {
        ""
    } else {
        norm_meta.as_str()
    };
    let archives_dir = resolve_path_confined_under_root(
        canonical_target,
        &format!("{meta_prefix}/docker/volume_archives"),
    )?;
    if !archives_dir.is_dir() {
        return Ok(());
    }

    let docker_root = {
        let trimmed = manifest.docker_root_dir.trim();
        if trimmed.is_empty() {
            "/var/lib/docker".to_string()
        } else {
            if !trimmed.starts_with('/') {
                bail!(
                    "manifest docker_root_dir '{}' must be an absolute path starting with '/'",
                    trimmed
                );
            }
            let n = normalize_posix_path(trimmed);
            if n.is_empty() {
                "/var/lib/docker".to_string()
            } else {
                n
            }
        }
    };
    let docker_root_prefix = if docker_root == "/" {
        ""
    } else {
        docker_root.as_str()
    };

    for raw_vol in &manifest.named_volumes {
        let vol = raw_vol.trim();
        if vol.is_empty() {
            continue;
        }
        validate_docker_volume_name(vol)?;
        let safe_vol = sanitize_archive_stem(vol);
        let tar_path = archives_dir.join(format!("{safe_vol}.tar"));
        // C5: Check `symlink_metadata` (never follow symlinks) and pre-validate archive headers
        // against tar-slip path traversal / device nodes before extracting with host `tar` as root.
        match fs::symlink_metadata(&tar_path) {
            Ok(sym) if sym.file_type().is_symlink() => {
                bail!(
                    "refusing to restore Docker volume '{vol}' from symbolic link archive '{}'",
                    tar_path.display()
                );
            }
            Ok(sym) if !sym.is_file() => continue,
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(anyhow::Error::new(err).context(format!(
                    "failed to inspect Docker volume archive '{}' for volume '{vol}'",
                    tar_path.display()
                )));
            }
        }
        let requires_gnu_pax_tar = validate_tar_archive_safety(&tar_path)?;

        // C1: Resolve the FULL `{docker_root}/volumes/{vol}` path confined inside
        // `canonical_target` so a symlink at `volumes` or `volumes/<vol>` (or `_data`) cannot
        // escape `canonical_target` into the Live ISO host filesystem.
        let vol_root = resolve_path_confined_under_root(
            canonical_target,
            &format!("{docker_root_prefix}/volumes/{vol}"),
        )?;
        let data_dir = resolve_path_confined_under_root(
            canonical_target,
            &format!("{docker_root_prefix}/volumes/{vol}/_data"),
        )?;
        if !is_dir_missing_or_empty(&data_dir) {
            continue;
        }

        // L1: Place staging dir inside `data_dir.parent()` (not `vol_root`) so that if `_data`
        // is a confined symlink pointing onto a separately mounted partition under `canonical_target`,
        // `staging_dir` and `data_dir` live on the same filesystem and `fs::rename` never hits EXDEV.
        let staging_parent = data_dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(&vol_root);
        let staging_name = data_dir
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .map(|n| format!(".{n}.alpine-vault-extract"))
            .unwrap_or_else(|| "_data.alpine-vault-extract".to_string());
        let staging_dir = staging_parent.join(staging_name);
        if let Ok(sym) = fs::symlink_metadata(&staging_dir) {
            if sym.file_type().is_symlink() {
                bail!(
                    "refusing to use symbolic link staging directory '{}' while restoring Docker volume '{vol}'",
                    staging_dir.display()
                );
            }
            fs::remove_dir_all(&staging_dir).with_context(|| {
                format!(
                    "failed to clean stale staging directory '{}' for Docker volume '{vol}'",
                    staging_dir.display()
                )
            })?;
        }
        fs::create_dir_all(&staging_dir).with_context(|| {
            format!(
                "failed to create staging directory '{}' for Docker volume '{vol}'",
                staging_dir.display()
            )
        })?;
        let staging_guard = TempDirCleanupGuard(staging_dir.clone());

        let tar_str = tar_path.to_string_lossy().into_owned();
        let staging_str = staging_dir.to_string_lossy().into_owned();
        let mut spec = CommandSpec::new("tar").args([
            "--numeric-owner",
            "-xpf",
            &tar_str,
            "-C",
            &staging_str,
        ]);
        if let Some(secs) = volume_timeout_secs.filter(|&s| s > 0) {
            spec = spec.timeout_secs(secs);
        }
        let out = runner.run(&spec).with_context(|| {
            format!(
                "failed to execute `tar --numeric-owner -xpf {tar_str} -C {staging_str}` while restoring Docker volume '{vol}'"
            )
        })?;
        let mut used_busybox_fallback = false;
        if !out.success() {
            if is_tar_numeric_owner_unsupported(&out.stderr) {
                if requires_gnu_pax_tar {
                    bail!(
                        "Docker volume archive '{}' contains >= 8 GiB PAX size-override entries that BusyBox `tar` cannot safely extract; \
                         install GNU `tar` via `apk add tar` and re-run `restore-alpine`",
                        tar_path.display()
                    );
                }
                warn!(
                    volume = %vol,
                    stderr = %out.stderr.trim(),
                    "host `tar` does not support `--numeric-owner` (likely BusyBox tar on Alpine Live ISO); retrying with `tar -xpf`"
                );
                // Reset staging directory before fallback extraction so no partial files linger.
                if staging_dir.exists() {
                    fs::remove_dir_all(&staging_dir).with_context(|| {
                        format!(
                            "failed to reset staging directory '{}' before fallback tar extraction for volume '{vol}'",
                            staging_dir.display()
                        )
                    })?;
                }
                fs::create_dir_all(&staging_dir).with_context(|| {
                    format!(
                        "failed to recreate staging directory '{}' before fallback tar extraction for volume '{vol}'",
                        staging_dir.display()
                    )
                })?;
                let mut fallback_spec =
                    CommandSpec::new("tar").args(["-xpf", &tar_str, "-C", &staging_str]);
                if let Some(secs) = volume_timeout_secs.filter(|&s| s > 0) {
                    fallback_spec = fallback_spec.timeout_secs(secs);
                }
                let fallback_out = runner.run(&fallback_spec).with_context(|| {
                    format!(
                        "failed to execute fallback `tar -xpf {tar_str} -C {staging_str}` while restoring Docker volume '{vol}'"
                    )
                })?;
                if !fallback_out.success() {
                    bail!(
                        "failed to extract Docker volume archive '{}' into '{}' for volume '{vol}' (exit {}): {}; \
                         refusing to continue with an empty database/application volume",
                        tar_path.display(),
                        data_dir.display(),
                        fallback_out.status_code,
                        fallback_out.stderr.trim()
                    );
                }
                used_busybox_fallback = true;
            } else {
                bail!(
                    "failed to extract Docker volume archive '{}' into '{}' for volume '{vol}' (exit {}): {}; \
                     refusing to continue with an empty database/application volume",
                    tar_path.display(),
                    data_dir.display(),
                    out.status_code,
                    out.stderr.trim()
                );
            }
        }

        // C3: Inspect `data_dir` via `symlink_metadata` so a dangling symlink at `_data` is removed
        // cleanly instead of failing `fs::rename` with ENOTDIR.
        if let Ok(existing_meta) = fs::symlink_metadata(&data_dir) {
            if existing_meta.file_type().is_symlink() {
                fs::remove_file(&data_dir).with_context(|| {
                    format!(
                        "failed to remove stale symlink '{}' for Docker volume '{vol}'",
                        data_dir.display()
                    )
                })?;
            } else if existing_meta.is_dir() {
                fs::remove_dir(&data_dir).with_context(|| {
                    format!(
                        "failed to replace empty Docker volume data directory '{}' for volume '{vol}'",
                        data_dir.display()
                    )
                })?;
            }
        }
        fs::rename(&staging_dir, &data_dir).with_context(|| {
            format!(
                "failed to promote extracted Docker volume staging directory '{}' to '{}'",
                staging_dir.display(),
                data_dir.display()
            )
        })?;
        // Staging dir was renamed into `data_dir`; disarm guard (drop checks `.exists()`).
        drop(staging_guard);

        // Immediately reclaim each `.tar` archive once promoted into `_data` when
        // `--cleanup-archives` is enabled, bounding peak extra disk usage to a single volume.
        if cleanup_archives {
            if let Err(err) = fs::remove_file(&tar_path) {
                warn!(
                    path = %tar_path.display(),
                    error = %err,
                    "failed to remove extracted Docker volume archive immediately (--cleanup-archives)"
                );
            }
        }

        if used_busybox_fallback {
            fstab_notes.push(format!(
                "warning: restored Docker volume '{vol}' into {docker_root_prefix}/volumes/{vol}/_data without `--numeric-owner` \
                 because Live ISO `tar` (BusyBox) rejected `--numeric-owner`; install GNU `tar` (`apk add tar`) or verify container UID/GID ownership"
            ));
        } else {
            fstab_notes.push(format!(
                "restored Docker volume '{vol}' from volume archive into {docker_root_prefix}/volumes/{vol}/_data"
            ));
        }
    }

    Ok(())
}

/// RAII guard that removes a temporary disk-backed Restic cache directory on drop.
struct TempDirCleanupGuard(PathBuf);

impl Drop for TempDirCleanupGuard {
    fn drop(&mut self) {
        if self.0.exists() {
            if let Err(err) = fs::remove_dir_all(&self.0) {
                warn!(
                    path = %self.0.display(),
                    error = %err,
                    "failed to remove temporary disk-backed Restic cache directory"
                );
            }
        }
    }
}

/// Validates that `--target` is NOT the live root filesystem (`/`) or a live system/virtual
/// directory (`/proc`, `/sys`, `/dev`, `/run`, `/etc`, `/boot`, `/usr`, `/bin`, `/sbin`, `/lib`, `/var`).
pub fn validate_restore_target_path(target: &Path) -> Result<()> {
    let norm = path_for_mount_match(target);
    if norm.is_empty() || norm == "/" {
        bail!(
            "refusing to restore onto live root filesystem '/'; mount the target disk at a dedicated mountpoint such as '/mnt/target'"
        );
    }
    for virtual_root in ["/proc", "/sys", "/dev", "/run"] {
        if path_is_same_or_under(&norm, virtual_root) {
            bail!(
                "refusing to restore onto virtual system path '{}' (under '{virtual_root}'); mount the target disk at a dedicated mountpoint such as '/mnt/target'",
                target.display()
            );
        }
    }
    if matches!(
        norm.as_str(),
        "/boot" | "/etc" | "/usr" | "/bin" | "/sbin" | "/lib" | "/lib64" | "/var"
    ) {
        bail!(
            "refusing to restore onto live system directory '{}'; mount the target disk at a dedicated mountpoint such as '/mnt/target'",
            target.display()
        );
    }
    Ok(())
}

/// Performs a 1:1 full-disk Alpine Linux restore into a mounted target root filesystem,
/// rewriting `/etc/fstab` UUIDs and repairing `mkinitfs` + GRUB/extlinux inside chroot.
pub fn run_restore_alpine(
    runner: &dyn CommandRunner,
    opts: &AlpineRestoreOptions,
) -> Result<AlpineRestoreSummary> {
    run_restore_alpine_with_tuning(runner, opts, &ResticRuntimeTuning::default())
}

/// Same as [`run_restore_alpine`], forwarding Go runtime tuning (`GOGC`, `GOMEMLIMIT`,
/// `GOMAXPROCS`) to `restic` so low-RAM Alpine Live ISO rescues avoid OOM.
pub fn run_restore_alpine_with_tuning(
    runner: &dyn CommandRunner,
    opts: &AlpineRestoreOptions,
    tuning: &ResticRuntimeTuning,
) -> Result<AlpineRestoreSummary> {
    run_restore_alpine_with_tuning_and_tag(runner, opts, tuning, None, false)
}

/// Same as [`run_restore_alpine_with_tuning`], optionally reusing an already-resolved `meta_dir:`
/// snapshot tag from interactive confirmation so slow FUSE mounts avoid a redundant `restic snapshots` call (C16).
pub(crate) fn run_restore_alpine_with_tuning_and_tag(
    runner: &dyn CommandRunner,
    opts: &AlpineRestoreOptions,
    tuning: &ResticRuntimeTuning,
    pre_resolved_meta_dir_tag: Option<&str>,
    pre_resolved_tag_known: bool,
) -> Result<AlpineRestoreSummary> {
    let _ = crate::lock::ShutdownFlag::install_signal_handler();

    if !opts.dry_run && crate::platform::is_current_user_root() == Some(false) {
        bail!(
            "restore-alpine must be run as root (effective UID 0) to preserve Linux ownership, \
             SUID bits, and install bootloaders"
        );
    }
    validate_restore_target_path(&opts.target)?;
    if !opts.target.exists() || !opts.target.is_dir() {
        bail!(
            "restore target '{}' does not exist or is not a directory",
            opts.target.display()
        );
    }
    let canonical_boot_disk: Option<String> = if let Some(ref boot_disk) = opts.boot_disk {
        validate_boot_disk_path(boot_disk)?;
        let boot_disk_trimmed = boot_disk.trim();
        #[cfg(all(target_os = "linux", not(test)))]
        if !opts.dry_run {
            ensure_boot_disk_exists(Path::new(boot_disk_trimmed))?;
        }
        let canon_boot_str = if !opts.dry_run && Path::new(boot_disk_trimmed).exists() {
            let canon_path = fs::canonicalize(boot_disk_trimmed).with_context(|| {
                format!(
                    "failed to canonicalize --boot-disk path '{boot_disk_trimmed}'"
                )
            })?;
            let resolved = path_for_mount_match(&canon_path);
            validate_boot_disk_path(&resolved)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if let Ok(meta) = fs::metadata(&canon_path) {
                    if !meta.file_type().is_block_device() {
                        bail!(
                            "invalid --boot-disk '{boot_disk_trimmed}' (resolved to '{resolved}'): \
                             target path is not a block device"
                        );
                    }
                    #[cfg(target_os = "linux")]
                    if Path::new("/sys/block").is_dir() {
                        if let Some(base) = canon_path.file_name().and_then(|n| n.to_str()) {
                            let sys_block_entry = Path::new("/sys/block").join(base);
                            if !sys_block_entry.exists()
                                || sys_block_entry.join("partition").exists()
                            {
                                bail!(
                                    "invalid --boot-disk '{boot_disk_trimmed}' (resolved to '{resolved}'): \
                                     '/sys/block/{base}' does not represent a whole-disk block device"
                                );
                            }
                        }
                    }
                }
            }
            resolved
        } else {
            normalize_posix_path(boot_disk_trimmed)
        };

        if let Some(repo_dev) = resolve_path_mount_source(runner, &opts.repo) {
            let mut repo_parent_disks = resolve_physical_parent_disks(&repo_dev);
            if repo_parent_disks.is_empty() {
                repo_parent_disks.push(
                    parent_disk_from_partition(&repo_dev).unwrap_or_else(|| repo_dev.clone()),
                );
            }
            for repo_parent_disk in &repo_parent_disks {
                let same_disk = repo_parent_disk == boot_disk_trimmed
                    || repo_parent_disk == &canon_boot_str
                    || fs::canonicalize(repo_parent_disk)
                        .ok()
                        .zip(fs::canonicalize(&canon_boot_str).ok())
                        .is_some_and(|(a, b)| a == b);
                if same_disk {
                    bail!(
                        "refusing to write bootloader MBR to '--boot-disk {boot_disk_trimmed}': \
                         backup repository '{}' resides on '{repo_dev}' (parent disk '{repo_parent_disk}'), \
                         which is the same disk as --boot-disk",
                        opts.repo
                    );
                }
            }
        }
        Some(canon_boot_str)
    } else {
        None
    };
    crate::config::validate_restore_password_file(&opts.password_file)?;
    if !runner.which("restic") {
        bail!("restic binary not found in PATH");
    }

    let canonical_target = fs::canonicalize(&opts.target).with_context(|| {
        format!(
            "failed to canonicalize restore target '{}'",
            opts.target.display()
        )
    })?;
    validate_restore_target_path(&canonical_target)?;

    // R2-C1: Unconditionally verify `--target` does not overlap local `--repo` or `--password-file`
    // (even on UEFI or `--skip-bootloader` restores where `--boot-disk` is omitted).
    let target_match_str = path_for_mount_match(&canonical_target);
    if !is_remote_restic_repo_uri(&opts.repo) && !opts.repo.trim().is_empty() {
        let repo_canon = fs::canonicalize(opts.repo.trim())
            .map(|p| path_for_mount_match(&p))
            .unwrap_or_else(|_| normalize_posix_path(opts.repo.trim()));
        if !repo_canon.is_empty()
            && (path_is_same_or_under(&target_match_str, &repo_canon)
                || path_is_same_or_under(&repo_canon, &target_match_str))
        {
            bail!(
                "refusing to restore onto target '{}' because it overlaps local Restic repository '{}' (would destroy backup data)",
                canonical_target.display(),
                opts.repo
            );
        }
    }
    if !opts.password_file.trim().is_empty() {
        let pw_canon = fs::canonicalize(opts.password_file.trim())
            .map(|p| path_for_mount_match(&p))
            .unwrap_or_else(|_| normalize_posix_path(opts.password_file.trim()));
        if !pw_canon.is_empty()
            && (path_is_same_or_under(&target_match_str, &pw_canon)
                || path_is_same_or_under(&pw_canon, &target_match_str))
        {
            bail!(
                "refusing to restore onto target '{}' because it overlaps --password-file '{}'",
                canonical_target.display(),
                opts.password_file
            );
        }
    }

    // Verify mountpoint and root filesystem UUID BEFORE Stage 0 metadata loading so we can
    // place Restic's cache on the mounted target disk (or use `--no-cache` for `--dry-run`)
    // instead of exhausting Live ISO RAM `/tmp`.
    let target_mounts = query_target_mounts(runner, &canonical_target);
    let mount_uuids = target_mounts.uuids;
    let mount_fstypes = target_mounts.fstypes;
    let mount_sources = target_mounts.sources;
    let mount_subvols = target_mounts.subvols;
    let swap_uuids = target_mounts.swap_uuids;

    // R2-C1: Also check that `--target`'s `/` backing block device is not the same device as
    // local `--repo` (catching UEFI / `--skip-bootloader` restores pointing at a writable USB repo disk).
    if let (Some(target_root_dev), Some(repo_dev)) = (
        mount_sources.get("/"),
        resolve_path_mount_source(runner, &opts.repo),
    ) {
        let clean_root = strip_findmnt_subvol_suffix(target_root_dev);
        let clean_repo = strip_findmnt_subvol_suffix(&repo_dev);
        #[allow(unused_mut)]
        let mut same_dev = normalize_posix_path(clean_root) == normalize_posix_path(clean_repo)
            || fs::canonicalize(clean_root)
                .ok()
                .zip(fs::canonicalize(clean_repo).ok())
                .is_some_and(|(a, b)| a == b);
        #[cfg(unix)]
        if !same_dev {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            if let (Ok(m1), Ok(m2)) = (fs::metadata(clean_root), fs::metadata(clean_repo)) {
                if m1.file_type().is_block_device()
                    && m2.file_type().is_block_device()
                    && m1.rdev() != 0
                    && m1.rdev() == m2.rdev()
                {
                    same_dev = true;
                }
            }
        }
        if same_dev {
            bail!(
                "refusing to restore onto target '{}' (backing device '{clean_root}') because local backup repository '{}' resides on the exact same device ('{clean_repo}')",
                canonical_target.display(),
                opts.repo
            );
        }
    }

    // C6: Refuse to proceed if stale chroot virtual mounts (`/dev`, `/proc`, `/sys`, `/run`)
    // remain mounted under `--target` from a prior crashed/SIGKILLed restore, so `restic restore`
    // can never extract snapshot files into the Live ISO's live `/dev` or `/run`.
    if let Ok(proc_mounts) = fs::read_to_string("/proc/mounts") {
        let stale_chroot = find_stale_chroot_mounts(&proc_mounts, &path_for_mount_match(&canonical_target));
        if !stale_chroot.is_empty() {
            bail!(
                "stale chroot virtual mount(s) detected under target '{}' ([{}]); \
                 unmount them first (e.g. `umount {}`) so `restic restore` cannot write into the Live ISO's live /dev or /run",
                canonical_target.display(),
                stale_chroot.join(", "),
                stale_chroot.iter().rev().cloned().collect::<Vec<_>>().join(" ")
            );
        }
    }

    if !opts.dry_run {
        if let Some(ref canon_boot) = canonical_boot_disk {
            let boot_disk_raw = opts.boot_disk.as_deref().unwrap_or(canon_boot).trim();
            let mut target_parent_disks: Vec<String> = Vec::new();
            let mut saw_target_source = false;
            for mp in ["/", "/boot"] {
                if let Some(dev) = mount_sources.get(mp) {
                    saw_target_source = true;
                    for parent in resolve_physical_parent_disks(dev) {
                        if !target_parent_disks.contains(&parent) {
                            target_parent_disks.push(parent);
                        }
                    }
                }
            }
            if !target_parent_disks.is_empty() {
                let matches_target_disk = target_parent_disks.iter().any(|parent| {
                    parent == canon_boot
                        || parent == boot_disk_raw
                        || fs::canonicalize(parent)
                            .ok()
                            .zip(fs::canonicalize(canon_boot).ok())
                            .is_some_and(|(a, b)| a == b)
                });
                if !matches_target_disk {
                    bail!(
                        "refusing to write bootloader MBR onto unrelated disk '--boot-disk {boot_disk_raw}' \
                         (resolved to '{canon_boot}'): target '/' or '/boot' resides on parent disk(s) [{}]",
                        target_parent_disks.join(", ")
                    );
                }
            } else if saw_target_source {
                // C1: Target `/` or `/boot` had a mount source, yet we could not map it to any
                // physical parent disk (e.g. unreadable `/sys/block/<dm>/slaves`); refuse rather
                // than silently skipping `--boot-disk` ownership verification.
                bail!(
                    "could not verify physical parent disk(s) for target '/' or '/boot' (sources: {:?}); \
                     refusing to write bootloader MBR onto '--boot-disk {boot_disk_raw}' without verifying disk ownership \
                     (use `--skip-bootloader` and install the bootloader manually if using an unsupported stacked storage layout)",
                    mount_sources
                );
            }
        }
    }

    if !is_target_active_mountpoint(runner, &canonical_target, &mount_uuids) {
        bail!(
            "restore target '{}' is not an active mountpoint; mount your target root partition first \
             to avoid extracting into Live ISO RAM tmpfs",
            canonical_target.display()
        );
    }

    if !mount_uuids.contains_key("/") {
        bail!(
            "could not determine root filesystem UUID for mounted target '{}'; refusing to proceed \
             because skipping /etc/fstab and bootloader UUID rewriting would produce an unbootable \
             system (install util-linux and blkid via `apk add util-linux blkid` and re-run)",
            canonical_target.display()
        );
    }

    if !opts.dry_run && !opts.yes {
        bail!("refusing to restore without confirmation (--yes)");
    }

    // Create disk-backed Restic cache on the mounted target ONCE for real restores (reused by
    // both Stage 0 metadata loading and the full rootfs restore), or use `--no-cache` during
    // `--dry-run` so Live ISO RAM `/tmp` is never filled with Restic cache data. Always pass
    // `--no-lock` so read-only media (`mount -o ro /dev/sdb1 /mnt/usb`) works seamlessly.
    let (_cache_guard, repo) = if opts.dry_run {
        (
            None,
            ResticRepo::new(runner, &opts.repo, &opts.password_file, None)
                .with_no_cache(true)
                .with_no_lock(true)
                .with_tuning(tuning),
        )
    } else {
        let disk_cache_dir = canonical_target.join(".alpine-vault-restic-cache");
        fs::create_dir_all(&disk_cache_dir).with_context(|| {
            format!(
                "failed to create disk-backed Restic cache directory '{}'",
                disk_cache_dir.display()
            )
        })?;
        let guard = TempDirCleanupGuard(disk_cache_dir.clone());
        let repo = ResticRepo::new(
            runner,
            &opts.repo,
            &opts.password_file,
            Some(disk_cache_dir.to_string_lossy().into_owned()),
        )
        .with_no_lock(true)
        .with_tuning(tuning);
        (Some(guard), repo)
    };

    // L4 / C16: When resolving `"latest"`, capture the matched SnapshotInfo in one `restic snapshots`
    // call (or reuse the tag already resolved during interactive confirmation) so `meta_dir:` tag
    // discovery never triggers a redundant `restic snapshots --json` call over FUSE.
    let (effective_snapshot, cached_meta_dir_tag, tag_already_resolved) =
        if opts.snapshot.trim().eq_ignore_ascii_case("latest") {
            let (id, info) = repo.resolve_snapshot_info(&opts.snapshot, opts.host.as_deref())?;
            let tag = info.as_ref().and_then(snapshot_info_meta_dir_tag);
            (id, tag, true)
        } else {
            (
                opts.snapshot.trim().to_string(),
                pre_resolved_meta_dir_tag.map(ToString::to_string),
                pre_resolved_tag_known,
            )
        };

    let meta_staging =
        tempfile::tempdir().context("failed to create temporary metadata staging directory")?;
    let (system_info, extracted_meta_dir, resolved_meta_dir) =
        resolve_and_load_system_info_with_tag(
            &repo,
            &effective_snapshot,
            opts.host.as_deref(),
            &opts.meta_dir,
            meta_staging.path(),
            cached_meta_dir_tag.as_deref(),
            tag_already_resolved,
        )?;

    // C3: Verify `manifest.backup_mode == BackupMode::FullSystem` before `--dry-run` return or
    // multi-hour extraction so a `directories`-mode Alpine snapshot can never overwrite the target
    // root disk and fail later in chroot.
    let staged_manifest_path = extracted_meta_dir.join("manifest.json");
    if staged_manifest_path.is_file() {
        let manifest_raw = fs::read_to_string(&staged_manifest_path).with_context(|| {
            format!(
                "failed to read staged manifest '{}'",
                staged_manifest_path.display()
            )
        })?;
        let manifest: Manifest = serde_json::from_str(&manifest_raw).with_context(|| {
            format!(
                "failed to parse staged manifest '{}'",
                staged_manifest_path.display()
            )
        })?;
        if manifest.backup_mode != crate::config::BackupMode::FullSystem {
            bail!(
                "snapshot '{}' was created with backup.mode = 'directories'; \
                 `restore-alpine` requires a 'full-system' Alpine Linux snapshot (extract selective directories directly with `restic restore` instead)",
                effective_snapshot
            );
        }
    }

    // C7: Inspect staged `disks.json` fstab for a dedicated `/boot` block-device partition when
    // `/boot` is not currently mounted under `--target`, surfacing an actionable warning early.
    let mut preflight_warnings: Vec<String> = Vec::new();
    let staged_disks_path = extracted_meta_dir.join("disks.json");
    if !mount_uuids.contains_key("/boot") && !mount_fstypes.contains_key("/boot") {
        if let Ok(disks_raw) = fs::read_to_string(&staged_disks_path) {
            if let Ok(disks_val) = serde_json::from_str::<serde_json::Value>(&disks_raw) {
                if let Some(orig_fstab) = disks_val.get("fstab").and_then(|v| v.as_str()) {
                    let had_separate_boot = orig_fstab.lines().any(|line| {
                        let trimmed = line.trim_start();
                        if trimmed.is_empty() || trimmed.starts_with('#') {
                            return false;
                        }
                        let mut parts = trimmed.split_whitespace();
                        let (Some(spec), Some(mp), Some(fs_col)) =
                            (parts.next(), parts.next(), parts.next())
                        else {
                            return false;
                        };
                        normalize_fstab_mountpoint(&crate::platform::unescape_proc_mount_field(mp)) == "/boot"
                            && is_block_device_spec(spec)
                            && !is_virtual_pseudo_fs(fs_col)
                    });
                    if had_separate_boot {
                        let msg = "warning: source /etc/fstab had a separate '/boot' partition, but '/boot' is NOT currently mounted under --target; \
                                   if your target disk uses a separate /boot partition, mount it at <target>/boot before restoring"
                            .to_string();
                        warn!("{msg}");
                        preflight_warnings.push(msg);
                    }
                }
            }
        }
    }

    if system_info.source_os != TargetOs::Alpine {
        bail!(
            "snapshot '{}' was created on '{}' ({}); Alpine 1:1 full-disk restore only supports Alpine Linux snapshots",
            effective_snapshot,
            system_info.source_os.as_str(),
            if system_info.source_os == TargetOs::MacOs {
                "use `restore-macos` for macOS snapshots"
            } else {
                "non-Alpine source OS is unsupported for 1:1 Alpine restore"
            }
        );
    }

    let host_arch = runner
        .run(&CommandSpec::new("uname").arg("-m").timeout_secs(30))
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

    // Fail-fast bootloader prerequisite validation BEFORE both `--dry-run` return and full rootfs
    // extraction when snapshot metadata already specifies a known bootloader kind (`grub` / `extlinux`).
    if !opts.skip_bootloader {
        let known_kind = system_info
            .bootloader
            .as_ref()
            .map(|b| b.kind.trim().to_ascii_lowercase())
            .is_some_and(|k| matches!(k.as_str(), "grub" | "extlinux"));
        if known_kind {
            let (pre_choice, _) =
                detect_bootloader_choice(&system_info, opts, &canonical_target, &mount_uuids)?;
            if pre_choice == BootloaderChoice::BiosGrub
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
            if pre_choice == BootloaderChoice::UefiGrub {
                let efi_rel = resolve_efi_chroot_path(opts, &canonical_target);
                let efi_norm = normalize_posix_path(&efi_rel);
                if !mount_uuids.contains_key(&efi_norm) && !mount_fstypes.contains_key(&efi_norm) {
                    bail!(
                        "UEFI EFI System Partition '{}' is not mounted; mount your FAT32 ESP before restoring to avoid installing GRUB into the root filesystem",
                        efi_norm
                    );
                }
            }
        }
    }

    if opts.dry_run {
        let mut preview_notes = preflight_warnings.clone();
        let disks_json_path = extracted_meta_dir.join("disks.json");
        if let Ok(disks_raw) = fs::read_to_string(&disks_json_path) {
            if let Ok(disks_val) = serde_json::from_str::<serde_json::Value>(&disks_raw) {
                if let Some(orig_fstab) = disks_val.get("fstab").and_then(|v| v.as_str()) {
                    let (_, notes) = rewrite_fstab_with_swaps_and_subvols(
                        orig_fstab,
                        &mount_uuids,
                        &mount_fstypes,
                        &mount_subvols,
                        &swap_uuids,
                        opts.comment_unmatched_fstab,
                    );
                    preview_notes.extend(notes);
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
            snapshot = %effective_snapshot,
            target = %canonical_target.display(),
            source_os = %system_info.source_os.as_str(),
            arch = %system_info.arch,
            "dry-run Alpine restore verified; target filesystem was not modified"
        );

        return Ok(AlpineRestoreSummary {
            snapshot: effective_snapshot,
            target: canonical_target,
            fstab_notes: preview_notes,
            bootloader_repaired: false,
            dry_run: true,
        });
    }

    drop(meta_staging);

    match crate::lock::available_space_gib(&canonical_target) {
        Ok(avail_gib) => {
            if avail_gib < 2 {
                warn!(
                    target = %canonical_target.display(),
                    available_gib = avail_gib,
                    "low free disk space on Alpine restore target (< 2 GiB)"
                );
            } else {
                info!(
                    target = %canonical_target.display(),
                    available_gib = avail_gib,
                    "verified available disk space on Alpine restore target"
                );
            }
        }
        Err(err) => {
            warn!(
                target = %canonical_target.display(),
                error = %err,
                "could not determine available disk space on Alpine restore target"
            );
        }
    }

    info!(
        snapshot = %effective_snapshot,
        target = %canonical_target.display(),
        "restoring complete Alpine root filesystem"
    );
    repo.restore(&effective_snapshot, &canonical_target, &[])
        .context("failed to restore root filesystem from Restic snapshot")?;
    drop(_cache_guard);

    // Recreate excluded virtual/runtime mountpoint directories with explicit standard permissions
    // so a restrictive rescue-shell umask (e.g. `umask 077`) never leaves `/mnt` or `/proc` 0700.
    // H3: Refuse symlinks at top-level virtual mountpoints so a tampered snapshot (`/tmp -> /etc`)
    // cannot trick root `restore-alpine` into chmodding Live ISO host directories outside `--target`.
    for rel in ["proc", "sys", "dev", "run", "tmp", "mnt", "media"] {
        let dir = canonical_target.join(rel);
        if let Ok(sym) = fs::symlink_metadata(&dir) {
            if sym.file_type().is_symlink() {
                bail!(
                    "refusing to prepare virtual mountpoint '{}' because restored path is a symbolic link",
                    dir.display()
                );
            }
        }
        fs::create_dir_all(&dir).with_context(|| {
            format!(
                "failed to create virtual mountpoint directory '{}'",
                dir.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if rel == "tmp" { 0o1777 } else { 0o755 };
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).with_context(|| {
                format!(
                    "failed to set {mode:04o} permissions on '{}'",
                    dir.display()
                )
            })?;
        }
    }

    // H3: Confine `/etc/fstab` and `/etc/fstab.alpine-vault.bak` resolution inside `canonical_target`
    // so legitimate absolute symlinks resolve inside target and malicious symlinks cannot escape.
    let fstab_path = resolve_path_confined_under_root(&canonical_target, "/etc/fstab")?;
    let mut fstab_notes = if fstab_path.is_file() {
        let backup_path =
            resolve_path_confined_under_root(&canonical_target, "/etc/fstab.alpine-vault.bak")?;
        fs::copy(&fstab_path, &backup_path).with_context(|| {
            format!(
                "failed to back up '{}' to '{}'",
                fstab_path.display(),
                backup_path.display()
            )
        })?;
        let original = fs::read_to_string(&fstab_path)
            .with_context(|| format!("failed to read '{}'", fstab_path.display()))?;
        let (rewritten, notes) = rewrite_fstab_with_swaps_and_subvols(
            &original,
            &mount_uuids,
            &mount_fstypes,
            &mount_subvols,
            &swap_uuids,
            opts.comment_unmatched_fstab,
        );
        fs::write(&fstab_path, rewritten)
            .with_context(|| format!("failed to write updated '{}'", fstab_path.display()))?;
        let mut all_notes = preflight_warnings;
        all_notes.extend(notes);
        all_notes
    } else {
        let mut all_notes = preflight_warnings;
        all_notes.push(format!(
            "warning: '{}' not found after restore; verify partition mounts manually",
            fstab_path.display()
        ));
        all_notes
    };

    // C17: Remind operator to verify `/etc/crypttab` UUIDs when active entries exist.
    if let Ok(crypttab_path) = resolve_path_confined_under_root(&canonical_target, "/etc/crypttab") {
        if let Ok(raw) = fs::read_to_string(&crypttab_path) {
            let has_active_entry = raw.lines().any(|line| {
                let t = line.trim();
                !t.is_empty() && !t.starts_with('#')
            });
            if has_active_entry {
                fstab_notes.push(
                    "reminder: /etc/crypttab contains active LUKS entries; verify target device UUIDs in /etc/crypttab before rebooting"
                        .to_string(),
                );
            }
        }
    }

    // Auto-restore Docker named volume `.tar` archives when `_data` is missing or empty.
    let vol_timeout = (opts.volume_timeout_secs > 0).then_some(opts.volume_timeout_secs);
    restore_docker_volume_archives(
        runner,
        &canonical_target,
        &resolved_meta_dir,
        vol_timeout,
        opts.cleanup_archives,
        &mut fstab_notes,
    )?;
    if opts.cleanup_archives {
        // C1: Confine the full `{meta_dir}/docker/volume_archives` path under `canonical_target`
        // so symlinks at `docker` or `volume_archives` can never delete directories outside target.
        let meta_prefix = if resolved_meta_dir == "/" {
            ""
        } else {
            resolved_meta_dir.trim_end_matches('/')
        };
        let archives_dir = resolve_path_confined_under_root(
            &canonical_target,
            &format!("{meta_prefix}/docker/volume_archives"),
        )?;
        if fs::symlink_metadata(&archives_dir).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        {
            fs::remove_dir_all(&archives_dir).with_context(|| {
                format!(
                    "failed to remove restored Docker volume archives directory '{}'",
                    archives_dir.display()
                )
            })?;
            info!(
                path = %archives_dir.display(),
                "removed restored Docker volume archives after extraction (--cleanup-archives)"
            );
            fstab_notes.push(format!(
                "removed restored Docker volume archives directory '{}' (--cleanup-archives)",
                archives_dir.display()
            ));
        }
    }

    let mut bootloader_repaired = false;
    if !opts.skip_bootloader {
        let (choice, is_uefi) =
            detect_bootloader_choice(&system_info, opts, &canonical_target, &mount_uuids)?;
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

        if choice == BootloaderChoice::UefiGrub {
            let efi_rel = resolve_efi_chroot_path(opts, &canonical_target);
            let efi_norm = normalize_posix_path(&efi_rel);
            if !mount_uuids.contains_key(&efi_norm) && !mount_fstypes.contains_key(&efi_norm) {
                bail!(
                    "UEFI EFI System Partition '{}' is not mounted; mount your FAT32 ESP before restoring to avoid installing GRUB into the root filesystem",
                    efi_norm
                );
            }
            if let Some(efi_fs) = mount_fstypes.get(&efi_norm) {
                if !matches!(efi_fs.to_ascii_lowercase().as_str(), "vfat" | "fat32" | "msdos") {
                    warn!(
                        efi_dir = %efi_norm,
                        fstype = %efi_fs,
                        "UEFI EFI System Partition filesystem is not vfat/fat32/msdos"
                    );
                    fstab_notes.push(format!(
                        "warning: UEFI EFI System Partition '{efi_norm}' has filesystem '{efi_fs}' (expected vfat/fat32/msdos)"
                    ));
                }
            }
        }

        // Ensure `/etc/mkinitfs/mkinitfs.conf` includes required storage & filesystem features
        // for the restored target hardware (e.g. NVMe/virtio/mmc/scsi/ata + lvm/raid/cryptsetup + root fs).
        // H3: Confine `/etc/mkinitfs/mkinitfs.conf`, `/etc/crypttab`, and boot configs inside
        // `canonical_target` so absolute symlinks never touch the Live ISO host filesystem.
        let mkinitfs_conf_path =
            resolve_path_confined_under_root(&canonical_target, "/etc/mkinitfs/mkinitfs.conf")?;
        if mkinitfs_conf_path.is_file() {
            let sys_block_names: Vec<String> = {
                #[cfg(target_os = "linux")]
                {
                    fs::read_dir("/sys/block")
                        .ok()
                        .map(|rd| {
                            rd.flatten()
                                .map(|e| e.file_name().to_string_lossy().into_owned())
                                .collect()
                        })
                        .unwrap_or_default()
                }
                #[cfg(not(target_os = "linux"))]
                {
                    Vec::new()
                }
            };
            let crypttab_content =
                resolve_path_confined_under_root(&canonical_target, "/etc/crypttab")
                    .ok()
                    .and_then(|p| fs::read_to_string(p).ok());
            let boot_config_strings: Vec<String> = [
                "/etc/default/grub",
                "/etc/update-extlinux.conf",
                "/boot/extlinux.conf",
                "/boot/syslinux/extlinux.conf",
            ]
            .into_iter()
            .filter_map(|rel| resolve_path_confined_under_root(&canonical_target, rel).ok())
            .filter_map(|p| fs::read_to_string(p).ok())
            .collect();
            let boot_config_refs: Vec<&str> =
                boot_config_strings.iter().map(String::as_str).collect();
            let has_etc_lvm = resolve_path_confined_under_root(&canonical_target, "/etc/lvm")
                .is_ok_and(|p| p.is_dir());
            let dm_sysfs_features: Vec<&'static str> = {
                #[cfg(target_os = "linux")]
                {
                    let mut feats = Vec::new();
                    for mp in ["/", "/boot"] {
                        if let Some(dev_raw) = mount_sources.get(mp) {
                            let clean_dev = strip_findmnt_subvol_suffix(dev_raw);
                            // H4 / C7: Resolve via `/sys/dev/block/<major>:<minor>` for both `/`
                            // and `/boot` so Alpine `mdev` `/dev/mapper/*` nodes map to `dm-N`/`mdN`.
                            if let Some(base) = resolve_sysfs_block_name(clean_dev) {
                                if base.starts_with("dm-") || base.starts_with("md") {
                                    for f in infer_dm_features_from_sys_block(
                                        Path::new("/sys/block"),
                                        &base,
                                    ) {
                                        push_unique_feature(&mut feats, f);
                                    }
                                }
                            }
                        }
                    }
                    feats
                }
                #[cfg(not(target_os = "linux"))]
                {
                    Vec::new()
                }
            };
            let required_features = infer_mkinitfs_features_with_dm(
                &mount_sources,
                &mount_fstypes,
                &sys_block_names,
                crypttab_content.as_deref(),
                &boot_config_refs,
                has_etc_lvm,
                &dm_sysfs_features,
            );
            if !required_features.is_empty() {
                let original_conf = fs::read_to_string(&mkinitfs_conf_path).with_context(|| {
                    format!("failed to read '{}'", mkinitfs_conf_path.display())
                })?;
                let (_, missing_features) =
                    ensure_mkinitfs_features(&original_conf, &required_features);
                if !missing_features.is_empty() {
                    let (available_missing, feature_warnings) =
                        filter_available_mkinitfs_features(&canonical_target, &missing_features);
                    push_unique_notes(&mut fstab_notes, feature_warnings);
                    let available_refs: Vec<&str> =
                        available_missing.iter().map(String::as_str).collect();
                    let (updated_conf, added) =
                        ensure_mkinitfs_features(&original_conf, &available_refs);
                    if !added.is_empty() {
                        fs::write(&mkinitfs_conf_path, updated_conf).with_context(|| {
                            format!("failed to write '{}'", mkinitfs_conf_path.display())
                        })?;
                        fstab_notes.push(format!(
                            "updated /etc/mkinitfs/mkinitfs.conf: added feature(s) {}",
                            added.join(", ")
                        ));
                    }
                }
            }
        }

        let chroot_guard = ChrootMountGuard::mount(runner, &canonical_target, is_uefi)?;

        let kernel_versions = enumerate_installed_kernel_versions(&canonical_target);
        if kernel_versions.is_empty() {
            let lib_modules = canonical_target.join("lib").join("modules");
            if lib_modules.is_dir() {
                bail!(
                    "no installed kernel releases found under '{}'; refusing to run bare `mkinitfs` against the Live ISO's kernel version (verify the snapshot contains /lib/modules or re-run with `--skip-bootloader`)",
                    lib_modules.display()
                );
            }
            run_checked_chroot(runner, &canonical_target, &["mkinitfs"])?;
        } else {
            for kver in &kernel_versions {
                run_checked_chroot(runner, &canonical_target, &["mkinitfs", kver])?;
            }
        }

        match choice {
            BootloaderChoice::UefiGrub => {
                let grub_target = if matches!(system_info.arch.as_str(), "aarch64" | "arm64") {
                    "arm64-efi"
                } else {
                    "x86_64-efi"
                };
                verify_grub_target_dir(&canonical_target, grub_target)?;
                let efi_rel = resolve_efi_chroot_path(opts, &canonical_target);
                let target_flag = format!("--target={grub_target}");
                let efi_flag = format!("--efi-directory={efi_rel}");

                let nvram_res = run_checked_chroot(
                    runner,
                    &canonical_target,
                    &[
                        "grub-install",
                        &target_flag,
                        &efi_flag,
                        "--bootloader-id=alpine",
                    ],
                );
                let nvram_ok = match &nvram_res {
                    Ok(()) => true,
                    Err(err) => {
                        warn!(
                            error = %err,
                            "UEFI NVRAM grub-install failed; falling back to --removable EFI binary"
                        );
                        fstab_notes.push(format!(
                            "warning: UEFI NVRAM grub-install failed ({err}); falling back to --removable EFI binary"
                        ));
                        false
                    }
                };

                // Always install the fallback removable EFI binary (\EFI\BOOT\BOOTX64.EFI / BOOTAA64.EFI)
                // so new motherboards, VMs, or UEFI firmware without NVRAM entries still boot cleanly.
                let removable_res = run_checked_chroot(
                    runner,
                    &canonical_target,
                    &["grub-install", &target_flag, &efi_flag, "--removable"],
                );
                let removable_ok = match &removable_res {
                    Ok(()) => true,
                    Err(err) => {
                        warn!(error = %err, "UEFI --removable grub-install failed");
                        false
                    }
                };

                if !nvram_ok && !removable_ok {
                    bail!(
                        "both UEFI NVRAM grub-install and --removable fallback failed: nvram=({}); removable=({})",
                        nvram_res.unwrap_err(),
                        removable_res.unwrap_err()
                    );
                }

                update_default_grub_for_target(
                    &canonical_target,
                    &mount_uuids,
                    &mount_fstypes,
                    &mount_subvols,
                    opts.cryptroot_uuid.as_deref(),
                    opts.resume_uuid.as_deref(),
                    &mut fstab_notes,
                )?;

                run_checked_chroot(
                    runner,
                    &canonical_target,
                    &["grub-mkconfig", "-o", "/boot/grub/grub.cfg"],
                )?;

                let efi_fallback_bin = if grub_target == "arm64-efi" {
                    r"\EFI\BOOT\BOOTAA64.EFI"
                } else {
                    r"\EFI\BOOT\BOOTX64.EFI"
                };
                match (nvram_ok, removable_ok) {
                    (true, true) => {
                        fstab_notes.push(format!(
                            "installed UEFI GRUB NVRAM entry ('alpine') and fallback {efi_fallback_bin}"
                        ));
                    }
                    (false, true) => {
                        fstab_notes.push(format!(
                            "installed UEFI GRUB fallback {efi_fallback_bin} (--removable); NVRAM entry was not written"
                        ));
                    }
                    (true, false) => {
                        fstab_notes.push(format!(
                            "warning: installed UEFI GRUB NVRAM entry ('alpine'), but fallback {efi_fallback_bin} (--removable) failed"
                        ));
                    }
                    (false, false) => unreachable!(),
                }
            }
            BootloaderChoice::BiosGrub => {
                let boot_disk = canonical_boot_disk
                    .as_deref()
                    .or_else(|| opts.boot_disk.as_deref().map(str::trim))
                    .unwrap_or("");
                verify_grub_target_dir(&canonical_target, "i386-pc")?;
                run_checked_chroot(
                    runner,
                    &canonical_target,
                    &["grub-install", "--target=i386-pc", boot_disk],
                )?;
                update_default_grub_for_target(
                    &canonical_target,
                    &mount_uuids,
                    &mount_fstypes,
                    &mount_subvols,
                    opts.cryptroot_uuid.as_deref(),
                    opts.resume_uuid.as_deref(),
                    &mut fstab_notes,
                )?;
                run_checked_chroot(
                    runner,
                    &canonical_target,
                    &["grub-mkconfig", "-o", "/boot/grub/grub.cfg"],
                )?;
            }
            BootloaderChoice::Extlinux => {
                check_extlinux_ext4_features(
                    runner,
                    &mount_sources,
                    &mount_fstypes,
                    &mut fstab_notes,
                );
                // H3: Confine `/etc/update-extlinux.conf` and `/boot/extlinux.conf` inside
                // `canonical_target` so absolute symlinks (e.g. `/boot/extlinux.conf ->
                // /boot/syslinux/extlinux.conf`) rewrite the target system instead of the Live ISO.
                let update_extlinux_conf = resolve_path_confined_under_root(
                    &canonical_target,
                    "/etc/update-extlinux.conf",
                )?;
                let primary_extlinux_conf =
                    resolve_path_confined_under_root(&canonical_target, "/boot/extlinux.conf")?;
                let syslinux_extlinux_conf = resolve_path_confined_under_root(
                    &canonical_target,
                    "/boot/syslinux/extlinux.conf",
                )?;
                let (extlinux_conf, extlinux_install_dir) =
                    if primary_extlinux_conf.is_file() || !syslinux_extlinux_conf.is_file() {
                        (primary_extlinux_conf, "/boot")
                    } else {
                        (syslinux_extlinux_conf, "/boot/syslinux")
                    };
                let root_fstype = mount_fstypes.get("/").map(String::as_str);
                let root_is_btrfs = root_fstype.is_some_and(|fs| fs.eq_ignore_ascii_case("btrfs"));
                let root_btrfs_subvol = root_is_btrfs
                    .then(|| {
                        mount_subvols
                            .get("/")
                            .map(|s| s.trim().trim_start_matches('/'))
                            .filter(|s| !s.is_empty())
                    })
                    .flatten();

                if let Some(root_uuid) = mount_uuids.get("/") {
                    if update_extlinux_conf.is_file() {
                        let original =
                            fs::read_to_string(&update_extlinux_conf).with_context(|| {
                                format!("failed to read '{}'", update_extlinux_conf.display())
                            })?;
                        let mut after_root = rewrite_update_extlinux_conf_root_and_fstype(
                            &original,
                            root_uuid,
                            root_fstype,
                        );
                        if let Some(sv) = root_btrfs_subvol {
                            after_root = ensure_btrfs_rootflags_subvol(&after_root, sv);
                        } else if root_is_btrfs {
                            after_root = strip_btrfs_rootflags_in_boot_conf(&after_root);
                        }
                        let (updated, extra_notes) = rewrite_boot_cmdline_extra_uuids(
                            &after_root,
                            opts.cryptroot_uuid.as_deref(),
                            opts.resume_uuid.as_deref(),
                        );
                        push_unique_notes(&mut fstab_notes, extra_notes);
                        fs::write(&update_extlinux_conf, updated).with_context(|| {
                            format!("failed to write '{}'", update_extlinux_conf.display())
                        })?;
                    }
                    if extlinux_conf.is_file() {
                        let original = fs::read_to_string(&extlinux_conf).with_context(|| {
                            format!("failed to read '{}'", extlinux_conf.display())
                        })?;
                        let mut after_root =
                            rewrite_extlinux_root_and_fstype(&original, root_uuid, root_fstype);
                        if let Some(sv) = root_btrfs_subvol {
                            after_root = ensure_btrfs_rootflags_subvol(&after_root, sv);
                        } else if root_is_btrfs {
                            after_root = strip_btrfs_rootflags_in_boot_conf(&after_root);
                        }
                        let (updated, extra_notes) = rewrite_boot_cmdline_extra_uuids(
                            &after_root,
                            opts.cryptroot_uuid.as_deref(),
                            opts.resume_uuid.as_deref(),
                        );
                        push_unique_notes(&mut fstab_notes, extra_notes);
                        fs::write(&extlinux_conf, updated).with_context(|| {
                            format!("failed to write '{}'", extlinux_conf.display())
                        })?;
                    }
                }

                if update_extlinux_conf.is_file() {
                    run_checked_chroot(runner, &canonical_target, &["update-extlinux"])?;
                }

                // Defense-in-depth: `update-extlinux` inside chroot may inspect the Live ISO's
                // `/proc/mounts` and emit an incorrect root device. Re-apply `root=UUID=<new>`,
                // Btrfs `rootflags=subvol=...`, and any `cryptroot=UUID=` / `resume=UUID=` overrides.
                if let Some(root_uuid) = mount_uuids.get("/") {
                    if extlinux_conf.is_file() {
                        let regenerated = fs::read_to_string(&extlinux_conf).with_context(|| {
                            format!("failed to read '{}'", extlinux_conf.display())
                        })?;
                        let mut after_root =
                            rewrite_extlinux_root_and_fstype(&regenerated, root_uuid, root_fstype);
                        if let Some(sv) = root_btrfs_subvol {
                            after_root = ensure_btrfs_rootflags_subvol(&after_root, sv);
                        } else if root_is_btrfs {
                            after_root = strip_btrfs_rootflags_in_boot_conf(&after_root);
                        }
                        let (updated, extra_notes) = rewrite_boot_cmdline_extra_uuids(
                            &after_root,
                            opts.cryptroot_uuid.as_deref(),
                            opts.resume_uuid.as_deref(),
                        );
                        push_unique_notes(&mut fstab_notes, extra_notes);
                        fs::write(&extlinux_conf, updated).with_context(|| {
                            format!("failed to write '{}'", extlinux_conf.display())
                        })?;
                    }
                }

                run_checked_chroot(
                    runner,
                    &canonical_target,
                    &["extlinux", "--install", extlinux_install_dir],
                )?;

                let boot_disk_opt = canonical_boot_disk
                    .as_deref()
                    .or_else(|| opts.boot_disk.as_deref().map(str::trim))
                    .filter(|s| !s.is_empty());

                if let Some(boot_disk) = boot_disk_opt {
                    let pttype = runner
                        .run(
                            &CommandSpec::new("blkid")
                                .args(["-s", "PTTYPE", "-o", "value", boot_disk])
                                .timeout_secs(30),
                        )
                        .ok()
                        .filter(|o| o.success())
                        .map(|o| o.stdout.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty());
                    let is_gpt = match pttype.as_deref() {
                        Some("gpt") => true,
                        Some("dos" | "mbr") => false,
                        // BusyBox `blkid` ignores `-s PTTYPE -o value` and may print `KEY=VAL`
                        // stale whole-disk filesystem lines with exit 0; fall back to pure-Rust
                        // LBA1/4Kn `"EFI PART"` magic inspection for anything other than exact tokens.
                        _ => detect_gpt_magic(Path::new(boot_disk)).unwrap_or(false),
                    };
                    // Round-7 L5: Confine syslinux `gptmbr.bin`/`mbr.bin` resolution inside
                    // `canonical_target` so absolute symlinks resolve inside target instead of
                    // reading from (or missing on) the Live ISO host.
                    let mbr_rel = if is_gpt {
                        "/usr/share/syslinux/gptmbr.bin"
                    } else {
                        "/usr/share/syslinux/mbr.bin"
                    };
                    let mbr_bin = resolve_path_confined_under_root(&canonical_target, mbr_rel)?;

                    if fs::symlink_metadata(&mbr_bin)
                        .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
                    {
                        let if_arg = format!("if={}", mbr_bin.display());
                        let of_arg = format!("of={boot_disk}");
                        let dd_spec = CommandSpec::new("dd")
                            .args([
                                &if_arg,
                                &of_arg,
                                "bs=440",
                                "count=1",
                                "conv=notrunc",
                            ])
                            .timeout_secs(60);
                        let out = runner.run(&dd_spec).with_context(|| {
                            format!("failed to execute `dd` to write syslinux MBR to '{boot_disk}'")
                        })?;
                        if !out.success() {
                            bail!(
                                "failed writing syslinux MBR to '{boot_disk}' (exit {}): {}",
                                out.status_code,
                                out.stderr.trim()
                            );
                        }
                        if is_gpt {
                            fstab_notes.push(format!(
                                "installed syslinux GPT MBR (gptmbr.bin) to '{boot_disk}'; \
                                 ensure the boot partition has the GPT legacy_boot flag set"
                            ));
                        } else {
                            fstab_notes.push(format!(
                                "installed syslinux MBR (mbr.bin) to '{boot_disk}'; \
                                 ensure the boot partition has the bootable (0x80) flag set"
                            ));
                        }
                    } else {
                        warn!(
                            boot_disk = %boot_disk,
                            mbr_path = %mbr_bin.display(),
                            is_gpt,
                            "syslinux MBR binary not found; skipping MBR write"
                        );
                        fstab_notes.push(format!(
                            "warning: syslinux MBR binary '{}' not found; skipped MBR write to '{boot_disk}'",
                            mbr_bin.display()
                        ));
                    }
                } else {
                    warn!(
                        "syslinux MBR was not written because --boot-disk was not provided; \
                         if restoring onto a blank disk, install /usr/share/syslinux/mbr.bin (or gptmbr.bin for GPT) manually"
                    );
                }
            }
        }

        drop(chroot_guard);
        bootloader_repaired = true;
    }

    let _ = runner.run(&CommandSpec::new("sync").timeout_secs(60));

    let nic_note = "reminder: review /etc/network/interfaces if network interface names changed on new hardware".to_string();
    info!("{nic_note}");
    fstab_notes.push(nic_note);

    Ok(AlpineRestoreSummary {
        snapshot: effective_snapshot,
        target: canonical_target,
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
UUID=old-boot-uuid\t/boot/\t\text4\trw,relatime\t0 2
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
        assert!(
            rewritten.contains("UUID=new-root-1111      /               ext4    rw,relatime     0 1\n")
        );
        // Trailing slash on `/boot/` matched `/boot` in `mount_uuids`
        assert!(rewritten.contains("UUID=new-boot-2222\t/boot/\t\text4\trw,relatime\t0 2\n"));
        // Unmatched real disk fs preserved verbatim
        assert!(
            rewritten.contains("/dev/sda3               /data           xfs     defaults        0 2\n")
        );
        // Virtual pseudo filesystems untouched and not flagged
        assert!(
            rewritten.contains("tmpfs                   /tmp            tmpfs   nosuid,nodev    0 0\n")
        );
        assert!(
            rewritten.contains("UUID=old-swap-uuid      none            swap    sw              0 0\n")
        );

        assert_eq!(notes.len(), 4);
        assert_eq!(notes[0], "updated /: UUID=old-root-uuid -> UUID=new-root-1111");
        assert_eq!(notes[1], "updated /boot: UUID=old-boot-uuid -> UUID=new-boot-2222");
        assert_eq!(
            notes[2],
            "unmatched partition in fstab (verify manually): /data (/dev/sda3)"
        );
        assert_eq!(
            notes[3],
            "unmatched swap partition in fstab (verify manually): none (UUID=old-swap-uuid)"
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

        // Also test /etc/update-extlinux.conf rewriting
        let update_conf = "\
# root=UUID=comment-should-stay
root=UUID=old-1234-abcd
default_kernel_opts=\"quiet root=UUID=old-1234-abcd rootfstype=ext4\"
";
        let updated_ue = rewrite_update_extlinux_conf_root_uuid(update_conf, "new-9999-beef");
        assert!(updated_ue.contains("# root=UUID=comment-should-stay\n"));
        assert!(updated_ue.contains("root=UUID=new-9999-beef\n"));
        assert!(updated_ue
            .contains("default_kernel_opts=\"quiet root=UUID=new-9999-beef rootfstype=ext4\"\n"));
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
    fn test_parse_proc_mounts_under() {
        let proc_mounts = "\
tmpfs / tmpfs rw,relatime 0 0
/dev/sda2 /mnt/target ext4 rw,relatime 0 0
/dev/sda1 /mnt/target/boot/efi vfat rw,relatime 0 0
/dev/mapper/vg0-data /mnt/target/srv/my\\040data xfs rw 0 0
proc /mnt/target/proc proc rw 0 0
/dev/sdb1 /mnt/target2 ext4 rw 0 0
";
        let parsed = parse_proc_mounts_under(proc_mounts, "/mnt/target/");
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed.get("/").map(String::as_str), Some("/dev/sda2"));
        assert_eq!(
            parsed.get("/boot/efi").map(String::as_str),
            Some("/dev/sda1")
        );
        assert_eq!(
            parsed.get("/srv/my data").map(String::as_str),
            Some("/dev/mapper/vg0-data")
        );
        assert!(!parsed.contains_key("/proc"));
    }

    #[test]
    fn test_find_meta_dir_with_markers_requires_both_system_and_manifest_and_excludes_root() {
        let paths = vec![
            "/system.json".to_string(),
            "/manifest.json".to_string(),
            "/usr/share/doc/system.json".to_string(),
            "/srv/app/node_modules/pkg/manifest.json".to_string(),
            "/opt/backups/meta/system.json".to_string(),
            "/opt/backups/meta/manifest.json".to_string(),
        ];
        assert_eq!(
            find_meta_dir_with_markers(&paths).as_deref(),
            Some("/opt/backups/meta")
        );

        // Missing manifest.json returns None
        let only_system = vec!["/usr/share/doc/system.json".to_string()];
        assert_eq!(find_meta_dir_with_markers(&only_system), None);
    }

    #[test]
    fn test_parse_busybox_blkid_uuid() {
        assert_eq!(
            parse_busybox_blkid_uuid(r#"/dev/sda2: UUID="abcd-1234-ef56" TYPE="ext4""#).as_deref(),
            Some("abcd-1234-ef56")
        );
        assert_eq!(
            parse_busybox_blkid_uuid("/dev/nvme0n1p2: LABEL='root' UUID='9999-aaaa' TYPE='btrfs'")
                .as_deref(),
            Some("9999-aaaa")
        );
        // Must ignore PARTUUID= and extract real UUID=
        assert_eq!(
            parse_busybox_blkid_uuid(
                r#"/dev/sda2: PARTUUID="1111-part" UUID="2222-real" TYPE="ext4""#
            )
            .as_deref(),
            Some("2222-real")
        );
        // PARTUUID alone must not match UUID
        assert_eq!(
            parse_busybox_blkid_uuid(r#"/dev/sda2: PARTUUID="1111-part" TYPE="ext4""#),
            None
        );
        assert_eq!(parse_busybox_blkid_uuid(""), None);

        // Also verify BusyBox fallback in resolve_missing_uuids_via_blkid
        let mock = MockRunner::new();
        mock.push_response(
            "blkid -s UUID -o value /dev/sda2",
            CommandOutput::err(1, "blkid: unrecognized option: s"),
        );
        mock.push_response(
            "blkid /dev/sda2",
            CommandOutput::ok(r#"/dev/sda2: LABEL="root" UUID="busybox-uuid-42" TYPE="ext4""#),
        );
        let mut sources = HashMap::new();
        sources.insert("/".to_string(), "/dev/sda2".to_string());
        let mut uuids = HashMap::new();
        resolve_missing_uuids_via_blkid(&mock, &sources, &mut uuids);
        assert_eq!(uuids.get("/").map(String::as_str), Some("busybox-uuid-42"));
    }

    #[test]
    fn test_rewrite_extlinux_replaces_dev_partuuid_label_and_uuid() {
        let conf = "\
LABEL devroot
  APPEND root=/dev/sda2 modules=sd-mod,ext4 quiet rootfstype=ext4
LABEL partuuidroot
  APPEND root=PARTUUID=1111-2222-02 quiet
LABEL labelroot
  APPEND quiet root=LABEL=alpine_root modules=ext4
LABEL uuidroot
  APPEND root=UUID=old-uuid-0000 quiet
";
        let updated = rewrite_extlinux_root_uuid(conf, "fresh-uuid-7777");
        assert!(updated.contains(
            "  APPEND root=UUID=fresh-uuid-7777 modules=sd-mod,ext4 quiet rootfstype=ext4\n"
        ));
        assert!(updated.contains("  APPEND root=UUID=fresh-uuid-7777 quiet\n"));
        assert!(updated.contains("  APPEND quiet root=UUID=fresh-uuid-7777 modules=ext4\n"));
        assert!(!updated.contains("/dev/sda2"));
        assert!(!updated.contains("PARTUUID=1111-2222-02"));
        assert!(!updated.contains("LABEL=alpine_root"));
        assert!(!updated.contains("old-uuid-0000"));

        let update_conf = "\
# root=/dev/sda2 commented out
root=/dev/nvme0n1p2
default_kernel_opts=\"quiet root=PARTUUID=abcd-01 rootfstype=ext4\"
alt_opts=\"root=LABEL=sysroot\"
quoted_root=\"/dev/sda2\"
root=\"/dev/sda3\"
";
        let updated_ue = rewrite_update_extlinux_conf_root_uuid(update_conf, "fresh-uuid-7777");
        assert!(updated_ue.contains("# root=/dev/sda2 commented out\n"));
        assert!(updated_ue.contains("root=UUID=fresh-uuid-7777\n"));
        assert!(updated_ue
            .contains("default_kernel_opts=\"quiet root=UUID=fresh-uuid-7777 rootfstype=ext4\"\n"));
        assert!(updated_ue.contains("alt_opts=\"root=UUID=fresh-uuid-7777\"\n"));
        assert!(updated_ue.contains("quoted_root=\"/dev/sda2\"\n"));
        assert!(updated_ue.contains("root=\"UUID=fresh-uuid-7777\"\n"));
    }

    #[test]
    fn test_chroot_mount_guard_unmounts_in_reverse_order() {
        let dir = tempfile::tempdir().unwrap();
        let mock = MockRunner::new();

        let mut expected_srcs = vec!["/dev"];
        if Path::new("/dev/pts").exists() {
            expected_srcs.push("/dev/pts");
        }
        expected_srcs.push("/proc");
        expected_srcs.push("/sys");
        if Path::new("/run").exists() {
            expected_srcs.push("/run");
        }

        {
            let guard = ChrootMountGuard::mount(&mock, dir.path(), false).unwrap();
            assert_eq!(guard.mounted_paths().len(), expected_srcs.len());
        }

        let calls = mock.calls();
        let bind_calls: Vec<&CommandSpec> = calls
            .iter()
            .filter(|c| c.program == "mount" && c.args.first().map(String::as_str) == Some("-o"))
            .collect();
        let private_calls: Vec<&CommandSpec> = calls
            .iter()
            .filter(|c| {
                c.program == "mount" && c.args.first().map(String::as_str) == Some("--make-private")
            })
            .collect();
        let umount_calls: Vec<&CommandSpec> =
            calls.iter().filter(|c| c.program == "umount").collect();

        let n = expected_srcs.len();
        assert_eq!(bind_calls.len(), n);
        assert_eq!(private_calls.len(), 2, "must isolate /dev and /sys propagation via --make-private");
        assert_eq!(umount_calls.len(), n);
        for (i, src) in expected_srcs.iter().enumerate() {
            assert_eq!(bind_calls[i].program, "mount");
            assert_eq!(bind_calls[i].args[0], "-o");
            assert_eq!(bind_calls[i].args[1], "bind");
            assert_eq!(bind_calls[i].args[2], *src);
        }
        for (i, src) in expected_srcs.iter().rev().enumerate() {
            let umount_call = umount_calls[i];
            assert_eq!(umount_call.program, "umount");
            assert!(
                umount_call.ignore_shutdown,
                "umount during ChrootMountGuard drop must set ignore_shutdown(true)"
            );
            let expected_suffix = src.trim_start_matches('/');
            let normalized_arg = umount_call.args[0].replace('\\', "/");
            assert!(
                normalized_arg.ends_with(expected_suffix),
                "expected umount arg '{}' to end with '{}'",
                normalized_arg,
                expected_suffix
            );
        }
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
                && spec.args.iter().any(|a| a == "restore")
                && out.success()
            {
                if let Some(pos) = spec.args.iter().position(|a| a == "--target") {
                    if let Some(target_dir) = spec.args.get(pos + 1) {
                        let meta_path =
                            join_snapshot_rel_path(Path::new(target_dir), &self.meta_dir_posix)?;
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
    fn test_run_restore_alpine_fails_when_root_uuid_missing() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::create_dir_all(&target).unwrap();
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret").unwrap();

        // Target passes `mountpoint -q`, but findmnt & blkid yield no UUID for `/`
        let inner = MockRunner::new();
        inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        inner.push_response("findmnt -rno TARGET,UUID", CommandOutput::err(1, "not found"));
        inner.push_response("findmnt -rno TARGET,SOURCE", CommandOutput::err(1, "not found"));
        // Default MockRunner returns exit 0 for `mountpoint -q <target>`, so mountpoint check passes!
        let runner = RestoreMetaMockRunner {
            inner,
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

        let opts = AlpineRestoreOptions {
            repo: "/tmp/repo".into(),
            password_file: pw_file.to_string_lossy().into_owned(),
            target,
            snapshot: "latest".into(),
            host: None,
            meta_dir: "/var/backups/alpine-vault/meta".into(),
            boot_disk: None,
            efi_dir: None,
            skip_bootloader: true,
            comment_unmatched_fstab: false,
            cleanup_archives: false,
            cryptroot_uuid: None,
            resume_uuid: None,
            volume_timeout_secs: 0,
            dry_run: false,
            yes: true,
        };

        let err = run_restore_alpine(&runner, &opts).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("root filesystem UUID"), "unexpected error: {msg}");
        assert!(msg.contains("apk add util-linux blkid"), "unexpected error: {msg}");
    }

    #[test]
    fn test_run_restore_alpine_guards_os_arch_boot_disk_mountpoint_yes_and_dry_run() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::create_dir_all(&target).unwrap();
        let target_canon = fs::canonicalize(&target).unwrap();
        let target_match = path_for_mount_match(&target_canon);
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret").unwrap();

        let base_opts = AlpineRestoreOptions {
            repo: "/tmp/repo".into(),
            password_file: pw_file.to_string_lossy().into_owned(),
            target: target.clone(),
            snapshot: "latest".into(),
            host: None,
            meta_dir: "/var/backups/alpine-vault/meta".into(),
            boot_disk: None,
            efi_dir: None,
            skip_bootloader: true,
            comment_unmatched_fstab: false,
            cleanup_archives: false,
            cryptroot_uuid: None,
            resume_uuid: None,
            volume_timeout_secs: 0,
            dry_run: false,
            yes: true,
        };

        // 0. Rejects boot_disk starting with '-'
        let mut bad_disk_opts = base_opts.clone();
        bad_disk_opts.boot_disk = Some("--evil".into());
        let err = run_restore_alpine(&MockRunner::new(), &bad_disk_opts).unwrap_err();
        assert!(err.to_string().contains("must not start with '-'"));

        // 1. Rejects non-Alpine snapshots (macOS and generic Linux)
        for bad_os in [TargetOs::MacOs, TargetOs::Linux] {
            let bad_inner = MockRunner::new();
            bad_inner.push_response(
                "findmnt -rno TARGET,UUID",
                CommandOutput::ok(format!("{target_match} root-uuid-1\n")),
            );
            let bad_runner = RestoreMetaMockRunner {
                inner: bad_inner,
                system_info: SystemInfo {
                    source_os: bad_os,
                    hostname: "other".into(),
                    arch: "x86_64".into(),
                    os_release: "other".into(),
                    kernel: "6.6".into(),
                    bootloader: None,
                },
                meta_dir_posix: "/var/backups/alpine-vault/meta".into(),
            };
            let err = run_restore_alpine(&bad_runner, &base_opts).unwrap_err();
            assert!(err.to_string().contains("Alpine Linux snapshots"));
        }

        // 2. Rejects cross-arch snapshot
        let cross_arch_inner = MockRunner::new();
        cross_arch_inner.push_response("uname -m", CommandOutput::ok("aarch64\n"));
        cross_arch_inner.push_response(
            "findmnt -rno TARGET,UUID",
            CommandOutput::ok(format!("{target_match} root-uuid-1\n")),
        );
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

        // 3. Rejects unmounted target directory (protects Live ISO RAM tmpfs)
        let unmounted_inner = MockRunner::new();
        unmounted_inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        unmounted_inner.push_response("findmnt -rno TARGET,UUID", CommandOutput::ok(""));
        unmounted_inner.push_response("findmnt -rno TARGET,SOURCE", CommandOutput::ok(""));
        unmounted_inner.push_response("mountpoint", CommandOutput::err(1, ""));
        let unmounted_runner = RestoreMetaMockRunner {
            inner: unmounted_inner,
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
        let err = run_restore_alpine(&unmounted_runner, &base_opts).unwrap_err();
        assert!(err.to_string().contains("not an active mountpoint"));

        // 4. Refuses without --yes when mounted and not dry-run
        let no_yes_inner = MockRunner::new();
        no_yes_inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        no_yes_inner.push_response(
            "findmnt -rno TARGET,UUID",
            CommandOutput::ok(format!("{target_match} root-uuid-1\n")),
        );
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

        // 5. Dry-run succeeds without --yes when mounted and does not mutate target
        let dry_inner = MockRunner::new();
        dry_inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        dry_inner.push_response(
            "findmnt -rno TARGET,UUID",
            CommandOutput::ok(format!("{target_match} root-uuid-1\n")),
        );
        let dry_runner = RestoreMetaMockRunner {
            inner: dry_inner.clone(),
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
        // Dry-run must use `--no-cache` and `--no-lock` AND only stage small metadata files
        let dry_restic_calls: Vec<_> = dry_inner
            .calls()
            .into_iter()
            .filter(|c| c.program == "restic")
            .collect();
        assert!(!dry_restic_calls.is_empty());
        assert!(dry_restic_calls.iter().all(|c| {
            c.args.contains(&"--no-cache".to_string())
                && c.args.contains(&"--no-lock".to_string())
                && !c.args.contains(&"--cache-dir".to_string())
        }));
        let dry_meta_restore = dry_restic_calls
            .iter()
            .find(|c| c.args.contains(&"restore".to_string()))
            .expect("expected metadata restore call");
        assert!(dry_meta_restore
            .args
            .contains(&"/var/backups/alpine-vault/meta/system.json".to_string()));
        assert!(dry_meta_restore
            .args
            .contains(&"/var/backups/alpine-vault/meta/manifest.json".to_string()));
        assert!(dry_meta_restore
            .args
            .contains(&"/var/backups/alpine-vault/meta/disks.json".to_string()));
        assert!(!dry_meta_restore
            .args
            .contains(&"/var/backups/alpine-vault/meta".to_string()));
    }

    #[test]
    fn test_run_restore_alpine_full_flow_uefi_arm64_mkinitfs_kver_and_extlinux_mbr() {
        let dir = tempfile::tempdir().unwrap();
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret").unwrap();

        // 1. UEFI + aarch64 GRUB flow with two installed kernel versions in lib/modules
        let uefi_target = dir.path().join("uefi_target");
        fs::create_dir_all(uefi_target.join("etc")).unwrap();
        fs::create_dir_all(uefi_target.join("lib/modules/6.6.32-0-lts")).unwrap();
        fs::create_dir_all(uefi_target.join("lib/modules/6.6.32-0-virt")).unwrap();
        fs::write(
            uefi_target.join("etc/fstab"),
            "UUID=old-root / ext4 rw,relatime 0 1\n",
        )
        .unwrap();

        let uefi_canon = fs::canonicalize(&uefi_target).unwrap();
        let target_match = path_for_mount_match(&uefi_canon);
        let uefi_inner = MockRunner::new();
        uefi_inner.push_response("uname -m", CommandOutput::ok("aarch64\n"));
        uefi_inner.push_response(
            "findmnt -rno TARGET,UUID",
            CommandOutput::ok(format!(
                "{target_match} new-arm-root-uuid\n{target_match}/boot/efi new-arm-efi-uuid\n"
            )),
        );
        uefi_inner.push_response(
            "findmnt -rno TARGET,FSTYPE",
            CommandOutput::ok(format!("{target_match} ext4\n{target_match}/boot/efi vfat\n")),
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
            host: None,
            meta_dir: "/var/backups/alpine-vault/meta".into(),
            boot_disk: None,
            efi_dir: Some(uefi_target.join("boot/efi")),
            skip_bootloader: false,
            comment_unmatched_fstab: false,
            cleanup_archives: false,
            cryptroot_uuid: None,
            resume_uuid: None,
            volume_timeout_secs: 0,
            dry_run: false,
            yes: true,
        };
        let summary = run_restore_alpine(&uefi_runner, &uefi_opts).unwrap();
        assert!(summary.bootloader_repaired);
        assert!(!summary.dry_run);
        assert!(summary
            .fstab_notes
            .iter()
            .any(|n| n.contains("/etc/network/interfaces")));
        assert!(uefi_target.join("etc/fstab.alpine-vault.bak").is_file());
        assert_eq!(
            fs::read_to_string(uefi_target.join("etc/fstab")).unwrap(),
            "UUID=new-arm-root-uuid / ext4 rw,relatime 0 1\n"
        );
        for d in ["proc", "sys", "dev", "run", "tmp", "mnt", "media"] {
            assert!(uefi_target.join(d).is_dir());
        }
        let uefi_calls = uefi_inner.calls();
        // Verify full restore used disk-backed cache directory on target and cleaned it up after
        assert!(uefi_calls.iter().any(|c| {
            c.program == "restic"
                && c.args.contains(&"--cache-dir".to_string())
                && c.args
                    .iter()
                    .any(|a| a.contains(".alpine-vault-restic-cache"))
                && c.args.contains(&"restore".to_string())
        }));
        assert!(
            !uefi_target.join(".alpine-vault-restic-cache").exists(),
            "disk-backed restic cache dir must be removed after restore"
        );
        // Verify chroot bind mounts used BusyBox-compatible `mount -o bind`
        assert!(uefi_calls.iter().any(|c| {
            c.program == "mount"
                && c.args.first().map(String::as_str) == Some("-o")
                && c.args.get(1).map(String::as_str) == Some("bind")
        }));
        // Verify mkinitfs was called with each installed kernel release
        assert!(uefi_calls.iter().any(|c| {
            c.program == "chroot"
                && c.args.contains(&"mkinitfs".to_string())
                && c.args.contains(&"6.6.32-0-lts".to_string())
        }));
        assert!(uefi_calls.iter().any(|c| {
            c.program == "chroot"
                && c.args.contains(&"mkinitfs".to_string())
                && c.args.contains(&"6.6.32-0-virt".to_string())
        }));
        assert!(uefi_calls.iter().any(|c| {
            c.program == "chroot"
                && c.args.contains(&"grub-install".to_string())
                && c.args.contains(&"--target=arm64-efi".to_string())
                && c.args.contains(&"--efi-directory=/boot/efi".to_string())
                && c.args.contains(&"--bootloader-id=alpine".to_string())
        }));
        assert!(uefi_calls.iter().any(|c| {
            c.program == "chroot"
                && c.args.contains(&"grub-install".to_string())
                && c.args.contains(&"--target=arm64-efi".to_string())
                && c.args.contains(&"--efi-directory=/boot/efi".to_string())
                && c.args.contains(&"--removable".to_string())
        }));
        assert!(uefi_calls
            .iter()
            .any(|c| c.program == "chroot" && c.args.contains(&"grub-mkconfig".to_string())));
        assert!(uefi_calls.iter().any(|c| c.program == "umount"));

        // 2. Extlinux flow rewrites both update-extlinux.conf and extlinux.conf, runs update-extlinux + dd MBR
        let ext_target = dir.path().join("ext_target");
        fs::create_dir_all(ext_target.join("boot")).unwrap();
        fs::create_dir_all(ext_target.join("etc")).unwrap();
        fs::create_dir_all(ext_target.join("usr/share/syslinux")).unwrap();
        fs::write(ext_target.join("usr/share/syslinux/mbr.bin"), vec![0u8; 440]).unwrap();
        fs::write(
            ext_target.join("etc/fstab"),
            "UUID=old-root / ext4 defaults 0 1\n",
        )
        .unwrap();
        fs::write(
            ext_target.join("etc/update-extlinux.conf"),
            "root=UUID=old-root\ndefault_kernel_opts=\"quiet root=UUID=old-root\"\n",
        )
        .unwrap();
        fs::write(
            ext_target.join("boot/extlinux.conf"),
            "LABEL lts\n  APPEND root=UUID=old-root quiet\n",
        )
        .unwrap();

        let ext_canon = fs::canonicalize(&ext_target).unwrap();
        let ext_target_match = path_for_mount_match(&ext_canon);
        let ext_inner = MockRunner::new();
        ext_inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        ext_inner.push_response(
            "findmnt -rno TARGET,UUID",
            CommandOutput::ok(format!("{ext_target_match} new-ext-root-uuid\n")),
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
            host: None,
            meta_dir: "/var/backups/alpine-vault/meta".into(),
            boot_disk: Some("/dev/sda".into()),
            efi_dir: None,
            skip_bootloader: false,
            comment_unmatched_fstab: false,
            cleanup_archives: false,
            cryptroot_uuid: None,
            resume_uuid: None,
            volume_timeout_secs: 0,
            dry_run: false,
            yes: true,
        };
        let ext_summary = run_restore_alpine(&ext_runner, &ext_opts).unwrap();
        assert!(ext_summary.bootloader_repaired);
        assert_eq!(
            fs::read_to_string(ext_target.join("boot/extlinux.conf")).unwrap(),
            "LABEL lts\n  APPEND root=UUID=new-ext-root-uuid quiet\n"
        );
        assert_eq!(
            fs::read_to_string(ext_target.join("etc/update-extlinux.conf")).unwrap(),
            "root=UUID=new-ext-root-uuid\ndefault_kernel_opts=\"quiet root=UUID=new-ext-root-uuid\"\n"
        );
        let ext_calls = ext_inner.calls();
        assert!(ext_calls
            .iter()
            .any(|c| c.program == "chroot" && c.args.contains(&"update-extlinux".to_string())));
        assert!(ext_calls
            .iter()
            .any(|c| c.program == "chroot" && c.args.contains(&"extlinux".to_string())));
        assert!(ext_calls.iter().any(|c| {
            c.program == "dd"
                && c.args.contains(&"of=/dev/sda".to_string())
                && c.args.contains(&"bs=440".to_string())
                && c.args.contains(&"conv=notrunc".to_string())
        }));
    }

    #[test]
    fn test_uefi_grub_falls_back_to_removable_and_mkconfig_when_nvram_install_fails() {
        let dir = tempfile::tempdir().unwrap();
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret").unwrap();

        let target = dir.path().join("uefi_nvram_fail");
        fs::create_dir_all(target.join("etc/mkinitfs")).unwrap();
        fs::write(
            target.join("etc/fstab"),
            "UUID=old-root / ext4 rw,relatime 0 1\n",
        )
        .unwrap();
        fs::write(
            target.join("etc/mkinitfs/mkinitfs.conf"),
            "features=\"ata base ide scsi usb virtio ext4\"\n",
        )
        .unwrap();

        let target_canon = fs::canonicalize(&target).unwrap();
        let target_match = path_for_mount_match(&target_canon);
        let target_str = target_canon.to_string_lossy().into_owned();

        let inner = MockRunner::new();
        inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        inner.push_response(
            "findmnt -rno TARGET,UUID",
            CommandOutput::ok(format!(
                "{target_match} new-nvme-root-uuid\n{target_match}/boot/efi new-efi-uuid\n"
            )),
        );
        inner.push_response(
            "findmnt -rno TARGET,SOURCE",
            CommandOutput::ok(format!("{target_match} /dev/nvme0n1p2\n")),
        );
        inner.push_response(
            "findmnt -rno TARGET,FSTYPE",
            CommandOutput::ok(format!("{target_match} btrfs\n{target_match}/boot/efi vfat\n")),
        );
        // Simulate UEFI NVRAM write failure (e.g. efivars read-only or VM without NVRAM)
        inner.push_response(
            format!(
                "chroot {target_str} grub-install --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id=alpine"
            ),
            CommandOutput::err(1, "efibootmgr: EFI variables are not supported on this system"),
        );

        let runner = RestoreMetaMockRunner {
            inner: inner.clone(),
            system_info: SystemInfo {
                source_os: TargetOs::Alpine,
                hostname: "alpine-uefi".into(),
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

        let opts = AlpineRestoreOptions {
            repo: "/tmp/repo".into(),
            password_file: pw_file.to_string_lossy().into_owned(),
            target: target.clone(),
            snapshot: "latest".into(),
            host: None,
            meta_dir: "/var/backups/alpine-vault/meta".into(),
            boot_disk: None,
            efi_dir: Some(target.join("boot/efi")),
            skip_bootloader: false,
            comment_unmatched_fstab: false,
            cleanup_archives: false,
            cryptroot_uuid: None,
            resume_uuid: None,
            volume_timeout_secs: 0,
            dry_run: false,
            yes: true,
        };

        let summary = run_restore_alpine(&runner, &opts)
            .expect("restore should succeed via --removable fallback when NVRAM install fails");
        assert!(summary.bootloader_repaired);

        // Verify warning note about NVRAM failure and success note about fallback EFI binary
        assert!(
            summary
                .fstab_notes
                .iter()
                .any(|n| n.contains("UEFI NVRAM grub-install failed") && n.contains("--removable")),
            "expected NVRAM fallback warning in notes: {:?}",
            summary.fstab_notes
        );
        assert!(
            summary
                .fstab_notes
                .iter()
                .any(|n| n.contains(r"\EFI\BOOT\BOOTX64.EFI")),
            "expected fallback EFI binary note: {:?}",
            summary.fstab_notes
        );

        // Verify fstab synchronized fstype from ext4 -> btrfs, reset options to safe defaults,
        // AND mkinitfs.conf gained nvme + btrfs
        assert_eq!(
            fs::read_to_string(target.join("etc/fstab")).unwrap(),
            "UUID=new-nvme-root-uuid / btrfs defaults,relatime 0 1\n"
        );
        assert_eq!(
            fs::read_to_string(target.join("etc/mkinitfs/mkinitfs.conf")).unwrap(),
            "features=\"ata base ide scsi usb virtio ext4 nvme btrfs\"\n"
        );

        let calls = inner.calls();
        // Verify `--removable` AND `grub-mkconfig` were BOTH executed after NVRAM failure
        assert!(calls.iter().any(|c| {
            c.program == "chroot"
                && c.args.contains(&"grub-install".to_string())
                && c.args.contains(&"--removable".to_string())
        }));
        assert!(calls.iter().any(|c| {
            c.program == "chroot"
                && c.args.contains(&"grub-mkconfig".to_string())
                && c.args.contains(&"/boot/grub/grub.cfg".to_string())
        }));
        // Verify every chroot call sets standard PATH
        let chroot_calls: Vec<_> = calls.iter().filter(|c| c.program == "chroot").collect();
        assert!(!chroot_calls.is_empty());
        assert!(chroot_calls.iter().all(|c| {
            c.envs.iter().any(|(k, v)| {
                k == "PATH" && v == "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
            })
        }));
        // Verify Stage 0 AND main restore both used the disk-backed cache on target AND `--no-lock`
        let restic_restore_calls: Vec<_> = calls
            .iter()
            .filter(|c| c.program == "restic" && c.args.contains(&"restore".to_string()))
            .collect();
        assert!(restic_restore_calls.len() >= 2);
        assert!(restic_restore_calls.iter().all(|c| {
            c.args.contains(&"--no-lock".to_string())
                && c.args.contains(&"--cache-dir".to_string())
                && c.args
                    .iter()
                    .any(|a| a.contains(".alpine-vault-restic-cache"))
        }));
    }

    #[test]
    fn test_rewrite_fstab_updates_changed_fstype() {
        let original = "\
# /etc/fstab
UUID=old-root-uuid      /               ext4    rw,relatime     0 1
UUID=old-boot-uuid\t/boot\t\text4\trw,relatime\t0 2
UUID=old-efi-uuid       /boot/efi       vfat    fmask=0022      0 2
";

        let mut uuids = HashMap::new();
        uuids.insert("/".to_string(), "new-root-uuid".to_string());
        uuids.insert("/boot".to_string(), "new-boot-uuid".to_string());
        uuids.insert("/boot/efi".to_string(), "new-efi-uuid".to_string());

        let mut fstypes = HashMap::new();
        fstypes.insert("/".to_string(), "btrfs".to_string());
        fstypes.insert("/boot".to_string(), "xfs".to_string());
        fstypes.insert("/boot/efi".to_string(), "vfat".to_string());

        let (rewritten, notes) = rewrite_fstab_uuids_and_fstypes(original, &uuids, &fstypes);

        assert!(rewritten
            .contains("UUID=new-root-uuid      /               btrfs    defaults,relatime     0 1\n"));
        assert!(rewritten.contains("UUID=new-boot-uuid\t/boot\t\txfs\tdefaults,relatime\t0 2\n"));
        assert!(rewritten
            .contains("UUID=new-efi-uuid       /boot/efi       vfat    fmask=0022      0 2\n"));

        assert!(notes
            .iter()
            .any(|n| n == "updated / fstype: ext4 -> btrfs"));
        assert!(notes
            .iter()
            .any(|n| n == "updated /boot fstype: ext4 -> xfs"));
        // Unchanged fstype (`/boot/efi` vfat -> vfat) should NOT emit a spurious fstype change note
        assert!(!notes.iter().any(|n| n.contains("/boot/efi fstype")));
    }

    #[test]
    fn test_ensure_mkinitfs_features_adds_missing_nvme_and_btrfs() {
        let conf = "\
# /etc/mkinitfs/mkinitfs.conf
# features=\"commented-out\"
features=\"ata base ide scsi usb virtio ext4\"
";
        let (updated, added) = ensure_mkinitfs_features(conf, &["nvme", "btrfs", "ext4"]);
        assert_eq!(added, vec!["nvme".to_string(), "btrfs".to_string()]);
        assert!(updated.contains("# features=\"commented-out\"\n"));
        assert!(updated.contains("features=\"ata base ide scsi usb virtio ext4 nvme btrfs\"\n"));

        // Running again is idempotent and reports no added features
        let (idempotent, added2) = ensure_mkinitfs_features(&updated, &["nvme", "btrfs", "ext4"]);
        assert!(added2.is_empty());
        assert_eq!(idempotent, updated);
    }

    #[test]
    fn test_detect_gpt_magic_reads_lba1_efi_part() {
        let dir = tempfile::tempdir().unwrap();

        let gpt_img = dir.path().join("gpt.img");
        let mut gpt_bytes = vec![0u8; 1024];
        gpt_bytes[450] = 0xEE;
        gpt_bytes[510] = 0x55;
        gpt_bytes[511] = 0xAA;
        gpt_bytes[512..520].copy_from_slice(b"EFI PART");
        fs::write(&gpt_img, &gpt_bytes).unwrap();
        assert_eq!(detect_gpt_magic(&gpt_img), Some(true));

        // H14c: DOS/MBR disk with 0x83 partition + stale "EFI PART" at LBA 1 MUST return Some(false)
        let stale_gpt_img = dir.path().join("stale_gpt.img");
        let mut stale_bytes = vec![0u8; 1024];
        stale_bytes[450] = 0x83;
        stale_bytes[510] = 0x55;
        stale_bytes[511] = 0xAA;
        stale_bytes[512..520].copy_from_slice(b"EFI PART");
        fs::write(&stale_gpt_img, &stale_bytes).unwrap();
        assert_eq!(detect_gpt_magic(&stale_gpt_img), Some(false));

        let mbr_img = dir.path().join("mbr.img");
        fs::write(&mbr_img, vec![0u8; 1024]).unwrap();
        assert_eq!(detect_gpt_magic(&mbr_img), Some(false));

        let short_img = dir.path().join("short.img");
        fs::write(&short_img, vec![0u8; 128]).unwrap();
        assert_eq!(detect_gpt_magic(&short_img), None);

        assert_eq!(detect_gpt_magic(&dir.path().join("missing.img")), None);
    }

    #[test]
    fn test_rewrite_fstab_resets_incompatible_mount_options_on_fstype_change() {
        let original = "\
UUID=old-root / ext4 rw,relatime,errors=remount-ro,data=ordered 0 1
UUID=old-esp  /boot/efi ext4 rw,relatime 0 2
UUID=old-same /srv btrfs subvol=@srv,compress=zstd 0 0
";
        let mut uuids = HashMap::new();
        uuids.insert("/".to_string(), "new-root".to_string());
        uuids.insert("/boot/efi".to_string(), "new-esp".to_string());
        uuids.insert("/srv".to_string(), "new-srv".to_string());

        let mut fstypes = HashMap::new();
        fstypes.insert("/".to_string(), "btrfs".to_string());
        fstypes.insert("/boot/efi".to_string(), "vfat".to_string());
        fstypes.insert("/srv".to_string(), "BTRFS".to_string());

        let (rewritten, notes) = rewrite_fstab_uuids_and_fstypes(original, &uuids, &fstypes);
        assert!(rewritten.contains("UUID=new-root / btrfs defaults,relatime 0 1\n"));
        assert!(rewritten.contains("UUID=new-esp  /boot/efi vfat defaults 0 2\n"));
        // Case-insensitive identical fstype (btrfs == BTRFS) keeps original options intact
        assert!(rewritten.contains("UUID=new-srv /srv btrfs subvol=@srv,compress=zstd 0 0\n"));
        assert!(notes.iter().any(|n| n.contains("reset / mount options") && n.contains("subvol=")));
        assert!(notes.iter().any(|n| n.contains("reset /boot/efi mount options") && n.contains("-> defaults")));
        assert!(!notes.iter().any(|n| n.contains("reset /srv mount options")));
    }

    #[test]
    fn test_rewrite_extlinux_updates_rootfstype_and_modules() {
        let ext_conf = "\
LABEL lts
  LINUX vmlinuz-lts
  APPEND root=UUID=old-uuid modules=sd-mod,usb-storage,ext4 quiet rootfstype=ext4
LABEL already
  APPEND root=UUID=old-uuid modules=sd-mod,btrfs quiet rootfstype=btrfs
";
        let updated = rewrite_extlinux_root_and_fstype(ext_conf, "new-btrfs-uuid", Some("btrfs"));
        assert!(updated.contains(
            "  APPEND root=UUID=new-btrfs-uuid modules=sd-mod,usb-storage,ext4,btrfs quiet rootfstype=btrfs\n"
        ));
        // Does not duplicate `btrfs` when already in `modules=`
        assert!(updated.contains(
            "  APPEND root=UUID=new-btrfs-uuid modules=sd-mod,btrfs quiet rootfstype=btrfs\n"
        ));

        let update_conf = "\
# modules=sd-mod,ext4 rootfstype=ext4
root=UUID=old-uuid
modules=sd-mod,usb-storage,ext4
default_kernel_opts=\"quiet root=UUID=old-uuid rootfstype=ext4\"
";
        let updated_ue = rewrite_update_extlinux_conf_root_and_fstype(
            update_conf,
            "new-xfs-uuid",
            Some("xfs"),
        );
        assert!(updated_ue.contains("# modules=sd-mod,ext4 rootfstype=ext4\n"));
        assert!(updated_ue.contains("root=UUID=new-xfs-uuid\n"));
        assert!(updated_ue.contains("modules=sd-mod,usb-storage,ext4,xfs\n"));
        assert!(updated_ue
            .contains("default_kernel_opts=\"quiet root=UUID=new-xfs-uuid rootfstype=xfs\"\n"));
    }

    #[test]
    fn test_uefi_grub_fails_when_efi_partition_not_mounted() {
        let dir = tempfile::tempdir().unwrap();
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret").unwrap();

        let target = dir.path().join("uefi_no_esp");
        fs::create_dir_all(target.join("etc")).unwrap();
        fs::write(target.join("etc/fstab"), "UUID=old / ext4 defaults 0 1\n").unwrap();

        let target_canon = fs::canonicalize(&target).unwrap();
        let target_match = path_for_mount_match(&target_canon);

        let inner = MockRunner::new();
        inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        // Only `/` is mounted; `/boot/efi` is NOT mounted!
        inner.push_response(
            "findmnt -rno TARGET,UUID",
            CommandOutput::ok(format!("{target_match} root-uuid-1\n")),
        );
        inner.push_response(
            "findmnt -rno TARGET,FSTYPE",
            CommandOutput::ok(format!("{target_match} ext4\n")),
        );

        let runner = RestoreMetaMockRunner {
            inner: inner.clone(),
            system_info: SystemInfo {
                source_os: TargetOs::Alpine,
                hostname: "alpine-uefi".into(),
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

        let opts = AlpineRestoreOptions {
            repo: "/tmp/repo".into(),
            password_file: pw_file.to_string_lossy().into_owned(),
            target: target.clone(),
            snapshot: "latest".into(),
            host: None,
            meta_dir: "/var/backups/alpine-vault/meta".into(),
            boot_disk: None,
            efi_dir: Some(target.join("boot/efi")),
            skip_bootloader: false,
            comment_unmatched_fstab: false,
            cleanup_archives: false,
            cryptroot_uuid: None,
            resume_uuid: None,
            volume_timeout_secs: 0,
            dry_run: false,
            yes: true,
        };

        let err = run_restore_alpine(&runner, &opts).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("UEFI EFI System Partition '/boot/efi' is not mounted"),
            "unexpected error: {msg}"
        );
        // Must NEVER run grub-install when ESP is not mounted
        assert!(inner
            .calls()
            .iter()
            .all(|c| !(c.program == "chroot" && c.args.contains(&"grub-install".to_string()))));

        // Also verify --efi-dir + BIOS-only extlinux fails clearly
        let ext_inner = MockRunner::new();
        ext_inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        ext_inner.push_response(
            "findmnt -rno TARGET,UUID",
            CommandOutput::ok(format!("{target_match} root-uuid-1\n")),
        );
        let ext_runner = RestoreMetaMockRunner {
            inner: ext_inner,
            system_info: SystemInfo {
                source_os: TargetOs::Alpine,
                hostname: "alpine-ext".into(),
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
        let ext_err = run_restore_alpine(&ext_runner, &opts).unwrap_err();
        assert!(
            ext_err.to_string().contains("--efi-dir") && ext_err.to_string().contains("extlinux"),
            "unexpected error: {ext_err}"
        );

        // Also verify BiosGrub explicitly passes --target=i386-pc
        let bios_target = dir.path().join("bios_grub");
        fs::create_dir_all(bios_target.join("etc")).unwrap();
        fs::write(bios_target.join("etc/fstab"), "UUID=old / ext4 defaults 0 1\n").unwrap();
        let bios_canon = fs::canonicalize(&bios_target).unwrap();
        let bios_match = path_for_mount_match(&bios_canon);
        let bios_inner = MockRunner::new();
        bios_inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        bios_inner.push_response(
            "findmnt -rno TARGET,UUID",
            CommandOutput::ok(format!("{bios_match} bios-root-uuid\n")),
        );
        let bios_runner = RestoreMetaMockRunner {
            inner: bios_inner.clone(),
            system_info: SystemInfo {
                source_os: TargetOs::Alpine,
                hostname: "alpine-bios".into(),
                arch: "x86_64".into(),
                os_release: "3.20".into(),
                kernel: "6.6".into(),
                bootloader: Some(BootloaderInfo {
                    firmware: "bios".into(),
                    kind: "grub".into(),
                }),
            },
            meta_dir_posix: "/var/backups/alpine-vault/meta".into(),
        };
        let bios_opts = AlpineRestoreOptions {
            repo: "/tmp/repo".into(),
            password_file: pw_file.to_string_lossy().into_owned(),
            target: bios_target,
            snapshot: "latest".into(),
            host: None,
            meta_dir: "/var/backups/alpine-vault/meta".into(),
            boot_disk: Some("/dev/sda".into()),
            efi_dir: None,
            skip_bootloader: false,
            comment_unmatched_fstab: false,
            cleanup_archives: false,
            cryptroot_uuid: None,
            resume_uuid: None,
            volume_timeout_secs: 0,
            dry_run: false,
            yes: true,
        };
        run_restore_alpine(&bios_runner, &bios_opts).expect("BIOS GRUB restore should succeed");
        assert!(bios_inner.calls().iter().any(|c| {
            c.program == "chroot"
                && c.args.contains(&"grub-install".to_string())
                && c.args.contains(&"--target=i386-pc".to_string())
                && c.args.contains(&"/dev/sda".to_string())
        }));
    }

    #[test]
    fn test_detect_gpt_magic_supports_4kn_offset_4096() {
        let dir = tempfile::tempdir().unwrap();

        // 4Kn native sector GPT: protective MBR at LBA 0, zeros at offset 512, "EFI PART" at offset 4096
        let gpt_4kn = dir.path().join("gpt_4kn.img");
        let mut bytes = vec![0u8; 8192];
        bytes[450] = 0xEE;
        bytes[510] = 0x55;
        bytes[511] = 0xAA;
        bytes[4096..4104].copy_from_slice(b"EFI PART");
        fs::write(&gpt_4kn, &bytes).unwrap();
        assert_eq!(detect_gpt_magic(&gpt_4kn), Some(true));

        // 4Kn MBR-only disk (8192 bytes of zeros) -> Some(false)
        let mbr_4kn = dir.path().join("mbr_4kn.img");
        fs::write(&mbr_4kn, vec![0u8; 8192]).unwrap();
        assert_eq!(detect_gpt_magic(&mbr_4kn), Some(false));
    }

    #[test]
    fn test_rewrite_default_grub_fstype_updates_rootfstype_and_modules() {
        let conf = "\
# /etc/default/grub
# GRUB_CMDLINE_LINUX_DEFAULT=\"modules=sd-mod,ext4 rootfstype=ext4\"
GRUB_TIMEOUT=2
GRUB_CMDLINE_LINUX_DEFAULT=\"modules=sd-mod,usb-storage,ext4 quiet rootfstype=ext4\"
GRUB_CMDLINE_LINUX=\"rootfstype=ext4 modules=sd-mod,btrfs\"
OTHER_VAR=\"rootfstype=ext4 modules=ext4\"
";
        let updated = rewrite_default_grub_fstype(conf, "btrfs");

        assert!(updated
            .contains("# GRUB_CMDLINE_LINUX_DEFAULT=\"modules=sd-mod,ext4 rootfstype=ext4\"\n"));
        assert!(updated.contains(
            "GRUB_CMDLINE_LINUX_DEFAULT=\"modules=sd-mod,usb-storage,ext4,btrfs quiet rootfstype=btrfs\"\n"
        ));
        // Does not duplicate btrfs when already present in modules=
        assert!(
            updated.contains("GRUB_CMDLINE_LINUX=\"rootfstype=btrfs modules=sd-mod,btrfs\"\n")
        );
        // Non-GRUB_CMDLINE_LINUX* lines untouched
        assert!(updated.contains("OTHER_VAR=\"rootfstype=ext4 modules=ext4\"\n"));
    }

    #[test]
    fn test_rewrite_fstab_comments_unmatched_disk_and_swap_when_enabled() {
        let original = "\
# /etc/fstab
UUID=old-root / ext4 rw,relatime 0 1
/dev/sdb1 /data xfs defaults 0 2
UUID=old-swap none swap sw 0 0
tmpfs /tmp tmpfs nosuid,nodev 0 0
";
        let mut uuids = HashMap::new();
        uuids.insert("/".to_string(), "new-root".to_string());

        let (rewritten, notes) =
            rewrite_fstab_with_options(original, &uuids, &HashMap::new(), true);

        assert!(rewritten.contains("UUID=new-root / ext4 rw,relatime 0 1\n"));
        assert!(rewritten.contains(
            "# commented by alpine-vault (unmatched on target): /dev/sdb1 /data xfs defaults 0 2\n"
        ));
        assert!(rewritten.contains(
            "# commented by alpine-vault (unmatched on target): UUID=old-swap none swap sw 0 0\n"
        ));
        // Virtual pseudo-filesystems stay active and uncommented
        assert!(rewritten.contains("tmpfs /tmp tmpfs nosuid,nodev 0 0\n"));
        assert!(!rewritten.contains("# commented by alpine-vault (unmatched on target): tmpfs"));

        assert!(notes
            .iter()
            .any(|n| n.contains("commented out unmatched partition") && n.contains("/data")));
        assert!(notes
            .iter()
            .any(|n| n.contains("commented out unmatched swap partition") && n.contains("old-swap")));
    }

    #[test]
    fn test_infer_mkinitfs_features_independent_bus_lvm_raid_and_cryptsetup() {
        let mut sources = HashMap::new();
        sources.insert("/".to_string(), "/dev/mapper/vg0-cryptroot".to_string());
        sources.insert("/boot".to_string(), "/dev/nvme0n1p1".to_string());
        let mut fstypes = HashMap::new();
        fstypes.insert("/".to_string(), "btrfs".to_string());
        let sys_blocks = vec!["vda".to_string(), "nvme0n1".to_string()];

        let features = infer_mkinitfs_features(
            &sources,
            &fstypes,
            &sys_blocks,
            Some("# comment\ncryptdata UUID=1234 none luks\n"),
            &[],
            true,
        );
        for expected in ["nvme", "virtio", "lvm", "cryptsetup", "btrfs"] {
            assert!(
                features.contains(&expected),
                "expected '{expected}' in {features:?}"
            );
        }

        // Also test /dev/md0 + /etc/crypttab + scsi from /sys/block
        let mut raid_sources = HashMap::new();
        raid_sources.insert("/".to_string(), "/dev/md0".to_string());
        let raid_features = infer_mkinitfs_features(
            &raid_sources,
            &HashMap::new(),
            &["sda".to_string()],
            Some("luks_root UUID=abcd none luks\n"),
            &[],
            false,
        );
        for expected in ["scsi", "ata", "usb", "raid", "cryptsetup"] {
            assert!(
                raid_features.contains(&expected),
                "expected '{expected}' in {raid_features:?}"
            );
        }

        // N6: Alpine native LUKS `/dev/mapper/root` (without `crypt`/`luks` in name or /etc/crypttab)
        let mut native_luks_sources = HashMap::new();
        native_luks_sources.insert("/".to_string(), "/dev/mapper/root".to_string());
        let native_luks_features = infer_mkinitfs_features(
            &native_luks_sources,
            &HashMap::new(),
            &["nvme0n1".to_string()],
            None,
            &[],
            false,
        );
        assert!(
            native_luks_features.contains(&"cryptsetup"),
            "Alpine /dev/mapper/root must infer cryptsetup: {native_luks_features:?}"
        );
        assert!(
            !native_luks_features.contains(&"lvm"),
            "pure LUKS /dev/mapper/root without /etc/lvm must not infer lvm: {native_luks_features:?}"
        );

        // N6: Boot config containing `cryptroot=` or `cryptdm=` triggers `cryptsetup` even on non-crypt dev name
        let mut plain_sources = HashMap::new();
        plain_sources.insert("/".to_string(), "/dev/sda2".to_string());
        let boot_cfg = "GRUB_CMDLINE_LINUX_DEFAULT=\"cryptroot=UUID=old-luks cryptdm=root quiet\"\n";
        let boot_cfg_features = infer_mkinitfs_features(
            &plain_sources,
            &HashMap::new(),
            &[],
            None,
            &[boot_cfg],
            false,
        );
        assert!(
            boot_cfg_features.contains(&"cryptsetup"),
            "boot config with cryptroot= must infer cryptsetup: {boot_cfg_features:?}"
        );

        // Commented cryptroot= line must NOT false-trigger cryptsetup
        let commented_cfg = "# GRUB_CMDLINE_LINUX_DEFAULT=\"cryptroot=UUID=example\"\n";
        let commented_features = infer_mkinitfs_features(
            &plain_sources,
            &HashMap::new(),
            &[],
            None,
            &[commented_cfg],
            false,
        );
        assert!(!commented_features.contains(&"cryptsetup"));
    }

    #[test]
    fn test_rewrite_boot_cmdline_extra_uuids_rewrites_when_provided_and_warns_when_omitted() {
        let grub_conf = "\
# /etc/default/grub
# GRUB_CMDLINE_LINUX_DEFAULT=\"cryptroot=UUID=comment-luks resume=UUID=comment-swap\"
GRUB_CMDLINE_LINUX_DEFAULT=\"modules=sd-mod,ext4 cryptroot=UUID=old-luks-1111 cryptdm=root resume=UUID=old-swap-2222 quiet\"
";
        // 1. Both UUIDs provided -> rewrites non-comment line only and emits update notes
        let (rewritten, notes) = rewrite_boot_cmdline_extra_uuids(
            grub_conf,
            Some("new-luks-aaaa"),
            Some("new-swap-bbbb"),
        );
        assert!(rewritten.contains(
            "# GRUB_CMDLINE_LINUX_DEFAULT=\"cryptroot=UUID=comment-luks resume=UUID=comment-swap\"\n"
        ));
        assert!(rewritten.contains(
            "GRUB_CMDLINE_LINUX_DEFAULT=\"modules=sd-mod,ext4 cryptroot=UUID=new-luks-aaaa cryptdm=root resume=UUID=new-swap-bbbb quiet\"\n"
        ));
        assert!(!rewritten.contains("old-luks-1111"));
        assert!(!rewritten.contains("old-swap-2222"));
        assert!(notes.iter().any(|n| n.contains("cryptroot=UUID=new-luks-aaaa")));
        assert!(notes.iter().any(|n| n.contains("resume=UUID=new-swap-bbbb")));

        // 2. Both UUIDs omitted -> preserves file verbatim and emits actionable warning notes
        let (unchanged, warn_notes) = rewrite_boot_cmdline_extra_uuids(grub_conf, None, None);
        assert_eq!(unchanged, grub_conf);
        assert!(
            warn_notes
                .iter()
                .any(|n| n.contains("cryptroot=") && n.contains("--cryptroot-uuid")),
            "expected cryptroot warning in {warn_notes:?}"
        );
        assert!(
            warn_notes
                .iter()
                .any(|n| n.contains("resume=") && n.contains("--resume-uuid")),
            "expected resume warning in {warn_notes:?}"
        );
    }

    #[test]
    fn test_verify_grub_target_dir_checks_missing_target_when_grub_lib_present() {
        let dir = tempfile::tempdir().unwrap();
        // No /usr/lib/grub -> Ok (keeps mock tests working)
        assert!(verify_grub_target_dir(dir.path(), "x86_64-efi").is_ok());

        // /usr/lib/grub exists with only i386-pc -> x86_64-efi must fail with actionable message
        fs::create_dir_all(dir.path().join("usr/lib/grub/i386-pc")).unwrap();
        assert!(verify_grub_target_dir(dir.path(), "i386-pc").is_ok());
        let err = verify_grub_target_dir(dir.path(), "x86_64-efi").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("/usr/lib/grub/x86_64-efi"));
        assert!(msg.contains("apk add grub-efi"));
        assert!(msg.contains("--skip-bootloader"));
    }

    #[test]
    fn test_strip_findmnt_subvol_suffix_and_parse_proc_swaps_and_fstab_unescape() {
        // 1. Strip Btrfs [subvol] suffix in helper, parse_findmnt_pairs, and blkid lookup
        assert_eq!(strip_findmnt_subvol_suffix("/dev/sda2[/@]"), "/dev/sda2");
        assert_eq!(
            strip_findmnt_subvol_suffix("/dev/nvme0n1p2[/@root/sub]"),
            "/dev/nvme0n1p2"
        );
        assert_eq!(strip_findmnt_subvol_suffix("/dev/sda2"), "/dev/sda2");

        let findmnt_sources = "\
/mnt/target       /dev/sda2[/@]
/mnt/target/home  /dev/sda2[/@home]
";
        let parsed = parse_findmnt_pairs(findmnt_sources, "/mnt/target");
        assert_eq!(parsed.get("/").map(String::as_str), Some("/dev/sda2"));
        assert_eq!(parsed.get("/home").map(String::as_str), Some("/dev/sda2"));

        let mock = MockRunner::new();
        mock.push_response(
            "blkid -s UUID -o value /dev/sda2",
            CommandOutput::ok("btrfs-root-uuid-1234\n"),
        );
        let mut raw_sources = HashMap::new();
        raw_sources.insert("/".to_string(), "/dev/sda2[/@]".to_string());
        let mut uuids = HashMap::new();
        resolve_missing_uuids_via_blkid(&mock, &raw_sources, &mut uuids);
        assert_eq!(
            uuids.get("/").map(String::as_str),
            Some("btrfs-root-uuid-1234")
        );

        // 2. Parse /proc/swaps skipping header and file swaps, keeping /dev/* block devices
        let proc_swaps = "\
Filename                                Type            Size            Used            Priority
/dev/sda3                               partition       4194300         0               -2
/swapfile                               file            2097148         0               -3
/dev/nvme0n1p4                          partition       8388604         0               -1
/dev/sda3                               partition       4194300         0               -2
";
        assert_eq!(
            parse_proc_swaps_devices(proc_swaps),
            vec!["/dev/sda3".to_string(), "/dev/nvme0n1p4".to_string()]
        );

        // 3. fstab unescaping (\040 / \011) and swap UUID matching while preserving escaped mountpoint
        let fstab = "\
UUID=old-root  /                btrfs  subvol=@,defaults  0 1
UUID=old-data  /srv/my\\040data  ext4   defaults           0 2
UUID=old-swap  none             swap   sw                 0 0
/swapfile      none             swap   sw                 0 0
";
        let mut mount_uuids = HashMap::new();
        mount_uuids.insert("/".to_string(), "new-root-1111".to_string());
        mount_uuids.insert("/srv/my data".to_string(), "new-data-2222".to_string());
        mount_uuids.insert("swap".to_string(), "new-swap-3333".to_string());

        let (rewritten, notes) =
            rewrite_fstab_with_options(fstab, &mount_uuids, &HashMap::new(), true);
        assert!(rewritten.contains("UUID=new-root-1111  /                btrfs"));
        assert!(
            rewritten.contains("UUID=new-data-2222  /srv/my\\040data  ext4"),
            "escaped mountpoint column must be preserved verbatim: {rewritten}"
        );
        assert!(rewritten.contains("UUID=new-swap-3333  none             swap   sw"));
        // Swapfile (non-block-device spec) must remain untouched
        assert!(rewritten.contains("/swapfile      none             swap   sw"));
        assert!(notes.iter().any(|n| n.contains("new-data-2222")));
        assert!(notes.iter().any(|n| n.contains("new-swap-3333")));
    }

    #[test]
    fn test_validate_boot_disk_path_rejects_partitions_and_non_dev_paths() {
        // Whole disks accepted
        for valid in [
            "/dev/sda",
            "/dev/sdab",
            "/dev/vda",
            "/dev/hda",
            "/dev/xvda",
            "/dev/nvme0n1",
            "/dev/mmcblk0",
            "/dev/loop0",
            "/dev/disk/by-id/ata-Samsung_SSD_870",
        ] {
            assert!(
                validate_boot_disk_path(valid).is_ok(),
                "expected valid whole disk '{valid}' to pass"
            );
        }

        // Empty, leading '-', non-/dev/ paths, and partition paths rejected
        for invalid in [
            "",
            "   ",
            "-sda",
            "--evil",
            "/tmp/disk.img",
            "sda",
            "/dev/",
            "/dev/../tmp/foo",
            "/dev/sda1",
            "/dev/sdab12",
            "/dev/vda2",
            "/dev/hda1",
            "/dev/xvda1",
            "/dev/nvme0n1p1",
            "/dev/nvme1n2p10",
            "/dev/mmcblk0p2",
            "/dev/loop0p1",
        ] {
            assert!(
                validate_boot_disk_path(invalid).is_err(),
                "expected invalid boot disk '{invalid}' to be rejected"
            );
        }

        // Runtime guard: refuses when --repo lives on a partition of --boot-disk
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::create_dir_all(&target).unwrap();
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret").unwrap();

        let mock = MockRunner::new();
        mock.push_response(
            "findmnt -no SOURCE --target /mnt/usb/repo",
            CommandOutput::ok("/dev/sdb1\n"),
        );
        let opts = AlpineRestoreOptions {
            repo: "/mnt/usb/repo".into(),
            password_file: pw_file.to_string_lossy().into_owned(),
            target,
            snapshot: "latest".into(),
            host: None,
            meta_dir: "/var/backups/alpine-vault/meta".into(),
            boot_disk: Some("/dev/sdb".into()),
            efi_dir: None,
            skip_bootloader: false,
            comment_unmatched_fstab: false,
            cleanup_archives: false,
            cryptroot_uuid: None,
            resume_uuid: None,
            volume_timeout_secs: 0,
            dry_run: false,
            yes: true,
        };
        let err = run_restore_alpine(&mock, &opts).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("refusing to write bootloader MBR") && msg.contains("/dev/sdb1"),
            "unexpected repo-disk collision error: {msg}"
        );
    }

    #[test]
    fn test_infer_mkinitfs_features_adds_ata_for_sd_and_skips_lvm_for_pure_luks() {
        // 1. sd* adds scsi + ata + usb so SATA/AHCI & USB hosts boot after NVMe/VirtIO migration
        let mut sd_sources = HashMap::new();
        sd_sources.insert("/".to_string(), "/dev/sda2".to_string());
        let sd_features =
            infer_mkinitfs_features(&sd_sources, &HashMap::new(), &[], None, &[], false);
        assert!(sd_features.contains(&"scsi"));
        assert!(sd_features.contains(&"ata"));
        assert!(sd_features.contains(&"usb"));

        // 2. Pure LUKS mappers (/dev/mapper/root, /dev/mapper/luks-1234, /dev/mapper/cryptroot)
        //    without /etc/lvm push cryptsetup and do NOT push lvm.
        for luks_dev in [
            "/dev/mapper/root",
            "/dev/mapper/cryptroot",
            "/dev/mapper/luks-abcd-1234",
        ] {
            let mut m = HashMap::new();
            m.insert("/".to_string(), luks_dev.to_string());
            let feats = infer_mkinitfs_features(&m, &HashMap::new(), &[], None, &[], false);
            assert!(
                feats.contains(&"cryptsetup"),
                "expected cryptsetup for {luks_dev}: {feats:?}"
            );
            assert!(
                !feats.contains(&"lvm"),
                "pure LUKS {luks_dev} must NOT push lvm when /etc/lvm is absent: {feats:?}"
            );
        }

        // 3. LVM mapper (/dev/mapper/vg0-root) OR /etc/lvm presence pushes lvm
        let mut vg_sources = HashMap::new();
        vg_sources.insert("/".to_string(), "/dev/mapper/vg0-root".to_string());
        let vg_feats = infer_mkinitfs_features(&vg_sources, &HashMap::new(), &[], None, &[], false);
        assert!(vg_feats.contains(&"lvm"));
        assert!(!vg_feats.contains(&"cryptsetup"));

        let mut luks_on_lvm = HashMap::new();
        luks_on_lvm.insert("/".to_string(), "/dev/mapper/root".to_string());
        let luks_lvm_feats =
            infer_mkinitfs_features(&luks_on_lvm, &HashMap::new(), &[], None, &[], true);
        assert!(luks_lvm_feats.contains(&"lvm"));
        assert!(luks_lvm_feats.contains(&"cryptsetup"));

        // 4. features.d availability filter skips uninstalled features and emits package hint
        let dir = tempfile::tempdir().unwrap();
        let features_d = dir.path().join("etc/mkinitfs/features.d");
        fs::create_dir_all(&features_d).unwrap();
        fs::write(features_d.join("nvme.modules"), "kernel/drivers/nvme\n").unwrap();
        fs::write(features_d.join("ata.files"), "/sbin/ata\n").unwrap();
        let (avail, warnings) = filter_available_mkinitfs_features(
            dir.path(),
            &[
                "nvme".to_string(),
                "ata".to_string(),
                "btrfs".to_string(),
                "lvm".to_string(),
            ],
        );
        assert_eq!(avail, vec!["nvme".to_string(), "ata".to_string()]);
        assert_eq!(warnings.len(), 2);
        assert!(warnings.iter().any(|w| w.contains("btrfs") && w.contains("btrfs-progs")));
        assert!(warnings.iter().any(|w| w.contains("lvm") && w.contains("lvm2")));
    }

    #[test]
    fn test_restore_alpine_unpacks_docker_volume_archives_when_data_dir_missing() {
        let dir = tempfile::tempdir().unwrap();
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret").unwrap();

        let target = dir.path().join("alpine_vol_target");
        let meta_rel = "var/backups/alpine-vault/meta";
        let archives_dir = target.join(meta_rel).join("docker/volume_archives");
        fs::create_dir_all(&archives_dir).unwrap();
        fs::create_dir_all(target.join("etc/default")).unwrap();
        fs::create_dir_all(target.join("boot")).unwrap();
        fs::create_dir_all(target.join("usr/share/syslinux")).unwrap();
        fs::write(target.join("usr/share/syslinux/mbr.bin"), vec![0u8; 440]).unwrap();
        fs::write(target.join("etc/fstab"), "UUID=old-root / ext4 defaults 0 1\n").unwrap();
        fs::write(
            target.join("etc/default/grub"),
            "GRUB_CMDLINE_LINUX_DEFAULT=\"root=UUID=old-root rootfstype=ext4 quiet\"\n",
        )
        .unwrap();
        fs::write(
            target.join("boot/extlinux.conf"),
            "LABEL lts\n  APPEND root=UUID=old-root quiet\n",
        )
        .unwrap();

        // pg_data has missing _data; redis_data has non-empty _data (must be skipped!)
        let existing_redis_data = target.join("var/lib/docker/volumes/redis_data/_data");
        fs::create_dir_all(&existing_redis_data).unwrap();
        fs::write(existing_redis_data.join("dump.rdb"), b"existing").unwrap();
        fs::write(archives_dir.join("pg_data.tar"), [0u8; 1024]).unwrap();
        fs::write(archives_dir.join("redis_data.tar"), [0u8; 1024]).unwrap();

        let manifest = Manifest {
            schema_version: 1,
            created_at: "2026-12-22T02:00:00Z".into(),
            source_os: TargetOs::Alpine,
            arch: "x86_64".into(),
            backup_mode: crate::config::BackupMode::FullSystem,
            include_paths: vec![],
            docker_available: true,
            container_count: 2,
            named_volumes: vec!["pg_data".into(), "redis_data".into()],
            bind_mount_sources: vec![],
            compose_file_paths: vec![],
            has_brewfile: false,
            db_dumps: vec![],
            docker_root_dir: "/var/lib/docker".into(),
            excluded_docker_volumes: vec![],
            running_volume_containers: std::collections::BTreeMap::new(),
        };
        fs::write(
            target.join(meta_rel).join("manifest.json"),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let target_canon = fs::canonicalize(&target).unwrap();
        let target_match = path_for_mount_match(&target_canon);
        let inner = MockRunner::new();
        inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        inner.push_response(
            "findmnt -rno TARGET,UUID",
            CommandOutput::ok(format!("{target_match} new-root-uuid-555\n")),
        );
        inner.push_response(
            "findmnt -rno TARGET,SOURCE",
            CommandOutput::ok(format!("{target_match} /dev/sda2\n")),
        );
        inner.push_response(
            "findmnt -rno TARGET,FSTYPE",
            CommandOutput::ok(format!("{target_match} ext4\n")),
        );
        inner.push_response(
            "dumpe2fs -h /dev/sda2",
            CommandOutput::ok(
                "Filesystem features:      has_journal ext_attr 64bit metadata_csum orphan_file\n",
            ),
        );

        let runner = RestoreMetaMockRunner {
            inner: inner.clone(),
            system_info: SystemInfo {
                source_os: TargetOs::Alpine,
                hostname: "alpine-docker".into(),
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

        let opts = AlpineRestoreOptions {
            repo: "/tmp/repo".into(),
            password_file: pw_file.to_string_lossy().into_owned(),
            target: target.clone(),
            snapshot: "latest".into(),
            host: None,
            meta_dir: "/var/backups/alpine-vault/meta".into(),
            boot_disk: Some("/dev/sda".into()),
            efi_dir: None,
            skip_bootloader: false,
            comment_unmatched_fstab: false,
            cleanup_archives: false,
            cryptroot_uuid: None,
            resume_uuid: None,
            volume_timeout_secs: 0,
            dry_run: false,
            yes: true,
        };

        let summary = run_restore_alpine(&runner, &opts).unwrap();
        assert!(summary.fstab_notes.iter().any(|n| {
            n == "restored Docker volume 'pg_data' from volume archive into /var/lib/docker/volumes/pg_data/_data"
        }));
        assert!(
            !summary.fstab_notes.iter().any(|n| n.contains("redis_data")),
            "non-empty _data volume must not be overwritten: {:?}",
            summary.fstab_notes
        );
        // Verify extlinux ext4 feature warning (64bit, orphan_file)
        assert!(
            summary.fstab_notes.iter().any(|n| {
                n.contains("64bit")
                    && n.contains("orphan_file")
                    && n.contains("mkfs.ext4 -O ^64bit,^orphan_file,^metadata_csum_seed")
            }),
            "expected extlinux ext4 incompatibility warning: {:?}",
            summary.fstab_notes
        );
        // Verify tar was called for pg_data with --numeric-owner and default unbounded timeout (0 -> None) and NOT for redis_data, and final sync ran
        let calls = inner.calls();
        assert!(calls.iter().any(|c| {
            c.program == "tar"
                && c.args.first().map(String::as_str) == Some("--numeric-owner")
                && c.args.get(1).map(String::as_str) == Some("-xpf")
                && c.args.iter().any(|a| a.contains("pg_data.tar"))
                && c.timeout_secs.is_none()
        }));
        assert!(calls
            .iter()
            .all(|c| !(c.program == "tar" && c.args.iter().any(|a| a.contains("redis_data.tar")))));
        assert!(calls
            .iter()
            .any(|c| c.program == "sync" && c.timeout_secs == Some(60)));

        // Also verify rewrite_default_grub_root_and_fstype rewrites root=UUID= and root=/dev/
        let grub_in = "GRUB_CMDLINE_LINUX_DEFAULT=\"root=UUID=old-root rootfstype=ext4 quiet\"\nGRUB_CMDLINE_LINUX=\"root=/dev/sda2\"\n";
        let grub_out =
            rewrite_default_grub_root_and_fstype(grub_in, Some("new-root-999"), Some("btrfs"));
        assert!(grub_out.contains("root=UUID=new-root-999 rootfstype=btrfs quiet"));
        assert!(grub_out.contains("GRUB_CMDLINE_LINUX=\"root=UUID=new-root-999\""));

        // Also verify tar extraction failure bails clearly instead of silently leaving volume empty
        let fail_target = dir.path().join("alpine_vol_fail");
        let fail_archives = fail_target.join(meta_rel).join("docker/volume_archives");
        fs::create_dir_all(&fail_archives).unwrap();
        fs::write(fail_archives.join("pg_data.tar"), [0u8; 1024]).unwrap();
        fs::write(
            fail_target.join(meta_rel).join("manifest.json"),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();
        let fail_mock = MockRunner::new();
        fail_mock.push_response("tar", CommandOutput::err(1, "tar: short read"));
        let mut notes = Vec::new();
        let tar_err = restore_docker_volume_archives(
            &fail_mock,
            &fail_target,
            "/var/backups/alpine-vault/meta",
            Some(3600),
            false,
            &mut notes,
        )
        .unwrap_err();
        assert!(tar_err.to_string().contains("failed to extract Docker volume archive"));
        assert_eq!(fail_mock.calls()[0].timeout_secs, Some(3600));
        // Failed extraction MUST NOT leave `_data` or `_data.alpine-vault-extract` behind,
        // so a subsequent retry re-extracts instead of silently skipping a half-extracted volume!
        assert!(
            !fail_target
                .join("var/lib/docker/volumes/pg_data/_data")
                .exists(),
            "failed tar extraction must not create partial `_data` dir"
        );
        assert!(
            !fail_target
                .join("var/lib/docker/volumes/pg_data/_data.alpine-vault-extract")
                .exists(),
            "failed tar extraction must clean up staging directory"
        );

        // Also verify fail-fast on Restic wrong password during metadata discovery (only 1 restic call!)
        let auth_mock = MockRunner::new();
        auth_mock.push_response(
            "restic",
            CommandOutput::err(1, "Fatal: wrong password or no key found"),
        );
        let auth_repo = ResticRepo::new(&auth_mock, "/tmp/repo", &opts.password_file, None)
            .with_no_lock(true)
            .with_no_cache(true);
        let auth_stage = tempfile::tempdir().unwrap();
        let auth_err = resolve_and_load_system_info(
            &auth_repo,
            "abc12345",
            None,
            "/var/backups/alpine-vault/meta",
            auth_stage.path(),
        )
        .unwrap_err();
        assert!(auth_err.to_string().contains("wrong password"));
        assert_eq!(
            auth_mock.calls().len(),
            1,
            "must fail fast on wrong password without falling through to additional restic calls"
        );
    }

    #[test]
    fn test_filter_available_mkinitfs_features_checks_usr_share_features_d_for_modern_alpine() {
        // 1. Neither directory exists -> mock-safe passthrough
        let empty = tempfile::tempdir().unwrap();
        let (pass_avail, pass_warn) = filter_available_mkinitfs_features(
            empty.path(),
            &["nvme".to_string(), "btrfs".to_string()],
        );
        assert_eq!(pass_avail, vec!["nvme".to_string(), "btrfs".to_string()]);
        assert!(pass_warn.is_empty());

        // 2. Modern Alpine 3.19+: features installed ONLY under /usr/share/mkinitfs/features.d
        let modern = tempfile::tempdir().unwrap();
        let usr_features = modern.path().join("usr/share/mkinitfs/features.d");
        fs::create_dir_all(&usr_features).unwrap();
        fs::write(usr_features.join("nvme.modules"), "kernel/drivers/nvme\n").unwrap();
        fs::write(usr_features.join("btrfs.files"), "/sbin/btrfs\n").unwrap();

        let (avail, warnings) = filter_available_mkinitfs_features(
            modern.path(),
            &[
                "nvme".to_string(),
                "btrfs".to_string(),
                "xfs".to_string(),
            ],
        );
        assert_eq!(avail, vec!["nvme".to_string(), "btrfs".to_string()]);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("xfs"));
        assert!(warnings[0].contains("/etc/mkinitfs/features.d"));
        assert!(warnings[0].contains("/usr/share/mkinitfs/features.d"));
        assert!(warnings[0].contains("xfsprogs"));

        // 3. Both /etc/mkinitfs/features.d and /usr/share/mkinitfs/features.d present -> union
        let etc_features = modern.path().join("etc/mkinitfs/features.d");
        fs::create_dir_all(&etc_features).unwrap();
        fs::write(etc_features.join("cryptsetup.files"), "/sbin/cryptsetup\n").unwrap();
        let (union_avail, union_warn) = filter_available_mkinitfs_features(
            modern.path(),
            &[
                "nvme".to_string(),
                "cryptsetup".to_string(),
                "lvm".to_string(),
            ],
        );
        assert_eq!(
            union_avail,
            vec!["nvme".to_string(), "cryptsetup".to_string()]
        );
        assert_eq!(union_warn.len(), 1);
        assert!(union_warn[0].contains("lvm2"));
    }

    #[test]
    fn test_rewrite_fstab_assigns_distinct_uuids_for_multiple_swap_partitions() {
        let original = "\
# /etc/fstab
UUID=old-root    /     ext4  rw,relatime  0 1
UUID=old-swap-a  none  swap  sw           0 0
UUID=old-swap-b  swap  swap  sw           0 0
UUID=old-swap-c  none  swap  sw           0 0
/swapfile        none  swap  sw           0 0
";
        let mut mount_uuids = HashMap::new();
        mount_uuids.insert("/".to_string(), "new-root-0001".to_string());
        mount_uuids.insert("swap".to_string(), "new-swap-1111".to_string());
        let swap_uuids = vec!["new-swap-1111".to_string(), "new-swap-2222".to_string()];

        let (rewritten, notes) = rewrite_fstab_with_swaps(
            original,
            &mount_uuids,
            &HashMap::new(),
            &swap_uuids,
            true,
        );

        assert!(rewritten.contains("UUID=new-root-0001    /     ext4  rw,relatime  0 1\n"));
        assert!(rewritten.contains("UUID=new-swap-1111  none  swap  sw           0 0\n"));
        assert!(rewritten.contains("UUID=new-swap-2222  swap  swap  sw           0 0\n"));
        assert!(rewritten.contains(
            "# commented by alpine-vault (unmatched on target): UUID=old-swap-c  none  swap  sw           0 0\n"
        ));
        assert!(rewritten.contains("/swapfile        none  swap  sw           0 0\n"));
        assert_eq!(
            rewritten.matches("UUID=new-swap-1111").count(),
            1,
            "first swap UUID must not be duplicated onto second swap line"
        );
        assert!(notes.iter().any(|n| n.contains("UUID=new-swap-1111")));
        assert!(notes.iter().any(|n| n.contains("UUID=new-swap-2222")));
        assert!(notes
            .iter()
            .any(|n| n.contains("commented out unmatched swap partition") && n.contains("old-swap-c")));
    }

    #[test]
    fn test_restore_alpine_unpacks_with_numeric_owner_and_cleanup_archives() {
        let dir = tempfile::tempdir().unwrap();
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret").unwrap();

        let target = dir.path().join("alpine_cleanup_target");
        let meta_rel = "var/backups/alpine-vault/meta";
        let archives_dir = target.join(meta_rel).join("docker/volume_archives");
        fs::create_dir_all(&archives_dir).unwrap();
        fs::create_dir_all(target.join("etc")).unwrap();
        fs::write(target.join("etc/fstab"), "UUID=old-root / ext4 defaults 0 1\n").unwrap();
        fs::write(archives_dir.join("app_db.tar"), [0u8; 1024]).unwrap();

        let manifest = Manifest {
            schema_version: 1,
            created_at: "2026-12-22T02:00:00Z".into(),
            source_os: TargetOs::Alpine,
            arch: "x86_64".into(),
            backup_mode: crate::config::BackupMode::FullSystem,
            include_paths: vec![],
            docker_available: true,
            container_count: 1,
            named_volumes: vec!["app_db".into()],
            bind_mount_sources: vec![],
            compose_file_paths: vec![],
            has_brewfile: false,
            db_dumps: vec![],
            docker_root_dir: "/var/lib/docker".into(),
            excluded_docker_volumes: vec![],
            running_volume_containers: std::collections::BTreeMap::new(),
        };
        fs::write(
            target.join(meta_rel).join("manifest.json"),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let target_canon = fs::canonicalize(&target).unwrap();
        let target_match = path_for_mount_match(&target_canon);
        let inner = MockRunner::new();
        inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        inner.push_response(
            "findmnt -rno TARGET,UUID",
            CommandOutput::ok(format!("{target_match} root-uuid-clean\n")),
        );
        inner.push_response(
            "findmnt -rno TARGET,SOURCE",
            CommandOutput::ok(format!("{target_match} /dev/sda2\n")),
        );
        inner.push_response(
            "findmnt -rno TARGET,FSTYPE",
            CommandOutput::ok(format!("{target_match} ext4\n")),
        );

        let runner = RestoreMetaMockRunner {
            inner: inner.clone(),
            system_info: SystemInfo {
                source_os: TargetOs::Alpine,
                hostname: "alpine-clean".into(),
                arch: "x86_64".into(),
                os_release: "3.20".into(),
                kernel: "6.6".into(),
                bootloader: None,
            },
            meta_dir_posix: "/var/backups/alpine-vault/meta".into(),
        };

        let opts = AlpineRestoreOptions {
            repo: "/tmp/repo".into(),
            password_file: pw_file.to_string_lossy().into_owned(),
            target: target.clone(),
            snapshot: "latest".into(),
            host: None,
            meta_dir: "/var/backups/alpine-vault/meta".into(),
            boot_disk: None,
            efi_dir: None,
            skip_bootloader: true,
            comment_unmatched_fstab: false,
            cleanup_archives: true,
            cryptroot_uuid: None,
            resume_uuid: None,
            volume_timeout_secs: 1800,
            dry_run: false,
            yes: true,
        };

        let summary = run_restore_alpine(&runner, &opts).unwrap();
        let calls = inner.calls();
        assert!(calls.iter().any(|c| {
            c.program == "tar"
                && c.args.first().map(String::as_str) == Some("--numeric-owner")
                && c.args.get(1).map(String::as_str) == Some("-xpf")
                && c.args.iter().any(|a| a.contains("app_db.tar"))
                && c.timeout_secs == Some(1800)
        }));
        assert!(
            !archives_dir.exists(),
            "volume_archives directory must be removed when cleanup_archives = true"
        );
        assert!(
            summary
                .fstab_notes
                .iter()
                .any(|n| n.contains("--cleanup-archives")),
            "expected cleanup note in fstab_notes: {:?}",
            summary.fstab_notes
        );
    }

    #[test]
    fn test_boot_disk_parent_mismatch_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let pw_file = dir.path().join("restic.key");
        fs::write(&pw_file, "secret").unwrap();
        let target = dir.path().join("target_mismatch");
        fs::create_dir_all(&target).unwrap();
        let target_canon = fs::canonicalize(&target).unwrap();
        let target_match = path_for_mount_match(&target_canon);

        // 1. Target `/` is on /dev/sda2 and `/boot` is on /dev/sda1, while --boot-disk is /dev/sdb -> rejected!
        let inner = MockRunner::new();
        inner.push_response(
            "findmnt -rno TARGET,UUID",
            CommandOutput::ok(format!(
                "{target_match} root-uuid-1\n{target_match}/boot boot-uuid-1\n"
            )),
        );
        inner.push_response(
            "findmnt -rno TARGET,SOURCE",
            CommandOutput::ok(format!(
                "{target_match} /dev/sda2\n{target_match}/boot /dev/sda1\n"
            )),
        );
        let opts = AlpineRestoreOptions {
            repo: "/tmp/repo".into(),
            password_file: pw_file.to_string_lossy().into_owned(),
            target: target.clone(),
            snapshot: "latest".into(),
            host: None,
            meta_dir: "/var/backups/alpine-vault/meta".into(),
            boot_disk: Some("/dev/sdb".into()),
            efi_dir: None,
            skip_bootloader: false,
            comment_unmatched_fstab: false,
            cleanup_archives: false,
            cryptroot_uuid: None,
            resume_uuid: None,
            volume_timeout_secs: 0,
            dry_run: false,
            yes: true,
        };
        let err = run_restore_alpine(&inner, &opts).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("unrelated disk") && msg.contains("/dev/sdb") && msg.contains("/dev/sda"),
            "unexpected parent mismatch error: {msg}"
        );

        // 2. Relative --repo path (e.g. ./usb/repo) MUST still resolve through findmnt for repo-disk protection
        let rel_mock = MockRunner::new();
        let expected_rel_path = path_for_mount_match(&std::env::current_dir().unwrap().join("./usb/repo"));
        rel_mock.push_response(
            format!("findmnt -no SOURCE --target {expected_rel_path}"),
            CommandOutput::ok("/dev/sdb1\n"),
        );
        let mut rel_opts = opts;
        rel_opts.repo = "./usb/repo".into();
        let rel_err = run_restore_alpine(&rel_mock, &rel_opts).unwrap_err();
        assert!(
            rel_err.to_string().contains("same disk as --boot-disk"),
            "relative --repo must not bypass repo-disk protection: {rel_err}"
        );
    }

    #[test]
    fn test_busybox_tar_fallback_findmnt_hex_unescape_and_sys_block_slaves() {
        // 1. findmnt -r hex escape decoding (\x20 space)
        assert_eq!(
            unescape_findmnt_raw_field("/mnt/target/my\\x20data"),
            "/mnt/target/my data"
        );
        let parsed = parse_findmnt_pairs(
            "/mnt/target uuid-root\n/mnt/target/my\\x20data uuid-data\n",
            "/mnt/target",
        );
        assert_eq!(parsed.get("/").map(String::as_str), Some("uuid-root"));
        assert_eq!(parsed.get("/my data").map(String::as_str), Some("uuid-data"));

        // 2. Stacked LVM -> LUKS -> partition resolution via sysfs slaves
        let sys_tmp = tempfile::tempdir().unwrap();
        // dm-1 (LVM LV) -> dm-0 (LUKS) -> nvme0n1p2 -> /dev/nvme0n1
        fs::create_dir_all(sys_tmp.path().join("dm-1/slaves/dm-0")).unwrap();
        fs::create_dir_all(sys_tmp.path().join("dm-0/slaves/nvme0n1p2")).unwrap();
        let disks = resolve_sys_block_slaves_at(sys_tmp.path(), "dm-1");
        assert_eq!(disks, vec!["/dev/nvme0n1".to_string()]);

        // 3. BusyBox tar rejecting `--numeric-owner` falls back cleanly to `tar -xpf`
        let target_tmp = tempfile::tempdir().unwrap();
        let meta_dir = target_tmp.path().join("var/backups/alpine-vault/meta");
        let archives_dir = meta_dir.join("docker/volume_archives");
        fs::create_dir_all(&archives_dir).unwrap();
        fs::write(archives_dir.join("pg_data.tar"), [0u8; 1024]).unwrap();
        let manifest = Manifest {
            schema_version: 1,
            created_at: "2026-12-22T00:00:00Z".into(),
            source_os: TargetOs::Alpine,
            arch: "x86_64".into(),
            backup_mode: crate::config::BackupMode::FullSystem,
            include_paths: vec![],
            docker_available: true,
            container_count: 1,
            named_volumes: vec!["pg_data".into()],
            bind_mount_sources: vec![],
            compose_file_paths: vec![],
            has_brewfile: false,
            db_dumps: vec![],
            docker_root_dir: "/var/lib/docker".into(),
            excluded_docker_volumes: vec![],
            running_volume_containers: std::collections::BTreeMap::new(),
        };
        fs::write(
            meta_dir.join("manifest.json"),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();

        let mock = MockRunner::new();
        mock.push_response(
            "tar",
            CommandOutput::err(1, "tar: unrecognized option: numeric-owner\nBusyBox v1.36.1"),
        );
        mock.push_response("tar", CommandOutput::ok(""));

        let mut notes = Vec::new();
        restore_docker_volume_archives(
            &mock,
            target_tmp.path(),
            "/var/backups/alpine-vault/meta",
            None,
            true,
            &mut notes,
        )
        .expect("BusyBox tar fallback should succeed");

        // Verify per-volume cleanup deleted pg_data.tar immediately after promotion
        assert!(
            !archives_dir.join("pg_data.tar").exists(),
            "pg_data.tar must be deleted immediately when cleanup_archives=true"
        );
        // Verify is_tar_numeric_owner_unsupported rejects unrelated errors (requires both flag + option error)
        assert!(is_tar_numeric_owner_unsupported(
            "tar: unrecognized option: numeric-owner"
        ));
        assert!(!is_tar_numeric_owner_unsupported("tar: invalid option -- 'Z'"));
        assert!(!is_tar_numeric_owner_unsupported(
            "tar: /path/with-numeric-owner.tar: short read"
        ));

        let tar_calls = mock.calls();
        assert_eq!(tar_calls.len(), 2);
        assert_eq!(tar_calls[0].args[0], "--numeric-owner");
        assert_eq!(tar_calls[1].args[0], "-xpf");
        assert!(
            notes.iter().any(|n| n.contains("BusyBox") && n.contains("apk add tar")),
            "expected BusyBox fallback warning note, got: {notes:?}"
        );

        // 4. UEFI GRUB snapshot with unmounted ESP fails fast even in `--dry-run` (BEFORE rootfs restore)
        let dry_dir = tempfile::tempdir().unwrap();
        let dry_target = dry_dir.path().join("target");
        fs::create_dir_all(&dry_target).unwrap();
        let dry_pw = dry_dir.path().join("restic.key");
        fs::write(&dry_pw, "pw\n").unwrap();
        let dry_canon = fs::canonicalize(&dry_target).unwrap();
        let dry_match = path_for_mount_match(&dry_canon);

        let dry_inner = MockRunner::new();
        dry_inner.push_response("uname -m", CommandOutput::ok("x86_64\n"));
        dry_inner.push_response(
            "findmnt -rno TARGET,UUID",
            CommandOutput::ok(format!("{dry_match} uuid-root\n")),
        );
        dry_inner.push_response(
            "findmnt -rno TARGET,SOURCE",
            CommandOutput::ok(format!("{dry_match} /dev/sda2\n")),
        );
        dry_inner.push_response(
            "findmnt -rno TARGET,FSTYPE",
            CommandOutput::ok(format!("{dry_match} ext4\n")),
        );
        let dry_runner = RestoreMetaMockRunner {
            inner: dry_inner,
            system_info: SystemInfo {
                source_os: TargetOs::Alpine,
                hostname: "alpine-uefi".into(),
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
        let dry_opts = AlpineRestoreOptions {
            repo: "/tmp/repo".into(),
            password_file: dry_pw.to_string_lossy().into_owned(),
            target: dry_target,
            snapshot: "latest".into(),
            host: None,
            meta_dir: "/var/backups/alpine-vault/meta".into(),
            boot_disk: None,
            efi_dir: None,
            skip_bootloader: false,
            comment_unmatched_fstab: false,
            cleanup_archives: false,
            cryptroot_uuid: None,
            resume_uuid: None,
            volume_timeout_secs: 0,
            dry_run: true,
            yes: false,
        };
        let esp_err = run_restore_alpine(&dry_runner, &dry_opts)
            .expect_err("UEFI GRUB dry-run without mounted ESP must fail fast")
            .to_string();
        assert!(
            esp_err.contains("UEFI EFI System Partition") && esp_err.contains("not mounted"),
            "unexpected ESP preflight error: {esp_err}"
        );
    }

    #[test]
    fn test_validate_restore_target_path_rejects_root_and_live_system_dirs_and_password_file() {
        for forbidden in ["/", "/proc", "/proc/1", "/sys", "/dev", "/dev/shm", "/run", "/etc", "/boot", "/usr"] {
            let err = validate_restore_target_path(Path::new(forbidden))
                .expect_err(&format!("target '{forbidden}' must be refused"))
                .to_string();
            assert!(
                err.contains("refusing to restore onto"),
                "unexpected error for '{forbidden}': {err}"
            );
        }
        for allowed in ["/mnt/target", "/mnt/alpine-root", "/media/restore", "/tmp/alpine-restore"] {
            validate_restore_target_path(Path::new(allowed))
                .unwrap_or_else(|e| panic!("expected '{allowed}' to be allowed, got: {e}"));
        }

        // Empty or directory --password-file must be rejected before running restic
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::create_dir_all(&target).unwrap();
        let empty_pw = dir.path().join("empty.key");
        fs::write(&empty_pw, "   \n").unwrap();
        let pw_dir = dir.path().join("pw_dir");
        fs::create_dir_all(&pw_dir).unwrap();

        let mock = MockRunner::new();
        mock.allow_bin("restic");
        for bad_pw in [&empty_pw, &pw_dir] {
            let opts = AlpineRestoreOptions {
                repo: "/mnt/usb/repo".into(),
                password_file: bad_pw.to_string_lossy().into_owned(),
                target: target.clone(),
                snapshot: "latest".into(),
                host: None,
                meta_dir: DEFAULT_META_DIR.into(),
                boot_disk: None,
                efi_dir: None,
                skip_bootloader: true,
                comment_unmatched_fstab: false,
                cleanup_archives: false,
                cryptroot_uuid: None,
                resume_uuid: None,
                volume_timeout_secs: 0,
                dry_run: true,
                yes: false,
            };
            assert!(
                run_restore_alpine(&mock, &opts).is_err(),
                "invalid password_file '{}' must be rejected",
                bad_pw.display()
            );
        }
    }

    #[test]
    fn test_p0_busybox_blkid_device_matching_and_btrfs_rootflags_stripping() {
        // 1. Multi-device BusyBox `blkid` output must strictly match target_dev and NEVER steal
        //    the first device's UUID (e.g. Live ISO USB `/dev/sdb1`)
        let multi_blkid = "\
/dev/sdb1: LABEL=\"ALPINE_LIVE\" UUID=\"usb-live-0000\" TYPE=\"vfat\"
/dev/sda1: UUID=\"efi-1111\" TYPE=\"vfat\"
/dev/sda2: UUID=\"target-root-2222\" TYPE=\"ext4\"
";
        assert_eq!(
            parse_busybox_blkid_uuid_for_device(multi_blkid, "/dev/sda2").as_deref(),
            Some("target-root-2222")
        );
        assert_eq!(
            parse_busybox_blkid_uuid_for_device(multi_blkid, "/dev/sda1").as_deref(),
            Some("efi-1111")
        );
        assert_eq!(
            parse_busybox_blkid_uuid_for_device(multi_blkid, "/dev/sda3"),
            None,
            "missing target device must return None instead of stealing another device's UUID"
        );
        // Bare `UUID="..."` without device prefix still parses cleanly
        assert_eq!(
            parse_busybox_blkid_uuid_for_device(r#"UUID="bare-uuid-3333" TYPE="ext4""#, "/dev/sda2")
                .as_deref(),
            Some("bare-uuid-3333")
        );

        // 2. Cross-filesystem restore (btrfs -> ext4) strips Btrfs-only `rootflags=subvol=...` / `subvolid=...`
        let extlinux_btrfs = "\
LABEL lts
  APPEND root=UUID=old-uuid rootflags=subvol=@ modules=sd-mod,btrfs quiet rootfstype=btrfs
";
        let extlinux_ext4 =
            rewrite_extlinux_root_and_fstype(extlinux_btrfs, "new-uuid", Some("ext4"));
        assert!(
            !extlinux_ext4.contains("subvol") && !extlinux_ext4.contains("rootflags="),
            "btrfs -> ext4 must strip standalone rootflags=subvol=@: {extlinux_ext4}"
        );
        assert!(extlinux_ext4.contains("root=UUID=new-uuid modules=sd-mod,btrfs,ext4 quiet rootfstype=ext4"));

        // Mixed rootflags preserves generic flags (`noatime`) while removing Btrfs-only options
        // (`subvol=/@`, `subvolid=256`, `compress=zstd:3`, `space_cache=v2`, `autodefrag`, `ssd`)
        let grub_btrfs = "\
GRUB_CMDLINE_LINUX=\"quiet root=UUID=old-uuid rootflags=subvol=/@,subvolid=256,compress=zstd:3,space_cache=v2,autodefrag,ssd,noatime rootfstype=btrfs\"
GRUB_CMDLINE_LINUX_DEFAULT=\"rootflags=subvol=@,compress=zstd\"
";
        let grub_ext4 =
            rewrite_default_grub_root_and_fstype(grub_btrfs, Some("new-uuid"), Some("ext4"));
        assert!(
            grub_ext4.contains("GRUB_CMDLINE_LINUX=\"quiet root=UUID=new-uuid rootflags=noatime rootfstype=ext4\""),
            "mixed rootflags should strip all Btrfs-only options and preserve noatime: {grub_ext4}"
        );
        assert!(
            grub_ext4.contains("GRUB_CMDLINE_LINUX_DEFAULT=\"\""),
            "Btrfs-only rootflags inside quotes should collapse cleanly: {grub_ext4}"
        );

        // Same-filesystem btrfs -> btrfs MUST preserve Btrfs options
        let grub_still_btrfs =
            rewrite_default_grub_root_and_fstype(grub_btrfs, Some("new-uuid"), Some("btrfs"));
        assert!(
            grub_still_btrfs.contains("rootflags=subvol=/@,subvolid=256,compress=zstd:3,space_cache=v2,autodefrag,ssd,noatime"),
            "btrfs -> btrfs must preserve Btrfs rootflags: {grub_still_btrfs}"
        );
    }

    #[test]
    fn test_partitioned_md_raid_parent_disk_and_boot_disk_rejection() {
        // Partitioned MD RAID `/dev/md0p1` must be rejected as --boot-disk
        assert!(validate_boot_disk_path("/dev/md0p1").is_err());

        // resolve_sys_block_slaves_at resolves `md0p1` -> `md0` -> slaves `sda1`, `sdb1` -> `["/dev/sda", "/dev/sdb"]`
        let tmp = tempfile::tempdir().unwrap();
        let sys_block = tmp.path();
        fs::create_dir_all(sys_block.join("md0/slaves")).unwrap();
        fs::write(sys_block.join("md0/slaves/sda1"), b"").unwrap();
        fs::write(sys_block.join("md0/slaves/sdb1"), b"").unwrap();
        let resolved = resolve_sys_block_slaves_at(sys_block, "md0p1");
        assert_eq!(
            resolved,
            vec!["/dev/sda".to_string(), "/dev/sdb".to_string()],
            "md0p1 must resolve through md0/slaves to underlying physical whole disks"
        );
    }

    #[test]
    fn test_infer_mkinitfs_features_detects_lvm_and_luks_from_dm_sysfs_for_non_mapper_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let sys_block = tmp.path();

        // Simulate stacked LVM LV (`dm-1`, UUID `LVM-...`) sitting on top of LUKS (`dm-0`, UUID `CRYPT-LUKS2-...`) on `nvme0n1p2`
        fs::create_dir_all(sys_block.join("dm-1/dm")).unwrap();
        fs::create_dir_all(sys_block.join("dm-1/slaves")).unwrap();
        fs::write(sys_block.join("dm-1/dm/uuid"), "LVM-abcdef123456-vg0root\n").unwrap();
        fs::write(sys_block.join("dm-1/slaves/dm-0"), b"").unwrap();

        fs::create_dir_all(sys_block.join("dm-0/dm")).unwrap();
        fs::create_dir_all(sys_block.join("dm-0/slaves")).unwrap();
        fs::write(sys_block.join("dm-0/dm/uuid"), "CRYPT-LUKS2-11223344-cryptroot\n").unwrap();
        fs::write(sys_block.join("dm-0/slaves/nvme0n1p2"), b"").unwrap();

        let dm_feats = infer_dm_features_from_sys_block(sys_block, "dm-1");
        assert!(
            dm_feats.contains(&"lvm"),
            "expected 'lvm' from dm-1/dm/uuid, got {dm_feats:?}"
        );
        assert!(
            dm_feats.contains(&"cryptsetup"),
            "expected 'cryptsetup' from slave dm-0/dm/uuid, got {dm_feats:?}"
        );

        // When target `/` is mounted via `/dev/vg0/root` (NOT `/dev/mapper/...`), passing `dm_feats`
        // to `infer_mkinitfs_features_with_dm` must infer both `lvm` and `cryptsetup`.
        let mut sources = HashMap::new();
        sources.insert("/".to_string(), "/dev/vg0/root".to_string());
        let feats = infer_mkinitfs_features_with_dm(
            &sources,
            &HashMap::new(),
            &["nvme0n1".to_string()],
            None,
            &[],
            false,
            &dm_feats,
        );
        assert!(feats.contains(&"lvm"), "expected lvm in {feats:?}");
        assert!(feats.contains(&"cryptsetup"), "expected cryptsetup in {feats:?}");
        assert!(feats.contains(&"nvme"), "expected nvme in {feats:?}");

        // Non-existent --boot-disk check helper rejects missing device paths (prevents dd creating regular files under /dev)
        let missing_err = ensure_boot_disk_exists(Path::new("/dev/definitely_missing_disk_xyz"))
            .expect_err("missing --boot-disk must be rejected")
            .to_string();
        assert!(
            missing_err.contains("does not exist"),
            "unexpected missing boot-disk error: {missing_err}"
        );
        // Partitioned nbd/rbd devices must also be rejected as --boot-disk
        assert!(validate_boot_disk_path("/dev/nbd0p1").is_err());
        assert!(validate_boot_disk_path("/dev/rbd0p1").is_err());

        // C2: join_snapshot_rel_path rejects relative traversal paths
        assert!(join_snapshot_rel_path(tmp.path(), "../../../etc").is_err());
        assert!(join_snapshot_rel_path(tmp.path(), "relative/path").is_err());

        // H14a: extlinux `root=tmpfs` and empty `root=` are rewritten to `root=UUID=<new>`
        assert_eq!(
            rewrite_extlinux_root_uuid("APPEND root=tmpfs modules=ext4\n", "new-uuid"),
            "APPEND root=UUID=new-uuid modules=ext4\n"
        );
        assert_eq!(
            rewrite_update_extlinux_conf_root_uuid("root=\ndefault_kernel_opts=\"quiet\"\n", "new-uuid"),
            "root=UUID=new-uuid\ndefault_kernel_opts=\"quiet\"\n"
        );

        // H14b: LVM over partitioned MD RAID (`dm-2` -> `md0p1` -> `md0`) detects BOTH `lvm` and `raid`
        fs::create_dir_all(sys_block.join("dm-2/dm")).unwrap();
        fs::create_dir_all(sys_block.join("dm-2/slaves")).unwrap();
        fs::write(sys_block.join("dm-2/dm/uuid"), "LVM-raid-vg0\n").unwrap();
        fs::write(sys_block.join("dm-2/slaves/md0p1"), b"").unwrap();
        fs::create_dir_all(sys_block.join("md0/slaves")).unwrap();
        let dm_raid_feats = infer_dm_features_from_sys_block(sys_block, "dm-2");
        assert!(dm_raid_feats.contains(&"lvm") && dm_raid_feats.contains(&"raid"));

        // M14b: `/dev/zram0` and `/dev/loop0` are skipped in parse_proc_swaps_devices
        let swaps = parse_proc_swaps_devices(
            "Filename Type Size Used Priority\n/dev/zram0 partition 512 0 100\n/dev/loop0 partition 512 0 50\n/dev/sda3 partition 4096 0 -2\n",
        );
        assert_eq!(swaps, vec!["/dev/sda3".to_string()]);

        // M14c: Directly quoted `rootflags="subvol=@,compress=zstd"` is stripped on btrfs -> ext4
        assert_eq!(
            rewrite_update_extlinux_conf_root_and_fstype(
                "default_kernel_opts=\"quiet rootflags='subvol=@,compress=zstd' rootfstype=btrfs\"\n",
                "new-uuid",
                Some("ext4"),
            ),
            "default_kernel_opts=\"quiet rootfstype=ext4\"\n"
        );

        // L4: Unquoted `features=base` wraps in double quotes when adding features
        let (quoted_conf, added) = ensure_mkinitfs_features("features=base\n", &["ext4"]);
        assert_eq!(added, vec!["ext4".to_string()]);
        assert_eq!(quoted_conf, "features=\"base ext4\"\n");
    }

    #[test]
    fn test_round5_alpine_restore_rdev_kernel_sort_partlabel_uefi_extlinux_and_findmnt() {
        // H4 / Round-7 L5: decode_linux_rdev matches Linux kernel/glibc 64-bit makedev encoding,
        // including high major >= 4096 without leaking upper major bits into minor.
        assert_eq!(decode_linux_rdev(253u64 << 8), (253, 0));
        assert_eq!(decode_linux_rdev((259u64 << 8) | 2u64), (259, 2));
        let high_major: u64 = 0x12345;
        let high_minor: u64 = 0x6789;
        let encoded_rdev = ((high_major & 0xfff) << 8)
            | ((high_major & 0xffff_f000) << 32)
            | (high_minor & 0xff)
            | ((high_minor & 0xffff_ff00) << 12);
        assert_eq!(decode_linux_rdev(encoded_rdev), (high_major, high_minor));

        // H5: enumerate_installed_kernel_versions ignores empty stale dirs and sorts numerically
        let dir = tempfile::tempdir().unwrap();
        let mods = dir.path().join("lib/modules");
        fs::create_dir_all(mods.join("6.1.0-0-lts")).unwrap(); // stale empty dir
        fs::create_dir_all(mods.join("6.6.10-0-lts/kernel")).unwrap();
        fs::create_dir_all(mods.join("6.12.2-0-lts")).unwrap();
        fs::write(mods.join("6.12.2-0-lts/modules.dep"), b"").unwrap();
        assert_eq!(
            enumerate_installed_kernel_versions(dir.path()),
            vec!["6.6.10-0-lts".to_string(), "6.12.2-0-lts".to_string()]
        );

        // M5: PARTLABEL= accepted in device specs, and cryptroot=/dev/... & resume=LABEL=... rewritten
        assert!(is_block_device_spec("PARTLABEL=alpine-root"));
        assert!(is_root_device_token("PARTLABEL=alpine-root"));
        let (rewritten, notes) = rewrite_boot_cmdline_extra_uuids(
            "GRUB_CMDLINE_LINUX=\"cryptroot=/dev/nvme0n1p2 resume=PARTLABEL=swap-part quiet\"\n",
            Some("new-luks-uuid"),
            Some("new-swap-uuid"),
        );
        assert!(rewritten.contains("cryptroot=UUID=new-luks-uuid"));
        assert!(rewritten.contains("resume=UUID=new-swap-uuid"));
        assert_eq!(notes.len(), 2);

        // M6: UEFI detected via mounted `/boot/efi` + extlinux kind_hint is rejected
        let sys = SystemInfo {
            source_os: TargetOs::Alpine,
            hostname: "alpine-box".into(),
            arch: "x86_64".into(),
            kernel: "6.6.10-0-lts".into(),
            os_release: "Alpine Linux 3.21".into(),
            bootloader: Some(BootloaderInfo {
                kind: "extlinux".into(),
                firmware: "bios".into(),
            }),
        };
        let opts = AlpineRestoreOptions {
            repo: "/repo".into(),
            password_file: "/key".into(),
            target: dir.path().to_path_buf(),
            snapshot: "latest".into(),
            host: None,
            meta_dir: DEFAULT_META_DIR.into(),
            boot_disk: Some("/dev/sda".into()),
            efi_dir: None,
            cryptroot_uuid: None,
            resume_uuid: None,
            comment_unmatched_fstab: false,
            skip_bootloader: false,
            dry_run: false,
            yes: false,
            cleanup_archives: false,
            volume_timeout_secs: 0,
        };
        let mut mount_uuids = HashMap::new();
        mount_uuids.insert("/".into(), "root-u".into());
        mount_uuids.insert("/boot/efi".into(), "esp-u".into());
        let err = detect_bootloader_choice(&sys, &opts, dir.path(), &mount_uuids)
            .expect_err("UEFI /boot/efi + BIOS-only extlinux must be rejected");
        assert!(err.to_string().contains("extlinux"));

        // M3: findmnt returning non-block source (e.g. tmpfs) returns None immediately
        let mock = MockRunner::new();
        let target_str = path_for_mount_match(&fs::canonicalize(dir.path()).unwrap());
        mock.push_response(
            format!("findmnt -no SOURCE --target {target_str}"),
            CommandOutput::ok("tmpfs\n"),
        );
        assert_eq!(
            resolve_path_mount_source(&mock, &dir.path().to_string_lossy()),
            None
        );

        // H7: alpine_small_metadata_includes escapes glob metacharacters
        let escaped = alpine_small_metadata_includes("/var/backups/[vault]/meta");
        assert_eq!(escaped[0], r"/var/backups/\[vault]/meta/system.json");

        // H3: update_default_grub_for_target confines absolute symlinks inside `target`
        #[cfg(unix)]
        {
            let target = tempfile::tempdir().unwrap();
            let target_canon = fs::canonicalize(target.path()).unwrap();
            fs::create_dir_all(target_canon.join("etc/default")).unwrap();
            fs::create_dir_all(target_canon.join("etc/grub.d")).unwrap();
            let real_grub = target_canon.join("etc/grub.d/default_grub_real");
            fs::write(
                &real_grub,
                "GRUB_CMDLINE_LINUX_DEFAULT=\"root=UUID=old-root-uuid rootfstype=ext4 quiet\"\n",
            )
            .unwrap();
            std::os::unix::fs::symlink(
                "/etc/grub.d/default_grub_real",
                target_canon.join("etc/default/grub"),
            )
            .unwrap();
            let mut uuids = HashMap::new();
            uuids.insert("/".into(), "new-root-uuid".into());
            let mut fstypes = HashMap::new();
            fstypes.insert("/".into(), "ext4".into());
            let mut notes = Vec::new();
            update_default_grub_for_target(
                &target_canon,
                &uuids,
                &fstypes,
                &HashMap::new(),
                None,
                None,
                &mut notes,
            )
            .unwrap();
            let updated = fs::read_to_string(&real_grub).unwrap();
            assert!(updated.contains("root=UUID=new-root-uuid"));
        }
    }

    #[test]
    fn test_round1_alpine_restore_fixes_whole_disk_btrfs_subvol_tar_slip_chroot_and_uefi() {
        // C1: Whole-disk unpartitioned block device resolves to itself (not empty)
        assert_eq!(
            resolve_physical_parent_disks("/dev/vda"),
            vec!["/dev/vda".to_string()]
        );

        // C2: Btrfs subvol extraction + fstab injection + boot cmdline rootflags + fstype="auto"
        assert_eq!(
            extract_findmnt_btrfs_subvol("/dev/sda2[/@]").as_deref(),
            Some("@")
        );
        let mut uuids = HashMap::new();
        uuids.insert("/".into(), "new-btrfs-uuid".into());
        let mut fstypes = HashMap::new();
        fstypes.insert("/".into(), "btrfs".into());
        let mut subvols = HashMap::new();
        subvols.insert("/".into(), "@".into());
        let (rewritten_fstab, notes) = rewrite_fstab_with_swaps_and_subvols(
            "UUID=old-root / ext4 rw,relatime 0 1\nUUID=old-data /mnt/data auto defaults 0 2\n",
            &uuids,
            &fstypes,
            &subvols,
            &[],
            true,
        );
        assert!(
            rewritten_fstab.contains("UUID=new-btrfs-uuid / btrfs defaults,relatime,subvol=@ 0 1"),
            "fstab must inject btrfs subvol=@ on ext4->btrfs change: {rewritten_fstab}"
        );
        assert!(
            rewritten_fstab.contains("# commented by alpine-vault (unmatched on target): UUID=old-data /mnt/data auto"),
            "unmatched fstype=auto entry must be commented out when comment_unmatched=true: {rewritten_fstab}"
        );
        assert!(!notes.is_empty());

        let grub_with_subvol = ensure_btrfs_rootflags_subvol(
            "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet rootfstype=btrfs\"\nGRUB_CMDLINE_LINUX='quiet rootflags=subvol=@home'\ndefault_kernel_opts=quiet\n",
            "@",
        );
        assert!(grub_with_subvol.contains("GRUB_CMDLINE_LINUX_DEFAULT=\"quiet rootfstype=btrfs rootflags=subvol=@\""));
        assert!(
            grub_with_subvol.contains("GRUB_CMDLINE_LINUX='quiet rootflags=subvol=@'"),
            "prefix collision (@home vs @) and single quotes must be handled: {grub_with_subvol}"
        );
        assert!(
            grub_with_subvol.contains("default_kernel_opts=\"quiet rootflags=subvol=@\""),
            "unquoted assignment must be quoted when adding rootflags: {grub_with_subvol}"
        );

        // C6: Stale chroot bind mounts detected under target
        let stale = find_stale_chroot_mounts(
            "/dev/sda2 /mnt/target ext4 rw 0 0\ndevtmpfs /mnt/target/dev devtmpfs rw 0 0\nproc /mnt/target/proc proc rw 0 0\n",
            "/mnt/target",
        );
        assert_eq!(stale, vec!["/mnt/target/dev", "/mnt/target/proc"]);

        // C7: hd* and xvd* bus feature detection
        assert_eq!(detect_bus_features_for_block_name("/dev/hda1"), &["ata"]);
        assert_eq!(
            detect_bus_features_for_block_name("/dev/xvda2"),
            &["scsi", "virtio"]
        );

        // C8: Unknown bootloader kind_hint with extlinux files still rejected under UEFI
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("boot/syslinux")).unwrap();
        fs::write(tmp.path().join("boot/syslinux/extlinux.conf"), "LABEL lts\n").unwrap();
        let unknown_sys = SystemInfo {
            source_os: TargetOs::Alpine,
            hostname: "h".into(),
            arch: "x86_64".into(),
            kernel: "6.6".into(),
            os_release: "3.20".into(),
            bootloader: None,
        };
        let mut efi_uuids = HashMap::new();
        efi_uuids.insert("/".into(), "r".into());
        efi_uuids.insert("/boot/efi".into(), "e".into());
        let uefi_opts = AlpineRestoreOptions {
            repo: "/repo".into(),
            password_file: "/key".into(),
            target: tmp.path().to_path_buf(),
            snapshot: "latest".into(),
            host: None,
            meta_dir: DEFAULT_META_DIR.into(),
            boot_disk: None,
            efi_dir: None,
            cryptroot_uuid: None,
            resume_uuid: None,
            comment_unmatched_fstab: false,
            skip_bootloader: false,
            dry_run: false,
            yes: false,
            cleanup_archives: false,
            volume_timeout_secs: 0,
        };
        assert!(
            detect_bootloader_choice(&unknown_sys, &uefi_opts, tmp.path(), &efi_uuids).is_err(),
            "UEFI + file-detected extlinux with unknown metadata must be rejected"
        );

        // C17: Quoted cryptroot="UUID=..." and resume="UUID=..." are rewritten
        let (quoted_rw, q_notes) = rewrite_boot_cmdline_extra_uuids(
            "cryptroot=\"UUID=old-luks\"\nresume='UUID=old-swap'\n",
            Some("new-luks"),
            Some("new-swap"),
        );
        assert!(quoted_rw.contains("cryptroot=\"UUID=new-luks\""));
        assert!(quoted_rw.contains("resume='UUID=new-swap'"));
        assert_eq!(q_notes.len(), 2);

        // C5: validate_tar_archive_safety rejects `..` traversal and symlink-escape tar-slip
        fn make_tar_header(name: &str, typeflag: u8, linkname: &str) -> [u8; 512] {
            let mut hdr = [0u8; 512];
            hdr[..name.len()].copy_from_slice(name.as_bytes());
            hdr[100..107].copy_from_slice(b"0000644");
            hdr[124..135].copy_from_slice(b"00000000000");
            hdr[136..147].copy_from_slice(b"00000000000");
            hdr[148..156].copy_from_slice(b"        ");
            hdr[156] = typeflag;
            hdr[157..157 + linkname.len()].copy_from_slice(linkname.as_bytes());
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let sum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
            let cksum = format!("{sum:06o}\0 ");
            hdr[148..156].copy_from_slice(cksum.as_bytes());
            hdr
        }
        let traversal_tar = tmp.path().join("evil_traversal.tar");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&make_tar_header("../../etc/shadow", b'0', ""));
        bytes.extend_from_slice(&[0u8; 1024]);
        fs::write(&traversal_tar, &bytes).unwrap();
        assert!(validate_tar_archive_safety(&traversal_tar).is_err());

        let symlink_slip_tar = tmp.path().join("evil_symlink_slip.tar");
        let mut slip_bytes = Vec::new();
        slip_bytes.extend_from_slice(&make_tar_header("escape", b'2', "/etc"));
        slip_bytes.extend_from_slice(&make_tar_header("escape/passwd", b'0', ""));
        slip_bytes.extend_from_slice(&[0u8; 1024]);
        fs::write(&symlink_slip_tar, &slip_bytes).unwrap();
        assert!(validate_tar_archive_safety(&symlink_slip_tar).is_err());

        let hardlink_slip_tar = tmp.path().join("evil_hardlink_slip.tar");
        let mut hl_bytes = Vec::new();
        hl_bytes.extend_from_slice(&make_tar_header("escape", b'2', "/etc"));
        hl_bytes.extend_from_slice(&make_tar_header("pwn", b'1', "escape/passwd"));
        hl_bytes.extend_from_slice(&[0u8; 1024]);
        fs::write(&hardlink_slip_tar, &hl_bytes).unwrap();
        assert!(validate_tar_archive_safety(&hardlink_slip_tar).is_err());

        let gzip_disguised_tar = tmp.path().join("gzip_disguised.tar");
        let mut gz_bytes = vec![0u8; 512];
        gz_bytes[0] = 0x1f;
        gz_bytes[1] = 0x8b;
        fs::write(&gzip_disguised_tar, &gz_bytes).unwrap();
        let gz_err = validate_tar_archive_safety(&gzip_disguised_tar).unwrap_err();
        assert!(gz_err.to_string().contains("compressed"));

        let safe_tar = tmp.path().join("safe.tar");
        let mut safe_bytes = Vec::new();
        safe_bytes.extend_from_slice(&make_tar_header("./data/db.sqlite", b'0', ""));
        safe_bytes.extend_from_slice(&[0u8; 1024]);
        fs::write(&safe_tar, &safe_bytes).unwrap();
        assert!(validate_tar_archive_safety(&safe_tar).is_ok());

        // R2-C3: Reject global PAX ('g') setting path/size overrides and non-zero size on symlink/dir
        let pax_g_tar = tmp.path().join("evil_pax_g.tar");
        let pax_rec = b"18 path=../../etc\n";
        let mut g_hdr = make_tar_header("pax_global_header", b'g', "");
        let sz_oct = format!("{:011o}", pax_rec.len());
        g_hdr[124..135].copy_from_slice(sz_oct.as_bytes());
        g_hdr[148..156].copy_from_slice(b"        ");
        let g_sum: u64 = g_hdr.iter().map(|&b| u64::from(b)).sum();
        g_hdr[148..156].copy_from_slice(format!("{g_sum:06o}\0 ").as_bytes());
        let mut g_bytes = Vec::new();
        g_bytes.extend_from_slice(&g_hdr);
        let mut g_payload = [0u8; 512];
        g_payload[..pax_rec.len()].copy_from_slice(pax_rec);
        g_bytes.extend_from_slice(&g_payload);
        g_bytes.extend_from_slice(&[0u8; 1024]);
        fs::write(&pax_g_tar, &g_bytes).unwrap();
        assert!(
            validate_tar_archive_safety(&pax_g_tar).is_err(),
            "global PAX header overriding path must be rejected"
        );

        let nonzero_dir_tar = tmp.path().join("evil_nonzero_dir.tar");
        let mut d_hdr = make_tar_header("dir/", b'5', "");
        d_hdr[124..135].copy_from_slice(b"00000001000"); // 512 bytes on a directory entry
        d_hdr[148..156].copy_from_slice(b"        ");
        let d_sum: u64 = d_hdr.iter().map(|&b| u64::from(b)).sum();
        d_hdr[148..156].copy_from_slice(format!("{d_sum:06o}\0 ").as_bytes());
        let mut d_bytes = Vec::new();
        d_bytes.extend_from_slice(&d_hdr);
        d_bytes.extend_from_slice(&[0u8; 1536]);
        fs::write(&nonzero_dir_tar, &d_bytes).unwrap();
        assert!(
            validate_tar_archive_safety(&nonzero_dir_tar).is_err(),
            "non-regular directory entry with non-zero size must be rejected"
        );

        // R2-C2 & R2-C6: parse_findmnt_btrfs_subvols captures [/@] before stripping, and top-level
        // Btrfs target (subvol="" / subvol=/) strips stale subvol=@ from fstab & boot cmdline.
        let fm_subvols = parse_findmnt_btrfs_subvols(
            "/mnt/target /dev/sda2[/@]\n/mnt/target/home /dev/sda2[/@home]\n",
            "/mnt/target",
        );
        assert_eq!(fm_subvols.get("/").map(String::as_str), Some("@"));
        assert_eq!(fm_subvols.get("/home").map(String::as_str), Some("@home"));

        let mut top_subvols = HashMap::new();
        top_subvols.insert("/".to_string(), String::new());
        let (stripped_fstab, _) = rewrite_fstab_with_swaps_and_subvols(
            "UUID=old / btrfs rw,compress=zstd,subvol=@ 0 0\n",
            &uuids,
            &fstypes,
            &top_subvols,
            &[],
            false,
        );
        assert!(
            stripped_fstab.contains("UUID=new-btrfs-uuid / btrfs rw,compress=zstd 0 0"),
            "restoring btrfs subvol=@ onto top-level btrfs must strip stale subvol=@ while keeping compress=zstd: {stripped_fstab}"
        );
        let stripped_grub = strip_btrfs_rootflags_in_boot_conf(
            "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet rootflags=subvol=@,compress=zstd,ssd rootfstype=btrfs\"\n",
        );
        assert!(!stripped_grub.contains("subvol=@"));
        assert!(
            stripped_grub.contains("rootflags=compress=zstd,ssd"),
            "non-subvol Btrfs rootflags options must be preserved on top-level Btrfs target: {stripped_grub}"
        );
        assert!(stripped_grub.contains("rootfstype=btrfs"));

        // R3-C1: Reject BusyBox tar parser differentials:
        // (1) single 512-byte zero block followed by hidden malicious entry
        let single_zero_tar = tmp.path().join("evil_single_zero.tar");
        let mut sz_bytes = Vec::new();
        sz_bytes.extend_from_slice(&[0u8; 512]);
        sz_bytes.extend_from_slice(&make_tar_header("../../etc/cron.d/pwn", b'0', ""));
        sz_bytes.extend_from_slice(&[0u8; 1024]);
        fs::write(&single_zero_tar, &sz_bytes).unwrap();
        assert!(
            validate_tar_archive_safety(&single_zero_tar).is_err(),
            "non-zero header after a single 512-byte zero block must be rejected"
        );

        // (2) PAX 'x' header specifying benign path=ok.txt shadowing malicious ustar name=../../etc/pwn
        let pax_shadow_tar = tmp.path().join("evil_pax_shadow.tar");
        let pax_ok = b"15 path=ok.txt\n";
        let mut x_hdr = make_tar_header("PaxHeaders/ok", b'x', "");
        x_hdr[124..135].copy_from_slice(format!("{:011o}", pax_ok.len()).as_bytes());
        x_hdr[148..156].copy_from_slice(b"        ");
        let x_sum: u64 = x_hdr.iter().map(|&b| u64::from(b)).sum();
        x_hdr[148..156].copy_from_slice(format!("{x_sum:06o}\0 ").as_bytes());
        let mut sh_bytes = Vec::new();
        sh_bytes.extend_from_slice(&x_hdr);
        let mut x_payload = [0u8; 512];
        x_payload[..pax_ok.len()].copy_from_slice(pax_ok);
        sh_bytes.extend_from_slice(&x_payload);
        sh_bytes.extend_from_slice(&make_tar_header("../../etc/pwn", b'0', ""));
        sh_bytes.extend_from_slice(&[0u8; 1024]);
        fs::write(&pax_shadow_tar, &sh_bytes).unwrap();
        assert!(
            validate_tar_archive_safety(&pax_shadow_tar).is_err(),
            "benign PAX path shadowing unsafe ustar path must be rejected for BusyBox tar safety"
        );
    }
}
