use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetOs {
    Alpine,
    Linux,
    MacOs,
    Other,
}

impl TargetOs {
    pub fn detect() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "linux") {
            if Path::new("/etc/alpine-release").exists() {
                Self::Alpine
            } else {
                Self::Linux
            }
        } else {
            Self::Other
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Alpine => "alpine",
            Self::Linux => "linux",
            Self::MacOs => "macos",
            Self::Other => "other",
        }
    }

    pub fn is_linux(&self) -> bool {
        matches!(self, Self::Alpine | Self::Linux)
    }

    pub fn default_excludes(&self, exclude_docker_overlay2: bool) -> Vec<String> {
        let mut out = match self {
            Self::Alpine | Self::Linux => vec![
                "/proc".to_string(),
                "/sys".to_string(),
                "/dev".to_string(),
                "/run".to_string(),
                "/tmp".to_string(),
                "/mnt".to_string(),
                "/media".to_string(),
                "/lost+found".to_string(),
                "/var/cache/apk".to_string(),
                "**/.cache/restic".to_string(),
            ],
            Self::MacOs => vec![
                "**/Library/Caches".to_string(),
                "**/Library/Caches/restic".to_string(),
                "**/.Trash".to_string(),
                "**/.DS_Store".to_string(),
                "**/Library/Application Support/MobileSync".to_string(),
                "/Volumes".to_string(),
                "/private/tmp".to_string(),
                "/private/var/vm".to_string(),
            ],
            Self::Other => vec![],
        };
        if exclude_docker_overlay2 && self.is_linux() {
            out.push("/var/lib/docker/overlay2".to_string());
            out.push("/var/lib/docker/buildkit".to_string());
        }
        out
    }
}

fn is_windows_drive(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Normalize path string using forward slashes, collapsing repeated slashes
/// and lexically resolving `.` and `..` segments for cross-platform prefix checks.
pub fn normalize_posix_path(p: &str) -> String {
    let trimmed = p.trim();
    let replaced = trimmed.replace('\\', "/");
    if replaced.is_empty() {
        return String::new();
    }

    let is_abs = replaced.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();

    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if is_abs {
                parts.pop();
            } else if let Some(&last) = parts.last() {
                if last == ".." {
                    parts.push("..");
                } else if !(parts.len() == 1 && is_windows_drive(last)) {
                    parts.pop();
                }
            } else {
                parts.push("..");
            }
        } else {
            parts.push(seg);
        }
    }

    if is_abs {
        if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

/// Returns true if `child` equals `parent` or is strictly inside `parent`.
pub fn path_is_same_or_under(child: &str, parent: &str) -> bool {
    let c = normalize_posix_path(child);
    let p = normalize_posix_path(parent);
    if c.is_empty() || p.is_empty() {
        return false;
    }
    if p == "/" {
        return c.starts_with('/');
    }
    c == p || c.starts_with(&format!("{p}/"))
}

pub fn is_absolute_unix_or_native(p: &str) -> bool {
    let trimmed = p.trim();
    if trimmed.is_empty() {
        return false;
    }
    trimmed.starts_with('/') || Path::new(trimmed).is_absolute()
}

/// Unescapes standard octal escape sequences used in Linux `/proc/mounts`
/// (`\040` space, `\011` tab, `\012` newline, `\134` backslash).
pub fn unescape_proc_mount_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            match &bytes[i + 1..i + 4] {
                b"040" => {
                    out.push(' ');
                    i += 4;
                    continue;
                }
                b"011" => {
                    out.push('\t');
                    i += 4;
                    continue;
                }
                b"012" => {
                    out.push('\n');
                    i += 4;
                    continue;
                }
                b"134" => {
                    out.push('\\');
                    i += 4;
                    continue;
                }
                _ => {}
            }
        }
        let Some(ch) = raw[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_local_disk_fstype(fstype: &str) -> bool {
    matches!(
        fstype.to_ascii_lowercase().as_str(),
        "ext2"
            | "ext3"
            | "ext4"
            | "xfs"
            | "btrfs"
            | "vfat"
            | "fat"
            | "msdos"
            | "f2fs"
            | "zfs"
            | "reiserfs"
            | "jfs"
            | "ntfs"
            | "ntfs3"
            | "exfat"
    )
}

/// Parses Linux `/proc/mounts` content and returns sorted, deduplicated non-root
/// local disk mountpoints (e.g. `/boot`, `/boot/efi`, `/var`, `/home`, `/srv`)
/// that are not excluded by any entry in `excludes`.
///
/// Network, FUSE, pseudo, and overlay filesystems (`fuse.*`, `nfs*`, `cifs`,
/// `smb*`, `tmpfs`, `devtmpfs`, `proc`, `sysfs`, `overlay`, `squashfs`, etc.)
/// are strictly rejected.
pub fn discover_local_linux_mounts(proc_mounts_content: &str, excludes: &[String]) -> Vec<String> {
    let mut mounts = BTreeSet::new();

    for line in proc_mounts_content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split_whitespace();
        let _device = fields.next();
        let Some(raw_mp) = fields.next() else {
            continue;
        };
        let Some(fstype) = fields.next() else {
            continue;
        };

        if !is_local_disk_fstype(fstype) {
            continue;
        }

        let unescaped = unescape_proc_mount_field(raw_mp);
        let mp = normalize_posix_path(&unescaped);
        if mp.is_empty() || mp == "/" || !mp.starts_with('/') {
            continue;
        }

        let is_excluded = excludes
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .any(|ex| path_is_same_or_under(&mp, ex));
        if is_excluded {
            continue;
        }

        mounts.insert(mp);
    }

    mounts.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_path_containment() {
        assert!(path_is_same_or_under("/mnt/cd/repo", "/mnt/cd"));
        assert!(path_is_same_or_under("/mnt/cd/", "/mnt/cd"));
        assert!(path_is_same_or_under("/mnt/cd", "/mnt/cd/"));
        assert!(path_is_same_or_under("/mnt/cd/repo", "/"));
        assert!(path_is_same_or_under("/", "/"));
        assert!(!path_is_same_or_under("/mnt/cd2/repo", "/mnt/cd"));
        assert!(!path_is_same_or_under("/var/backups", "/mnt/cd"));
        assert!(!path_is_same_or_under("", "/mnt/cd"));
        assert!(!path_is_same_or_under("/mnt/cd", ""));
    }

    #[test]
    fn test_normalize_and_absolute_helpers() {
        assert_eq!(normalize_posix_path("/mnt/cd/"), "/mnt/cd");
        assert_eq!(normalize_posix_path("/"), "/");
        assert_eq!(normalize_posix_path("///"), "/");
        assert_eq!(normalize_posix_path(r"\mnt\cd\repo\"), "/mnt/cd/repo");
        assert_eq!(normalize_posix_path("   "), "");

        assert!(is_absolute_unix_or_native("/etc/alpine-vault"));
        assert!(!is_absolute_unix_or_native("relative/path"));
        assert!(!is_absolute_unix_or_native("   "));
    }

    #[test]
    fn test_normalize_collapses_slashes_and_resolves_dots() {
        assert_eq!(normalize_posix_path("/mnt//cd///repo/"), "/mnt/cd/repo");
        assert_eq!(normalize_posix_path("/mnt/cd/../etc"), "/mnt/etc");
        assert_eq!(normalize_posix_path("/mnt/cd/./repo"), "/mnt/cd/repo");
        assert_eq!(normalize_posix_path("/../../etc"), "/etc");
        assert_eq!(normalize_posix_path("a/b/../c/./d"), "a/c/d");
        assert_eq!(normalize_posix_path("."), ".");

        assert!(!path_is_same_or_under("/mnt/cd/../etc", "/mnt/cd"));
        assert!(!path_is_same_or_under("/mnt/cd/..", "/mnt/cd"));
        assert!(path_is_same_or_under("/mnt//cd/repo", "/mnt/cd"));
        assert!(path_is_same_or_under("/mnt/cd/./repo", "/mnt/cd"));
        assert!(path_is_same_or_under("/mnt/cd/sub/../repo", "/mnt/cd"));
    }

    #[test]
    fn test_default_excludes_by_platform() {
        let alpine = TargetOs::Alpine.default_excludes(true);
        assert!(alpine.contains(&"/proc".to_string()));
        assert!(alpine.contains(&"/var/cache/apk".to_string()));
        assert!(alpine.contains(&"**/.cache/restic".to_string()));
        assert!(alpine.contains(&"/var/lib/docker/overlay2".to_string()));
        assert!(alpine.contains(&"/var/lib/docker/buildkit".to_string()));

        let linux_no_docker = TargetOs::Linux.default_excludes(false);
        assert!(linux_no_docker.contains(&"/proc".to_string()));
        assert!(linux_no_docker.contains(&"**/.cache/restic".to_string()));
        assert!(!linux_no_docker.contains(&"/var/lib/docker/overlay2".to_string()));
        assert!(!linux_no_docker.contains(&"/var/lib/docker/buildkit".to_string()));

        let macos = TargetOs::MacOs.default_excludes(true);
        assert!(macos.contains(&"**/Library/Caches".to_string()));
        assert!(macos.contains(&"**/Library/Caches/restic".to_string()));
        assert!(macos.contains(&"/Volumes".to_string()));
        assert!(!macos.contains(&"/var/lib/docker/overlay2".to_string()));

        assert!(TargetOs::Other.default_excludes(true).is_empty());
    }

    #[test]
    fn test_discover_local_linux_mounts_filters_and_unescapes() {
        let proc_mounts = "\
/dev/sda2 / ext4 rw,relatime 0 0
/dev/sda1 /boot ext4 rw,relatime 0 0
/dev/sda3 /boot/efi VFAT rw,fmask=0022 0 0
/dev/sdb1 /var xfs rw,relatime 0 0
/dev/sdb2 /srv btrfs rw,relatime 0 0
/dev/sdb2 /srv btrfs rw,relatime 0 0
/dev/sdc1 /home/user\\040data ext4 rw,relatime 0 0
/dev/sdd1 /var/lib/docker ext4 rw,relatime 0 0
/dev/sde1 /mnt/usb ext4 rw,relatime 0 0
/dev/sdf1 /media/card vfat rw,relatime 0 0
/dev/sdg1 /var/backups/alpine-vault/repo ext4 rw,relatime 0 0
clouddrive /mnt/clouddrive fuse.clouddrive rw,nosuid 0 0
nas:/export /srv/nfs nfs4 rw 0 0
//smb/share /srv/smb cifs rw 0 0
tmpfs /tmp tmpfs rw,nosuid 0 0
devtmpfs /dev devtmpfs rw 0 0
proc /proc proc rw 0 0
sysfs /sys sysfs rw 0 0
overlay /var/lib/docker/overlay2/abc/merged overlay rw 0 0
/dev/loop0 /snap/core squashfs ro 0 0
cgroup2 /sys/fs/cgroup cgroup2 rw 0 0
";
        let mut excludes = TargetOs::Alpine.default_excludes(true);
        excludes.push("/var/backups/alpine-vault/repo".to_string());
        excludes.push("/mnt/clouddrive".to_string());

        let discovered = discover_local_linux_mounts(proc_mounts, &excludes);
        assert_eq!(
            discovered,
            vec![
                "/boot".to_string(),
                "/boot/efi".to_string(),
                "/home/user data".to_string(),
                "/srv".to_string(),
                "/var".to_string(),
                "/var/lib/docker".to_string(),
            ]
        );
    }

    #[test]
    fn test_discover_local_linux_mounts_respects_extra_excludes_and_escapes() {
        let proc_mounts = "\
/dev/nvme0n1p1 / ext4 rw 0 0
/dev/nvme0n1p2 /data/a\\011b\\134c zfs rw 0 0
/dev/nvme0n1p3 /opt/excluded ext4 rw 0 0
/dev/nvme0n1p4 /opt/excluded/sub xfs rw 0 0
/dev/nvme0n1p5 /opt/kept ntfs3 rw 0 0
/dev/nvme0n1p6 /opt/exfat exfat rw 0 0
/dev/nvme0n1p7 /opt/fuse fuse.ntfs rw 0 0
";
        let excludes = vec!["/opt/excluded".to_string()];
        let discovered = discover_local_linux_mounts(proc_mounts, &excludes);
        assert_eq!(
            discovered,
            vec![
                "/data/a\tb/c".to_string(),
                "/opt/exfat".to_string(),
                "/opt/kept".to_string(),
            ]
        );
    }

    #[test]
    fn test_target_os_metadata() {
        assert_eq!(TargetOs::Alpine.as_str(), "alpine");
        assert_eq!(TargetOs::Linux.as_str(), "linux");
        assert_eq!(TargetOs::MacOs.as_str(), "macos");
        assert_eq!(TargetOs::Other.as_str(), "other");

        assert!(TargetOs::Alpine.is_linux());
        assert!(TargetOs::Linux.is_linux());
        assert!(!TargetOs::MacOs.is_linux());
        assert!(!TargetOs::Other.is_linux());
    }
}
