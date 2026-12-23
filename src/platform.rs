use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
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
        self.default_excludes_with_docker_root(exclude_docker_overlay2, "/var/lib/docker")
    }

    pub fn default_excludes_with_docker_root(
        &self,
        exclude_docker_overlay2: bool,
        docker_root: &str,
    ) -> Vec<String> {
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
                "**/.cache/restic".to_string(),
                "**/.Trash".to_string(),
                "**/.DS_Store".to_string(),
                "**/Library/Application Support/MobileSync".to_string(),
                "**/Library/Containers/com.docker.docker/Data/vms".to_string(),
                "**/OrbStack".to_string(),
                "**/Library/Group Containers/HUAQ24HBR6.dev.orbstack".to_string(),
                "**/.colima/_lima".to_string(),
                "**/.lima".to_string(),
                "**/Library/Application Support/rancher-desktop/lima".to_string(),
                "**/Library/CloudStorage".to_string(),
                "**/Library/Developer/Xcode/DerivedData".to_string(),
                "**/Library/Developer/CoreSimulator".to_string(),
                "/Volumes".to_string(),
                "/dev".to_string(),
                "/System/Volumes/Data".to_string(),
                "/private/tmp".to_string(),
                "/private/var/vm".to_string(),
            ],
            Self::Other => vec![],
        };
        if exclude_docker_overlay2 && self.is_linux() {
            let norm_root = normalize_posix_path(docker_root);
            let root = if norm_root.is_empty() || norm_root == "/" {
                "/var/lib/docker"
            } else {
                norm_root.as_str()
            };
            out.push(format!("{root}/overlay2"));
            out.push(format!("{root}/buildkit"));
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

/// Parses Linux `/proc/self/status` content and returns the effective UID (`Some(euid)`)
/// from the `Uid:\t<real>\t<effective>\t<saved>\t<fs>` line (zero `unsafe`, zero `libc`).
pub fn linux_effective_uid_from_status(proc_self_status: &str) -> Option<u32> {
    for line in proc_self_status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let eff = rest.split_whitespace().nth(1)?;
            return eff.parse::<u32>().ok();
        }
    }
    None
}

/// Parses Linux `/proc/self/status` content and returns `Some(effective_uid == 0)`
/// from the `Uid:\t<real>\t<effective>\t<saved>\t<fs>` line (zero `unsafe`, zero `libc`).
pub fn is_linux_effective_root_from_status(proc_self_status: &str) -> Option<bool> {
    linux_effective_uid_from_status(proc_self_status).map(|uid| uid == 0)
}

/// Returns the current process's effective UID on Unix platforms (zero `unsafe`, zero `libc`):
/// - Linux: parsed directly from `/proc/self/status`.
/// - macOS / other Unix: queried once via `/usr/bin/id -u` (falling back to `id -u`) and cached.
/// - Non-Unix: returns `None`.
pub fn current_effective_uid() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let content = std::fs::read_to_string("/proc/self/status").ok()?;
        linux_effective_uid_from_status(&content)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        use std::process::Command;
        use std::sync::OnceLock;
        static CACHED_EUID: OnceLock<Option<u32>> = OnceLock::new();
        *CACHED_EUID.get_or_init(|| {
            for bin in ["/usr/bin/id", "id"] {
                if let Ok(out) = Command::new(bin).arg("-u").output() {
                    if out.status.success() {
                        if let Ok(uid) = String::from_utf8_lossy(&out.stdout).trim().parse::<u32>() {
                            return Some(uid);
                        }
                    }
                }
            }
            None
        })
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Returns `Some(true)` if the current Unix process has effective UID 0, `Some(false)` if
/// non-root on Unix, or `None` on non-Unix platforms (or if effective UID cannot be determined).
pub fn is_current_user_root() -> Option<bool> {
    current_effective_uid().map(|uid| uid == 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GlobToken {
    /// `**/` — matches zero or more path segments (empty or any chars ending in `/`).
    DoubleStarSlash,
    /// `**` — matches zero or more characters including `/`.
    DoubleStar,
    /// `*` — matches zero or more non-`/` characters.
    Star,
    /// `?` — matches any single non-`/` character.
    Question,
    Literal(char),
}

fn tokenize_glob(pattern: &str) -> Vec<GlobToken> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '*' {
            if i + 1 < chars.len() && chars[i + 1] == '*' {
                // Collapse consecutive `*` (e.g. `***` -> `**`)
                while i + 1 < chars.len() && chars[i + 1] == '*' {
                    i += 1;
                }
                if i + 1 < chars.len() && chars[i + 1] == '/' {
                    tokens.push(GlobToken::DoubleStarSlash);
                    i += 2;
                } else {
                    tokens.push(GlobToken::DoubleStar);
                    i += 1;
                }
            } else {
                tokens.push(GlobToken::Star);
                i += 1;
            }
        } else if chars[i] == '?' {
            tokens.push(GlobToken::Question);
            i += 1;
        } else {
            tokens.push(GlobToken::Literal(chars[i]));
            i += 1;
        }
    }
    tokens
}

/// Lightweight glob matcher supporting `*` (single segment), `?` (single non-`/` char),
/// and `**` / `**/` (multi-segment prefix/middle/suffix) in polynomial time.
pub fn simple_glob_match(pattern: &str, text: &str) -> bool {
    let tokens = tokenize_glob(pattern);
    let text_chars: Vec<char> = text.chars().collect();
    let m = tokens.len();
    let n = text_chars.len();

    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[0][0] = true;

    for i in 0..m {
        if matches!(
            tokens[i],
            GlobToken::DoubleStarSlash | GlobToken::DoubleStar | GlobToken::Star
        ) && dp[i][0]
        {
            dp[i + 1][0] = true;
        }
    }

    for (i, &tok) in tokens.iter().enumerate() {
        match tok {
            GlobToken::DoubleStarSlash => {
                // Can match empty string (0 segments), or consume characters up through a `/`.
                let mut active = false;
                for (j, &tc) in text_chars.iter().enumerate() {
                    if dp[i][j] {
                        dp[i + 1][j] = true;
                        active = true;
                    }
                    if active && tc == '/' {
                        dp[i + 1][j + 1] = true;
                    }
                }
                if dp[i][n] {
                    dp[i + 1][n] = true;
                }
            }
            GlobToken::DoubleStar => {
                let mut seen = false;
                for j in 0..=n {
                    if dp[i][j] {
                        seen = true;
                    }
                    if seen {
                        dp[i + 1][j] = true;
                    }
                }
            }
            GlobToken::Star => {
                let mut active = false;
                for (j, &tc) in text_chars.iter().enumerate() {
                    if dp[i][j] {
                        active = true;
                    }
                    if active {
                        dp[i + 1][j] = true;
                    }
                    if tc == '/' {
                        active = false;
                    }
                }
                if dp[i][n] || active {
                    dp[i + 1][n] = true;
                }
            }
            GlobToken::Question => {
                for (j, &tc) in text_chars.iter().enumerate() {
                    if dp[i][j] && tc != '/' {
                        dp[i + 1][j + 1] = true;
                    }
                }
            }
            GlobToken::Literal(ch) => {
                for (j, &tc) in text_chars.iter().enumerate() {
                    if dp[i][j] && tc == ch {
                        dp[i + 1][j + 1] = true;
                    }
                }
            }
        }
    }

    dp[m][n]
}

fn mount_matches_glob(mp: &str, glob_pattern: &str) -> bool {
    if simple_glob_match(glob_pattern, mp) {
        return true;
    }
    // Also check parent prefixes so excluding `/usb/*` excludes nested mounts like `/usb/disk1/sub`.
    let mut cur = mp;
    while let Some(idx) = cur.rfind('/') {
        if idx == 0 {
            break;
        }
        cur = &cur[..idx];
        if simple_glob_match(glob_pattern, cur) {
            return true;
        }
    }
    false
}

fn mount_is_excluded(mp: &str, excludes: &[String]) -> bool {
    excludes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .any(|ex| {
            path_is_same_or_under(mp, ex)
                || ((ex.contains('*') || ex.contains('?')) && mount_matches_glob(mp, ex))
        })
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

        if mount_is_excluded(&mp, excludes) {
            continue;
        }

        mounts.insert(mp);
    }

    mounts.into_iter().collect()
}

/// Parses Linux `/proc/self/mountinfo` content and returns sorted, deduplicated non-root
/// local disk mountpoints while filtering out:
/// - Bind mounts (`root != "/"`), EXCEPT `btrfs` subvolumes (which naturally mount with `root = "/@home"` etc.)
/// - Internal `/var/lib/docker/*` mounts (while still allowing `/var/lib/docker` itself if dedicated)
/// - Non-local / network / FUSE / pseudo filesystems
/// - `"/"` and any mountpoint matched by `excludes` (exact/prefix or glob via `simple_glob_match`).
pub fn discover_local_linux_mounts_from_mountinfo(
    mountinfo_content: &str,
    excludes: &[String],
) -> Vec<String> {
    discover_local_linux_mounts_from_mountinfo_with_docker_root(
        mountinfo_content,
        excludes,
        "/var/lib/docker",
    )
}

/// Same as `discover_local_linux_mounts_from_mountinfo`, but skips internal `{docker_root}/*`
/// mounts for a custom Docker data-root while still allowing `{docker_root}` itself if dedicated.
pub fn discover_local_linux_mounts_from_mountinfo_with_docker_root(
    mountinfo_content: &str,
    excludes: &[String],
    docker_root: &str,
) -> Vec<String> {
    let norm_docker_root = normalize_posix_path(docker_root);
    let docker_prefix = if norm_docker_root.is_empty() || norm_docker_root == "/" {
        "/var/lib/docker/".to_string()
    } else {
        format!("{norm_docker_root}/")
    };
    let mut chosen_by_dev_root: BTreeMap<(String, String), String> = BTreeMap::new();

    for line in mountinfo_content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        // Format: id parent major:minor root mountpoint opts [optional...] - fstype source super_opts
        let Some(sep_idx) = tokens.iter().position(|&t| t == "-") else {
            continue;
        };
        if sep_idx < 6 || sep_idx + 1 >= tokens.len() {
            continue;
        }

        let major_minor = tokens[2];
        let raw_root = tokens[3];
        let raw_mp = tokens[4];
        let fstype = tokens[sep_idx + 1];

        if !is_local_disk_fstype(fstype) {
            continue;
        }

        let norm_root = normalize_posix_path(&unescape_proc_mount_field(raw_root));
        let is_btrfs = fstype.eq_ignore_ascii_case("btrfs");
        if norm_root != "/" && !is_btrfs {
            // Skip non-btrfs bind mounts (sub-tree mounts from an existing filesystem).
            continue;
        }
        if is_btrfs && norm_root != "/" {
            // For Btrfs, genuine subvolume root mounts have `root == subvol` (e.g. `/@home`
            // with `subvol=/@home`). A bind mount of a subdirectory inside a subvolume has
            // `root = "/@home/sub"` while `subvol = "/@home"` -> skip it.
            if let Some(super_opts) = tokens.get(sep_idx + 3) {
                if let Some(raw_sv) = super_opts
                    .split(',')
                    .find_map(|opt| opt.strip_prefix("subvol="))
                {
                    let unescaped_sv = unescape_proc_mount_field(raw_sv);
                    let norm_sv = if unescaped_sv.starts_with('/') {
                        normalize_posix_path(&unescaped_sv)
                    } else {
                        normalize_posix_path(&format!("/{unescaped_sv}"))
                    };
                    if !norm_sv.is_empty() && norm_root != norm_sv {
                        continue;
                    }
                }
            }
        }

        let mp = normalize_posix_path(&unescape_proc_mount_field(raw_mp));
        if mp.is_empty() || !mp.starts_with('/') {
            continue;
        }

        // Record `/` under its `(major:minor, root)` so duplicate mounts of the root filesystem
        // at secondary mountpoints are deduplicated, while `/` itself is omitted at the end.
        if mp == "/" {
            chosen_by_dev_root.insert((major_minor.to_string(), norm_root), mp);
            continue;
        }

        // H2: Skip internal Docker runtime mounts under `{docker_root}/...` (e.g. `overlay2`,
        // `containers`, `netns`) while keeping BOTH `{docker_root}` itself AND an exact dedicated
        // `{docker_root}/volumes` partition so Alpine `full-system` backups under
        // `--one-file-system` never silently omit Docker named volume data.
        let docker_volumes_mp = format!("{docker_prefix}volumes");
        if mp.starts_with(&docker_prefix) && mp != docker_volumes_mp {
            continue;
        }

        if mount_is_excluded(&mp, excludes) {
            continue;
        }

        // Deduplicate mounts of the exact same `(major:minor, root)` device+subpath,
        // keeping only the shortest (or first, if equal length) mountpoint.
        let key = (major_minor.to_string(), norm_root);
        match chosen_by_dev_root.get_mut(&key) {
            Some(existing) => {
                if mp.len() < existing.len() {
                    *existing = mp;
                }
            }
            None => {
                chosen_by_dev_root.insert(key, mp);
            }
        }
    }

    let mounts: BTreeSet<String> = chosen_by_dev_root
        .into_values()
        .filter(|mp| mp != "/")
        .collect();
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

    #[test]
    fn test_is_linux_effective_root_from_status() {
        let root_status = "Name:\talpine-vault\nState:\tR (running)\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n";
        assert_eq!(is_linux_effective_root_from_status(root_status), Some(true));

        let setuid_root = "Name:\talpine-vault\nUid:\t1000\t0\t0\t0\n";
        assert_eq!(is_linux_effective_root_from_status(setuid_root), Some(true));

        let non_root = "Name:\talpine-vault\nUid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(is_linux_effective_root_from_status(non_root), Some(false));

        let missing = "Name:\talpine-vault\nPid:\t1234\n";
        assert_eq!(is_linux_effective_root_from_status(missing), None);

        let malformed = "Uid:\t1000\tnotanumber\t0\t0\n";
        assert_eq!(is_linux_effective_root_from_status(malformed), None);
    }

    #[test]
    fn test_simple_glob_match() {
        assert!(simple_glob_match("/usb/*", "/usb/disk1"));
        assert!(!simple_glob_match("/usb/*", "/usb/disk1/sub"));
        assert!(simple_glob_match("/usb/**", "/usb/disk1"));
        assert!(simple_glob_match("/usb/**", "/usb/disk1/sub"));
        assert!(!simple_glob_match("/usb/**", "/usb2/disk1"));
        assert!(simple_glob_match("**/.cache/restic", "/root/.cache/restic"));
        assert!(simple_glob_match("**/.cache/restic", ".cache/restic"));
        assert!(simple_glob_match("/data/vol?", "/data/vol1"));
        assert!(!simple_glob_match("/data/vol?", "/data/vol12"));
        assert!(!simple_glob_match("/data/vol?", "/data/vol/"));
        assert!(simple_glob_match("a/**/b", "a/b"));
        assert!(simple_glob_match("a/**/b", "a/x/y/b"));
        assert!(!simple_glob_match("a/**/b", "a/xb"));
    }

    #[test]
    fn test_discover_local_linux_mounts_from_mountinfo_filters_binds_docker_and_globs() {
        let mountinfo = "\
22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
23 22 8:1 / /boot rw,relatime shared:2 - ext4 /dev/sda1 rw
24 23 8:3 / /boot/efi rw,relatime shared:3 - vfat /dev/sda3 rw
25 22 0:30 /@home /home rw,relatime shared:4 - btrfs /dev/sdb1 rw,subvol=/@home
26 22 0:30 /@var /var rw,relatime shared:5 - btrfs /dev/sdb1 rw,subvol=/@var
27 22 8:2 /srv/data /opt/bind_mirror rw,relatime shared:1 - ext4 /dev/sda2 rw
28 22 8:16 / /var/lib/docker rw,relatime shared:6 - ext4 /dev/sdc1 rw
29 28 8:16 /containers/abc/mounts /var/lib/docker/containers/abc/mounts rw,relatime - ext4 /dev/sdc1 rw
30 28 8:16 / /var/lib/docker/plugins/xyz/rootfs rw,relatime - ext4 /dev/sdc1 rw
31 22 8:32 / /usb/drive1 rw,relatime shared:7 - ext4 /dev/sdd1 rw
32 31 8:33 / /usb/drive1/sub rw,relatime shared:8 - xfs /dev/sdd2 rw
33 22 8:48 / /data/keep rw,relatime shared:9 - xfs /dev/sde1 rw
34 22 0:40 / /mnt/clouddrive rw,nosuid - fuse.clouddrive clouddrive rw
35 22 0:41 / /srv/nfs rw - nfs4 nas:/export rw
";
        let excludes = vec!["/usb/*".to_string(), "/mnt/**".to_string()];
        let discovered = discover_local_linux_mounts_from_mountinfo(mountinfo, &excludes);
        assert_eq!(
            discovered,
            vec![
                "/boot".to_string(),
                "/boot/efi".to_string(),
                "/data/keep".to_string(),
                "/home".to_string(),
                "/var".to_string(),
                "/var/lib/docker".to_string(),
            ]
        );
    }

    #[test]
    fn test_custom_docker_root_excludes_and_mountinfo_filtering() {
        let custom_excludes =
            TargetOs::Alpine.default_excludes_with_docker_root(true, "/data/docker/");
        assert!(custom_excludes.contains(&"/data/docker/overlay2".to_string()));
        assert!(custom_excludes.contains(&"/data/docker/buildkit".to_string()));
        assert!(!custom_excludes.contains(&"/var/lib/docker/overlay2".to_string()));

        let mountinfo = "\
22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
28 22 8:16 / /data/docker rw,relatime shared:6 - ext4 /dev/sdc1 rw
29 28 8:16 / /data/docker/plugins/xyz/rootfs rw,relatime - ext4 /dev/sdc1 rw
30 28 8:16 / /data/docker/overlay2/abc/merged rw,relatime - ext4 /dev/sdc1 rw
31 22 8:32 / /srv rw,relatime shared:7 - ext4 /dev/sdd1 rw
";
        let discovered = discover_local_linux_mounts_from_mountinfo_with_docker_root(
            mountinfo,
            &[],
            "/data/docker/",
        );
        assert_eq!(
            discovered,
            vec!["/data/docker".to_string(), "/srv".to_string()]
        );
    }

    #[test]
    fn test_macos_default_excludes_cover_docker_orbstack_cloudstorage_and_dev_caches() {
        let macos = TargetOs::MacOs.default_excludes(true);
        for expected in [
            "**/Library/Containers/com.docker.docker/Data/vms",
            "**/OrbStack",
            "**/Library/Group Containers/HUAQ24HBR6.dev.orbstack",
            "**/Library/CloudStorage",
            "**/Library/Developer/Xcode/DerivedData",
            "**/Library/Developer/CoreSimulator",
            "**/.cache/restic",
        ] {
            assert!(
                macos.iter().any(|e| e == expected),
                "macOS default excludes missing '{expected}': {macos:?}"
            );
        }
    }

    #[test]
    fn test_btrfs_subvolume_bind_mount_and_duplicate_dev_root_deduplication() {
        let mountinfo = "\
22 1 0:30 /@ / rw,relatime shared:1 - btrfs /dev/sda2 rw,subvolid=256,subvol=/@
23 22 0:30 /@ /opt/root_dup rw,relatime shared:1 - btrfs /dev/sda2 rw,subvolid=256,subvol=/@
24 22 0:30 /@home /opt/home_mirror rw,relatime shared:2 - btrfs /dev/sda2 rw,subvolid=257,subvol=/@home
25 22 0:30 /@home /home rw,relatime shared:2 - btrfs /dev/sda2 rw,subvolid=257,subvol=/@home
26 22 0:30 /@home/alice/bind /srv/alice_bind rw,relatime shared:3 - btrfs /dev/sda2 rw,subvolid=257,subvol=/@home
27 22 0:30 /@var /var rw,relatime shared:4 - btrfs /dev/sda2 rw,subvolid=258,subvol=@var
28 22 8:16 / /srv/data_alias rw,relatime shared:5 - ext4 /dev/sdb1 rw
29 22 8:16 / /data rw,relatime shared:5 - ext4 /dev/sdb1 rw
";
        let discovered = discover_local_linux_mounts_from_mountinfo(mountinfo, &[]);
        assert_eq!(
            discovered,
            vec![
                "/data".to_string(),
                "/home".to_string(),
                "/var".to_string(),
            ]
        );
    }

    #[test]
    fn test_round6_mountinfo_keeps_dedicated_docker_volumes_partition_while_skipping_runtime_submounts() {
        let mountinfo = "\
22 1 8:2 / / rw,relatime - ext4 /dev/sda2 rw
23 22 8:17 / /var/lib/docker/volumes rw,relatime - ext4 /dev/sdb1 rw
24 22 0:45 / /var/lib/docker/overlay2/abc/merged rw,relatime - overlay overlay rw
25 22 8:18 / /var/lib/docker/containers/xyz/mounts rw,relatime - ext4 /dev/sdc1 rw
";
        let discovered = discover_local_linux_mounts_from_mountinfo_with_docker_root(
            mountinfo,
            &[],
            "/var/lib/docker",
        );
        assert_eq!(discovered, vec!["/var/lib/docker/volumes".to_string()]);
    }
}
