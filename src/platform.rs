use serde::{Deserialize, Serialize};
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
            ],
            Self::MacOs => vec![
                "**/Library/Caches".to_string(),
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
        assert!(alpine.contains(&"/var/lib/docker/overlay2".to_string()));
        assert!(alpine.contains(&"/var/lib/docker/buildkit".to_string()));

        let linux_no_docker = TargetOs::Linux.default_excludes(false);
        assert!(linux_no_docker.contains(&"/proc".to_string()));
        assert!(!linux_no_docker.contains(&"/var/lib/docker/overlay2".to_string()));
        assert!(!linux_no_docker.contains(&"/var/lib/docker/buildkit".to_string()));

        let macos = TargetOs::MacOs.default_excludes(true);
        assert!(macos.contains(&"**/Library/Caches".to_string()));
        assert!(macos.contains(&"/Volumes".to_string()));
        assert!(!macos.contains(&"/var/lib/docker/overlay2".to_string()));

        assert!(TargetOs::Other.default_excludes(true).is_empty());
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
