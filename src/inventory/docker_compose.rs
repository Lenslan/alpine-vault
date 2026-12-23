use anyhow::{bail, Context, Result};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::platform::normalize_posix_path;
use crate::runner::{CommandRunner, CommandSpec};

fn deserialize_null_default<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn default_true() -> bool {
    true
}

fn deserialize_null_true<'de, D>(deserializer: D) -> std::result::Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<bool>::deserialize(deserializer)?.unwrap_or(true))
}

// ---------------------------------------------------------------------------
// `docker inspect` JSON deserialization models
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InspectContainer {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    state: InspectState,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    config: InspectConfig,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    host_config: InspectHostConfig,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    mounts: Vec<InspectMount>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    network_settings: InspectNetworkSettings,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct InspectState {
    #[serde(rename = "Running", default, deserialize_with = "deserialize_null_default")]
    running: bool,
    #[serde(rename = "Status", default, deserialize_with = "deserialize_null_default")]
    status: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InspectConfig {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    image: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    env: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    cmd: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    entrypoint: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    working_dir: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    user: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InspectRestartPolicy {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    maximum_retry_count: u32,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InspectPortBinding {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    host_ip: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    host_port: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InspectDevice {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    path_on_host: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    path_in_container: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    cgroup_permissions: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InspectHostConfig {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    restart_policy: InspectRestartPolicy,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    port_bindings: BTreeMap<String, Option<Vec<InspectPortBinding>>>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    network_mode: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    privileged: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    cap_add: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    devices: Vec<InspectDevice>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    extra_hosts: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    binds: Vec<String>,
    #[serde(rename = "ShmSize", default, deserialize_with = "deserialize_null_default")]
    shm_size: u64,
    #[serde(rename = "Tmpfs", default, deserialize_with = "deserialize_null_default")]
    tmpfs: BTreeMap<String, String>,
    #[serde(rename = "Dns", default, deserialize_with = "deserialize_null_default")]
    dns: Vec<String>,
    #[serde(rename = "Sysctls", default, deserialize_with = "deserialize_null_default")]
    sysctls: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InspectMount {
    #[serde(rename = "Type", default, deserialize_with = "deserialize_null_default")]
    mount_type: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    source: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    destination: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    name: String,
    #[serde(rename = "RW", default = "default_true", deserialize_with = "deserialize_null_true")]
    rw: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    propagation: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct InspectNetworkEndpoint {
    #[serde(rename = "Aliases", default, deserialize_with = "deserialize_null_default")]
    aliases: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InspectNetworkSettings {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    networks: BTreeMap<String, Option<InspectNetworkEndpoint>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InspectNetworkIpamConfig {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    subnet: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    gateway: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InspectNetworkIpam {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    config: Vec<InspectNetworkIpamConfig>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InspectNetwork {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    driver: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    internal: bool,
    #[serde(rename = "IPAM", default, deserialize_with = "deserialize_null_default")]
    ipam: InspectNetworkIpam,
}

// ---------------------------------------------------------------------------
// Docker Compose YAML output models
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComposeFile {
    pub services: BTreeMap<String, ComposeService>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub networks: BTreeMap<String, ComposeNetwork>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub volumes: BTreeMap<String, ComposeVolume>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComposeServiceNetwork {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComposeService {
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entrypoint: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub environment: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_mode: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub networks: BTreeMap<String, ComposeServiceNetwork>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privileged: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cap_add: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shm_size: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tmpfs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sysctls: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComposeNetworkIpamConfig {
    pub subnet: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComposeNetworkIpam {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config: Vec<ComposeNetworkIpamConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComposeNetwork {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipam: Option<ComposeNetworkIpam>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComposeVolume {
    pub external: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GeneratedDockerInventory {
    pub compose_yaml: String,
    pub bind_mount_sources: Vec<String>,
    pub named_volumes: Vec<String>,
    pub compose_file_paths: Vec<String>,
    pub container_count: usize,
    #[serde(default)]
    pub running_volume_containers: BTreeMap<String, Vec<String>>,
}

const FILTERED_IMAGE_ENV_KEYS: &[&str] = &[
    "HOSTNAME",
    "PATH",
    "HOME",
    "JAVA_HOME",
    "GOPATH",
    "PYTHON_VERSION",
    "PYTHON_PIP_VERSION",
    "PYTHON_GET_PIP_URL",
    "PYTHON_GET_PIP_SHA256",
    "GPG_KEY",
    "PG_MAJOR",
    "PG_VERSION",
    "NODE_VERSION",
    "YARN_VERSION",
    "RUBY_VERSION",
    "GOLANG_VERSION",
    "DEBIAN_FRONTEND",
];

fn is_builtin_image_env(entry: &str) -> bool {
    let key = entry.split_once('=').map_or(entry, |(k, _)| k).trim();
    FILTERED_IMAGE_ENV_KEYS.contains(&key)
}

/// Returns true if `subnet` falls inside Docker's auto-assigned default bridge pool
/// (`172.16.0.0/12`, i.e., `172.16.*` through `172.31.*`).
fn is_docker_default_pool_subnet(subnet: &str) -> bool {
    let ip_part = subnet.split('/').next().unwrap_or(subnet).trim();
    match ip_part.parse::<std::net::Ipv4Addr>() {
        Ok(addr) => {
            let [a, b, _, _] = addr.octets();
            a == 172 && (16..=31).contains(&b)
        }
        Err(_) => false,
    }
}

fn is_docker_socket_path(src: &str) -> bool {
    let norm = normalize_posix_path(src);
    let lower = norm.to_ascii_lowercase();
    lower == "/var/run/docker.sock"
        || lower == "/run/docker.sock"
        || lower == "/run/host-services/docker.sock"
        || lower == "/run/guest-services/docker.sock"
        || lower.ends_with("/.docker/run/docker.sock")
        || lower.ends_with("/.orbstack/run/docker.sock")
        || lower.ends_with("/.rd/docker.sock")
        || (lower.contains("/.colima/") && lower.ends_with("/docker.sock"))
}

fn format_restart_policy(rp: &InspectRestartPolicy) -> Option<String> {
    let name = rp.name.trim();
    if name.is_empty() || name == "no" {
        return None;
    }
    if name == "on-failure" && rp.maximum_retry_count > 0 {
        Some(format!("on-failure:{}", rp.maximum_retry_count))
    } else {
        Some(name.to_string())
    }
}

fn format_port_bindings(
    port_bindings: &BTreeMap<String, Option<Vec<InspectPortBinding>>>,
) -> Vec<String> {
    let mut ports = BTreeSet::new();
    for (container_key, maybe_bindings) in port_bindings {
        let Some(bindings) = maybe_bindings else {
            continue;
        };
        let container_spec = container_key
            .strip_suffix("/tcp")
            .unwrap_or(container_key.as_str());

        for b in bindings {
            let host_ip = b.host_ip.trim();
            let host_port = b.host_port.trim();
            let is_wildcard_ip = host_ip.is_empty() || host_ip == "0.0.0.0" || host_ip == "::";
            let fmt_host_ip = if host_ip.contains(':') && !host_ip.starts_with('[') {
                format!("[{host_ip}]")
            } else {
                host_ip.to_string()
            };
            // M4: Preserve non-wildcard HostIp even when HostPort is empty (`127.0.0.1::80`)
            // so localhost-bound ephemeral ports do not become publicly exposed on 0.0.0.0.
            let entry = if host_port.is_empty() {
                if is_wildcard_ip {
                    container_spec.to_string()
                } else {
                    format!("{fmt_host_ip}::{container_spec}")
                }
            } else if is_wildcard_ip {
                format!("{host_port}:{container_spec}")
            } else {
                format!("{fmt_host_ip}:{host_port}:{container_spec}")
            };
            ports.insert(entry);
        }
    }
    ports.into_iter().collect()
}

fn format_devices(devices: &[InspectDevice]) -> Vec<String> {
    let mut out = Vec::new();
    for d in devices {
        if d.path_on_host.is_empty() || d.path_in_container.is_empty() {
            continue;
        }
        if d.cgroup_permissions.is_empty() {
            out.push(format!("{}:{}", d.path_on_host, d.path_in_container));
        } else {
            out.push(format!(
                "{}:{}:{}",
                d.path_on_host, d.path_in_container, d.cgroup_permissions
            ));
        }
    }
    out
}

fn escape_compose_dollar(s: &str) -> String {
    s.replace('$', "$$")
}

fn format_shm_size(bytes: u64) -> Option<String> {
    const DEFAULT_SHM_SIZE: u64 = 67_108_864; // 64 MiB Docker default
    const ONE_MIB: u64 = 1_048_576;
    if bytes == 0 || bytes == DEFAULT_SHM_SIZE {
        return None;
    }
    if bytes % ONE_MIB == 0 {
        Some(format!("{}m", bytes / ONE_MIB))
    } else {
        Some(bytes.to_string())
    }
}

fn format_tmpfs(tmpfs: &BTreeMap<String, String>) -> Vec<String> {
    let mut out = Vec::new();
    for (path, opts) in tmpfs {
        let p = path.trim();
        if p.is_empty() {
            continue;
        }
        let o = opts.trim();
        if o.is_empty() {
            out.push(p.to_string());
        } else {
            out.push(format!("{p}:{o}"));
        }
    }
    out
}

fn filter_network_aliases(
    raw_aliases: &[String],
    container_id: &str,
    container_name: &str,
) -> Vec<String> {
    let trimmed_id = container_id.trim();
    let short_id = if trimmed_id.len() >= 12 {
        &trimmed_id[..12]
    } else {
        trimmed_id
    };
    let mut aliases = BTreeSet::new();
    for alias in raw_aliases {
        let a = alias.trim();
        if a.is_empty() {
            continue;
        }
        if (!short_id.is_empty() && a == short_id)
            || (!trimmed_id.is_empty() && a == trimmed_id)
            || (!container_name.is_empty() && a == container_name)
        {
            continue;
        }
        aliases.insert(a.to_string());
    }
    aliases.into_iter().collect()
}

fn is_bind_path_source(src: &str) -> bool {
    src.starts_with('/')
        || src.starts_with("./")
        || src.starts_with("../")
        || src.contains('/')
        || src.contains('\\')
}

fn parse_networks_inspect(networks_inspect_json: Option<&str>) -> HashMap<String, ComposeNetwork> {
    let mut map = HashMap::new();
    let Some(raw) = networks_inspect_json.map(str::trim).filter(|s| !s.is_empty()) else {
        return map;
    };
    let parsed: Vec<InspectNetwork> = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "failed to parse `docker network inspect` JSON; falling back to minimal network definitions"
            );
            return map;
        }
    };
    for net in parsed {
        let name = net.name.trim();
        if name.is_empty() {
            continue;
        }
        let driver = (!net.driver.trim().is_empty()).then(|| net.driver.trim().to_string());
        let internal = net.internal.then_some(true);
        let ipam_configs: Vec<ComposeNetworkIpamConfig> = net
            .ipam
            .config
            .into_iter()
            .filter_map(|c| {
                let subnet = c.subnet.trim();
                if subnet.is_empty() || is_docker_default_pool_subnet(subnet) {
                    return None;
                }
                let gateway = (!c.gateway.trim().is_empty()).then(|| c.gateway.trim().to_string());
                Some(ComposeNetworkIpamConfig {
                    subnet: subnet.to_string(),
                    gateway,
                })
            })
            .collect();
        let ipam = (!ipam_configs.is_empty()).then_some(ComposeNetworkIpam {
            config: ipam_configs,
        });
        map.insert(
            name.to_string(),
            ComposeNetwork {
                name: name.to_string(),
                driver,
                internal,
                ipam,
            },
        );
    }
    map
}

fn build_compose_network(
    net_name: &str,
    inspected_networks: &HashMap<String, ComposeNetwork>,
) -> ComposeNetwork {
    if let Some(inspected) = inspected_networks.get(net_name) {
        inspected.clone()
    } else {
        ComposeNetwork {
            name: net_name.to_string(),
            ..Default::default()
        }
    }
}

/// Converts raw `docker inspect` JSON array output into a deterministic `docker-compose.yml`
/// along with deduplicated bind mount sources, named volumes, and original compose file paths.
pub fn generate_compose_from_inspect(inspect_json: &str) -> Result<GeneratedDockerInventory> {
    generate_compose_from_inspect_with_networks(inspect_json, None)
}

/// Converts raw `docker inspect` JSON array output and optional `docker network inspect` JSON
/// output into a deterministic `docker-compose.yml` preserving custom network drivers,
/// `internal` flags, and IPAM subnets.
pub fn generate_compose_from_inspect_with_networks(
    inspect_json: &str,
    networks_inspect_json: Option<&str>,
) -> Result<GeneratedDockerInventory> {
    let trimmed = inspect_json.trim();
    if trimmed.is_empty() {
        let compose_yaml =
            serde_yaml::to_string(&ComposeFile::default()).context("serialize empty compose")?;
        return Ok(GeneratedDockerInventory {
            compose_yaml,
            ..Default::default()
        });
    }

    let containers: Vec<InspectContainer> =
        serde_json::from_str(trimmed).context("failed to parse `docker inspect` JSON array")?;
    let inspected_networks = parse_networks_inspect(networks_inspect_json);

    // Pre-build lookup map for resolving `network_mode: "container:<id_or_name>"` to
    // `"service:<target_service>"` across the inspected batch.
    let mut container_to_service: HashMap<String, String> = HashMap::new();
    let mut id_service_pairs: Vec<(String, String)> = Vec::new();
    for (idx, c) in containers.iter().enumerate() {
        let raw_name = c.name.trim().trim_start_matches('/');
        let service_name = if raw_name.is_empty() {
            format!("container_{idx}")
        } else {
            raw_name.to_string()
        };
        if !raw_name.is_empty() {
            container_to_service.insert(raw_name.to_string(), service_name.clone());
        }
        let cid = c.id.trim();
        if !cid.is_empty() {
            container_to_service.insert(cid.to_string(), service_name.clone());
            if cid.len() >= 12 {
                container_to_service.insert(cid[..12].to_string(), service_name.clone());
            }
            id_service_pairs.push((cid.to_string(), service_name));
        }
    }

    let mut compose = ComposeFile::default();
    let mut bind_sources = BTreeSet::new();
    let mut named_volumes = BTreeSet::new();
    let mut compose_files = BTreeSet::new();
    let mut running_vol_containers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for (idx, c) in containers.iter().enumerate() {
        let raw_name = c.name.trim().trim_start_matches('/');
        let service_name = if raw_name.is_empty() {
            format!("container_{idx}")
        } else {
            raw_name.to_string()
        };

        let mut env: Vec<String> = c
            .config
            .env
            .iter()
            .filter(|e| !is_builtin_image_env(e))
            .map(|e| escape_compose_dollar(e))
            .collect();
        env.sort();

        let ports = format_port_bindings(&c.host_config.port_bindings);

        // Volumes: prefer `Mounts` when present, fall back to `HostConfig.Binds`.
        let mut service_volumes = Vec::new();
        if !c.mounts.is_empty() {
            for m in &c.mounts {
                match m.mount_type.as_str() {
                    "bind" => {
                        if m.source.is_empty() || m.destination.is_empty() {
                            continue;
                        }
                        let mut opts: Vec<&str> = Vec::new();
                        if !m.rw {
                            opts.push("ro");
                        }
                        let prop = m.propagation.trim();
                        if matches!(
                            prop,
                            "shared" | "rshared" | "slave" | "rslave" | "private"
                        ) {
                            opts.push(prop);
                        }
                        let opt_suffix = if opts.is_empty() {
                            String::new()
                        } else {
                            format!(":{}", opts.join(","))
                        };
                        service_volumes.push(escape_compose_dollar(&format!(
                            "{}:{}{opt_suffix}",
                            m.source, m.destination
                        )));
                        if !is_docker_socket_path(&m.source) {
                            bind_sources.insert(m.source.clone());
                        }
                    }
                    "volume" => {
                        let vol_name = if !m.name.is_empty() {
                            m.name.as_str()
                        } else if !m.source.is_empty() && !is_bind_path_source(&m.source) {
                            m.source.as_str()
                        } else {
                            continue;
                        };
                        if m.destination.is_empty() {
                            continue;
                        }
                        let ro_suffix = if m.rw { "" } else { ":ro" };
                        service_volumes.push(escape_compose_dollar(&format!(
                            "{vol_name}:{}{ro_suffix}",
                            m.destination
                        )));
                        named_volumes.insert(vol_name.to_string());
                        if c.state.running {
                            running_vol_containers
                                .entry(vol_name.to_string())
                                .or_default()
                                .insert(service_name.clone());
                        }
                        compose
                            .volumes
                            .insert(vol_name.to_string(), ComposeVolume { external: true });
                    }
                    _ => {}
                }
            }
        } else {
            for bind in &c.host_config.binds {
                let trimmed_bind = bind.trim();
                if trimmed_bind.is_empty() {
                    continue;
                }
                service_volumes.push(escape_compose_dollar(trimmed_bind));
                if let Some((src, _rest)) = trimmed_bind.split_once(':') {
                    let src = src.trim();
                    if src.is_empty() {
                        continue;
                    }
                    if is_bind_path_source(src) {
                        if src.starts_with('/') && !is_docker_socket_path(src) {
                            bind_sources.insert(src.to_string());
                        }
                    } else {
                        named_volumes.insert(src.to_string());
                        if c.state.running {
                            running_vol_containers
                                .entry(src.to_string())
                                .or_default()
                                .insert(service_name.clone());
                        }
                        compose
                            .volumes
                            .insert(src.to_string(), ComposeVolume { external: true });
                    }
                }
            }
        }

        // Network mode / custom networks (preserving custom DNS aliases and rewriting
        // `container:<id_or_name>` to `service:<target_service>` when resolvable).
        let nm = c.host_config.network_mode.trim();
        let (network_mode, service_networks) = if nm == "host" || nm == "none" {
            (Some(nm.to_string()), BTreeMap::new())
        } else if let Some(raw_target) = nm.strip_prefix("container:") {
            let target = raw_target.trim().trim_start_matches('/');
            let resolved = container_to_service.get(target).cloned().or_else(|| {
                if target.len() >= 12 {
                    id_service_pairs
                        .iter()
                        .find(|(full_id, _)| full_id.starts_with(target))
                        .map(|(_, svc)| svc.clone())
                } else {
                    None
                }
            });
            match resolved {
                Some(target_svc) => (Some(format!("service:{target_svc}")), BTreeMap::new()),
                None => {
                    tracing::warn!(
                        service = %service_name,
                        network_mode = %nm,
                        "could not resolve container network_mode target to a service in this inspect batch"
                    );
                    (Some(nm.to_string()), BTreeMap::new())
                }
            }
        } else {
            let mut nets = BTreeMap::new();
            for (net_name, maybe_endpoint) in &c.network_settings.networks {
                if !matches!(net_name.as_str(), "bridge" | "default" | "host" | "none") {
                    let aliases = maybe_endpoint
                        .as_ref()
                        .map(|ep| filter_network_aliases(&ep.aliases, &c.id, raw_name))
                        .unwrap_or_default();
                    nets.insert(net_name.clone(), ComposeServiceNetwork { aliases });
                    compose.networks.insert(
                        net_name.clone(),
                        build_compose_network(net_name, &inspected_networks),
                    );
                }
            }
            if c.network_settings.networks.is_empty()
                && !nm.is_empty()
                && !matches!(nm, "bridge" | "default" | "host" | "none")
            {
                nets.insert(nm.to_string(), ComposeServiceNetwork::default());
                compose.networks.insert(
                    nm.to_string(),
                    build_compose_network(nm, &inspected_networks),
                );
            }
            (None, nets)
        };

        // Extract original compose file paths from standard Docker Compose label.
        if let Some(cfg_files) = c.config.labels.get("com.docker.compose.project.config_files") {
            for part in cfg_files.split(',') {
                let p = part.trim();
                if !p.is_empty() {
                    compose_files.insert(p.to_string());
                }
            }
        }

        // Strip internal `com.docker.compose.*` labels so `docker compose up` does not
        // inherit stale project/config/hash metadata from the original host.
        let filtered_labels: BTreeMap<String, String> = c
            .config
            .labels
            .iter()
            .filter(|(k, _)| !k.starts_with("com.docker.compose."))
            .map(|(k, v)| (k.clone(), escape_compose_dollar(v)))
            .collect();

        // Stopped/historical containers get `profiles: ["stopped"]` so `docker compose up -d`
        // does not accidentally start old debugging/migration containers.
        let profiles = if !c.state.status.trim().is_empty() && !c.state.running {
            vec!["stopped".to_string()]
        } else {
            Vec::new()
        };

        let entrypoint: Vec<String> = c
            .config
            .entrypoint
            .iter()
            .map(|s| escape_compose_dollar(s))
            .collect();
        let command: Vec<String> = c
            .config
            .cmd
            .iter()
            .map(|s| escape_compose_dollar(s))
            .collect();
        let dns: Vec<String> = c
            .host_config
            .dns
            .iter()
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty())
            .collect();
        let sysctls: BTreeMap<String, String> = c
            .host_config
            .sysctls
            .iter()
            .filter(|(k, _)| !k.trim().is_empty())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        let service = ComposeService {
            image: c.config.image.clone(),
            container_name: (!raw_name.is_empty()).then(|| raw_name.to_string()),
            profiles,
            restart: format_restart_policy(&c.host_config.restart_policy),
            entrypoint,
            command,
            working_dir: (!c.config.working_dir.trim().is_empty())
                .then(|| c.config.working_dir.clone()),
            user: (!c.config.user.trim().is_empty()).then(|| c.config.user.clone()),
            environment: env,
            ports,
            volumes: service_volumes,
            network_mode,
            networks: service_networks,
            privileged: c.host_config.privileged.then_some(true),
            cap_add: c.host_config.cap_add.clone(),
            devices: format_devices(&c.host_config.devices),
            extra_hosts: c.host_config.extra_hosts.clone(),
            shm_size: format_shm_size(c.host_config.shm_size),
            tmpfs: format_tmpfs(&c.host_config.tmpfs),
            dns,
            sysctls,
            labels: filtered_labels,
        };

        compose.services.insert(service_name, service);
    }

    let compose_yaml =
        serde_yaml::to_string(&compose).context("failed to serialize generated compose YAML")?;

    let running_volume_containers = running_vol_containers
        .into_iter()
        .map(|(vol, containers)| (vol, containers.into_iter().collect()))
        .collect();

    Ok(GeneratedDockerInventory {
        compose_yaml,
        bind_mount_sources: bind_sources.into_iter().collect(),
        named_volumes: named_volumes.into_iter().collect(),
        compose_file_paths: compose_files.into_iter().collect(),
        container_count: containers.len(),
        running_volume_containers,
    })
}

/// Returns true if `name` matches Docker's auto-generated 64-hex-character anonymous volume ID.
pub fn is_anonymous_docker_volume(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn validate_docker_volume_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("Docker volume name must not be empty");
    }
    if name.contains(':') || name.contains('/') || name.contains('\\') || name.contains("..") {
        bail!("invalid Docker volume name '{name}': contains forbidden characters or '..'");
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        bail!("invalid Docker volume name '{name}': must start with an ASCII alphanumeric character");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        bail!("invalid Docker volume name '{name}': only ASCII alphanumeric, '_', '.', and '-' are allowed");
    }
    Ok(())
}

pub(crate) fn sanitize_archive_stem(name: &str) -> String {
    let mut sanitized: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.starts_with('.') {
        let leading_dots = sanitized.bytes().take_while(|&b| b == b'.').count();
        sanitized.replace_range(..leading_dots, &"_".repeat(leading_dots));
    }
    sanitized
}

pub(crate) fn validate_docker_bind_host_dir(path: &str, label: &str) -> Result<()> {
    let rest = if cfg!(windows) {
        let stripped = path.strip_prefix(r"\\?\").unwrap_or(path);
        let bytes = stripped.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            &stripped[2..]
        } else {
            stripped
        }
    } else {
        path
    };
    if rest.contains(':') {
        bail!(
            "Docker {label} '{path}' contains ':', which is forbidden in Docker `-v` bind mount syntax; use a directory path without ':'"
        );
    }
    Ok(())
}

static VOLUME_CONTAINER_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) fn validate_docker_helper_image(image: &str) -> Result<()> {
    let trimmed = image.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.chars().any(char::is_whitespace)
    {
        bail!(
            "invalid Docker helper image '{image}': must be non-empty, contain no whitespace, and must not start with '-'"
        );
    }
    Ok(())
}

/// Strict line-by-line allowlist for benign live-volume `tar` exit-code-1 warnings:
/// requires at least one recognized single-line live-change warning AND requires EVERY non-empty
/// stderr line to match a known benign live-change or summary line, so fatal BusyBox `tar` exit-1
/// errors (`short write`, `write error`, `Operation not permitted`, `Stale file handle`, etc.)
/// can never be masked by an earlier vanished temp file (H13).
fn is_tar_live_change_warning(stderr: &str) -> bool {
    let mut saw_live_change = false;
    for raw_line in stderr.lines() {
        let lower = raw_line.trim().to_ascii_lowercase();
        if lower.is_empty() {
            continue;
        }
        let is_live_line = lower.contains("file changed as we read it")
            || lower.contains("file removed before we read it")
            || lower.contains("file shrank by")
            || lower.contains("file shrunk by")
            || lower.contains("socket ignored")
            || (lower.contains("can't open") && lower.contains("no such file or directory"))
            || (lower.contains("cannot stat") && lower.contains("no such file or directory"))
            || (lower.starts_with("tar:") && lower.contains("no such file or directory"));
        // R2-B2: Accept both GNU tar ("exiting with failure status due to previous errors") and
        // BusyBox/BSD tar ("error exit delayed from previous errors") summary lines on alpine:latest.
        let is_benign_summary =
            lower.contains("exiting with failure status due to previous errors")
                || lower.contains("error exit delayed from previous errors");
        if is_live_line {
            saw_live_change = true;
        } else if !is_benign_summary {
            return false;
        }
    }
    saw_live_change
}

/// Validates that every non-excluded Docker volume name is safe and maps to a unique archive
/// filename case-insensitively (preventing silent overwrites across pre-quiesce and quiesced
/// export passes on macOS case-insensitive APFS or when punctuation sanitizes identically) (H2).
pub fn validate_volume_archive_names(volumes: &[String], exclude: &[String]) -> Result<()> {
    let excluded: HashSet<&str> = exclude.iter().map(|s| s.trim()).collect();
    let mut seen_archives = HashSet::new();
    for vol in volumes {
        let vol_trimmed = vol.trim();
        if vol_trimmed.is_empty() || excluded.contains(vol_trimmed) {
            continue;
        }
        validate_docker_volume_name(vol_trimmed)?;
        let safe_name = sanitize_archive_stem(vol_trimmed);
        let tar_filename = format!("{safe_name}.tar");
        if !seen_archives.insert(tar_filename.to_ascii_lowercase()) {
            bail!(
                "duplicate sanitized Docker volume archive name '{tar_filename}' (from volume '{vol_trimmed}'); exclude one volume or rename it"
            );
        }
    }
    Ok(())
}

/// Exports each Docker named volume (excluding any listed in `exclude`) as an uncompressed
/// `.tar` archive into `out_dir` using an ephemeral helper container image (`helper_image`,
/// falling back to `"alpine:latest"` when blank).
///
/// Streams `tar -cf - -C /src .` over container stdout directly into a host-owned `0600` file
/// via [`CommandRunner::run_to_file`] (atomic `.tmp` -> rename), avoiding both Linux non-root
/// `root:root 0600` bind-mount permission deadlocks and macOS Docker Desktop File Sharing issues.
pub fn export_named_volumes(
    runner: &dyn CommandRunner,
    volumes: &[String],
    exclude: &[String],
    out_dir: &Path,
    helper_image: &str,
    timeout_secs: Option<u64>,
) -> Result<Vec<PathBuf>> {
    let (paths, _warnings) = export_named_volumes_with_live_tolerance(
        runner,
        volumes,
        exclude,
        out_dir,
        helper_image,
        timeout_secs,
        false,
    )?;
    Ok(paths)
}

/// Same as [`export_named_volumes`], optionally tolerating non-fatal `tar` exit code 1 live-file
/// change warnings (`file changed as we read it` / `file removed before we read it`) for
/// non-quiesced volumes while returning warning messages for callers to record in `LastRunReport`.
pub fn export_named_volumes_with_live_tolerance(
    runner: &dyn CommandRunner,
    volumes: &[String],
    exclude: &[String],
    out_dir: &Path,
    helper_image: &str,
    timeout_secs: Option<u64>,
    allow_live_changes: bool,
) -> Result<(Vec<PathBuf>, Vec<String>)> {
    let image = {
        let trimmed = helper_image.trim();
        if trimmed.is_empty() {
            "alpine:latest"
        } else {
            validate_docker_helper_image(trimmed)?;
            trimmed
        }
    };

    fs::create_dir_all(out_dir).with_context(|| {
        format!(
            "failed to create volume export directory '{}'",
            out_dir.display()
        )
    })?;

    let excluded: HashSet<&str> = exclude.iter().map(|s| s.trim()).collect();
    let mut seen_archives = HashSet::new();
    let mut validated: Vec<(&str, String)> = Vec::new();

    // Pass 1: validate every volume name and check duplicate archive stems before spawning any container.
    for vol in volumes {
        let vol_trimmed = vol.trim();
        if vol_trimmed.is_empty() || excluded.contains(vol_trimmed) {
            continue;
        }
        validate_docker_volume_name(vol_trimmed)?;

        let safe_name = sanitize_archive_stem(vol_trimmed);
        let tar_filename = format!("{safe_name}.tar");
        // Deduplicate case-insensitively so macOS default case-insensitive APFS never silently
        // overwrites `App_Data.tar` with `app_data.tar` (M9).
        if !seen_archives.insert(tar_filename.to_ascii_lowercase()) {
            bail!(
                "duplicate volume export archive filename '{tar_filename}' (case-insensitive collision on APFS/Windows) for volume '{vol_trimmed}'"
            );
        }
        validated.push((vol_trimmed, tar_filename));
    }

    let mut exported = Vec::with_capacity(validated.len());
    let mut warnings = Vec::new();
    let pid = std::process::id();
    for (vol_trimmed, tar_filename) in validated {
        // B4: Check remaining free space on `out_dir`'s partition before exporting each volume so
        // 50 GB+ uncompressed tar exports fail fast instead of driving the host filesystem to 0 B.
        if let Ok(avail_gib) = crate::lock::available_space_gib(out_dir) {
            if avail_gib < 2 {
                bail!(
                    "insufficient free disk space on '{}' ({avail_gib} GiB remaining < 2 GiB safety floor) \
                     before exporting Docker named volume '{vol_trimmed}'; aborting before host ENOSPC \
                     (exclude large volumes via backup.exclude_docker_volumes or free disk space)",
                    out_dir.display()
                );
            }
        }
        let seq = VOLUME_CONTAINER_SEQ.fetch_add(1, Ordering::Relaxed);
        let container_name = format!("alpine-vault-vol-{pid}-{seq}");
        let tmp_tar_path = out_dir.join(format!(".{tar_filename}.tmp"));
        let final_tar_path = out_dir.join(&tar_filename);
        let mut spec = CommandSpec::new("docker")
            .args([
                "run",
                "--rm",
                "--user",
                "0:0",
                "--name",
                &container_name,
                "--entrypoint",
                "",
                "-v",
                &format!("{vol_trimmed}:/src:ro"),
                image,
                "tar",
                "-cf",
                "-",
                "-C",
                "/src",
                ".",
            ])
            .keep_output_file_on_exit_one(allow_live_changes);
        if let Some(secs) = timeout_secs.filter(|&s| s > 0) {
            spec = spec.timeout_secs(secs);
        }

        let cleanup_orphan = |name: &str| {
            let rm_spec = CommandSpec::new("docker")
                .args(["rm", "-f", name])
                .ignore_shutdown(true)
                .timeout_secs(15);
            let _ = runner.run(&rm_spec);
        };

        let out = match runner.run_to_file(&spec, &tmp_tar_path) {
            Ok(out) => out,
            Err(err) => {
                let _ = fs::remove_file(&tmp_tar_path);
                cleanup_orphan(&container_name);
                return Err(err).with_context(|| {
                    format!("failed to run docker volume export for '{vol_trimmed}'")
                });
            }
        };
        let tolerated_live_change = allow_live_changes
            && out.status_code == 1
            && is_tar_live_change_warning(&out.stderr);
        if !out.success() && !tolerated_live_change {
            let _ = fs::remove_file(&tmp_tar_path);
            cleanup_orphan(&container_name);
            bail!(
                "docker volume export failed for '{}' (exit {}): {}",
                vol_trimmed,
                out.status_code,
                out.stderr.trim()
            );
        }
        if tolerated_live_change {
            let msg = format!(
                "Docker named volume '{vol_trimmed}' changed during live tar export (tar exit 1: {}); \
                 add its container to quiesce.stop_docker_containers for strict point-in-time consistency",
                out.stderr.trim()
            );
            tracing::warn!(volume = %vol_trimmed, "{msg}");
            warnings.push(msg);
        }

        let archive_len = match fs::metadata(&tmp_tar_path) {
            Ok(meta) => meta.len(),
            Err(err) => {
                let _ = fs::remove_file(&tmp_tar_path);
                return Err(err).with_context(|| {
                    format!(
                        "failed to inspect temporary volume export archive '{}' for volume '{vol_trimmed}'",
                        tmp_tar_path.display()
                    )
                });
            }
        };
        if archive_len == 0 {
            let _ = fs::remove_file(&tmp_tar_path);
            bail!(
                "docker volume export for '{vol_trimmed}' produced an empty (0-byte) tar archive \
                 (verify helper image '{image}' includes `tar` and did not suppress stdout)"
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_tar_path, fs::Permissions::from_mode(0o600));
        }

        if let Err(err) = fs::rename(&tmp_tar_path, &final_tar_path) {
            let _ = fs::remove_file(&tmp_tar_path);
            return Err(err).with_context(|| {
                format!(
                    "failed to finalize volume export archive '{}'",
                    final_tar_path.display()
                )
            });
        }

        exported.push(final_tar_path);
    }

    Ok((exported, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{CommandOutput, MockRunner};
    use tempfile::tempdir;

    #[test]
    fn test_generate_compose_from_mixed_mode_containers() {
        let inspect_json = r#"[
          {
            "Name": "/manual-nginx",
            "Config": {
              "Image": "nginx:1.27-alpine",
              "Env": ["Z_VAR=last", "A_VAR=first"],
              "Cmd": ["nginx", "-g", "daemon off;"],
              "Entrypoint": ["/docker-entrypoint.sh"],
              "WorkingDir": "/etc/nginx",
              "User": "101:101",
              "Labels": null
            },
            "HostConfig": {
              "RestartPolicy": { "Name": "on-failure", "MaximumRetryCount": 5 },
              "PortBindings": {
                "80/tcp": [{ "HostIp": "127.0.0.1", "HostPort": "8080" }],
                "443/tcp": [{ "HostIp": "0.0.0.0", "HostPort": "8443" }],
                "53/udp": [{ "HostIp": "", "HostPort": "5353" }]
              },
              "NetworkMode": "frontend_net",
              "Privileged": false,
              "CapAdd": ["NET_BIND_SERVICE"],
              "Devices": [
                {
                  "PathOnHost": "/dev/dri",
                  "PathInContainer": "/dev/dri",
                  "CgroupPermissions": "rwm"
                }
              ],
              "ExtraHosts": ["host.docker.internal:host-gateway"],
              "Binds": null
            },
            "Mounts": [
              {
                "Type": "bind",
                "Source": "/srv/nginx/conf",
                "Destination": "/etc/nginx/conf.d",
                "RW": false
              },
              {
                "Type": "bind",
                "Source": "/var/run/docker.sock",
                "Destination": "/var/run/docker.sock",
                "RW": true
              },
              {
                "Type": "volume",
                "Name": "nginx_cache",
                "Source": "/var/lib/docker/volumes/nginx_cache/_data",
                "Destination": "/var/cache/nginx",
                "RW": true
              }
            ],
            "NetworkSettings": {
              "Networks": {
                "frontend_net": {},
                "bridge": {}
              }
            }
          },
          {
            "Name": "/app-postgres",
            "Config": {
              "Image": "postgres:16-alpine",
              "Env": ["POSTGRES_USER=app"],
              "Cmd": null,
              "Entrypoint": null,
              "WorkingDir": "",
              "User": "",
              "Labels": {
                "app": "web",
                "com.docker.compose.project": "myapp",
                "com.docker.compose.service": "db",
                "com.docker.compose.project.config_files": "/srv/myapp/docker-compose.yml, /srv/myapp/docker-compose.override.yml"
              }
            },
            "HostConfig": {
              "RestartPolicy": { "Name": "unless-stopped", "MaximumRetryCount": 0 },
              "PortBindings": null,
              "NetworkMode": "myapp_default",
              "Privileged": false,
              "CapAdd": null,
              "Devices": null,
              "ExtraHosts": null,
              "Binds": [
                "pg_data:/var/lib/postgresql/data",
                "/srv/myapp/init:/docker-entrypoint-initdb.d:ro"
              ]
            },
            "Mounts": [],
            "NetworkSettings": {
              "Networks": {
                "myapp_default": {}
              }
            }
          },
          {
            "Name": "/node-exporter",
            "Config": {
              "Image": "prom/node-exporter:latest",
              "Env": [],
              "Labels": {}
            },
            "HostConfig": {
              "RestartPolicy": { "Name": "no", "MaximumRetryCount": 0 },
              "NetworkMode": "host",
              "Privileged": true
            },
            "Mounts": [
              {
                "Type": "bind",
                "Source": "/run/docker.sock",
                "Destination": "/run/docker.sock",
                "RW": false
              }
            ],
            "NetworkSettings": {
              "Networks": {
                "host": {}
              }
            }
          }
        ]"#;

        let generated =
            generate_compose_from_inspect(inspect_json).expect("generate compose should succeed");

        assert_eq!(generated.container_count, 3);
        assert_eq!(
            generated.bind_mount_sources,
            vec![
                "/srv/myapp/init".to_string(),
                "/srv/nginx/conf".to_string(),
            ]
        );
        assert_eq!(
            generated.named_volumes,
            vec!["nginx_cache".to_string(), "pg_data".to_string()]
        );
        assert_eq!(
            generated.compose_file_paths,
            vec![
                "/srv/myapp/docker-compose.override.yml".to_string(),
                "/srv/myapp/docker-compose.yml".to_string(),
            ]
        );

        let parsed: ComposeFile =
            serde_yaml::from_str(&generated.compose_yaml).expect("generated YAML should parse");
        assert_eq!(parsed.services.len(), 3);

        let nginx = parsed.services.get("manual-nginx").expect("nginx service");
        assert_eq!(nginx.image, "nginx:1.27-alpine");
        assert_eq!(nginx.container_name.as_deref(), Some("manual-nginx"));
        assert_eq!(nginx.restart.as_deref(), Some("on-failure:5"));
        assert_eq!(nginx.working_dir.as_deref(), Some("/etc/nginx"));
        assert_eq!(nginx.user.as_deref(), Some("101:101"));
        assert_eq!(nginx.environment, vec!["A_VAR=first", "Z_VAR=last"]);
        assert_eq!(
            nginx.ports,
            vec!["127.0.0.1:8080:80", "5353:53/udp", "8443:443"]
        );
        assert_eq!(
            nginx.volumes,
            vec![
                "/srv/nginx/conf:/etc/nginx/conf.d:ro",
                "/var/run/docker.sock:/var/run/docker.sock",
                "nginx_cache:/var/cache/nginx",
            ]
        );
        assert_eq!(nginx.network_mode, None);
        assert_eq!(
            nginx.networks,
            BTreeMap::from([(
                "frontend_net".to_string(),
                ComposeServiceNetwork::default()
            )])
        );
        assert_eq!(nginx.privileged, None);
        assert_eq!(nginx.cap_add, vec!["NET_BIND_SERVICE"]);
        assert_eq!(nginx.devices, vec!["/dev/dri:/dev/dri:rwm"]);
        assert_eq!(nginx.extra_hosts, vec!["host.docker.internal:host-gateway"]);

        let pg = parsed.services.get("app-postgres").expect("pg service");
        assert_eq!(pg.restart.as_deref(), Some("unless-stopped"));
        assert_eq!(
            pg.volumes,
            vec![
                "pg_data:/var/lib/postgresql/data",
                "/srv/myapp/init:/docker-entrypoint-initdb.d:ro",
            ]
        );
        assert_eq!(
            pg.networks,
            BTreeMap::from([(
                "myapp_default".to_string(),
                ComposeServiceNetwork::default()
            )])
        );
        // com.docker.compose.* labels must be stripped while non-compose labels remain.
        assert_eq!(pg.labels.get("app").map(String::as_str), Some("web"));
        assert!(!pg
            .labels
            .keys()
            .any(|k| k.starts_with("com.docker.compose.")));
        assert!(!generated.compose_yaml.contains("com.docker.compose."));

        let exporter = parsed
            .services
            .get("node-exporter")
            .expect("node-exporter service");
        assert_eq!(exporter.restart, None);
        assert_eq!(exporter.network_mode.as_deref(), Some("host"));
        assert!(exporter.networks.is_empty());
        assert_eq!(exporter.privileged, Some(true));

        assert_eq!(
            parsed.networks.get("frontend_net"),
            Some(&ComposeNetwork {
                name: "frontend_net".to_string(),
                ..Default::default()
            })
        );
        assert_eq!(
            parsed.networks.get("myapp_default"),
            Some(&ComposeNetwork {
                name: "myapp_default".to_string(),
                ..Default::default()
            })
        );
        assert!(!parsed.networks.contains_key("bridge"));
        assert!(!parsed.networks.contains_key("host"));
        // Networks must use `name:` rather than `external: true`, while volumes stay `external: true`.
        assert!(generated.compose_yaml.contains("name: frontend_net"));
        assert!(generated.compose_yaml.contains("external: true"));

        assert_eq!(
            parsed.volumes.get("nginx_cache"),
            Some(&ComposeVolume { external: true })
        );
        assert_eq!(
            parsed.volumes.get("pg_data"),
            Some(&ComposeVolume { external: true })
        );

        // Empty / whitespace input handled cleanly
        let empty_arr = generate_compose_from_inspect("[]").expect("empty array");
        assert_eq!(empty_arr.container_count, 0);
        let blank = generate_compose_from_inspect("   \n  ").expect("whitespace");
        assert_eq!(blank.container_count, 0);
    }

    #[test]
    fn test_generate_compose_edge_cases_ipv6_anon_volume_relative_bind_and_custom_netmode() {
        let inspect_json = r#"[
          {
            "Name": "/edge-svc",
            "Config": {
              "Image": "busybox:latest"
            },
            "HostConfig": {
              "PortBindings": {
                "80/tcp": [
                  { "HostIp": "::1", "HostPort": "8080" },
                  { "HostIp": "::", "HostPort": "8081" },
                  { "HostIp": "[fe80::1]", "HostPort": "8082" }
                ]
              },
              "NetworkMode": "custom_app_net",
              "Binds": [
                "./relative_dir:/app/rel",
                "/abs/data:/app/abs",
                "my_vol:/app/vol"
              ]
            },
            "Mounts": [],
            "NetworkSettings": {
              "Networks": {}
            }
          },
          {
            "Name": "/anon-vol-svc",
            "Config": {
              "Image": "alpine:3.20"
            },
            "HostConfig": {
              "NetworkMode": "bridge"
            },
            "Mounts": [
              {
                "Type": "volume",
                "Name": "",
                "Source": "/var/lib/docker/volumes/123456/_data",
                "Destination": "/tmp/anon",
                "RW": true
              },
              {
                "Type": "volume",
                "Name": "",
                "Source": "named_via_source",
                "Destination": "/tmp/named",
                "RW": true
              }
            ],
            "NetworkSettings": {
              "Networks": {}
            }
          }
        ]"#;

        let generated = generate_compose_from_inspect(inspect_json).expect("generate compose");
        let parsed: ComposeFile = serde_yaml::from_str(&generated.compose_yaml).unwrap();

        let edge = parsed.services.get("edge-svc").unwrap();
        assert_eq!(
            edge.ports,
            vec!["8081:80", "[::1]:8080:80", "[fe80::1]:8082:80"]
        );
        assert_eq!(edge.network_mode, None);
        assert_eq!(
            edge.networks,
            BTreeMap::from([(
                "custom_app_net".to_string(),
                ComposeServiceNetwork::default()
            )])
        );
        assert_eq!(
            parsed.networks.get("custom_app_net"),
            Some(&ComposeNetwork {
                name: "custom_app_net".to_string(),
                ..Default::default()
            })
        );
        // Only absolute bind source `/abs/data` is collected, not `./relative_dir`.
        assert_eq!(generated.bind_mount_sources, vec!["/abs/data".to_string()]);
        // Anonymous volume path `/var/lib/docker/volumes/123456/_data` is skipped; `named_via_source` and `my_vol` kept.
        assert_eq!(
            generated.named_volumes,
            vec!["my_vol".to_string(), "named_via_source".to_string()]
        );

        let anon = parsed.services.get("anon-vol-svc").unwrap();
        assert_eq!(anon.volumes, vec!["named_via_source:/tmp/named"]);
    }

    #[test]
    fn test_export_named_volumes_respects_exclude_list() {
        let dir = tempdir().expect("create tempdir");
        let out_dir = dir.path().join("volumes");
        let mock = MockRunner::new();
        mock.push_response("docker", CommandOutput::ok("fake-tar-bytes-1"));
        mock.push_response("docker", CommandOutput::ok("fake-tar-bytes-2"));

        let volumes = vec![
            "pg_data".to_string(),
            "cache_scratch".to_string(),
            "redis_data".to_string(),
        ];
        let exclude = vec!["cache_scratch".to_string()];

        let exported = export_named_volumes(
            &mock,
            &volumes,
            &exclude,
            &out_dir,
            "registry.local/alpine:3.20",
            Some(300),
        )
        .expect("export volumes");

        assert!(out_dir.exists());
        assert_eq!(
            exported,
            vec![out_dir.join("pg_data.tar"), out_dir.join("redis_data.tar")]
        );
        assert!(out_dir.join("pg_data.tar").is_file());
        assert!(out_dir.join("redis_data.tar").is_file());
        assert!(!out_dir.join(".pg_data.tar.tmp").exists());

        let calls = mock.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].program, "docker");
        assert_eq!(calls[0].timeout_secs, Some(300));
        assert!(calls[0].args.contains(&"pg_data:/src:ro".to_string()));
        assert!(
            calls[0].args.windows(2).any(|w| w == ["--entrypoint", ""]),
            "helper container must clear image ENTRYPOINT with `--entrypoint \"\"`: {:?}",
            calls[0].args
        );
        assert!(
            !calls[0].args.iter().any(|a| a.ends_with(":/dst")),
            "streaming volume export must not bind-mount host output directory into container: {:?}",
            calls[0].args
        );
        assert!(calls[0]
            .args
            .contains(&"registry.local/alpine:3.20".to_string()));
        assert!(
            calls[0].args.ends_with(&[
                "tar".to_string(),
                "-cf".to_string(),
                "-".to_string(),
                "-C".to_string(),
                "/src".to_string(),
                ".".to_string(),
            ]),
            "helper container must stream tar archive over stdout: {:?}",
            calls[0].args
        );
        assert!(calls[1].args.contains(&"redis_data:/src:ro".to_string()));

        // Blank helper image falls back to "alpine:latest"
        let fallback_mock = MockRunner::new();
        fallback_mock.push_response("docker", CommandOutput::ok("fake-tar-bytes-3"));
        export_named_volumes(
            &fallback_mock,
            &["pg_data".to_string()],
            &[],
            &out_dir,
            "   ",
            None,
        )
        .expect("blank helper image should fall back to alpine:latest");

        // Empty (0-byte) stdout archive is rejected and cleaned up without leaving `.tar` or `.tmp`
        let empty_out_dir = dir.path().join("empty_tar_check");
        let empty_mock = MockRunner::new();
        empty_mock.push_response("docker", CommandOutput::ok(""));
        let empty_err = export_named_volumes(
            &empty_mock,
            &["pg_data".to_string()],
            &[],
            &empty_out_dir,
            "alpine:latest",
            None,
        )
        .expect_err("0-byte tar export must be rejected")
        .to_string();
        assert!(empty_err.contains("empty (0-byte) tar archive"), "unexpected: {empty_err}");
        assert!(!empty_out_dir.join("pg_data.tar").exists());
        assert!(!empty_out_dir.join(".pg_data.tar.tmp").exists());
        assert!(fallback_mock.calls()[0]
            .args
            .contains(&"alpine:latest".to_string()));
        assert_eq!(fallback_mock.calls()[0].timeout_secs, None);

        // Two separate export_named_volumes calls in the same process must use distinct container names
        let name_of = |spec: &CommandSpec| -> String {
            let idx = spec.args.iter().position(|a| a == "--name").unwrap();
            spec.args[idx + 1].clone()
        };
        let first_call_name = name_of(&calls[0]);
        let second_call_name = name_of(&calls[1]);
        let third_call_name = name_of(&fallback_mock.calls()[0]);
        assert_ne!(first_call_name, second_call_name);
        assert_ne!(first_call_name, third_call_name);
        assert_ne!(second_call_name, third_call_name);

        // Non-zero exit from docker returns error and cleans up named helper container via `docker rm -f`.
        let failing = MockRunner::new();
        failing.push_response("docker", CommandOutput::err(1, "volume not found"));
        let err = export_named_volumes(
            &failing,
            &["bad_vol".to_string()],
            &[],
            &out_dir,
            "alpine:latest",
            None,
        )
        .expect_err("non-zero docker exit should fail");
        assert!(err.to_string().contains("bad_vol"));
        assert!(err.to_string().contains("volume not found"));
        let fail_calls = failing.calls();
        assert_eq!(fail_calls.len(), 2);
        let run_name_idx = fail_calls[0]
            .args
            .iter()
            .position(|a| a == "--name")
            .expect("docker run must pass --name");
        let run_container_name = &fail_calls[0].args[run_name_idx + 1];
        assert!(run_container_name.starts_with("alpine-vault-vol-"));
        assert_eq!(
            fail_calls[1].args,
            vec!["rm", "-f", run_container_name.as_str()]
        );
        assert!(fail_calls[1].ignore_shutdown);
        assert_eq!(fail_calls[1].timeout_secs, Some(15));
    }

    #[test]
    fn test_export_named_volumes_validates_names_and_duplicates() {
        let dir = tempdir().expect("create tempdir");
        let out_dir = dir.path().join("volumes");
        let mock = MockRunner::new();

        for invalid in [
            "../escape",
            "bad:vol",
            "bad/vol",
            r"bad\vol",
            "-leading-dash",
            ".leading-dot",
            "a..b",
            "has space",
        ] {
            let err = export_named_volumes(
                &mock,
                &[invalid.to_string()],
                &[],
                &out_dir,
                "alpine:latest",
                None,
            )
            .expect_err(&format!("expected invalid volume name '{invalid}' to fail"));
            assert!(
                err.to_string().contains("invalid Docker volume name"),
                "unexpected error for '{invalid}': {err}"
            );
        }

        // Duplicate archive filename detection
        let dup_err = export_named_volumes(
            &mock,
            &["pg_data".to_string(), "pg_data".to_string()],
            &[],
            &out_dir,
            "alpine:latest",
            None,
        )
        .expect_err("duplicate archive filename should fail");
        assert!(dup_err.to_string().contains("duplicate"));

        // Sanitize leading dots helper
        assert_eq!(sanitize_archive_stem(".hidden"), "_hidden");
        assert_eq!(sanitize_archive_stem("..double"), "__double");

        // Anonymous 64-hex volume detection
        let anon = "a".repeat(64);
        assert!(is_anonymous_docker_volume(&anon));
        assert!(is_anonymous_docker_volume(
            "0123456789abcdef0123456789abcdef0123456789ABCDEF0123456789abcdef"
        ));
        assert!(!is_anonymous_docker_volume(&"a".repeat(63)));
        assert!(!is_anonymous_docker_volume(&"a".repeat(65)));
        assert!(!is_anonymous_docker_volume("pg_data"));
        assert!(!is_anonymous_docker_volume(&format!("g{}", "a".repeat(63))));
    }

    #[test]
    fn test_generate_compose_preserves_aliases_escapes_dollar_profiles_stopped_and_exports_shm_tmpfs_dns_sysctls(
    ) {
        let inspect_json = r#"[
          {
            "Id": "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            "Name": "/myapp-postgres-1",
            "State": {
              "Running": true,
              "Status": "running"
            },
            "Config": {
              "Image": "postgres:16-alpine",
              "Env": [
                "BCRYPT_HASH=$2b$12$abcdef",
                "APP_URL=https://example.com/${PATH}"
              ],
              "Entrypoint": ["/bin/sh", "-c", "echo $HOME && exec docker-entrypoint.sh"],
              "Cmd": ["postgres", "-c", "shared_buffers=256MB", "-c", "password=$secret"],
              "Labels": {
                "traefik.http.middlewares.auth.basicauth.users": "admin:$apr1$xyz$123",
                "com.docker.compose.service": "db"
              }
            },
            "HostConfig": {
              "ShmSize": 268435456,
              "Tmpfs": {
                "/run": "rw,noexec,nosuid,size=65536k",
                "/tmp": ""
              },
              "Dns": ["1.1.1.1", "8.8.8.8"],
              "Sysctls": {
                "net.core.somaxconn": "1024",
                "net.ipv4.ip_unprivileged_port_start": "0"
              }
            },
            "NetworkSettings": {
              "Networks": {
                "backend_net": {
                  "Aliases": ["db", "postgres", "abcdef123456", "myapp-postgres-1", "db"]
                },
                "bridge": {
                  "Aliases": ["ignored"]
                }
              }
            }
          },
          {
            "Id": "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
            "Name": "/old-migration-job",
            "State": {
              "Running": false,
              "Status": "exited"
            },
            "Config": {
              "Image": "alpine:3.20",
              "Cmd": ["sh", "-c", "echo $MIGRATION_DONE"]
            },
            "HostConfig": {
              "ShmSize": 67108864,
              "Tmpfs": null,
              "Dns": null,
              "Sysctls": null
            },
            "NetworkSettings": {
              "Networks": {
                "backend_net": {
                  "Aliases": null
                }
              }
            }
          },
          {
            "Name": "/odd-shm-svc",
            "State": {
              "Running": true,
              "Status": "running"
            },
            "Config": {
              "Image": "redis:7-alpine"
            },
            "HostConfig": {
              "ShmSize": 100000000
            },
            "NetworkSettings": {
              "Networks": {
                "backend_net": {
                  "Aliases": ["redis"]
                }
              }
            }
          }
        ]"#;

        let generated =
            generate_compose_from_inspect(inspect_json).expect("generate compose should succeed");
        let parsed: ComposeFile =
            serde_yaml::from_str(&generated.compose_yaml).expect("parse generated YAML");

        let pg = parsed
            .services
            .get("myapp-postgres-1")
            .expect("postgres service");
        // Running container has no `profiles`
        assert!(pg.profiles.is_empty());
        // Dollar signs escaped as `$$` in environment, entrypoint, command, and labels
        assert_eq!(
            pg.environment,
            vec![
                "APP_URL=https://example.com/$${PATH}",
                "BCRYPT_HASH=$$2b$$12$$abcdef",
            ]
        );
        assert_eq!(
            pg.entrypoint,
            vec!["/bin/sh", "-c", "echo $$HOME && exec docker-entrypoint.sh"]
        );
        assert_eq!(
            pg.command,
            vec![
                "postgres",
                "-c",
                "shared_buffers=256MB",
                "-c",
                "password=$$secret"
            ]
        );
        assert_eq!(
            pg.labels
                .get("traefik.http.middlewares.auth.basicauth.users")
                .map(String::as_str),
            Some("admin:$$apr1$$xyz$$123")
        );
        // Network aliases preserved, deduplicated & sorted; short ID and container name filtered out
        assert_eq!(
            pg.networks,
            BTreeMap::from([(
                "backend_net".to_string(),
                ComposeServiceNetwork {
                    aliases: vec!["db".to_string(), "postgres".to_string()],
                }
            )])
        );
        // Extra production runtime fields exported
        assert_eq!(pg.shm_size.as_deref(), Some("256m"));
        assert_eq!(
            pg.tmpfs,
            vec!["/run:rw,noexec,nosuid,size=65536k", "/tmp"]
        );
        assert_eq!(pg.dns, vec!["1.1.1.1", "8.8.8.8"]);
        assert_eq!(
            pg.sysctls.get("net.core.somaxconn").map(String::as_str),
            Some("1024")
        );
        assert_eq!(
            pg.sysctls
                .get("net.ipv4.ip_unprivileged_port_start")
                .map(String::as_str),
            Some("0")
        );

        // Stopped/exited container gets `profiles: ["stopped"]` and default 64MiB ShmSize omitted
        let stopped = parsed
            .services
            .get("old-migration-job")
            .expect("stopped service");
        assert_eq!(stopped.profiles, vec!["stopped"]);
        assert_eq!(stopped.shm_size, None);
        assert_eq!(stopped.command, vec!["sh", "-c", "echo $$MIGRATION_DONE"]);
        assert_eq!(
            stopped.networks,
            BTreeMap::from([(
                "backend_net".to_string(),
                ComposeServiceNetwork::default()
            )])
        );

        // Non-MiB-aligned ShmSize formatted as byte string, and `"redis"` alias kept
        let odd_shm = parsed
            .services
            .get("odd-shm-svc")
            .expect("odd-shm-svc service");
        assert_eq!(odd_shm.shm_size.as_deref(), Some("100000000"));
        assert_eq!(
            odd_shm.networks,
            BTreeMap::from([(
                "backend_net".to_string(),
                ComposeServiceNetwork {
                    aliases: vec!["redis".to_string()],
                }
            )])
        );
    }

    #[test]
    fn test_generate_compose_resolves_container_network_mode_filters_hostname_and_preserves_network_inspect(
    ) {
        let inspect_json = r#"[
          {
            "Id": "aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999",
            "Name": "/gluetun",
            "Config": {
              "Image": "qmcgaw/gluetun:latest",
              "Env": ["HOSTNAME=aaaabbbbcccc", "VPN_SERVICE_PROVIDER=mullvad"]
            },
            "HostConfig": {
              "NetworkMode": "isolated_net"
            },
            "NetworkSettings": {
              "Networks": {
                "isolated_net": {}
              }
            }
          },
          {
            "Id": "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
            "Name": "/downloader",
            "Config": {
              "Image": "linuxserver/qbittorrent:latest",
              "Env": ["HOSTNAME=111122223333", "PUID=1000"]
            },
            "HostConfig": {
              "NetworkMode": "container:aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999"
            },
            "NetworkSettings": { "Networks": {} }
          },
          {
            "Name": "/sidecar-short-id",
            "Config": { "Image": "alpine:3.20" },
            "HostConfig": { "NetworkMode": "container:aaaabbbbcccc" },
            "NetworkSettings": { "Networks": {} }
          },
          {
            "Name": "/sidecar-by-name",
            "Config": { "Image": "alpine:3.20" },
            "HostConfig": { "NetworkMode": "container:gluetun" },
            "NetworkSettings": { "Networks": {} }
          },
          {
            "Name": "/sidecar-unresolved",
            "Config": { "Image": "alpine:3.20" },
            "HostConfig": { "NetworkMode": "container:vanished999999" },
            "NetworkSettings": { "Networks": {} }
          }
        ]"#;

        let networks_inspect_json = r#"[
          {
            "Name": "isolated_net",
            "Driver": "bridge",
            "Internal": true,
            "IPAM": {
              "Config": [
                { "Subnet": "10.99.0.0/24", "Gateway": "10.99.0.1" }
              ]
            }
          }
        ]"#;

        let generated = generate_compose_from_inspect_with_networks(
            inspect_json,
            Some(networks_inspect_json),
        )
        .expect("generate compose with networks should succeed");
        let parsed: ComposeFile = serde_yaml::from_str(&generated.compose_yaml).unwrap();

        // HOSTNAME=... runtime noise filtered out
        let gluetun = parsed.services.get("gluetun").unwrap();
        assert_eq!(gluetun.environment, vec!["VPN_SERVICE_PROVIDER=mullvad"]);
        let downloader = parsed.services.get("downloader").unwrap();
        assert_eq!(downloader.environment, vec!["PUID=1000"]);

        // container:<full_id|short_id|name> rewritten to service:gluetun
        assert_eq!(downloader.network_mode.as_deref(), Some("service:gluetun"));
        assert_eq!(
            parsed
                .services
                .get("sidecar-short-id")
                .unwrap()
                .network_mode
                .as_deref(),
            Some("service:gluetun")
        );
        assert_eq!(
            parsed
                .services
                .get("sidecar-by-name")
                .unwrap()
                .network_mode
                .as_deref(),
            Some("service:gluetun")
        );
        // Unresolved target preserved as-is
        assert_eq!(
            parsed
                .services
                .get("sidecar-unresolved")
                .unwrap()
                .network_mode
                .as_deref(),
            Some("container:vanished999999")
        );

        // Custom network metadata preserved from `docker network inspect`
        let net = parsed.networks.get("isolated_net").unwrap();
        assert_eq!(net.name, "isolated_net");
        assert_eq!(net.driver.as_deref(), Some("bridge"));
        assert_eq!(net.internal, Some(true));
        let ipam = net.ipam.as_ref().expect("ipam should be preserved");
        assert_eq!(
            ipam.config,
            vec![ComposeNetworkIpamConfig {
                subnet: "10.99.0.0/24".to_string(),
                gateway: Some("10.99.0.1".to_string()),
            }]
        );
    }

    #[test]
    fn test_filters_default_pool_ipam_and_image_env_vars_and_tracks_running_volume_containers() {
        let inspect_json = r#"[
          {
            "Name": "/app-db",
            "State": { "Running": true, "Status": "running" },
            "Config": {
              "Image": "postgres:16-alpine",
              "Env": [
                "HOSTNAME=abc123",
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "HOME=/root",
                "JAVA_HOME=/opt/java",
                "GOPATH=/go",
                "PYTHON_VERSION=3.12.0",
                "PYTHON_PIP_VERSION=24.0",
                "PYTHON_GET_PIP_URL=https://example.com/get-pip.py",
                "PYTHON_GET_PIP_SHA256=deadbeef",
                "GPG_KEY=123456",
                "PG_MAJOR=16",
                "PG_VERSION=16.4",
                "NODE_VERSION=20.11.0",
                "YARN_VERSION=1.22.22",
                "RUBY_VERSION=3.3.0",
                "GOLANG_VERSION=1.22.5",
                "DEBIAN_FRONTEND=noninteractive",
                "POSTGRES_PASSWORD=supersecret",
                "APP_PATH=/srv/app"
              ]
            },
            "HostConfig": { "NetworkMode": "auto_bridge" },
            "Mounts": [
              {
                "Type": "volume",
                "Name": "pg_data",
                "Source": "/var/lib/docker/volumes/pg_data/_data",
                "Destination": "/var/lib/postgresql/data",
                "RW": true
              }
            ],
            "NetworkSettings": {
              "Networks": {
                "auto_bridge": {},
                "custom_lan": {}
              }
            }
          },
          {
            "Name": "/stopped-worker",
            "State": { "Running": false, "Status": "exited" },
            "Config": { "Image": "alpine:3.20" },
            "HostConfig": {
              "NetworkMode": "bridge",
              "Binds": ["pg_data:/backup", "idle_vol:/idle"]
            },
            "Mounts": [],
            "NetworkSettings": { "Networks": {} }
          },
          {
            "Name": "/running-reader",
            "State": { "Running": true, "Status": "running" },
            "Config": { "Image": "alpine:3.20" },
            "HostConfig": {
              "NetworkMode": "bridge",
              "Binds": ["pg_data:/ro:ro"]
            },
            "Mounts": [],
            "NetworkSettings": { "Networks": {} }
          }
        ]"#;

        let networks_inspect_json = r#"[
          {
            "Name": "auto_bridge",
            "Driver": "bridge",
            "Internal": false,
            "IPAM": {
              "Config": [
                { "Subnet": "172.18.0.0/16", "Gateway": "172.18.0.1" }
              ]
            }
          },
          {
            "Name": "custom_lan",
            "Driver": "bridge",
            "Internal": true,
            "IPAM": {
              "Config": [
                { "Subnet": "10.99.0.0/24", "Gateway": "10.99.0.1" },
                { "Subnet": "172.31.255.0/24", "Gateway": "172.31.255.1" }
              ]
            }
          }
        ]"#;

        let generated = generate_compose_from_inspect_with_networks(
            inspect_json,
            Some(networks_inspect_json),
        )
        .expect("generate compose");
        let parsed: ComposeFile = serde_yaml::from_str(&generated.compose_yaml).unwrap();

        // Built-in Dockerfile image env vars stripped; application vars (including APP_PATH) kept.
        let db = parsed.services.get("app-db").unwrap();
        assert_eq!(
            db.environment,
            vec!["APP_PATH=/srv/app", "POSTGRES_PASSWORD=supersecret"]
        );

        // Auto-assigned 172.16.0.0/12 subnets omitted; custom 10.99.0.0/24 preserved.
        let auto_net = parsed.networks.get("auto_bridge").unwrap();
        assert!(
            auto_net.ipam.is_none(),
            "auto-assigned 172.18.0.0/16 IPAM must be omitted: {:?}",
            auto_net.ipam
        );
        let custom_net = parsed.networks.get("custom_lan").unwrap();
        let custom_ipam = custom_net.ipam.as_ref().expect("10.99.0.0/24 must be kept");
        assert_eq!(
            custom_ipam.config,
            vec![ComposeNetworkIpamConfig {
                subnet: "10.99.0.0/24".to_string(),
                gateway: Some("10.99.0.1".to_string()),
            }]
        );

        // running_volume_containers records only running containers mounting named volumes.
        assert_eq!(
            generated.running_volume_containers.get("pg_data"),
            Some(&vec!["app-db".to_string(), "running-reader".to_string()])
        );
        assert!(
            !generated.running_volume_containers.contains_key("idle_vol"),
            "stopped containers must not appear in running_volume_containers"
        );
    }

    #[test]
    fn test_generate_compose_escapes_dollar_in_volume_paths_and_rejects_colon_in_bind_host_dir() {
        let inspect_json = r#"[
          {
            "Name": "/dollar-mounts",
            "Config": { "Image": "alpine:3.20" },
            "HostConfig": { "NetworkMode": "bridge" },
            "Mounts": [
              {
                "Type": "bind",
                "Source": "/srv/data/$prod/app",
                "Destination": "/app/$cfg",
                "RW": false
              },
              {
                "Type": "volume",
                "Name": "app_vol",
                "Source": "/var/lib/docker/volumes/app_vol/_data",
                "Destination": "/var/${STATE}",
                "RW": true
              }
            ],
            "NetworkSettings": { "Networks": {} }
          },
          {
            "Name": "/dollar-binds",
            "Config": { "Image": "alpine:3.20" },
            "HostConfig": {
              "NetworkMode": "bridge",
              "Binds": ["/srv/$legacy/dir:/mnt/$dst:ro"]
            },
            "Mounts": [],
            "NetworkSettings": { "Networks": {} }
          }
        ]"#;

        let generated = generate_compose_from_inspect(inspect_json).expect("generate compose");
        let parsed: ComposeFile = serde_yaml::from_str(&generated.compose_yaml).unwrap();

        let mounts_svc = parsed.services.get("dollar-mounts").unwrap();
        assert_eq!(
            mounts_svc.volumes,
            vec![
                "/srv/data/$$prod/app:/app/$$cfg:ro",
                "app_vol:/var/$${STATE}",
            ]
        );
        let binds_svc = parsed.services.get("dollar-binds").unwrap();
        assert_eq!(binds_svc.volumes, vec!["/srv/$$legacy/dir:/mnt/$$dst:ro"]);
        // Raw filesystem paths in bind_mount_sources remain unescaped for restic/inventory
        assert_eq!(
            generated.bind_mount_sources,
            vec![
                "/srv/$legacy/dir".to_string(),
                "/srv/data/$prod/app".to_string(),
            ]
        );

        // Host bind export dir containing ':' must be rejected cleanly
        let err = validate_docker_bind_host_dir(
            "/var/backups/meta:2026/volumes",
            "volume export directory",
        )
        .expect_err("path containing ':' must be rejected");
        assert!(err.to_string().contains("':'"));
        assert!(
            validate_docker_bind_host_dir("/var/backups/meta/volumes", "volume export directory")
                .is_ok()
        );

        // Leading '-' or whitespace in helper image must be rejected
        for bad_img in ["--privileged", "-v", "alpine latest"] {
            assert!(
                validate_docker_helper_image(bad_img).is_err(),
                "helper image '{bad_img}' must be rejected"
            );
            let tmp = tempdir().unwrap();
            let mock = MockRunner::new();
            let exp_err = export_named_volumes(
                &mock,
                &["pg_data".to_string()],
                &[],
                tmp.path(),
                bad_img,
                None,
            )
            .expect_err("export_named_volumes must reject unsafe helper image");
            assert!(exp_err.to_string().contains("invalid Docker helper image"));
            assert!(mock.calls().is_empty());
        }
    }

    #[test]
    fn test_generate_compose_preserves_bind_propagation_and_export_passes_root_user() {
        let inspect_json = r#"[
          {
            "Name": "/clouddrive2",
            "Config": { "Image": "cloudnas/clouddrive2:latest" },
            "HostConfig": { "NetworkMode": "host" },
            "Mounts": [
              {
                "Type": "bind",
                "Source": "/mnt/clouddrive",
                "Destination": "/CloudNAS",
                "RW": true,
                "Propagation": "shared"
              },
              {
                "Type": "bind",
                "Source": "/srv/media",
                "Destination": "/media",
                "RW": false,
                "Propagation": "rslave"
              },
              {
                "Type": "bind",
                "Source": "/srv/cfg",
                "Destination": "/cfg",
                "RW": true,
                "Propagation": "rprivate"
              }
            ],
            "NetworkSettings": { "Networks": {} }
          }
        ]"#;

        let generated = generate_compose_from_inspect(inspect_json).expect("generate compose");
        let parsed: ComposeFile = serde_yaml::from_str(&generated.compose_yaml).unwrap();
        let cd2 = parsed.services.get("clouddrive2").unwrap();
        assert_eq!(
            cd2.volumes,
            vec![
                "/mnt/clouddrive:/CloudNAS:shared",
                "/srv/media:/media:ro,rslave",
                "/srv/cfg:/cfg",
            ]
        );

        // export_named_volumes must pass `--user 0:0` so non-root default helper images can read 0600 files
        let dir = tempdir().unwrap();
        let mock = MockRunner::new();
        mock.push_response("docker", CommandOutput::ok("tar-payload"));
        export_named_volumes(
            &mock,
            &["pg_data".to_string()],
            &[],
            dir.path(),
            "custom/helper:latest",
            Some(600),
        )
        .expect("export should succeed");
        let calls = mock.calls();
        assert_eq!(calls.len(), 1);
        let user_pos = calls[0]
            .args
            .iter()
            .position(|a| a == "--user")
            .expect("export docker run must pass --user 0:0");
        assert_eq!(calls[0].args.get(user_pos + 1).map(String::as_str), Some("0:0"));

        // Live-changing tar warning (exit 1 + "file changed as we read it" with non-empty archive)
        // is tolerated ONLY when allow_live_changes = true; fails strictly when false.
        struct LiveChangeRunner;
        impl CommandRunner for LiveChangeRunner {
            fn run(&self, _spec: &CommandSpec) -> Result<CommandOutput> {
                Ok(CommandOutput::err(1, "tar: ./session.tmp: file changed as we read it\n"))
            }
            fn run_to_file(&self, _spec: &CommandSpec, stdout_path: &Path) -> Result<CommandOutput> {
                fs::write(stdout_path, b"non-empty-tar-payload")?;
                Ok(CommandOutput::err(1, "tar: ./session.tmp: file changed as we read it\n"))
            }
        }
        let live_dir = tempdir().unwrap();
        let (paths, live_warnings) = export_named_volumes_with_live_tolerance(
            &LiveChangeRunner,
            &["cache_vol".to_string()],
            &[],
            live_dir.path(),
            "alpine:latest",
            None,
            true,
        )
        .expect("live-change tar exit 1 should be tolerated with warning when allow_live_changes=true");
        assert_eq!(paths.len(), 1);
        assert!(paths[0].is_file());
        assert_eq!(live_warnings.len(), 1);
        assert!(live_warnings[0].contains("cache_vol"));

        let strict_dir = tempdir().unwrap();
        assert!(
            export_named_volumes_with_live_tolerance(
                &LiveChangeRunner,
                &["db_vol".to_string()],
                &[],
                strict_dir.path(),
                "alpine:latest",
                None,
                false,
            )
            .is_err(),
            "quiesced volume export must strictly fail on tar exit 1"
        );

        // BusyBox `tar` vanished-file diagnostic (`tar: can't open './...': No such file or directory`)
        // is also tolerated for live volumes, while `tar: short read` and `Permission denied` remain fatal.
        assert!(is_tar_live_change_warning(
            "tar: can't open './tmp/cache.123': No such file or directory\n"
        ));
        assert!(!is_tar_live_change_warning("tar: short read\n"));
        assert!(!is_tar_live_change_warning(
            "tar: can't open './secret': Permission denied\n"
        ));
        assert!(!is_tar_live_change_warning(
            "tar: can't open './x': No such file or directory\ntar: short read\n"
        ));
        assert!(!is_tar_live_change_warning(
            "tar: can't open './x': No such file or directory\ntar: write error: Broken pipe\n"
        ));

        // M9: Case-insensitive archive filename collision (`App_Data` vs `app_data`) must fail
        let ci_dir = tempdir().unwrap();
        let ci_mock = MockRunner::new();
        let ci_err = export_named_volumes(
            &ci_mock,
            &["App_Data".to_string(), "app_data".to_string()],
            &[],
            ci_dir.path(),
            "alpine:latest",
            None,
        )
        .expect_err("case-insensitive duplicate archive filename must be rejected");
        assert!(ci_err.to_string().contains("duplicate"));
    }

    #[test]
    fn test_round5_host_ip_ephemeral_port_and_live_tar_warnings() {
        // M4: Non-wildcard HostIp with empty HostPort preserves `127.0.0.1::80` and `[::1]::80`
        let mut bindings = BTreeMap::new();
        bindings.insert(
            "80/tcp".to_string(),
            Some(vec![
                InspectPortBinding {
                    host_ip: "127.0.0.1".into(),
                    host_port: String::new(),
                },
                InspectPortBinding {
                    host_ip: "::1".into(),
                    host_port: String::new(),
                },
                InspectPortBinding {
                    host_ip: "0.0.0.0".into(),
                    host_port: String::new(),
                },
            ]),
        );
        let formatted = format_port_bindings(&bindings);
        assert!(formatted.contains(&"127.0.0.1::80".to_string()), "{formatted:?}");
        assert!(formatted.contains(&"[::1]::80".to_string()), "{formatted:?}");
        assert!(formatted.contains(&"80".to_string()), "{formatted:?}");

        // M7-tar / R2-B2: Accepts GNU `file shrank by`, `socket ignored`, BusyBox `tar: ...: No such file or directory`,
        // and BusyBox/BSD summary line `tar: error exit delayed from previous errors`.
        assert!(is_tar_live_change_warning(
            "tar: ./app.log: file shrank by 128 bytes; padding with zeros\n\
             tar: ./run.sock: socket ignored\n\
             tar: ./tmp/gone: No such file or directory\n\
             tar: error exit delayed from previous errors\n"
        ));
        // R2-B5: macOS Docker runtime socket paths recognized
        assert!(is_docker_socket_path("/Users/alice/.docker/run/docker.sock"));
        assert!(is_docker_socket_path("/Users/alice/.orbstack/run/docker.sock"));
        assert!(is_docker_socket_path("/Users/alice/.colima/default/docker.sock"));
        assert!(is_docker_socket_path("/Users/alice/.rd/docker.sock"));
        assert!(is_docker_socket_path("/run/host-services/docker.sock"));
        assert!(!is_docker_socket_path("/Users/alice/app/data"));
        // Still rejects fatal write errors mixed with benign warnings
        assert!(!is_tar_live_change_warning(
            "tar: ./app.log: file shrank by 128 bytes\n\
             tar: short write\n"
        ));

        // H2: Combined volume archive name validation catches cross-batch case-insensitive collisions
        let err = validate_volume_archive_names(
            &["Pre_Vol".to_string(), "pre_vol".to_string()],
            &[],
        )
        .expect_err("cross-batch case-insensitive collision must fail");
        assert!(err.to_string().contains("duplicate"));
    }
}
