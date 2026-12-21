use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskMount {
    pub filesystem: String,
    pub mount_point: String,
    pub total_kb: u64,
    pub used_kb: u64,
    pub available_kb: u64,
    pub used_percent: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetInterfaceMetric {
    pub interface: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bytes_per_sec: Option<f64>,
    pub tx_bytes_per_sec: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListeningPort {
    pub proto: String,
    pub local_addr: String,
    pub process: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerInfo {
    pub id: String,
    pub short_id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub ports: String,
    pub created_at: String,
    pub cpu_percent: Option<String>,
    pub mem_usage: Option<String>,
    pub mem_percent: Option<String>,
    pub net_io: Option<String>,
    pub block_io: Option<String>,
    pub pids: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentMetrics {
    pub rss_bytes: Option<u64>,
    pub cpu_percent: Option<f64>,
    pub uptime_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostSnapshot {
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub agent_metrics: Option<AgentMetrics>,
    #[serde(default)]
    pub unavailable: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub collection_ms: Option<u64>,
    pub host_id: String,
    pub sampled_at: String,
    pub os_info: String,
    pub uptime_secs: Option<f64>,
    #[serde(default)]
    pub temperature_c: Option<f64>,
    #[serde(default)]
    pub disk_read_bps: Option<f64>,
    #[serde(default)]
    pub disk_write_bps: Option<f64>,
    pub cpu_cores: Option<u32>,
    pub cpu_percent: Option<f64>,
    pub load1: Option<f64>,
    pub load5: Option<f64>,
    pub load15: Option<f64>,
    pub mem_total_kb: u64,
    pub mem_available_kb: u64,
    pub mem_used_kb: u64,
    pub mem_used_percent: f64,
    pub swap_total_kb: Option<u64>,
    pub swap_used_kb: Option<u64>,
    pub swap_used_percent: Option<f64>,
    #[serde(deserialize_with = "capacity_mounts")]
    pub disks: Vec<DiskMount>,
    pub networks: Vec<NetInterfaceMetric>,
    pub net_rx_bps: Option<f64>,
    pub net_tx_bps: Option<f64>,
    pub ports: Vec<ListeningPort>,
    #[serde(default)]
    pub docker_status: DockerStatus,
    pub docker_available: bool,
    pub docker_error: Option<String>,
    pub containers: Vec<ContainerInfo>,
}

/// Stable capability codes. The human-readable reason never includes CLI stderr.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerStatus {
    #[default]
    Unknown,
    Unsupported,
    NotInstalled,
    SocketMissing,
    PermissionDenied,
    DaemonUnreachable,
    ConnectionFailed,
    Empty,
    #[serde(alias = "available")]
    Connected,
}

impl DockerStatus {
    // Only fixed collector markers cross the API boundary. Raw daemon errors
    // may embed endpoint URLs, certificate paths or credentials.
    const CONNECTION_ERRORS: &'static [(&'static str, &'static str)] = &[
        ("DOCKER_ERR", "Docker 守护进程不可用或无权限"),
        ("DOCKER_SOCKET_MISSING", "Docker 套接字未挂载或不存在"),
        (
            "DOCKER_PERMISSION_DENIED",
            "Docker 套接字无访问权限，请检查属组或挂载权限",
        ),
        (
            "DOCKER_DAEMON_UNREACHABLE",
            "无法连接 Docker 守护进程，请检查服务是否运行",
        ),
        ("DOCKER_ERR_DENIED", "Docker 访问被拒绝，请检查采集用户的套接字权限"),
        ("DOCKER_ERR_MISSING", "未找到 Docker 套接字或连接配置文件"),
        ("DOCKER_ERR_CONTEXT", "Docker 上下文不存在，请检查采集用户的配置"),
        ("DOCKER_ERR_REFUSED", "Docker 端点拒绝连接，请检查守护进程"),
        ("DOCKER_ERR_DAEMON", "无法连接 Docker 守护进程，请检查服务和连接地址"),
        ("DOCKER_ERR_TIMEOUT", "Docker 连接或查询超时"),
        ("DOCKER_ERR_TLS", "Docker TLS 握手或证书验证失败"),
    ];

    pub(super) fn connection_error(marker: &str) -> Option<&'static str> {
        Self::CONNECTION_ERRORS.iter().find(|(key, _)| *key == marker).map(|(_, value)| *value)
    }

    pub fn safe_error(message: Option<&str>) -> Option<&'static str> {
        Self::CONNECTION_ERRORS.iter().map(|(_, value)| *value)
            .chain(["未发现 Docker CLI", "当前平台或 Docker CLI 不支持采集",
                    "未收到 Docker 采样", "Docker 容器清单不完整"])
            .find(|value| Some(*value) == message)
    }

    pub fn from_sample(available: Option<bool>, error: Option<&str>, _count: Option<usize>) -> Self {
        match (available, error) {
            (Some(true), _) => Self::Connected,
            (Some(false), Some("未发现 Docker CLI")) => Self::NotInstalled,
            (
                Some(false),
                Some("Docker 套接字未挂载或不存在" | "未找到 Docker 套接字或连接配置文件"),
            ) => Self::SocketMissing,
            (
                Some(false),
                Some(
                    "Docker 套接字无访问权限，请检查属组或挂载权限"
                    | "Docker 访问被拒绝，请检查采集用户的套接字权限",
                ),
            ) => Self::PermissionDenied,
            (
                Some(false),
                Some(
                    "无法连接 Docker 守护进程，请检查服务是否运行"
                    | "无法连接 Docker 守护进程，请检查服务和连接地址"
                    | "Docker 端点拒绝连接，请检查守护进程"
                    | "Docker 连接或查询超时"
                    | "Docker 守护进程不可用或无权限",
                ),
            ) => Self::DaemonUnreachable,
            (Some(false), Some(reason))
                if Self::CONNECTION_ERRORS.iter().any(|(_, msg)| *msg == reason) =>
            {
                Self::ConnectionFailed
            }
            (Some(false), Some("当前平台或 Docker CLI 不支持采集")) => {
                Self::Unsupported
            }
            _ => Self::Unknown,
        }
    }
}

fn capacity_mounts<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Vec<DiskMount>, D::Error> {
    let mut mounts = Vec::<DiskMount>::deserialize(de)?;
    let mut seen = std::collections::HashSet::new();
    mounts.retain(|d| {
        d.total_kb > 0
            && super::collector::capacity_device(&d.filesystem, &d.mount_point)
            && seen.insert(d.mount_point.clone())
    });
    Ok(mounts)
}
impl HostSnapshot {
    pub(super) fn valid_memory(&self) -> bool {
        (1..=i64::MAX as u64).contains(&self.mem_total_kb)
            && self.swap_total_kb.is_none_or(|v| v <= i64::MAX as u64)
    }

    pub fn normalize_cached(mut self) -> Self {
        if self.docker_available
            || matches!(
                self.docker_status,
                DockerStatus::Unknown | DockerStatus::Empty
            )
        {
            self.docker_status = DockerStatus::from_sample(
                Some(self.docker_available),
                self.docker_error
                    .as_deref()
                    .or_else(|| self.unavailable.get("docker").map(String::as_str)),
                Some(self.containers.len()),
            );
        }
        self
    }
    pub fn disk_max_percent(&self) -> f64 {
        self.disks
            .iter()
            .map(|d| d.used_percent)
            .fold(0.0_f64, f64::max)
    }

    pub fn container_running_count(&self) -> usize {
        self.containers
            .iter()
            .filter(|c| c.state.eq_ignore_ascii_case("running"))
            .count()
    }
}
