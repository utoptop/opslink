use std::collections::HashMap;
use std::time::Instant;

use crate::monitor::models::{
    ContainerInfo, DiskMount, HostSnapshot, ListeningPort, NetInterfaceMetric,
};

/// Single merged, lightweight, 100% read-only POSIX sampling script executed over the
/// existing pooled SSH connection. Zero agent installed on target hosts.
pub const MONITOR_SAMPLE_SCRIPT: &str = r#"
export LC_ALL=C
export PATH="$PATH:/usr/local/bin:/opt/homebrew/bin"
printf '===AEGIS_OS===\n'
uname -srm 2>/dev/null || true
case $(uname -s) in
Darwin)
# Some macOS interfaces omit the hardware address. Map byte columns from
# the right using the actual header (some netstat builds append Drop).
mac_net() {
  /usr/sbin/netstat -ibn 2>/dev/null | awk '
  $1=="Name"{for(i=1;i<=NF;i++){if($i=="Ibytes")rx=NF-i;if($i=="Obytes")tx=NF-i}next}
  tolower($3)~/^<link#/ && $1!="lo0" && $1!~/[*]$/ && rx>tx && NF>rx &&
  $(NF-rx)~/^[0-9]+$/ && $(NF-tx)~/^[0-9]+$/ {print $1":",$(NF-rx),0,0,0,0,0,0,0,$(NF-tx)}'
}
mac_clock() { /bin/zsh -f -c 'zmodload zsh/datetime && print -r -- "$EPOCHREALTIME"' 2>/dev/null; }
printf '===AEGIS_NET_BASE===\n'
net_start=$(mac_clock)
mac_net
printf '===AEGIS_UPTIME===\n'
sysctl -n kern.boottime 2>/dev/null | awk -v now="$(date +%s)" '$2=="sec"{ print now - $4 }'
printf '===AEGIS_CPU===\n'
ncpu=$(sysctl -n hw.ncpu 2>/dev/null)
printf '%s\n' "$ncpu"
ps -A -o %cpu= 2>/dev/null | awk -v n="$ncpu" '{s+=$1} END{if(n>0){v=s/n; if(v>100)v=100; printf "%.2f\n",v}}'
printf '===AEGIS_LOAD===\n'
sysctl -n vm.loadavg 2>/dev/null | tr -d '{}'
printf '===AEGIS_MEM===\n'
sysctl -n hw.memsize 2>/dev/null | awk '$1>0{printf "MemTotal: %.0f kB\n",$1/1024}'
vm_stat 2>/dev/null | awk '/page size of/{size=$(NF-1)}
/^Pages (free|inactive|speculative):/{p+=$NF; ok=1}
END{if(size>0 && ok) printf "MemAvailable: %.0f kB\n",p*size/1024}'
sysctl -n vm.swapusage 2>/dev/null | awk '
function kb(v){return v ~ /G$/ ? v*1048576 : v ~ /M$/ ? v*1024 : v ~ /K$/ ? v+0 : v/1024}
$1=="total" && $7=="free"{printf "SwapTotal: %.0f kB\nSwapFree: %.0f kB\n",kb($3),kb($9)}'
printf '===AEGIS_NET_CLOCK===\n%s\n%s\n' "$net_start" "$(mac_clock)"
printf '===AEGIS_NET===\n'
mac_net
printf '===AEGIS_PORTS===\n'
netstat -an -p tcp 2>/dev/null | awk '$NF=="LISTEN"{ print $1,$2,$3,$4,$5,"-" }'
printf '===AEGIS_APFS===\n'
mount -t apfs 2>/dev/null | awk '/^\/dev\/disk/{print $1}'
;;
Linux)
printf '===AEGIS_UPTIME===\n'
cat /proc/uptime 2>/dev/null || true
printf '===AEGIS_CPU===\n'
grep -E '^cpu([0-9]+)? ' /proc/stat 2>/dev/null || true
printf '===AEGIS_LOAD===\n'
cat /proc/loadavg 2>/dev/null || true
printf '===AEGIS_MEM===\n'
cat /proc/meminfo 2>/dev/null || true
printf '===AEGIS_THERMAL===\n'
for f in /sys/class/thermal/thermal_zone*/temp /sys/class/hwmon/hwmon*/temp*_input; do
  [ -r "$f" ] && cat "$f" 2>/dev/null
done
printf '===AEGIS_BLOCK===\n'
cat /proc/diskstats 2>/dev/null || true
printf '===AEGIS_NET===\n'
cat /proc/net/dev 2>/dev/null || true
printf '===AEGIS_PORTS===\n'
ss -tulnp 2>/dev/null || ss -tuln 2>/dev/null || netstat -tulnp 2>/dev/null || true
 ;;
*) exit 69 ;;
esac
printf '===AEGIS_DISK===\n'
if [ "$(uname -s)" = Darwin ]; then df -l -P -k 2>/dev/null || df -P -k 2>/dev/null || true; else df -P -k 2>/dev/null || true; fi
printf '===AEGIS_DOCKER===\n'
docker_read() {
  if command -v timeout >/dev/null 2>&1; then timeout 4 docker "$@"; else docker "$@"; fi
}
docker_sock=""
case "${DOCKER_HOST:-}" in
  unix://*) docker_sock="${DOCKER_HOST#unix://}" ;;
  /*) docker_sock="$DOCKER_HOST" ;;
  "")
    if [ -e /var/run/docker.sock ]; then docker_sock=/var/run/docker.sock
    elif [ -e /run/docker.sock ]; then docker_sock=/run/docker.sock
    fi
    ;;
esac
if command -v docker >/dev/null 2>&1; then
  if ps_out=$(docker_read ps -a --no-trunc --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}\t{{.CreatedAt}}' 2>&1); then
    printf 'DOCKER_OK\n'
    if [ -n "$ps_out" ]; then
      printf '%s\n' "$ps_out"
      if [ "$(uname -s)" != Darwin ]; then
        case "$ps_out" in *'	running	'*)
          printf '===AEGIS_DOCKER_STATS===\n'
          docker_read stats --no-stream --no-trunc --format '{{.ID}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}\t{{.NetIO}}\t{{.BlockIO}}\t{{.PIDs}}' 2>/dev/null || true
        ;; esac
      fi
    fi
  else
    case "$?:$ps_out" in
      124:*|137:*|*"timed out"*|*"timeout"*|*"deadline exceeded"*) echo DOCKER_DAEMON_UNREACHABLE ;;
      *"permission denied"*|*"Permission denied"*|*"access denied"*|*"EACCES"*) echo DOCKER_PERMISSION_DENIED ;;
      *"x509:"*|*"tls:"*) echo DOCKER_ERR_TLS ;;
      *"context "*"not found"*) echo DOCKER_ERR_CONTEXT ;;
      *"unknown flag"*|*"template parsing error"*|*"not supported"*) echo DOCKER_UNSUPPORTED ;;
      *"no such file or directory"*)
        if [ -n "$docker_sock" ] && [ -e "$docker_sock" ]; then
          if [ ! -r "$docker_sock" ] || [ ! -w "$docker_sock" ]; then echo DOCKER_PERMISSION_DENIED; else echo DOCKER_DAEMON_UNREACHABLE; fi
        else
          echo DOCKER_SOCKET_MISSING
        fi
        ;;
      *"connection refused"*|*"Cannot connect to the Docker daemon"*)
        if [ -n "$docker_sock" ] && [ -e "$docker_sock" ] && { [ ! -r "$docker_sock" ] || [ ! -w "$docker_sock" ]; }; then
          echo DOCKER_PERMISSION_DENIED
        else
          echo DOCKER_DAEMON_UNREACHABLE
        fi
        ;;
      *)
        if [ -n "$docker_sock" ] && [ -e "$docker_sock" ] && { [ ! -r "$docker_sock" ] || [ ! -w "$docker_sock" ]; }; then
          echo DOCKER_PERMISSION_DENIED
        else
          echo DOCKER_DAEMON_UNREACHABLE
        fi
        ;;
    esac
  fi
elif [ -n "$docker_sock" ] && [ -e "$docker_sock" ]; then
  if [ ! -r "$docker_sock" ] || [ ! -w "$docker_sock" ]; then
    printf 'DOCKER_PERMISSION_DENIED\n'
  else
    printf 'DOCKER_DAEMON_UNREACHABLE\n'
  fi
else
  printf 'DOCKER_SOCKET_MISSING\n'
fi
"#;

#[derive(Debug, Clone, Copy)]
pub struct CpuCounters {
    pub total: u64,
    pub idle: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct NetCounters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct PrevSampleState {
    pub sampled_at: Instant,
    pub cpu: Option<CpuCounters>,
    pub disks: HashMap<String, (u64, u64)>,
    pub net: HashMap<String, NetCounters>,
}

fn split_sections(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut current_key: Option<String> = None;
    let mut buf = String::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("===AEGIS_") && trimmed.ends_with("===") {
            if let Some(key) = current_key.take() {
                map.insert(key, std::mem::take(&mut buf));
            }
            current_key = Some(trimmed.to_string());
        } else if current_key.is_some() {
            if !buf.is_empty() {
                buf.push('\n');
            }
            buf.push_str(line);
        }
    }
    if let Some(key) = current_key {
        map.insert(key, buf);
    }
    map
}

pub fn parse_sample_output(
    host_id: &str,
    raw: &str,
    prev: Option<&PrevSampleState>,
    sampled_at_rfc3339: String,
    now_instant: Instant,
) -> (HostSnapshot, PrevSampleState) {
    let sections = split_sections(raw);

    let os_info = sections
        .get("===AEGIS_OS===")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    let uptime_secs = sections
        .get("===AEGIS_UPTIME===")
        .and_then(|s| s.split_whitespace().next())
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.);

    let darwin = os_info.starts_with("Darwin");
    let cpu = sections
        .get("===AEGIS_CPU===")
        .map(String::as_str)
        .unwrap_or("");
    let (cpu_counters, cpu_cores, cpu_percent) = if darwin {
        let mut fields = cpu.split_whitespace();
        let cores = fields
            .next()
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|v| *v > 0);
        (
            None,
            cores,
            fields
                .next()
                .and_then(|v| v.parse::<f64>().ok())
                .filter(|v| (0.0..=100.0).contains(v)),
        )
    } else {
        let (counters, cores) = parse_proc_stat(cpu);
        let percent = counters
            .zip(prev.and_then(|p| p.cpu))
            .and_then(|(curr, old)| {
                let total = curr.total.checked_sub(old.total)?;
                let idle = curr.idle.checked_sub(old.idle)?;
                let busy = total.checked_sub(idle)?;
                (total > 0).then(|| busy as f64 * 100.0 / total as f64)
            });
        (counters, (cores > 0).then_some(cores), percent)
    };
    let (load1, load5, load15) = parse_loadavg(
        sections
            .get("===AEGIS_LOAD===")
            .map(String::as_str)
            .unwrap_or(""),
    );

    let mem = parse_meminfo(
        sections
            .get("===AEGIS_MEM===")
            .map(String::as_str)
            .unwrap_or(""),
    );

    let disks = parse_df(
        sections
            .get("===AEGIS_DISK===")
            .map(String::as_str)
            .unwrap_or(""),
        sections
            .get("===AEGIS_APFS===")
            .map(String::as_str)
            .unwrap_or(""),
    );

    let raw_net = parse_net_dev(
        sections
            .get("===AEGIS_NET===")
            .map(String::as_str)
            .unwrap_or(""),
    );
    let dt_secs = prev
        .map(|p| {
            now_instant
                .saturating_duration_since(p.sampled_at)
                .as_secs_f64()
        })
        .filter(|&dt| dt > 0.05);
    // First SSH sample (or after a disconnect) has no controller baseline.
    // Measure the bytes that arrived while top ran instead of inventing zeros.
    let local_net = sections.get("===AEGIS_NET_CLOCK===").and_then(|clock| {
        let (a, b) = clock.trim().split_once('\n')?;
        let dt = b.trim().parse::<f64>().ok()? - a.trim().parse::<f64>().ok()?;
        if !darwin || !(0.05..=10.0).contains(&dt) {
            return None;
        }
        Some((dt, parse_net_dev(sections.get("===AEGIS_NET_BASE===")?)))
    });

    let temperature_c = sections
        .get("===AEGIS_THERMAL===")
        .and_then(|raw| {
            raw.lines()
                .filter_map(|l| l.trim().parse::<f64>().ok())
                .filter(|v| (1000.0..=150000.0).contains(v))
                .reduce(f64::max)
        })
        .map(|v| round2(v / 1000.0));
    // /proc/diskstats counts 512-byte sectors. Exclude partitions, loopbacks and stacked devices.
    static WHOLE_DISK: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^(?:[svh]d[a-z]+|xvd[a-z]+|nvme[0-9]+n[0-9]+|mmcblk[0-9]+)$").unwrap()
    });
    let blocks: HashMap<String, (u64, u64)> = sections
        .get("===AEGIS_BLOCK===")
        .into_iter()
        .flat_map(|s| s.lines())
        .filter_map(|line| {
            let cols: Vec<_> = line.split_whitespace().collect();
            let name = *cols.get(2)?;
            if !WHOLE_DISK.is_match(name) {
                return None;
            }
            Some((
                name.into(),
                (cols.get(5)?.parse().ok()?, cols.get(9)?.parse().ok()?),
            ))
        })
        .collect();
    let io = dt_secs.zip(prev).and_then(|(dt, p)| {
        blocks
            .iter()
            .filter_map(|(key, (r, w))| {
                let (pr, pw) = p.disks.get(key)?;
                Some((
                    r.checked_sub(*pr)? as f64 * 512.0 / dt,
                    w.checked_sub(*pw)? as f64 * 512.0 / dt,
                ))
            })
            .reduce(|(r, w), (a, b)| (r + a, w + b))
    });
    let mut networks = Vec::with_capacity(raw_net.len());
    let mut total_rx_bps = 0.0_f64;
    let mut total_tx_bps = 0.0_f64;
    let mut has_net_rate = false;

    let mut iface_names: Vec<String> = raw_net.keys().cloned().collect();
    iface_names.sort();
    for iface in iface_names {
        let curr = raw_net[&iface];
        let baseline = dt_secs.zip(prev.and_then(|p| p.net.get(&iface))).or_else(|| {
            let (dt, counters) = local_net.as_ref()?;
            Some((*dt, counters.get(&iface)?))
        });
        let (rx_bps, tx_bps) = match baseline {
            Some((dt, old))
                if curr.rx_bytes >= old.rx_bytes && curr.tx_bytes >= old.tx_bytes =>
            {
                let rx_rate = (curr.rx_bytes - old.rx_bytes) as f64 / dt;
                let tx_rate = (curr.tx_bytes - old.tx_bytes) as f64 / dt;
                if !matches!(iface.as_str(), "lo" | "lo0" | "docker0" | "cni0")
                    && !iface.starts_with("veth")
                    && !iface.starts_with("br-")
                {
                    total_rx_bps += rx_rate;
                    total_tx_bps += tx_rate;
                    has_net_rate = true;
                }
                (Some(rx_rate), Some(tx_rate))
            }
            _ => (None, None),
        };
        if !matches!(iface.as_str(), "lo" | "lo0") {
            networks.push(NetInterfaceMetric {
                interface: iface,
                rx_bytes: curr.rx_bytes,
                tx_bytes: curr.tx_bytes,
                rx_bytes_per_sec: rx_bps,
                tx_bytes_per_sec: tx_bps,
            });
        }
    }

    let ports = parse_listening_ports(
        sections
            .get("===AEGIS_PORTS===")
            .map(String::as_str)
            .unwrap_or(""),
    );

    let (docker_available, docker_error, containers) = parse_docker(
        sections
            .get("===AEGIS_DOCKER===")
            .map(String::as_str)
            .unwrap_or(""),
        sections
            .get("===AEGIS_DOCKER_STATS===")
            .map(String::as_str)
            .unwrap_or(""),
    );

    let docker_status = super::models::DockerStatus::from_sample(
        Some(docker_available),
        docker_error.as_deref(),
        Some(containers.len()),
    );
    let mut unavailable = std::collections::BTreeMap::new();
    for (key, absent, why) in [
        ("cpu_cores", cpu_cores.is_none(), "CPU 核心数不可用"),
        (
            "cpu_percent",
            cpu_percent.is_none(),
            if darwin {
                "无法读取 top CPU 统计"
            } else {
                "缺少相邻有效 CPU 计数器"
            },
        ),
        (
            "load",
            load1.is_none() || load5.is_none() || load15.is_none(),
            "负载统计不可用",
        ),
        (
            "swap",
            mem.swap_total_kb.is_none() || mem.swap_used_kb.is_none(),
            "未提供交换区统计",
        ),
        (
            "swap_used_percent",
            mem.swap_used_percent.is_none(),
            "无交换区或交换区数据不可用",
        ),
        (
            "temperature_c",
            temperature_c.is_none(),
            if darwin {
                "系统未提供非特权温度读数"
            } else {
                "无可读温度传感器"
            },
        ),
        (
            "disk_io",
            io.is_none(),
            if darwin {
                "未提供逐盘累计读写计数器"
            } else {
                "缺少相邻整盘读写计数器"
            },
        ),
        ("network", !has_net_rate, "缺少相邻有效网络计数器"),
        ("disks", disks.is_empty(), "没有可用的容量挂载"),
        (
            "docker",
            !docker_available,
            docker_error.as_deref().unwrap_or("Docker 不可用"),
        ),
        (
            "docker_stats",
            containers.iter().any(|c| {
                c.state == "running" && (c.cpu_percent.is_none() || c.mem_usage.is_none())
            }),
            "Docker 容器性能统计缺失",
        ),
        ("uptime_secs", uptime_secs.is_none(), "运行时间不可用"),
    ] {
        if absent {
            unavailable.insert(key.to_owned(), why.to_owned());
        }
    }
    let snapshot = HostSnapshot {
        agent_metrics: sections.get("===AEGIS_AGENT===")
            .and_then(|s| serde_json::from_str(s.trim()).ok()),
        unavailable,
        collection_ms: None,
        host_id: host_id.to_string(),
        sampled_at: sampled_at_rfc3339,
        os_info,
        temperature_c,
        disk_read_bps: io.map(|v| round2(v.0)),
        disk_write_bps: io.map(|v| round2(v.1)),
        uptime_secs,
        cpu_cores,
        cpu_percent: cpu_percent.map(round2),
        load1: load1.map(round2),
        load5: load5.map(round2),
        load15: load15.map(round2),
        mem_total_kb: mem.total_kb,
        mem_available_kb: mem.available_kb,
        mem_used_kb: mem.used_kb,
        mem_used_percent: round2(mem.used_percent),
        swap_total_kb: mem.swap_total_kb,
        swap_used_kb: mem.swap_used_kb,
        swap_used_percent: mem.swap_used_percent.map(round2),
        disks,
        networks,
        net_rx_bps: has_net_rate.then(|| round2(total_rx_bps)),
        net_tx_bps: has_net_rate.then(|| round2(total_tx_bps)),
        ports,
        docker_status,
        docker_available,
        docker_error,
        containers,
    };

    let next_state = PrevSampleState {
        sampled_at: now_instant,
        cpu: cpu_counters,
        disks: blocks,
        net: raw_net,
    };

    (snapshot, next_state)
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn parse_proc_stat(section: &str) -> (Option<CpuCounters>, u32) {
    let mut agg = None;
    let mut cores = 0u32;

    for line in section.lines() {
        let mut parts = line.split_whitespace();
        let Some(label) = parts.next() else {
            continue;
        };
        if label == "cpu" {
            let Ok(nums) = parts
                .take(8)
                .map(str::parse::<u64>)
                .collect::<Result<Vec<_>, _>>()
            else {
                continue;
            };
            if nums.len() >= 4 {
                let total: u64 = nums.iter().take(8).copied().fold(0, u64::saturating_add);
                let idle = nums[3].saturating_add(nums.get(4).copied().unwrap_or(0));
                agg = Some(CpuCounters { total, idle });
            }
        } else if label.starts_with("cpu") && label[3..].chars().all(|c| c.is_ascii_digit()) {
            cores += 1;
        }
    }

    (agg, cores)
}

fn parse_loadavg(section: &str) -> (Option<f64>, Option<f64>, Option<f64>) {
    let mut fields = section.split_whitespace();
    let mut value = || {
        fields
            .next()?
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.)
    };
    (value(), value(), value())
}

struct MemParsed {
    total_kb: u64,
    available_kb: u64,
    used_kb: u64,
    used_percent: f64,
    swap_total_kb: Option<u64>,
    swap_used_kb: Option<u64>,
    swap_used_percent: Option<f64>,
}

fn parse_meminfo(section: &str) -> MemParsed {
    let mut vals: HashMap<&str, u64> = HashMap::new();
    for line in section.lines() {
        if let Some((k, rest)) = line.split_once(':')
            && let Some(num) = rest.split_whitespace().next().and_then(|s| s.parse().ok())
        {
            vals.insert(k.trim(), num);
        }
    }

    let total_kb = vals.get("MemTotal").copied().unwrap_or(0);
    let available_kb = vals.get("MemAvailable").copied().or_else(|| {
        Some(
            vals.get("MemFree")?
                .saturating_add(vals.get("Buffers").copied().unwrap_or(0))
                .saturating_add(vals.get("Cached").copied().unwrap_or(0)),
        )
    });
    let total_kb = if available_kb.is_some() { total_kb } else { 0 };
    let available_kb = available_kb.unwrap_or(0).min(total_kb);
    let used_kb = total_kb.saturating_sub(available_kb);
    let used_percent = if total_kb > 0 {
        (used_kb as f64 / total_kb as f64) * 100.0
    } else {
        0.0
    };

    let swap_total_kb = vals.get("SwapTotal").copied();
    let swap_used_kb = swap_total_kb.and_then(|total| total.checked_sub(*vals.get("SwapFree")?));
    let swap_used_percent = swap_total_kb
        .filter(|n| *n > 0)
        .zip(swap_used_kb)
        .map(|(total, used)| used as f64 / total as f64 * 100.0);

    MemParsed {
        total_kb,
        available_kb,
        used_kb,
        used_percent,
        swap_total_kb,
        swap_used_kb,
        swap_used_percent,
    }
}

/// Apply the same rule to new samples, legacy cached snapshots and incidents.
/// Overlay at / is the only capacity source on some containerized hosts.
pub(crate) fn capacity_device(fs: &str, mount: &str) -> bool {
    !matches!(
        fs,
        "tmpfs"
            | "devtmpfs"
            | "udev"
            | "none"
            | "shm"
            | "cgroup"
            | "cgroup2"
            | "devfs"
            | "proc"
            | "procfs"
            | "sysfs"
            | "debugfs"
            | "tracefs"
            | "securityfs"
            | "configfs"
            | "devpts"
            | "autofs"
            | "squashfs"
            | "fusectl"
            | "mqueue"
            | "ramfs"
            | "nsfs"
            | "rpc_pipefs"
    ) && !fs.starts_with("/dev/loop")
        && !matches!(mount, "/dev" | "/sys" | "/proc" | "/run")
        && ![
            "/dev/",
            "/sys/",
            "/proc/",
            "/snap/",
            "/System/Volumes/",
            "/var/lib/docker/",
            "/var/lib/containers/",
            "/var/lib/kubelet/pods/",
            "/run/containerd/",
        ]
        .iter()
        .any(|p| mount.starts_with(p))
        && !mount.contains("/overlay2/")
        && (mount == "/" || !matches!(fs, "overlay" | "overlayfs" | "aufs"))
}

fn parse_df(section: &str, apfs: &str) -> Vec<DiskMount> {
    let apfs_devices = apfs
        .split_whitespace()
        .collect::<std::collections::HashSet<_>>();
    let mut disks = Vec::<DiskMount>::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut paths = std::collections::HashSet::new();
    for line in section.lines().skip(1) {
        let cols: Vec<_> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let fs = cols[0];
        let mount = cols[5..].join(" ");
        if !capacity_device(fs, &mount) || paths.contains(&mount) {
            continue;
        }
        let (Ok(total_kb), Ok(mut used_kb), Ok(available_kb)) = (
            cols[1].parse::<u64>(),
            cols[2].parse::<u64>(),
            cols[3].parse::<u64>(),
        ) else {
            continue;
        };
        if total_kb == 0 || available_kb > total_kb {
            continue;
        }
        let mut pct_raw = cols[4]
            .trim_end_matches('%')
            .parse::<f64>()
            .ok()
            .filter(|n| n.is_finite() && *n >= 0.)
            .unwrap_or_else(|| used_kb as f64 / total_kb as f64 * 100.);
        let mut device = fs.to_owned();
        // APFS volumes share container free space. Use it once; don't sum
        // independent per-volume percentages or count system snapshots twice.
        if apfs_devices.contains(fs)
            && let Some(n) = fs
                .strip_prefix("/dev/disk")
                .and_then(|v| v.split_once('s'))
                .map(|p| p.0)
        {
            device = format!("apfs:{n}");
            used_kb = total_kb - available_kb;
            pct_raw = used_kb as f64 / total_kb as f64 * 100.;
        }
        let d = DiskMount {
            filesystem: fs.into(),
            mount_point: mount.clone(),
            total_kb,
            used_kb,
            available_kb,
            used_percent: round2(pct_raw.min(100.)),
        };
        paths.insert(mount.clone());
        match seen.get(&device) {
            Some(&idx) if mount.len() < disks[idx].mount_point.len() => disks[idx] = d,
            Some(_) => (),
            None => {
                seen.insert(device, disks.len());
                disks.push(d);
            }
        }
    }
    disks
}

fn parse_net_dev(section: &str) -> HashMap<String, NetCounters> {
    let mut map = HashMap::new();
    for line in section.lines() {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface.trim();
        if iface.is_empty() {
            continue;
        }
        // Preserve column positions when an interface has unavailable counters.
        let mut cols = rest.split_whitespace();
        if let (Some(rx_bytes), Some(tx_bytes)) = (
            cols.next().and_then(|v| v.parse().ok()),
            cols.nth(7).and_then(|v| v.parse().ok()),
        ) {
            map.insert(iface.to_string(), NetCounters { rx_bytes, tx_bytes });
        }
    }
    map
}

fn parse_listening_ports(section: &str) -> Vec<ListeningPort> {
    let mut out = Vec::new();
    for line in section.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Netid")
            || trimmed.starts_with("Proto")
            || trimmed.starts_with("Active")
        {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let proto = cols[0].to_string();
        if !(proto.starts_with("tcp") || proto.starts_with("udp")) {
            continue;
        }
        // ss -tulnp format: Netid State Recv-Q Send-Q LocalAddress:Port PeerAddress:Port [Process]
        // netstat -tulnp format: Proto Recv-Q Send-Q LocalAddress ForeignAddress [State] [PID/Program]
        let (local_addr, process) = if cols[1] == "LISTEN" || cols[1] == "UNCONN" {
            let local = cols.get(4).copied().unwrap_or("").to_string();
            let proc_str = if cols.len() > 6 {
                cols[6..].join(" ")
            } else {
                String::new()
            };
            (local, extract_ss_process(&proc_str))
        } else {
            let local = cols.get(3).copied().unwrap_or("").to_string();
            let proc_str = cols.last().copied().unwrap_or("").to_string();
            (local, proc_str)
        };

        out.push(ListeningPort {
            proto,
            local_addr,
            process,
        });
    }
    out
}

fn extract_ss_process(raw: &str) -> String {
    // e.g. users:(("nginx",pid=1234,fd=6)) -> nginx (pid=1234)
    if let Some(start) = raw.find("((\"")
        && let Some(end_quote) = raw[start + 3..].find('"')
    {
        let name = &raw[start + 3..start + 3 + end_quote];
        let pid = raw[start + 3 + end_quote..].find("pid=").and_then(|i| {
            let tail = &raw[start + 3 + end_quote + i + 4..];
            let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
            (!digits.is_empty()).then_some(digits)
        });
        return match pid {
            Some(p) => format!("{name} (pid {p})"),
            None => name.to_string(),
        };
    }
    raw.trim().to_string()
}

struct DockerStatRow {
    cpu_percent: String,
    mem_usage: String,
    mem_percent: String,
    net_io: String,
    block_io: String,
    pids: String,
}

fn parse_docker(
    docker_section: &str,
    stats_section: &str,
) -> (bool, Option<String>, Vec<ContainerInfo>) {
    let mut lines = docker_section.lines();
    let Some(header) = lines.next().map(str::trim) else {
        return (false, Some("未收到 Docker 采样".into()), Vec::new());
    };

    if header == "DOCKER_UNSUPPORTED" {
        return (
            false,
            Some("当前平台或 Docker CLI 不支持采集".into()),
            Vec::new(),
        );
    }
    if header == "DOCKER_NONE" {
        return (false, Some("未发现 Docker CLI".into()), Vec::new());
    }
    if let Some(reason) = super::models::DockerStatus::connection_error(header) {
        return (false, Some(reason.into()), Vec::new());
    }
    if header != "DOCKER_OK" {
        return (false, Some("未收到 Docker 采样".into()), Vec::new());
    }

    let mut stats_map: HashMap<String, DockerStatRow> = HashMap::new();
    for line in stats_section.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 7 {
            stats_map.insert(
                cols[0].trim().to_string(),
                DockerStatRow {
                    cpu_percent: cols[1].trim().to_string(),
                    mem_usage: cols[2].trim().to_string(),
                    mem_percent: cols[3].trim().to_string(),
                    net_io: cols[4].trim().to_string(),
                    block_io: cols[5].trim().to_string(),
                    pids: cols[6].trim().to_string(),
                },
            );
        }
    }

    let mut containers = Vec::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 7 || cols[0].trim().is_empty() || cols[1].trim().is_empty() {
            return (false, Some("Docker 容器清单不完整".into()), Vec::new());
        }
        let id = cols[0].trim().to_string();
        let short_id = id.chars().take(12).collect();
        let stats = stats_map.get(&id);

        containers.push(ContainerInfo {
            id,
            short_id,
            name: cols[1].trim().to_string(),
            image: cols[2].trim().to_string(),
            state: cols[3].trim().to_string(),
            status: cols[4].trim().to_string(),
            ports: cols[5].trim().to_string(),
            created_at: cols[6].trim().to_string(),
            cpu_percent: stats.map(|s| s.cpu_percent.clone()),
            mem_usage: stats.map(|s| s.mem_usage.clone()),
            mem_percent: stats.map(|s| s.mem_percent.clone()),
            net_io: stats.map(|s| s.net_io.clone()),
            block_io: stats.map(|s| s.block_io.clone()),
            pids: stats.map(|s| s.pids.clone()),
        });
    }

    (true, None, containers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const SAMPLE_1: &str = r#"===AEGIS_OS===
Linux prod-node 6.8.0-45-generic x86_64
===AEGIS_UPTIME===
123456.78 234567.89
===AEGIS_CPU===
cpu  1000 100 500 8000 400 0 0 0 0 0
cpu0 500 50 250 4000 200 0 0 0 0 0
cpu1 500 50 250 4000 200 0 0 0 0 0
===AEGIS_LOAD===
0.42 0.35 0.28 1/240 1234
===AEGIS_MEM===
MemTotal:        8000000 kB
MemFree:         1000000 kB
MemAvailable:    3000000 kB
SwapTotal:       2000000 kB
SwapFree:        1500000 kB
===AEGIS_DISK===
Filesystem     1024-blocks     Used Available Capacity Mounted on
/dev/sda1        100000000 45000000  55000000      45% /
tmpfs              4000000      100   3999900       1% /run
===AEGIS_NET===
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0
  eth0: 100000 100 0 0 0 0 0 0 50000 50 0 0 0 0 0 0
===AEGIS_PORTS===
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      511    0.0.0.0:443        0.0.0.0:*         users:(("haproxy",pid=901,fd=7))
udp   UNCONN 0      0      0.0.0.0:53         0.0.0.0:*         users:(("dnsmasq",pid=412,fd=4))
===AEGIS_DOCKER===
DOCKER_OK
abcdef1234567890	nginx-gw	nginx:1.27	running	Up 3 hours	0.0.0.0:80->80/tcp	2026-12-17
1111222233334444	redis-cache	redis:7	exited	Exited (0) 2 hours ago		2026-12-16
===AEGIS_DOCKER_STATS===
abcdef1234567890	1.25%	24.5MiB / 7.6GiB	0.31%	12MB / 8MB	0B / 0B	5
"#;

    const SAMPLE_2: &str = r#"===AEGIS_OS===
Linux prod-node 6.8.0-45-generic x86_64
===AEGIS_UPTIME===
123458.78 234569.89
===AEGIS_CPU===
cpu  1250 100 600 8650 400 0 0 0 0 0
cpu0 625 50 300 4325 200 0 0 0 0 0
cpu1 625 50 300 4325 200 0 0 0 0 0
===AEGIS_LOAD===
0.50 0.36 0.29 2/241 1235
===AEGIS_MEM===
MemTotal:        8000000 kB
MemAvailable:    3000000 kB
SwapTotal:       2000000 kB
SwapFree:        1500000 kB
===AEGIS_DISK===
Filesystem     1024-blocks     Used Available Capacity Mounted on
/dev/sda1        100000000 45000000  55000000      45% /
===AEGIS_NET===
Inter-|   Receive |  Transmit
    lo: 2000 20 0 0 0 0 0 0 2000 20 0 0 0 0 0 0
  eth0: 120000 120 0 0 0 0 0 0 70000 70 0 0 0 0 0 0
===AEGIS_PORTS===
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      511    0.0.0.0:443        0.0.0.0:*         users:(("haproxy",pid=901,fd=7))
===AEGIS_DOCKER===
DOCKER_OK
abcdef1234567890	nginx-gw	nginx:1.27	running	Up 3 hours	0.0.0.0:80->80/tcp	2026-12-17
===AEGIS_DOCKER_STATS===
abcdef1234567890	2.10%	25.0MiB / 7.6GiB	0.32%	13MB / 9MB	0B / 0B	5
"#;

    #[test]
    fn darwin_apfs_excludes_virtual_mounts_and_unavailable_metrics() {
        let raw = r#"===AEGIS_OS===
Darwin 27.4.0 arm64
===AEGIS_CPU===
10
12.5
===AEGIS_MEM===
MemTotal: 16777216 kB
MemAvailable: 8388608 kB
===AEGIS_APFS===
/dev/disk3s1s1
/dev/disk3s5
/dev/disk3s3
===AEGIS_DISK===
Filesystem 1024-blocks Used Available Capacity Mounted on
/dev/disk3s1s1 100000 13520 48000 22% /
devfs 204 204 0 100% /dev
/dev/disk3s5 100000 36000 48000 42% /System/Volumes/Data
/dev/disk3s3 100000 1472 48000 3% /Volumes/Recovery
procfs 204 204 0 100% /proc
sysfs 204 204 0 100% /sys
overlay 204 204 0 100% /var/lib/docker/overlay2/example/merged
/dev/real 200 25 175 12% /Volumes/External Disk
/dev/real 200 25 175 12% /Volumes/External Disk/duplicate
===AEGIS_DOCKER===
DOCKER_NONE"#;
        let (s, _) = parse_sample_output("host", raw, None, "now".into(), Instant::now());
        assert_eq!(s.cpu_percent, Some(12.5));
        assert_eq!(s.cpu_cores, Some(10));
        assert_eq!(s.mem_used_percent, 50.);
        assert_eq!(s.disks.len(), 2);
        assert_eq!(s.disks[0].used_percent, 52.);
        assert_eq!(s.disks[1].mount_point, "/Volumes/External Disk");
        assert_eq!(s.swap_used_kb, None);
        assert_eq!(s.load1, None);
        assert!(s.unavailable.contains_key("temperature_c"));
        assert!(s.unavailable.contains_key("docker"));
        assert!(!s.docker_available && s.docker_error.is_some());
        assert!(crate::monitor::alerts::evaluate(&s).is_empty());
    }

    #[test]
    fn parses_linux_deltas_ports_and_docker() {
        let t0 = Instant::now();
        let (snap1, prev1) =
            parse_sample_output("h1", SAMPLE_1, None, "2026-12-17T00:00:00Z".into(), t0);
        assert_eq!(snap1.cpu_cores, Some(2));
        assert!(snap1.cpu_percent.is_none());
        assert_eq!(snap1.mem_total_kb, 8_000_000);
        assert_eq!(snap1.mem_used_kb, 5_000_000);
        assert_eq!(snap1.mem_used_percent, 62.5);
        assert_eq!(snap1.swap_used_kb, Some(500_000));
        assert_eq!(snap1.swap_used_percent, Some(25.0));
        assert_eq!(snap1.disks.len(), 1);
        assert_eq!(snap1.disks[0].mount_point, "/");
        assert_eq!(snap1.ports.len(), 2);
        assert_eq!(snap1.ports[0].process, "haproxy (pid 901)");
        assert!(snap1.docker_available);
        assert_eq!(snap1.containers.len(), 2);
        assert_eq!(snap1.containers[0].cpu_percent.as_deref(), Some("1.25%"));
        assert!(snap1.containers[1].cpu_percent.is_none());

        // Second sample 2 seconds later -> d_total = 1000, d_idle = 650 => 35% CPU; eth0 = +10000 B/s rx, +10000 B/s tx
        let t1 = t0 + Duration::from_secs(2);
        let (snap2, _) = parse_sample_output(
            "h1",
            SAMPLE_2,
            Some(&prev1),
            "2026-12-17T00:00:02Z".into(),
            t1,
        );
        assert_eq!(snap2.cpu_percent, Some(35.0));
        assert_eq!(snap2.net_rx_bps, Some(10_000.0));
        assert_eq!(snap2.net_tx_bps, Some(10_000.0));
        assert_eq!(snap2.networks.len(), 1);
        assert_eq!(snap2.networks[0].interface, "eth0");
    }

    #[test]
    fn malformed_counters_never_shift_columns_or_trigger_usage() {
        let (cpu, _) = parse_proc_stat("cpu 1 2 ? 4 5 6 7 8 9 10");
        assert!(cpu.is_none());
        let interfaces = parse_net_dev("eth0: ? 2 3 4 5 6 7 8 9 10\neth1: 4 2 ? 4 5 6 7 8 9 10");
        assert!(!interfaces.contains_key("eth0"));
        assert_eq!(interfaces["eth1"].tx_bytes, 9);
        let before = Instant::now();
        let (_, prev) = parse_sample_output("host", SAMPLE_1, None, "a".into(), before);
        let reset = SAMPLE_2
            .replace("120000", "100")
            .replace("1250 100 600 8650", "1 1 1 1");
        let (after, _) = parse_sample_output(
            "host",
            &reset,
            Some(&prev),
            "b".into(),
            before + Duration::from_secs(1),
        );
        assert!(
            after.cpu_percent.is_none() && after.net_rx_bps.is_none() && after.net_tx_bps.is_none()
        );
        assert!(after.unavailable.contains_key("cpu_percent"));
    }

    #[test]
    fn docker_states_keep_connected_and_socket_errors_distinct() {
        use crate::monitor::models::DockerStatus::*;
        for (raw, expected) in [
            ("DOCKER_NONE", NotInstalled),
            ("DOCKER_SOCKET_MISSING", SocketMissing),
            ("DOCKER_PERMISSION_DENIED", PermissionDenied),
            ("DOCKER_DAEMON_UNREACHABLE", DaemonUnreachable),
            ("DOCKER_UNSUPPORTED", Unsupported),
            ("DOCKER_ERR", DaemonUnreachable),
            ("DOCKER_OK", Connected),
            ("DOCKER_OK\ninvalid", Unknown),
            ("", Unknown),
        ] {
            let data = format!("===AEGIS_DOCKER===\n{raw}");
            let (parsed, _) =
                parse_sample_output("fixture", &data, None, "a".into(), Instant::now());
            assert_eq!(parsed.docker_status, expected, "raw={raw}");
            assert_eq!(parsed.docker_available, expected == Connected);
        }
        let (parsed, _) =
            parse_sample_output("fixture", SAMPLE_1, None, "a".into(), Instant::now());
        assert_eq!(parsed.docker_status, Connected);
        let mut old = serde_json::json!(parsed);
        old.as_object_mut().unwrap().remove("docker_status");
        let legacy = serde_json::from_value::<HostSnapshot>(old)
            .unwrap()
            .normalize_cached();
        assert_eq!(legacy.docker_status, Connected);
        // Legacy serialized "available" deserializes to Connected.
        let mut legacy_avail = serde_json::json!(parsed);
        legacy_avail["docker_status"] = serde_json::json!("available");
        assert_eq!(
            serde_json::from_value::<HostSnapshot>(legacy_avail)
                .unwrap()
                .docker_status,
            Connected
        );
    }

    #[test]
    fn darwin_network_initial_interval_and_adjacent_samples() {
        let start = Instant::now();
        let raw = "===AEGIS_OS===\nDarwin 27 arm64\n===AEGIS_NET_CLOCK===\n100.25\n100.75\n===AEGIS_NET_BASE===\nen0: 4294967296 0 0 0 0 0 0 0 100\n===AEGIS_NET===\nen0: 4294967396 0 0 0 0 0 0 0 300";
        let (first, prev) = parse_sample_output("mac", raw, None, "a".into(), start);
        assert_eq!((first.net_rx_bps, first.net_tx_bps), (Some(200.), Some(400.)));
        let next = raw.replace("4294967396", "4294967496").replace("0 300", "0 600");
        let (second, _) = parse_sample_output("mac", &next, Some(&prev), "b".into(), start + Duration::from_secs(2));
        assert_eq!((second.net_rx_bps, second.net_tx_bps), (Some(50.), Some(150.)));
        for invalid in ["100.24", "100.25", "NaN", ""] {
            let (snap, _) = parse_sample_output("mac", &raw.replace("100.75", invalid), None, "a".into(), start);
            assert!(snap.net_rx_bps.is_none() && snap.net_tx_bps.is_none());
        }
    }

    #[test]
    fn darwin_netstat_address_and_drop_columns_are_optional() {
        let body = MONITOR_SAMPLE_SCRIPT.split_once("mac_net() {").unwrap().1.split_once("\n}").unwrap().0;
        let cmd = body.replace("/usr/sbin/netstat -ibn 2>/dev/null", r#"cat <<'NET' "#);
        let input = "Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll\nen0 1500 <Link#1> ab 1 0 1234 4 0 4567 0\nName Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll Drop\nutun9 1500 <link#2> 1 0 5678 4 0 6789 0 0";
        let out = std::process::Command::new("/bin/sh").args(["-c", &format!("{cmd}\n{input}\nNET\n")]).output().unwrap();
        assert!(out.status.success());
        let counters = parse_net_dev(&String::from_utf8(out.stdout).unwrap());
        assert_eq!((counters["en0"].rx_bytes, counters["utun9"].tx_bytes), (1234, 6789));
    }

    #[test]
    fn docker_connection_reasons_never_echo_stderr() {
        use super::super::models::DockerStatus;
        let body = MONITOR_SAMPLE_SCRIPT.split_once("docker_read()").unwrap().1;
        let script = format!("docker() {{ echo \"$MESSAGE\" >&2; return \"$CODE\"; }}\ndocker_read(){body}");
        for (why, code, marker, expected) in [
            ("permission denied", "1", "DOCKER_PERMISSION_DENIED", DockerStatus::PermissionDenied),
            ("connection refused", "1", "DOCKER_DAEMON_UNREACHABLE", DockerStatus::DaemonUnreachable),
            ("no such file or directory", "1", "DOCKER_SOCKET_MISSING", DockerStatus::SocketMissing),
            ("x509:", "1", "DOCKER_ERR_TLS", DockerStatus::ConnectionFailed),
            ("", "124", "DOCKER_DAEMON_UNREACHABLE", DockerStatus::DaemonUnreachable),
            ("Cannot connect to the Docker daemon", "1", "DOCKER_DAEMON_UNREACHABLE", DockerStatus::DaemonUnreachable),
        ] {
            let out = std::process::Command::new("/bin/sh")
                .args(["-c", &script.replace("command -v timeout", "command -v nonexistent_fixture_timeout")])
                .env("DOCKER_HOST", "unix:///tmp/opslink-nonexistent-docker-sock-305")
                .env("MESSAGE", format!("{why} https://user:canary@example.test"))
                .env("CODE", code).output().unwrap();
            assert!(out.status.success());
            let label = String::from_utf8(out.stdout).unwrap();
            assert_eq!(label.trim(), marker, "why={why}");
            let (_, error, _) = parse_docker(&label, "");
            assert!(DockerStatus::safe_error(error.as_deref()).is_some());
            assert_eq!(DockerStatus::from_sample(Some(false), error.as_deref(), None), expected);
            assert_ne!(expected, DockerStatus::NotInstalled);
        }
        assert!(DockerStatus::safe_error(Some("Docker credential canary")).is_none());

        // Missing docker CLI with an unreadable socket must report permission_denied, never not_installed.
        let sock_path = format!("/tmp/opslink-denied-probe-{}.sock", std::process::id());
        let _ = std::fs::remove_file(&sock_path);
        std::fs::write(&sock_path, b"").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let no_cli_script = format!(
            "docker_read(){}",
            body.replace("command -v docker", "command -v nonexistent_docker_cli_305")
        );
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", &no_cli_script])
            .env("DOCKER_HOST", format!("unix://{sock_path}"))
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&sock_path);
        let marker = String::from_utf8(out.stdout).unwrap();
        let (_, error, _) = parse_docker(&marker, "");
        let status = DockerStatus::from_sample(Some(false), error.as_deref(), None);
        let is_root = std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .is_some_and(|s| s.trim() == "0");
        if !is_root {
            assert_eq!(marker.trim(), "DOCKER_PERMISSION_DENIED");
            assert_eq!(status, DockerStatus::PermissionDenied);
        }
        assert_ne!(status, DockerStatus::NotInstalled);
    }

    #[test]
    fn native_collector_shell_syntax_is_valid_and_compact() {
        let result = std::process::Command::new("/bin/sh")
            .args(["-n", "-c", MONITOR_SAMPLE_SCRIPT])
            .status()
            .unwrap();
        assert!(result.success());
        // Leave room for the base64 forced command, key, host ID and comment.
        assert!(MONITOR_SAMPLE_SCRIPT.len() < 5700);
    }
}
