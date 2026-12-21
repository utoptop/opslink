"""Fixed OpsLink deep SSH diagnostic program (14 audited read-only profiles).

Security invariants:
- Input arrives strictly as structured JSON on stdin; never interpolated into a shell.
- All subprocess calls use fixed argv lists with shell=False and tight timeouts.
- Read-only operations only: never mutates files, signals processes, or writes to HAProxy sockets.
- Sensitive values in configs/logs/cmdlines are redacted prior to returning JSON.
"""

import csv
import datetime
import hashlib
import json
import os
import re
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

BOOT_TIME = None
CLK_TCK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100

SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.:@-]{0,127}$")
SECRET_LINE_RE = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|auth\s+\S+:\S+|authorization\s*:|"
    r"private[_-]?key|bearer\s+[a-z0-9._\-]{8,}|-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----)"
)
SECRET_KV_RE = re.compile(
    r"(?i)(\b(?:password|passwd|secret|token|api_key|apikey|access_key|auth)\b\s*[:=]\s*)(\S+)"
)

MEM_STATUS_FIELDS = {
    "Name",
    "State",
    "PPid",
    "Uid",
    "Threads",
    "VmPeak",
    "VmSize",
    "VmRSS",
    "RssAnon",
    "RssFile",
    "RssShmem",
    "VmData",
    "VmStk",
    "VmSwap",
    "NSpid",
}
SMAPS_FIELDS = {
    "Rss",
    "Pss",
    "Pss_Anon",
    "Pss_File",
    "Pss_Shmem",
    "Shared_Clean",
    "Shared_Dirty",
    "Private_Clean",
    "Private_Dirty",
    "Referenced",
    "Anonymous",
    "Swap",
    "SwapPss",
}
MEMINFO_FIELDS = {
    "MemTotal",
    "MemFree",
    "MemAvailable",
    "Buffers",
    "Cached",
    "SwapCached",
    "Active",
    "Inactive",
    "Active(anon)",
    "Inactive(anon)",
    "Active(file)",
    "Inactive(file)",
    "AnonPages",
    "Mapped",
    "Shmem",
    "Slab",
    "SReclaimable",
    "SUnreclaim",
    "KernelStack",
    "PageTables",
    "SwapTotal",
    "SwapFree",
    "Dirty",
    "Writeback",
}
HAPROXY_INFO_FIELDS = {
    "Name",
    "Version",
    "Release_date",
    "Nbthread",
    "Nbproc",
    "Process_num",
    "Pid",
    "Uptime",
    "Uptime_sec",
    "Memmax_MB",
    "PoolAlloc_MB",
    "PoolUsed_MB",
    "PoolFailed",
    "Ulimit-n",
    "Maxsock",
    "Maxconn",
    "Hard_maxconn",
    "CurrConns",
    "CumConns",
    "CumReq",
    "MaxSslConns",
    "CurrSslConns",
    "CumSslConns",
    "Maxpipes",
    "PipesUsed",
    "PipesFree",
    "ConnRate",
    "ConnRateLimit",
    "MaxConnRate",
    "SessRate",
    "SessRateLimit",
    "MaxSessRate",
    "SslRate",
    "SslRateLimit",
    "MaxSslRate",
    "SslFrontendKeyRate",
    "SslBackendKeyRate",
    "SslCacheLookups",
    "SslCacheMisses",
    "CompressBpsIn",
    "CompressBpsOut",
    "Tasks",
    "Run_queue",
    "Idle_pct",
    "BytesOutRate",
    "TotalBytesOut",
}
HAPROXY_READONLY_CMDS = {
    "info": b"show info\n",
    "pools": b"show pools\n",
    "stat": b"show stat\n",
    "activity": b"show activity\n",
    "table": b"show table\n",
}


class DiagError(Exception):
    def __init__(self, code, message=""):
        super().__init__(message or code)
        self.code = code
        self.message = message or code


def read_text(path, limit=65536):
    try:
        with open(path, "r", errors="replace") as fp:
            return fp.read(limit)
    except OSError:
        return ""


def read_bytes(path, limit=262144):
    try:
        with open(path, "rb") as fp:
            return fp.read(limit)
    except OSError:
        return b""


def run_argv(argv, timeout_secs=8, max_bytes=262144):
    try:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout_secs,
            check=False,
        )
    except FileNotFoundError:
        return None, "", "command_not_found"
    except subprocess.TimeoutExpired:
        return None, "", "command_timeout"
    except OSError as exc:
        return None, "", str(exc)
    out = proc.stdout[:max_bytes].decode("utf-8", errors="replace")
    err = proc.stderr[:32768].decode("utf-8", errors="replace")
    return proc.returncode, out, err


def redact_text(text):
    if not text:
        return text
    out_lines = []
    in_key = False
    for line in text.splitlines():
        if "PRIVATE KEY-----" in line:
            if "BEGIN" in line:
                in_key = True
                out_lines.append("[REDACTED_PRIVATE_KEY]")
            else:
                in_key = False
            continue
        if in_key:
            continue
        if SECRET_LINE_RE.search(line):
            cleaned = SECRET_KV_RE.sub(r"\1[REDACTED]", line)
            if cleaned == line:
                # Mask credential-bearing directive while keeping directive name
                parts = line.strip().split(None, 2)
                if len(parts) >= 2:
                    cleaned = f"{parts[0]} {parts[1]} [REDACTED]"
                else:
                    cleaned = "[REDACTED]"
            out_lines.append(cleaned)
        else:
            out_lines.append(line)
    return "\n".join(out_lines)


def get_boot_time():
    global BOOT_TIME
    if BOOT_TIME is not None:
        return BOOT_TIME
    for line in read_text("/proc/stat", 8192).splitlines():
        if line.startswith("btime "):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                BOOT_TIME = int(parts[1])
                return BOOT_TIME
    BOOT_TIME = 0
    return 0


def parse_kv(text, fields):
    pairs = {}
    for line in text.splitlines():
        k, sep, val = line.partition(":")
        if not sep:
            continue
        k = k.strip()
        if k not in fields:
            continue
        val = val.strip()
        m = re.fullmatch(r"(\d+)(?:\s*(?:kB|KB))?", val)
        if m:
            pairs[k] = int(m.group(1))
        else:
            pairs[k] = val[:160]
    return pairs


def proc_identity(pid):
    root = Path("/proc") / str(pid)
    stat_text = read_text(root / "stat", 4096)
    if not stat_text:
        return None
    rparen = stat_text.rfind(") ")
    if rparen < 0:
        return None
    fields = stat_text[rparen + 2 :].split()
    if len(fields) <= 19:
        return None
    try:
        st = root.stat()
        start_ticks = int(fields[19])
        utime = int(fields[11])
        stime = int(fields[12])
        ppid = int(fields[1])
        state = fields[0]
    except (OSError, ValueError):
        return None
    boot = get_boot_time()
    start_epoch = boot + (start_ticks / CLK_TCK) if boot and CLK_TCK else None
    start_iso = (
        datetime.datetime.fromtimestamp(start_epoch, tz=datetime.timezone.utc).isoformat()
        if start_epoch
        else None
    )
    uptime_secs = max(0, int(time.time() - start_epoch)) if start_epoch else None
    return {
        "pid": pid,
        "ppid": ppid,
        "uid": st.st_uid,
        "state": state,
        "start_ticks": start_ticks,
        "start_time_iso": start_iso,
        "uptime_secs": uptime_secs,
        "cpu_ticks": utime + stime,
    }


def read_proc_memory(pid, verify_ident=None):
    ident = proc_identity(pid)
    if not ident:
        return None
    if verify_ident and (
        ident["pid"] != verify_ident["pid"]
        or ident["uid"] != verify_ident["uid"]
        or ident["start_ticks"] != verify_ident["start_ticks"]
    ):
        return None
    root = Path("/proc") / str(pid)
    status = parse_kv(read_text(root / "status", 16384), MEM_STATUS_FIELDS)
    smaps = parse_kv(read_text(root / "smaps_rollup", 8192), SMAPS_FIELDS)
    oom_score_raw = read_text(root / "oom_score", 64).strip()
    oom_adj_raw = read_text(root / "oom_score_adj", 64).strip()
    cmdline_raw = read_bytes(root / "cmdline", 2048).replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
    try:
        fd_count = len(os.listdir(root / "fd"))
    except OSError:
        fd_count = None

    # Re-verify PID did not recycle during reads
    after = proc_identity(pid)
    if not after or after["start_ticks"] != ident["start_ticks"] or after["uid"] != ident["uid"]:
        return None

    uss = None
    if isinstance(smaps.get("Private_Clean"), int) and isinstance(smaps.get("Private_Dirty"), int):
        uss = smaps["Private_Clean"] + smaps["Private_Dirty"]
    shared = None
    if isinstance(smaps.get("Shared_Clean"), int) and isinstance(smaps.get("Shared_Dirty"), int):
        shared = smaps["Shared_Clean"] + smaps["Shared_Dirty"]

    return {
        "pid": pid,
        "ppid": ident["ppid"],
        "uid": ident["uid"],
        "name": status.get("Name", ""),
        "state": ident["state"],
        "threads": status.get("Threads"),
        "start_ticks": ident["start_ticks"],
        "start_time_iso": ident["start_time_iso"],
        "uptime_secs": ident["uptime_secs"],
        "cpu_ticks": ident["cpu_ticks"],
        "fd_count": fd_count,
        "oom_score": int(oom_score_raw) if oom_score_raw.isdigit() else None,
        "oom_score_adj": int(oom_adj_raw) if re.fullmatch(r"-?\d+", oom_adj_raw) else None,
        "cmdline": redact_text(cmdline_raw)[:240],
        "memory_kib": {
            "rss": status.get("VmRSS"),
            "rss_anon": status.get("RssAnon"),
            "rss_file": status.get("RssFile"),
            "rss_shmem": status.get("RssShmem"),
            "vm_size": status.get("VmSize"),
            "vm_swap": status.get("VmSwap"),
            "pss": smaps.get("Pss"),
            "pss_anon": smaps.get("Pss_Anon"),
            "pss_file": smaps.get("Pss_File"),
            "pss_shmem": smaps.get("Pss_Shmem"),
            "uss": uss,
            "shared": shared,
            "private_clean": smaps.get("Private_Clean"),
            "private_dirty": smaps.get("Private_Dirty"),
            "shared_clean": smaps.get("Shared_Clean"),
            "shared_dirty": smaps.get("Shared_Dirty"),
            "anonymous": smaps.get("Anonymous"),
            "swap": smaps.get("Swap"),
            "swap_pss": smaps.get("SwapPss"),
        },
    }


def read_cgroup_memory_for_pid(pid):
    cg_text = read_text(Path("/proc") / str(pid) / "cgroup", 4096)
    if not cg_text:
        return {"available": False, "reason": "proc_cgroup_unreadable"}

    candidates = []
    for line in cg_text.splitlines():
        parts = line.split(":", 2)
        if len(parts) < 3:
            continue
        _, ctrl, rel = parts
        if ctrl == "":
            candidates.append((2, Path("/sys/fs/cgroup"), rel))
        elif "memory" in ctrl.split(","):
            candidates.append((1, Path("/sys/fs/cgroup/memory"), rel))

    for version, base, rel in candidates:
        if not base.exists():
            continue
        try:
            root = (base / rel.lstrip("/")).resolve()
        except OSError:
            continue
        if root != base and base not in root.parents:
            continue
        if not root.exists():
            continue

        result = {
            "available": True,
            "version": version,
            "cgroup_path": rel or "/",
        }
        if version == 2:
            for fname, key in [
                ("memory.current", "current_bytes"),
                ("memory.max", "limit_bytes"),
                ("memory.high", "high_bytes"),
                ("memory.low", "low_bytes"),
                ("memory.peak", "peak_bytes"),
                ("memory.swap.current", "swap_current_bytes"),
                ("memory.swap.max", "swap_max_bytes"),
            ]:
                raw = read_text(root / fname, 128).strip()
                if raw:
                    result[key] = int(raw) if raw.isdigit() else raw
            stat_map = {}
            for sline in read_text(root / "memory.stat", 16384).splitlines():
                sp = sline.split()
                if len(sp) == 2 and sp[1].isdigit():
                    stat_map[sp[0]] = int(sp[1])
            events_map = {}
            for eline in read_text(root / "memory.events", 4096).splitlines():
                ep = eline.split()
                if len(ep) == 2 and ep[1].isdigit():
                    events_map[ep[0]] = int(ep[1])
            psi = read_text(root / "memory.pressure", 512).strip()
            cur = result.get("current_bytes")
            inactive_file = stat_map.get("inactive_file", 0)
            result["working_set_bytes"] = max(0, cur - inactive_file) if isinstance(cur, int) else None
            result["breakdown_bytes"] = {
                "anon": stat_map.get("anon"),
                "file": stat_map.get("file"),
                "active_file": stat_map.get("active_file"),
                "inactive_file": stat_map.get("inactive_file"),
                "active_anon": stat_map.get("active_anon"),
                "inactive_anon": stat_map.get("inactive_anon"),
                "shmem": stat_map.get("shmem"),
                "kernel": stat_map.get("kernel"),
                "slab": stat_map.get("slab"),
                "slab_reclaimable": stat_map.get("slab_reclaimable"),
                "slab_unreclaimable": stat_map.get("slab_unreclaimable"),
                "kernel_stack": stat_map.get("kernel_stack"),
                "pagetables": stat_map.get("pagetables"),
                "sock": stat_map.get("sock"),
                "pgfault": stat_map.get("pgfault"),
                "pgmajfault": stat_map.get("pgmajfault"),
            }
            result["events"] = {
                k: events_map.get(k)
                for k in ("low", "high", "max", "oom", "oom_kill", "oom_group_kill")
                if k in events_map
            }
            result["pressure"] = psi or None
            return result
        else:
            for fname, key in [
                ("memory.usage_in_bytes", "current_bytes"),
                ("memory.limit_in_bytes", "limit_bytes"),
                ("memory.max_usage_in_bytes", "peak_bytes"),
                ("memory.memsw.usage_in_bytes", "memsw_current_bytes"),
                ("memory.memsw.limit_in_bytes", "memsw_limit_bytes"),
                ("memory.kmem.usage_in_bytes", "kernel_bytes"),
                ("memory.failcnt", "failcnt"),
            ]:
                raw = read_text(root / fname, 128).strip()
                if raw:
                    result[key] = int(raw) if raw.isdigit() else raw
            stat_map = {}
            for sline in read_text(root / "memory.stat", 16384).splitlines():
                sp = sline.split()
                if len(sp) == 2 and sp[1].isdigit():
                    stat_map[sp[0]] = int(sp[1])
            oom_ctrl = read_text(root / "memory.oom_control", 1024).strip()
            oom_kill_count = None
            for line in oom_ctrl.splitlines():
                p = line.split()
                if len(p) == 2 and p[0] == "oom_kill" and p[1].isdigit():
                    oom_kill_count = int(p[1])
            cur = result.get("current_bytes")
            inactive_file = stat_map.get("total_inactive_file", stat_map.get("inactive_file", 0))
            result["working_set_bytes"] = max(0, cur - inactive_file) if isinstance(cur, int) else None
            result["swap_current_bytes"] = stat_map.get("total_swap", stat_map.get("swap"))
            result["breakdown_bytes"] = {
                "anon": stat_map.get("total_rss", stat_map.get("rss")),
                "file": stat_map.get("total_cache", stat_map.get("cache")),
                "active_file": stat_map.get("total_active_file", stat_map.get("active_file")),
                "inactive_file": inactive_file,
                "active_anon": stat_map.get("total_active_anon", stat_map.get("active_anon")),
                "inactive_anon": stat_map.get("total_inactive_anon", stat_map.get("inactive_anon")),
                "shmem": stat_map.get("total_shmem", stat_map.get("shmem")),
                "kernel": result.get("kernel_bytes"),
                "pgfault": stat_map.get("total_pgfault", stat_map.get("pgfault")),
                "pgmajfault": stat_map.get("total_pgmajfault", stat_map.get("pgmajfault")),
            }
            result["events"] = {
                "failcnt": result.get("failcnt"),
                "oom_kill": oom_kill_count,
            }
            result["pressure"] = None
            return result

    return {"available": False, "reason": "cgroup_fs_not_found"}


def cpu_ticks_total():
    first = read_text("/proc/stat", 256).splitlines()
    if not first:
        return None
    parts = first[0].split()[1:9]
    if len(parts) < 5:
        return None
    vals = [int(x) for x in parts if x.isdigit()]
    if len(vals) < 5:
        return None
    return sum(vals), vals[3] + vals[4]


def inspect_docker_container(name_or_id):
    if not name_or_id or not SAFE_NAME_RE.fullmatch(name_or_id):
        raise DiagError("invalid_container", f"Invalid container name: {name_or_id}")
    rc, out, err = run_argv(["docker", "inspect", "--type", "container", "--", name_or_id], timeout_secs=8)
    if rc != 0 or not out.strip():
        raise DiagError("container_not_found", err.strip() or f"Container '{name_or_id}' not found")
    arr = json.loads(out)
    if not arr:
        raise DiagError("container_not_found", f"Container '{name_or_id}' not found")
    c = arr[0]
    state = c.get("State") or {}
    cfg = c.get("Config") or {}
    hcfg = c.get("HostConfig") or {}
    net = c.get("NetworkSettings") or {}
    health = state.get("Health") or {}
    mounts = [
        {
            "type": m.get("Type"),
            "source": m.get("Source"),
            "destination": m.get("Destination"),
            "rw": m.get("RW"),
        }
        for m in (c.get("Mounts") or [])[:24]
    ]
    return {
        "id": c.get("Id", ""),
        "short_id": (c.get("Id") or "")[:12],
        "name": (c.get("Name") or "").lstrip("/"),
        "image": cfg.get("Image", ""),
        "cmd": cfg.get("Cmd") or [],
        "entrypoint": cfg.get("Entrypoint") or [],
        "pid": state.get("Pid") or 0,
        "running": bool(state.get("Running")),
        "status": state.get("Status", ""),
        "started_at": state.get("StartedAt", ""),
        "finished_at": state.get("FinishedAt", ""),
        "exit_code": state.get("ExitCode"),
        "oom_killed": bool(state.get("OOMKilled")),
        "restart_count": c.get("RestartCount", 0),
        "health_status": health.get("Status", "none"),
        "health_log": [
            {
                "start": h.get("Start"),
                "exit_code": h.get("ExitCode"),
                "output": redact_text((h.get("Output") or "").strip())[:300],
            }
            for h in (health.get("Log") or [])[-3:]
        ],
        "limits": {
            "memory_bytes": hcfg.get("Memory", 0),
            "memory_swap_bytes": hcfg.get("MemorySwap", 0),
            "memory_reservation_bytes": hcfg.get("MemoryReservation", 0),
            "cpu_quota": hcfg.get("CpuQuota", 0),
            "cpu_period": hcfg.get("CpuPeriod", 0),
            "nano_cpus": hcfg.get("NanoCpus", 0),
            "pids_limit": hcfg.get("PidsLimit"),
        },
        "network_mode": hcfg.get("NetworkMode", ""),
        "ports": list((net.get("Ports") or {}).keys())[:24],
        "mounts": mounts,
    }


def list_docker_containers_basic(all_containers=False):
    argv = ["docker", "ps", "--no-trunc", "--format", "{{json .}}"]
    if all_containers:
        argv.insert(2, "-a")
    rc, out, err = run_argv(argv, timeout_secs=8)
    if rc != 0:
        return None, err.strip() or "docker_unavailable"
    rows = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            rows.append(
                {
                    "id": obj.get("ID", ""),
                    "short_id": (obj.get("ID") or "")[:12],
                    "name": obj.get("Names", ""),
                    "image": obj.get("Image", ""),
                    "state": obj.get("State", ""),
                    "status": obj.get("Status", ""),
                    "ports": obj.get("Ports", ""),
                }
            )
        except json.JSONDecodeError:
            continue
    return rows, None


def container_host_pids(cid, init_pid):
    pids = []
    rc, out, _ = run_argv(["docker", "top", cid, "-eo", "pid"], timeout_secs=6)
    if rc == 0:
        for tok in out.split():
            if tok.isdigit():
                p = int(tok)
                if p > 0 and p not in pids:
                    pids.append(p)
    if init_pid and init_pid > 0 and init_pid not in pids:
        pids.insert(0, init_pid)
    return pids[:24]


def find_service_container(keyword, explicit_name=None):
    if explicit_name:
        return inspect_docker_container(explicit_name)
    rows, _ = list_docker_containers_basic(all_containers=False)
    if not rows:
        return None
    kw = keyword.lower()
    # Prefer exact name match, then substring in name, then substring in image.
    for row in rows:
        if row["name"].lower() == kw:
            return inspect_docker_container(row["id"])
    for row in rows:
        if kw in row["name"].lower():
            return inspect_docker_container(row["id"])
    for row in rows:
        if kw in row["image"].lower():
            return inspect_docker_container(row["id"])
    return None


def compute_series_summary(values_with_time):
    valid = [(t, v) for t, v in values_with_time if isinstance(v, (int, float))]
    n = len(valid)
    if n == 0:
        return {"count": 0}
    ys = sorted(v for _, v in valid)
    mean = sum(ys) / n
    first_v = valid[0][1]
    last_v = valid[-1][1]
    delta = last_v - first_v
    growth_pct = round(100.0 * delta / first_v, 3) if first_v > 0 else None
    slope = None
    if n >= 2:
        t_mean = sum(t for t, _ in valid) / n
        cov = sum((t - t_mean) * (v - mean) for t, v in valid)
        var = sum((t - t_mean) ** 2 for t, _ in valid)
        if var > 0:
            slope = round(cov / var, 4)
    p95_idx = min(n - 1, max(0, (n * 95 + 99) // 100 - 1))
    return {
        "count": n,
        "min": round(ys[0], 2),
        "max": round(ys[-1], 2),
        "mean": round(mean, 2),
        "p95": round(ys[p95_idx], 2),
        "first": round(first_v, 2),
        "last": round(last_v, 2),
        "delta": round(delta, 2),
        "growth_pct": growth_pct,
        "slope_per_sec": slope,
    }


def query_unix_socket_readonly(sock_path, cmd_key):
    if cmd_key not in HAPROXY_READONLY_CMDS:
        raise DiagError("invalid_haproxy_cmd")
    if not sock_path or not os.path.isabs(sock_path):
        return None, "invalid_socket_path"
    try:
        st = os.stat(sock_path)
    except OSError as exc:
        return None, f"socket_stat_failed: {exc.strerror or exc}"
    if not stat.S_ISSOCK(st.st_mode):
        return None, "not_a_unix_socket"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(2.5)
            s.connect(sock_path)
            s.sendall(HAPROXY_READONLY_CMDS[cmd_key])
            s.shutdown(socket.SHUT_WR)
            buf = bytearray()
            while len(buf) < 131072:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
        text = buf.decode("utf-8", errors="replace").strip()
        low = text.lower()
        if not text:
            return None, "empty_response"
        if "unknown command" in low or "permission denied" in low:
            return None, text[:120]
        return text, None
    except OSError as exc:
        return None, f"socket_connect_failed: {exc.strerror or exc}"


def parse_haproxy_pools(text):
    pools = []
    total_line = None
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.lower().startswith("total:"):
            total_line = s
            continue
        # Example: "  - Pool buffer (16384 bytes) : 4120 allocated (67502080 bytes), 4096 used ..."
        m = re.search(
            r"Pool\s+([^\s(]+)\s*\((\d+)\s*bytes\)\s*:\s*(\d+)\s*allocated\s*\((\d+)\s*bytes\),\s*(\d+)\s*used(?:.*?(\d+)\s*failures)?",
            s,
        )
        if m:
            alloc_bytes = int(m.group(4))
            item_bytes = int(m.group(2))
            used_items = int(m.group(5))
            pools.append(
                {
                    "name": m.group(1),
                    "item_bytes": item_bytes,
                    "allocated_items": int(m.group(3)),
                    "allocated_bytes": alloc_bytes,
                    "allocated_mib": round(alloc_bytes / (1024 * 1024), 2),
                    "used_items": used_items,
                    "used_mib": round((used_items * item_bytes) / (1024 * 1024), 2),
                    "failures": int(m.group(6)) if m.group(6) else 0,
                }
            )
    pools.sort(key=lambda x: x["allocated_bytes"], reverse=True)
    return {
        "top_pools": pools[:20],
        "pool_count": len(pools),
        "total_allocated_mib": round(sum(p["allocated_bytes"] for p in pools) / (1024 * 1024), 2),
        "total_summary_line": total_line,
        "raw_excerpt": redact_text(text)[:3200] if not pools else None,
    }


def parse_haproxy_tables(text):
    tables = []
    for line in text.splitlines():
        s = line.strip()
        if not s.startswith("# table:"):
            continue
        # Example: "# table: bk_api, type: ip, size:1048576, used:48210"
        m = re.search(r"#\s*table:\s*([^,]+),\s*type:\s*([^,]+),\s*size:\s*(\d+),\s*used:\s*(\d+)", s)
        if m:
            sz = int(m.group(3))
            used = int(m.group(4))
            tables.append(
                {
                    "name": m.group(1).strip(),
                    "type": m.group(2).strip(),
                    "size": sz,
                    "used": used,
                    "utilization_pct": round(100.0 * used / sz, 2) if sz > 0 else 0.0,
                }
            )
    return {
        "tables": tables[:32],
        "table_count": len(tables),
        "total_entries_used": sum(t["used"] for t in tables),
    }


def parse_haproxy_stats_csv(text):
    cleaned = text.lstrip("# ").strip()
    if not cleaned:
        return []
    keep = (
        "pxname",
        "svname",
        "scur",
        "smax",
        "slim",
        "stot",
        "bin",
        "bout",
        "rate",
        "rate_max",
        "status",
        "ereq",
        "econ",
        "eresp",
        "hrsp_4xx",
        "hrsp_5xx",
        "qcur",
        "qmax",
        "act",
        "bck",
    )
    rows = []
    for row in csv.DictReader(cleaned.splitlines()):
        item = {k: row.get(k) for k in keep if row.get(k) not in (None, "")}
        if item.get("pxname"):
            rows.append(item)
    return rows[:64]


def extract_socket_paths_from_haproxy_cfg(cfg_text):
    paths = []
    for line in cfg_text.splitlines():
        s = line.strip()
        if s.startswith("#"):
            continue
        m = re.match(r"stats\s+socket\s+(\S+)", s)
        if m:
            p = m.group(1).strip("'\"")
            if p.startswith("/") and p not in paths:
                paths.append(p)
    return paths


def resolve_haproxy_context(params, target_cfg):
    """Locates HAProxy (Docker or native), its host PIDs, config path, and runtime socket candidates."""
    explicit_container = params.get("container")
    cinfo = None
    if explicit_container:
        cinfo = inspect_docker_container(explicit_container)
    elif not target_cfg or target_cfg.get("in_container") is not False:
        cinfo = find_service_container("haproxy")

    config_candidates = []
    socket_candidates = []

    if target_cfg:
        if target_cfg.get("config"):
            config_candidates.append(("configured", target_cfg["config"]))
        if target_cfg.get("socket"):
            socket_candidates.append(("configured", target_cfg["socket"]))

    host_pids = []
    container_id = None
    container_name = None
    mode = "native"

    if cinfo and cinfo.get("running"):
        mode = "docker"
        container_id = cinfo["id"]
        container_name = cinfo["name"]
        host_pids = container_host_pids(container_id, cinfo.get("pid", 0))
        init_pid = cinfo.get("pid", 0)
        # Inspect cmdline of container's haproxy processes for `-f <config>`
        for pid in host_pids:
            argv_bytes = read_bytes(Path("/proc") / str(pid) / "cmdline", 4096)
            parts = [p.decode("utf-8", errors="replace") for p in argv_bytes.split(b"\x00") if p]
            for idx, tok in enumerate(parts):
                if tok == "-f" and idx + 1 < len(parts):
                    cpath = parts[idx + 1]
                    if cpath.startswith("/"):
                        config_candidates.append(("container_cmdline", cpath))
        config_candidates.extend(
            [
                ("container_default", "/usr/local/etc/haproxy/haproxy.cfg"),
                ("container_default", "/etc/haproxy/haproxy.cfg"),
            ]
        )
        # Map container config paths to host bind mounts or /proc/<init_pid>/root
        resolved_cfg_path = None
        resolved_cfg_in_container = None
        resolved_cfg_text = ""
        for origin, path in config_candidates:
            # First check host bind mount mapping
            mapped_host = None
            for m in cinfo.get("mounts") or []:
                dst = (m.get("destination") or "").rstrip("/")
                src = (m.get("source") or "").rstrip("/")
                if dst and src and (path == dst or path.startswith(dst + "/")):
                    candidate = src + path[len(dst) :]
                    if os.path.isfile(candidate):
                        mapped_host = candidate
                        break
            if mapped_host:
                resolved_cfg_path = mapped_host
                resolved_cfg_in_container = path
                resolved_cfg_text = read_text(mapped_host, 262144)
                break
            # Next check /proc/<init_pid>/root/<path>
            if init_pid > 0:
                proc_root_path = f"/proc/{init_pid}/root{path}"
                if os.path.isfile(proc_root_path):
                    resolved_cfg_path = proc_root_path
                    resolved_cfg_in_container = path
                    resolved_cfg_text = read_text(proc_root_path, 262144)
                    break
            # Direct host path if operator configured host path
            if origin == "configured" and os.path.isfile(path):
                resolved_cfg_path = path
                resolved_cfg_in_container = path
                resolved_cfg_text = read_text(path, 262144)
                break

        for sp in extract_socket_paths_from_haproxy_cfg(resolved_cfg_text):
            socket_candidates.append(("config", sp))
        socket_candidates.extend(
            [
                ("default", "/run/haproxy/admin.sock"),
                ("default", "/var/run/haproxy/admin.sock"),
                ("default", "/run/haproxy/runtime.sock"),
                ("default", "/var/run/haproxy.sock"),
                ("default", "/tmp/haproxy.sock"),
            ]
        )

        # Build host-reachable socket candidate paths (configured -> bind-mount -> /proc/<pid>/root)
        reachable_sockets = []
        seen_sock = set()
        for origin, sp in socket_candidates:
            if origin == "configured" and os.path.exists(sp) and sp not in seen_sock:
                reachable_sockets.append(sp)
                seen_sock.add(sp)
            for m in cinfo.get("mounts") or []:
                dst = (m.get("destination") or "").rstrip("/")
                src = (m.get("source") or "").rstrip("/")
                if dst and src and (sp == dst or sp.startswith(dst + "/")):
                    cand = src + sp[len(dst) :]
                    if cand not in seen_sock:
                        reachable_sockets.append(cand)
                        seen_sock.add(cand)
            if init_pid > 0:
                pr = f"/proc/{init_pid}/root{sp}"
                if pr not in seen_sock:
                    reachable_sockets.append(pr)
                    seen_sock.add(pr)

        return {
            "mode": mode,
            "container": cinfo,
            "container_id": container_id,
            "container_name": container_name,
            "host_pids": host_pids,
            "config_host_path": resolved_cfg_path,
            "config_container_path": resolved_cfg_in_container,
            "config_text": resolved_cfg_text,
            "socket_candidates": reachable_sockets,
        }

    # Native host HAProxy discovery
    for name in os.listdir("/proc")[:8192]:
        if not name.isdigit():
            continue
        p = int(name)
        comm = read_text(Path("/proc") / name / "comm", 64).strip()
        if comm == "haproxy":
            host_pids.append(p)
            argv_bytes = read_bytes(Path("/proc") / name / "cmdline", 4096)
            parts = [x.decode("utf-8", errors="replace") for x in argv_bytes.split(b"\x00") if x]
            for idx, tok in enumerate(parts):
                if tok == "-f" and idx + 1 < len(parts) and parts[idx + 1].startswith("/"):
                    config_candidates.append(("cmdline", parts[idx + 1]))

    config_candidates.append(("default", "/etc/haproxy/haproxy.cfg"))
    resolved_cfg_path = None
    resolved_cfg_text = ""
    for _, path in config_candidates:
        if os.path.isfile(path):
            resolved_cfg_path = path
            resolved_cfg_text = read_text(path, 262144)
            break

    for sp in extract_socket_paths_from_haproxy_cfg(resolved_cfg_text):
        socket_candidates.append(("config", sp))
    socket_candidates.extend(
        [
            ("default", "/run/haproxy/admin.sock"),
            ("default", "/var/run/haproxy/admin.sock"),
            ("default", "/run/haproxy/runtime.sock"),
            ("default", "/var/run/haproxy.sock"),
        ]
    )
    reachable_sockets = []
    seen = set()
    for _, sp in socket_candidates:
        if sp not in seen:
            reachable_sockets.append(sp)
            seen.add(sp)

    return {
        "mode": "native",
        "container": None,
        "container_id": None,
        "container_name": None,
        "host_pids": sorted(host_pids)[:16],
        "config_host_path": resolved_cfg_path,
        "config_container_path": resolved_cfg_path,
        "config_text": resolved_cfg_text,
        "socket_candidates": reachable_sockets,
    }


def query_haproxy_multi(ctx, cmd_keys):
    active_socket = None
    results = {}
    errors = []
    for sp in ctx["socket_candidates"]:
        text, err = query_unix_socket_readonly(sp, cmd_keys[0])
        if text is not None:
            active_socket = sp
            results[cmd_keys[0]] = text
            for k in cmd_keys[1:]:
                t2, e2 = query_unix_socket_readonly(sp, k)
                if t2 is not None:
                    results[k] = t2
                else:
                    errors.append(f"{k}: {e2}")
            break
        elif err and "No such file" not in err:
            errors.append(f"{sp}: {err}")
    return active_socket, results, errors[:6]


def summarize_ss_connections(port_filter=None, proc_filter=None, state_filter="all"):
    rc, out, err = run_argv(["ss", "-H", "-tanup"], timeout_secs=6)
    sockstat = read_text("/proc/net/sockstat", 2048).strip()
    sockstat6 = read_text("/proc/net/sockstat6", 2048).strip()
    if rc != 0:
        return {
            "ss_available": False,
            "error": err.strip() or "ss_failed",
            "sockstat": sockstat,
            "sockstat6": sockstat6,
        }
    state_counts = {}
    local_port_counts = {}
    remote_ip_counts = {}
    listening = []
    samples = []
    pf = proc_filter.lower() if proc_filter else None
    sf = (state_filter or "all").lower()

    for line in out.splitlines():
        cols = line.split(None, 6)
        if len(cols) < 6:
            continue
        proto, st_name, recv_q, send_q, local_addr, peer_addr = cols[:6]
        proc_col = cols[6] if len(cols) > 6 else ""
        st_lower = st_name.lower().replace("-", "_")
        if sf != "all":
            if sf == "established" and st_lower != "estab":
                continue
            elif sf == "listen" and st_lower != "listen":
                continue
            elif sf == "time_wait" and st_lower != "time_wait":
                continue
            elif sf == "close_wait" and st_lower != "close_wait":
                continue
        if port_filter is not None:
            pstr = f":{port_filter}"
            if not (local_addr.endswith(pstr) or peer_addr.endswith(pstr)):
                continue
        if pf and pf not in proc_col.lower():
            continue

        state_counts[st_name] = state_counts.get(st_name, 0) + 1
        if ":" in local_addr:
            lport = local_addr.rsplit(":", 1)[1]
            local_port_counts[lport] = local_port_counts.get(lport, 0) + 1
        if st_name == "LISTEN":
            if len(listening) < 40:
                listening.append(
                    {
                        "proto": proto,
                        "local": local_addr,
                        "process": redact_text(proc_col)[:120],
                    }
                )
        else:
            if ":" in peer_addr:
                rip = peer_addr.rsplit(":", 1)[0].strip("[]")
                if rip not in ("*", "0.0.0.0", "::"):
                    remote_ip_counts[rip] = remote_ip_counts.get(rip, 0) + 1
            if len(samples) < 30:
                samples.append(
                    {
                        "proto": proto,
                        "state": st_name,
                        "recv_q": recv_q,
                        "send_q": send_q,
                        "local": local_addr,
                        "peer": peer_addr,
                        "process": redact_text(proc_col)[:100],
                    }
                )

    top_ports = sorted(local_port_counts.items(), key=lambda kv: kv[1], reverse=True)[:15]
    top_peers = sorted(remote_ip_counts.items(), key=lambda kv: kv[1], reverse=True)[:15]
    return {
        "ss_available": True,
        "total_matched": sum(state_counts.values()),
        "state_counts": state_counts,
        "listening": listening,
        "top_local_ports": [{"port": p, "count": c} for p, c in top_ports],
        "top_remote_peers": [{"ip": ip, "count": c} for ip, c in top_peers],
        "connection_sample": samples,
        "sockstat": sockstat,
        "sockstat6": sockstat6,
    }


# ==================== 14 AUDITED DIAGNOSTIC PROFILES ====================


def profile_system_health(params):
    sample_count = max(1, min(5, int(params.get("sample_count", 1))))
    interval = max(1, min(3, int(params.get("interval_secs", 1))))

    t0 = cpu_ticks_total()
    samples = []
    if sample_count == 1:
        time.sleep(0.25)
    for i in range(sample_count):
        if i > 0:
            time.sleep(interval)
        t1 = cpu_ticks_total()
        cpu_pct = None
        if t0 and t1 and t1[0] > t0[0]:
            cpu_pct = round(100.0 * (1.0 - (t1[1] - t0[1]) / (t1[0] - t0[0])), 2)
        t0 = t1
        mem = parse_kv(read_text("/proc/meminfo", 8192), MEMINFO_FIELDS)
        total = mem.get("MemTotal", 0)
        avail = mem.get("MemAvailable", mem.get("MemFree", 0))
        used = max(0, total - avail)
        samples.append(
            {
                "time": round(time.time(), 2),
                "cpu_percent": cpu_pct,
                "mem_used_kib": used,
                "mem_used_percent": round(100.0 * used / total, 2) if total else None,
            }
        )

    meminfo = parse_kv(read_text("/proc/meminfo", 8192), MEMINFO_FIELDS)
    load = read_text("/proc/loadavg", 128).split()
    uptime_raw = read_text("/proc/uptime", 128).split()
    file_nr = read_text("/proc/sys/fs/file-nr", 128).split()
    os_release = read_text("/etc/os-release", 2048)
    pretty_os = ""
    for line in os_release.splitlines():
        if line.startswith("PRETTY_NAME="):
            pretty_os = line.split("=", 1)[1].strip().strip('"')
            break

    zombies = 0
    total_procs = 0
    for name in os.listdir("/proc")[:8192]:
        if not name.isdigit():
            continue
        total_procs += 1
        st = read_text(Path("/proc") / name / "stat", 256)
        rp = st.rfind(") ")
        if rp >= 0 and st[rp + 2 : rp + 3] == "Z":
            zombies += 1

    rc, failed_out, _ = run_argv(["systemctl", "--failed", "--no-legend", "--no-pager"], timeout_secs=5)
    failed_units = [ln.strip() for ln in failed_out.splitlines() if ln.strip()][:20] if rc == 0 else []

    return {
        "hostname": socket.gethostname(),
        "os": pretty_os,
        "kernel": " ".join(os.uname()[:3]),
        "cpu_cores": os.cpu_count(),
        "uptime_secs": int(float(uptime_raw[0])) if uptime_raw else None,
        "load_avg": [float(x) for x in load[:3]] if len(load) >= 3 else [],
        "memory_kib": meminfo,
        "pressure": {
            "cpu": read_text("/proc/pressure/cpu", 512).strip() or None,
            "memory": read_text("/proc/pressure/memory", 512).strip() or None,
            "io": read_text("/proc/pressure/io", 512).strip() or None,
        },
        "file_descriptors": {
            "allocated": int(file_nr[0]) if len(file_nr) >= 1 and file_nr[0].isdigit() else None,
            "max": int(file_nr[2]) if len(file_nr) >= 3 and file_nr[2].isdigit() else None,
        },
        "processes_total": total_procs,
        "zombie_processes": zombies,
        "failed_systemd_units": failed_units,
        "samples": samples,
    }


def profile_process_resources(params):
    sort_by = params.get("sort_by", "rss")
    limit = max(1, min(30, int(params.get("limit", 15))))
    name_filter = (params.get("name_filter") or "").strip().lower()

    procs = []
    for name in os.listdir("/proc")[:8192]:
        if not name.isdigit():
            continue
        pid = int(name)
        ident = proc_identity(pid)
        if not ident:
            continue
        status = parse_kv(read_text(Path("/proc") / name / "status", 8192), MEM_STATUS_FIELDS)
        pname = str(status.get("Name", ""))
        cmdline = redact_text(
            read_bytes(Path("/proc") / name / "cmdline", 1024).replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        )[:180]
        if name_filter and name_filter not in pname.lower() and name_filter not in cmdline.lower():
            continue
        try:
            fd_cnt = len(os.listdir(Path("/proc") / name / "fd"))
        except OSError:
            fd_cnt = None
        procs.append(
            {
                "pid": pid,
                "ppid": ident["ppid"],
                "uid": ident["uid"],
                "name": pname,
                "state": ident["state"],
                "threads": status.get("Threads") or 1,
                "vm_rss_kib": status.get("VmRSS") or 0,
                "rss_anon_kib": status.get("RssAnon"),
                "rss_file_kib": status.get("RssFile"),
                "vm_swap_kib": status.get("VmSwap") or 0,
                "cpu_ticks": ident["cpu_ticks"],
                "fd_count": fd_cnt,
                "start_ticks": ident["start_ticks"],
                "start_time_iso": ident["start_time_iso"],
                "uptime_secs": ident["uptime_secs"],
                "cmdline": cmdline,
            }
        )

    key_map = {
        "rss": lambda p: p["vm_rss_kib"],
        "cpu": lambda p: p["cpu_ticks"],
        "threads": lambda p: p["threads"],
        "fds": lambda p: p["fd_count"] or 0,
    }
    procs.sort(key=key_map.get(sort_by, key_map["rss"]), reverse=True)
    return {
        "sort_by": sort_by,
        "total_scanned": len(procs),
        "processes": procs[:limit],
    }


def profile_process_memory(params):
    pid_arg = params.get("pid")
    proc_name = (params.get("process_name") or "").strip().lower()
    container_arg = params.get("container")
    sample_count = max(1, min(5, int(params.get("sample_count", 1))))
    interval = max(1, min(3, int(params.get("interval_secs", 1))))

    target_pids = []
    source = "pid"
    if isinstance(pid_arg, int) and 0 < pid_arg <= 4194304:
        target_pids = [pid_arg]
    elif container_arg:
        source = f"container:{container_arg}"
        cinfo = inspect_docker_container(container_arg)
        target_pids = container_host_pids(cinfo["id"], cinfo.get("pid", 0))
    elif proc_name:
        source = f"process_name:{proc_name}"
        for name in os.listdir("/proc")[:8192]:
            if not name.isdigit():
                continue
            comm = read_text(Path("/proc") / name / "comm", 64).strip().lower()
            if proc_name in comm:
                target_pids.append(int(name))
        target_pids = target_pids[:12]
    else:
        source = "top_rss"
        top_list = profile_process_resources({"sort_by": "rss", "limit": 8})["processes"]
        target_pids = [p["pid"] for p in top_list]

    if not target_pids:
        raise DiagError("process_not_found", f"No matching processes found ({source})")

    initial = [read_proc_memory(p) for p in target_pids]
    initial = [x for x in initial if x is not None]
    if not initial:
        raise DiagError("process_unreadable", "Target processes exited or /proc unreadable")

    samples = []
    for i in range(sample_count):
        if i > 0:
            time.sleep(interval)
        snap_procs = [read_proc_memory(p["pid"]) for p in initial]
        snap_procs = [x for x in snap_procs if x is not None]
        total_rss = sum((x["memory_kib"]["rss"] or 0) for x in snap_procs)
        total_pss = sum((x["memory_kib"]["pss"] or 0) for x in snap_procs)
        samples.append(
            {
                "time": round(time.time(), 2),
                "process_count": len(snap_procs),
                "total_rss_kib": total_rss,
                "total_pss_kib": total_pss if any(x["memory_kib"]["pss"] is not None for x in snap_procs) else None,
            }
        )

    return {
        "source": source,
        "processes": initial,
        "samples": samples,
        "rss_summary_kib": compute_series_summary([(s["time"], s["total_rss_kib"]) for s in samples]),
    }


def profile_docker_memory(params):
    container_arg = params.get("container")
    sample_count = max(1, min(6, int(params.get("sample_count", 1))))
    interval = max(1, min(5, int(params.get("interval_secs", 2))))

    if not container_arg:
        # Fleet-wide container memory ranking on this host
        rc, out, err = run_argv(
            ["docker", "stats", "--no-stream", "--format", "{{json .}}"],
            timeout_secs=10,
        )
        if rc != 0:
            raise DiagError("docker_unavailable", err.strip() or "docker stats failed")
        items = []
        for line in out.splitlines():
            if not line.strip():
                continue
            try:
                st = json.loads(line)
                items.append(
                    {
                        "id": st.get("ID"),
                        "name": st.get("Name"),
                        "cpu_perc": st.get("CPUPerc"),
                        "mem_usage": st.get("MemUsage"),
                        "mem_perc": st.get("MemPerc"),
                        "net_io": st.get("NetIO"),
                        "block_io": st.get("BlockIO"),
                        "pids": st.get("PIDs"),
                    }
                )
            except json.JSONDecodeError:
                continue
        return {"scope": "all_running_containers", "containers": items}

    cinfo = inspect_docker_container(container_arg)
    if not cinfo["running"]:
        return {
            "container": cinfo,
            "running": False,
            "cgroup": None,
            "processes": [],
            "samples": [],
        }

    pids = container_host_pids(cinfo["id"], cinfo["pid"])
    cg = read_cgroup_memory_for_pid(cinfo["pid"]) if cinfo["pid"] > 0 else {"available": False}
    procs = [read_proc_memory(p) for p in pids[:12]]
    procs = [x for x in procs if x is not None]
    procs.sort(key=lambda x: x["memory_kib"]["rss"] or 0, reverse=True)

    rc, stats_out, _ = run_argv(
        ["docker", "stats", "--no-stream", "--format", "{{json .}}", "--", cinfo["id"]],
        timeout_secs=8,
    )
    docker_stats = None
    if rc == 0 and stats_out.strip():
        try:
            docker_stats = json.loads(stats_out.splitlines()[0])
        except json.JSONDecodeError:
            docker_stats = None

    samples = []
    for i in range(sample_count):
        if i > 0:
            time.sleep(interval)
        c_now = inspect_docker_container(cinfo["id"])
        cg_now = read_cgroup_memory_for_pid(c_now["pid"]) if c_now["pid"] > 0 else {"available": False}
        pids_now = container_host_pids(c_now["id"], c_now["pid"])
        p_now = [read_proc_memory(p) for p in pids_now[:10]]
        p_now = [x for x in p_now if x is not None]
        cur_bytes = cg_now.get("current_bytes")
        ws_bytes = cg_now.get("working_set_bytes")
        total_rss = sum((x["memory_kib"]["rss"] or 0) for x in p_now)
        total_pss = sum((x["memory_kib"]["pss"] or 0) for x in p_now)
        samples.append(
            {
                "time": round(time.time(), 2),
                "container_id": c_now["id"],
                "started_at": c_now["started_at"],
                "oom_killed": c_now["oom_killed"],
                "cgroup_current_kib": round(cur_bytes / 1024.0, 2) if isinstance(cur_bytes, int) else None,
                "cgroup_working_set_kib": round(ws_bytes / 1024.0, 2) if isinstance(ws_bytes, int) else None,
                "process_rss_sum_kib": total_rss,
                "process_pss_sum_kib": total_pss if any(x["memory_kib"]["pss"] is not None for x in p_now) else None,
            }
        )

    return {
        "container": cinfo,
        "docker_stats": docker_stats,
        "cgroup": cg,
        "processes": procs,
        "samples": samples,
        "cgroup_sample_summary_kib": compute_series_summary(
            [(s["time"], s["cgroup_current_kib"]) for s in samples]
        ),
        "rss_sample_summary_kib": compute_series_summary(
            [(s["time"], s["process_rss_sum_kib"]) for s in samples]
        ),
    }


def profile_docker_health(params):
    container_arg = params.get("container")
    if container_arg:
        cinfo = inspect_docker_container(container_arg)
        _, log_out, log_err = run_argv(
            ["docker", "logs", "--tail", "40", "--timestamps", "--", cinfo["id"]],
            timeout_secs=6,
        )
        combined_logs = redact_text((log_out + "\n" + log_err).strip())
        err_lines = [
            ln
            for ln in combined_logs.splitlines()
            if re.search(r"\b(error|fatal|panic|oom|killed|warn|crit|emerg|alert)\b", ln, re.I)
        ][-15:]
        return {
            "container": cinfo,
            "recent_error_lines": err_lines,
        }

    rows, err = list_docker_containers_basic(all_containers=True)
    if rows is None:
        raise DiagError("docker_unavailable", err)
    details = []
    for row in rows[:24]:
        try:
            details.append(inspect_docker_container(row["id"]))
        except DiagError:
            details.append(row)
    return {
        "total_containers": len(rows),
        "containers": details,
    }


def profile_cgroup_memory(params):
    container_arg = params.get("container")
    pid_arg = params.get("pid")
    target_pid = None
    meta = {}

    if container_arg:
        cinfo = inspect_docker_container(container_arg)
        target_pid = cinfo.get("pid")
        meta = {
            "container_id": cinfo["id"],
            "container_name": cinfo["name"],
            "started_at": cinfo["started_at"],
            "oom_killed": cinfo["oom_killed"],
            "limits": cinfo["limits"],
        }
    elif isinstance(pid_arg, int) and 0 < pid_arg <= 4194304:
        target_pid = pid_arg
        meta = {"pid": target_pid}
    else:
        target_pid = 1
        meta = {"scope": "host_root_cgroup", "pid": 1}

    if not target_pid or target_pid <= 0:
        raise DiagError("pid_unavailable", "Target container is not running or PID unavailable")

    cg = read_cgroup_memory_for_pid(target_pid)
    proc_mem = read_proc_memory(target_pid)
    return {
        "target": meta,
        "cgroup": cg,
        "init_process": proc_mem,
    }


def profile_network_connections(params):
    port = params.get("port")
    if port is not None:
        port = int(port)
        if not (1 <= port <= 65535):
            raise DiagError("invalid_port")
    proc = (params.get("process") or "").strip() or None
    state = (params.get("state") or "all").strip().lower()
    return summarize_ss_connections(port_filter=port, proc_filter=proc, state_filter=state)


def profile_disk_usage(params):
    rc1, df_out, _ = run_argv(["df", "-PT"], timeout_secs=6)
    rc2, dfi_out, _ = run_argv(["df", "-Pi"], timeout_secs=6)
    mounts = []
    inode_by_mount = {}
    if rc2 == 0:
        for line in dfi_out.splitlines()[1:]:
            cols = line.split()
            if len(cols) >= 6:
                inode_by_mount[cols[5]] = {
                    "inodes_total": cols[1],
                    "inodes_used": cols[2],
                    "inodes_used_pct": cols[4],
                }
    if rc1 == 0:
        for line in df_out.splitlines()[1:]:
            cols = line.split()
            if len(cols) < 7:
                continue
            fs, fstype, total_k, used_k, avail_k, pct, mp = cols[:7]
            if fstype in ("tmpfs", "devtmpfs", "squashfs", "overlay") or "/overlay2/" in mp:
                continue
            item = {
                "filesystem": fs,
                "fstype": fstype,
                "mount": mp,
                "total_gib": round(int(total_k) / (1024 * 1024), 2) if total_k.isdigit() else None,
                "used_gib": round(int(used_k) / (1024 * 1024), 2) if used_k.isdigit() else None,
                "avail_gib": round(int(avail_k) / (1024 * 1024), 2) if avail_k.isdigit() else None,
                "used_pct": pct,
            }
            if mp in inode_by_mount:
                item.update(inode_by_mount[mp])
            mounts.append(item)

    rc_ddf, ddf_out, _ = run_argv(["docker", "system", "df", "--format", "{{json .}}"], timeout_secs=6)
    docker_df = []
    if rc_ddf == 0:
        for line in ddf_out.splitlines():
            if line.strip():
                try:
                    docker_df.append(json.loads(line))
                except json.JSONDecodeError:
                    pass

    return {
        "mounts": mounts,
        "docker_disk_usage": docker_df,
    }


def profile_system_logs(params):
    unit = (params.get("unit") or "").strip()
    priority = (params.get("priority") or "").strip().lower()
    since_mins = max(5, min(1440, int(params.get("since_minutes", 60))))
    lines = max(10, min(200, int(params.get("lines", 80))))
    kernel_only = bool(params.get("kernel_only", False))

    argv = ["journalctl", "--no-pager", "-n", str(lines), "--since", f"{since_mins} minutes ago"]
    if kernel_only:
        argv.append("-k")
    if unit:
        if not SAFE_NAME_RE.fullmatch(unit):
            raise DiagError("invalid_unit")
        argv.extend(["-u", unit])
    if priority in ("emerg", "alert", "crit", "err", "warning", "notice", "info"):
        argv.extend(["-p", priority])

    rc, out, err = run_argv(argv, timeout_secs=8)
    if rc == 0:
        text = redact_text(out)
        return {
            "source": "journalctl",
            "lines": len(text.splitlines()),
            "output": text[:28000],
        }

    # Fallback to standard syslog files when journald is unavailable
    for path in ("/var/log/syslog", "/var/log/messages"):
        if os.path.isfile(path):
            raw = read_text(path, 131072)
            tail = "\n".join(raw.splitlines()[-lines:])
            return {
                "source": path,
                "lines": len(tail.splitlines()),
                "output": redact_text(tail)[:28000],
            }

    return {"source": "unavailable", "error": err.strip() or "journalctl_unavailable", "output": ""}


def profile_oom_analysis(params):
    lines = max(10, min(200, int(params.get("lines", 100))))
    oom_events = []

    rc_d, dmesg_out, _ = run_argv(["dmesg", "-T"], timeout_secs=6)
    if rc_d != 0:
        rc_d, dmesg_out, _ = run_argv(["dmesg"], timeout_secs=6)
    if rc_d == 0:
        for ln in dmesg_out.splitlines():
            if re.search(r"out of memory|killed process|oom-kill|oom_reaper|memory cgroup out of memory", ln, re.I):
                oom_events.append(redact_text(ln))

    rc_j, j_out, _ = run_argv(["journalctl", "-k", "--no-pager", "-n", str(lines)], timeout_secs=6)
    if rc_j == 0:
        for ln in j_out.splitlines():
            if re.search(r"out of memory|killed process|oom-kill|oom_reaper", ln, re.I):
                cleaned = redact_text(ln)
                if cleaned not in oom_events:
                    oom_events.append(cleaned)

    # Containers with OOMKilled or ExitCode 137
    oom_containers = []
    rows, _ = list_docker_containers_basic(all_containers=True)
    for row in (rows or [])[:32]:
        try:
            ci = inspect_docker_container(row["id"])
            if ci["oom_killed"] or ci["exit_code"] == 137:
                oom_containers.append(
                    {
                        "name": ci["name"],
                        "short_id": ci["short_id"],
                        "oom_killed": ci["oom_killed"],
                        "exit_code": ci["exit_code"],
                        "restart_count": ci["restart_count"],
                        "memory_limit_bytes": ci["limits"]["memory_bytes"],
                        "started_at": ci["started_at"],
                    }
                )
        except DiagError:
            pass

    # Top processes by oom_score
    scores = []
    for name in os.listdir("/proc")[:8192]:
        if not name.isdigit():
            continue
        sc = read_text(Path("/proc") / name / "oom_score", 32).strip()
        if sc.isdigit() and int(sc) > 0:
            st = parse_kv(read_text(Path("/proc") / name / "status", 4096), {"Name", "VmRSS"})
            scores.append(
                {
                    "pid": int(name),
                    "name": st.get("Name", ""),
                    "oom_score": int(sc),
                    "vm_rss_kib": st.get("VmRSS"),
                }
            )
    scores.sort(key=lambda x: x["oom_score"], reverse=True)

    vmstat = {}
    for ln in read_text("/proc/vmstat", 16384).splitlines():
        p = ln.split()
        if len(p) == 2 and p[1].isdigit() and (
            p[0] == "oom_kill" or p[0].startswith(("pgscan_", "allocstall_", "pswp"))
        ):
            vmstat[p[0]] = int(p[1])

    return {
        "oom_event_count": len(oom_events),
        "oom_events": oom_events[-lines:],
        "oom_containers": oom_containers,
        "top_oom_score_processes": scores[:12],
        "vmstat_reclaim": vmstat,
    }


def profile_haproxy_memory(params, target_cfg):
    sample_count = max(1, min(6, int(params.get("sample_count", 2))))
    interval = max(1, min(5, int(params.get("interval_secs", 2))))
    ctx = resolve_haproxy_context(params, target_cfg)

    if not ctx["host_pids"] and not ctx["container"]:
        raise DiagError("haproxy_not_found", "No running HAProxy container or native haproxy process found")

    procs = [read_proc_memory(p) for p in ctx["host_pids"]]
    procs = [x for x in procs if x is not None]
    procs.sort(key=lambda x: x["memory_kib"]["rss"] or 0, reverse=True)

    cg_pid = ctx["container"]["pid"] if ctx["container"] else (ctx["host_pids"][0] if ctx["host_pids"] else None)
    cgroup_data = read_cgroup_memory_for_pid(cg_pid) if cg_pid else {"available": False}

    sock_used, sock_out, sock_errs = query_haproxy_multi(ctx, ["info", "pools", "table"])
    info_parsed = parse_kv(sock_out.get("info", ""), HAPROXY_INFO_FIELDS) if "info" in sock_out else None
    pools_parsed = parse_haproxy_pools(sock_out["pools"]) if "pools" in sock_out else None
    tables_parsed = parse_haproxy_tables(sock_out["table"]) if "table" in sock_out else None

    samples = []
    for i in range(sample_count):
        if i > 0:
            time.sleep(interval)
        p_now = [read_proc_memory(p) for p in ctx["host_pids"]]
        p_now = [x for x in p_now if x is not None]
        cg_now = read_cgroup_memory_for_pid(cg_pid) if cg_pid else {}
        cur_bytes = cg_now.get("current_bytes")
        ws_bytes = cg_now.get("working_set_bytes")
        rss_sum = sum((x["memory_kib"]["rss"] or 0) for x in p_now)
        pss_vals = [x["memory_kib"]["pss"] for x in p_now if x["memory_kib"]["pss"] is not None]
        row = {
            "time": round(time.time(), 2),
            "process_rss_sum_kib": rss_sum,
            "process_pss_sum_kib": sum(pss_vals) if pss_vals else None,
            "cgroup_current_kib": round(cur_bytes / 1024.0, 2) if isinstance(cur_bytes, int) else None,
            "cgroup_working_set_kib": round(ws_bytes / 1024.0, 2) if isinstance(ws_bytes, int) else None,
        }
        if sock_used:
            t_info, _ = query_unix_socket_readonly(sock_used, "info")
            if t_info:
                pi = parse_kv(t_info, HAPROXY_INFO_FIELDS)
                row["curr_conns"] = pi.get("CurrConns")
                row["conn_rate"] = pi.get("ConnRate")
                row["curr_ssl_conns"] = pi.get("CurrSslConns")
                row["pool_alloc_mb"] = pi.get("PoolAlloc_MB")
                row["pool_used_mb"] = pi.get("PoolUsed_MB")
        samples.append(row)

    return {
        "deployment_mode": ctx["mode"],
        "container": ctx["container"],
        "processes": procs,
        "cgroup": cgroup_data,
        "runtime_socket_available": sock_used is not None,
        "runtime_socket_errors": sock_errs if sock_used is None else [],
        "haproxy_info": info_parsed,
        "memory_pools": pools_parsed,
        "stick_tables": tables_parsed,
        "samples": samples,
        "rss_sample_summary_kib": compute_series_summary([(s["time"], s["process_rss_sum_kib"]) for s in samples]),
        "cgroup_sample_summary_kib": compute_series_summary([(s["time"], s["cgroup_current_kib"]) for s in samples]),
    }


def profile_haproxy_runtime(params, target_cfg):
    ctx = resolve_haproxy_context(params, target_cfg)
    if not ctx["host_pids"] and not ctx["container"]:
        raise DiagError("haproxy_not_found", "No running HAProxy container or native haproxy process found")

    sock_used, sock_out, sock_errs = query_haproxy_multi(ctx, ["info", "stat", "pools", "table", "activity"])
    info_parsed = parse_kv(sock_out.get("info", ""), HAPROXY_INFO_FIELDS) if "info" in sock_out else None
    stats_rows = parse_haproxy_stats_csv(sock_out["stat"]) if "stat" in sock_out else []
    pools_parsed = parse_haproxy_pools(sock_out["pools"]) if "pools" in sock_out else None
    tables_parsed = parse_haproxy_tables(sock_out["table"]) if "table" in sock_out else None
    activity_excerpt = redact_text(sock_out["activity"])[:2400] if "activity" in sock_out else None

    ssl_summary = None
    if info_parsed:
        ssl_summary = {
            "curr_ssl_conns": info_parsed.get("CurrSslConns"),
            "cum_ssl_conns": info_parsed.get("CumSslConns"),
            "max_ssl_conns": info_parsed.get("MaxSslConns"),
            "ssl_rate": info_parsed.get("SslRate"),
            "max_ssl_rate": info_parsed.get("MaxSslRate"),
            "ssl_cache_lookups": info_parsed.get("SslCacheLookups"),
            "ssl_cache_misses": info_parsed.get("SslCacheMisses"),
            "ssl_frontend_key_rate": info_parsed.get("SslFrontendKeyRate"),
            "ssl_backend_key_rate": info_parsed.get("SslBackendKeyRate"),
        }

    # Always include actual host TCP socket view for haproxy processes as independent verification.
    tcp_summary = summarize_ss_connections(proc_filter="haproxy")

    return {
        "deployment_mode": ctx["mode"],
        "container_name": ctx["container_name"],
        "host_pids": ctx["host_pids"],
        "runtime_socket_available": sock_used is not None,
        "runtime_socket_errors": sock_errs if sock_used is None else [],
        "info": info_parsed,
        "ssl": ssl_summary,
        "pools": pools_parsed,
        "stick_tables": tables_parsed,
        "stats_summary": stats_rows,
        "activity_excerpt": activity_excerpt,
        "host_tcp_connections": tcp_summary,
    }


def profile_haproxy_config(params, target_cfg):
    validate = bool(params.get("validate", True))
    ctx = resolve_haproxy_context(params, target_cfg)
    cfg_text = ctx["config_text"]
    if not cfg_text:
        raise DiagError("config_not_found", "HAProxy configuration file could not be located or read")

    sha256 = hashlib.sha256(cfg_text.encode("utf-8", errors="replace")).hexdigest()
    redacted = redact_text(cfg_text)

    tuning_directives = []
    stick_tables = []
    ssl_directives = []
    frontends = []
    backends = []
    listens = []
    current_section = ""

    for lineno, raw_line in enumerate(redacted.splitlines(), 1):
        s = raw_line.strip()
        if not s or s.startswith("#"):
            continue
        low = s.lower()
        if low.startswith("frontend "):
            current_section = s
            frontends.append({"line": lineno, "name": s.split(None, 1)[1]})
        elif low.startswith("backend "):
            current_section = s
            backends.append({"line": lineno, "name": s.split(None, 1)[1]})
        elif low.startswith("listen "):
            current_section = s
            listens.append({"line": lineno, "name": s.split(None, 1)[1]})
        elif low.startswith(("global", "defaults")):
            current_section = low.split()[0]

        if re.match(
            r"^(maxconn|nbthread|nbproc|tune\.\S+|timeout\s+\S+|stats\s+socket|option\s+http-keep-alive|option\s+splice)",
            low,
        ):
            tuning_directives.append({"line": lineno, "section": current_section, "directive": s})
        if "stick-table" in low:
            stick_tables.append({"line": lineno, "section": current_section, "directive": s})
        if re.match(r"^(ssl-default-|tune\.ssl\.|ca-base|crt-base)", low):
            ssl_directives.append({"line": lineno, "section": current_section, "directive": s})

    validation = {"checked": False}
    if validate:
        if ctx["mode"] == "docker" and ctx["container_id"] and ctx["config_container_path"]:
            rc, out, err = run_argv(
                ["docker", "exec", ctx["container_id"], "haproxy", "-c", "-f", ctx["config_container_path"]],
                timeout_secs=8,
            )
        elif ctx["config_host_path"]:
            rc, out, err = run_argv(["haproxy", "-c", "-f", ctx["config_host_path"]], timeout_secs=8)
        else:
            rc, out, err = None, "", "haproxy_binary_unavailable"
        validation = {
            "checked": rc is not None,
            "valid": rc == 0,
            "exit_code": rc,
            "output": redact_text((out + "\n" + err).strip())[:1600],
        }

    return {
        "deployment_mode": ctx["mode"],
        "container_name": ctx["container_name"],
        "config_path": ctx["config_container_path"] or ctx["config_host_path"],
        "sha256": sha256,
        "line_count": len(cfg_text.splitlines()),
        "validation": validation,
        "tuning_directives": tuning_directives[:80],
        "stick_table_directives": stick_tables[:32],
        "ssl_directives": ssl_directives[:40],
        "sections": {
            "frontends": frontends[:32],
            "backends": backends[:32],
            "listens": listens[:32],
        },
    }


def profile_nginx_config(params):
    validate = bool(params.get("validate", True))
    explicit_container = params.get("container")
    cinfo = None
    if explicit_container:
        cinfo = inspect_docker_container(explicit_container)
    else:
        cinfo = find_service_container("nginx")

    mode = "docker" if (cinfo and cinfo.get("running")) else "native"
    version_text = ""
    validation = {"checked": False}
    cfg_text = ""
    cfg_path = "/etc/nginx/nginx.conf"
    included_files = []

    if mode == "docker":
        cid = cinfo["id"]
        _, v_out, v_err = run_argv(["docker", "exec", cid, "nginx", "-v"], timeout_secs=6)
        version_text = (v_out + " " + v_err).strip()
        if validate:
            rc, out, err = run_argv(["docker", "exec", cid, "nginx", "-t"], timeout_secs=8)
            validation = {
                "checked": rc is not None,
                "valid": rc == 0,
                "exit_code": rc,
                "output": redact_text((out + "\n" + err).strip())[:1600],
            }
        init_pid = cinfo.get("pid", 0)
        if init_pid > 0:
            proc_cfg = f"/proc/{init_pid}/root/etc/nginx/nginx.conf"
            if os.path.isfile(proc_cfg):
                cfg_text = read_text(proc_cfg, 131072)
            for sub in ("/etc/nginx/conf.d", "/etc/nginx/sites-enabled"):
                pdir = f"/proc/{init_pid}/root{sub}"
                if os.path.isdir(pdir):
                    try:
                        included_files.extend([f"{sub}/{n}" for n in sorted(os.listdir(pdir))[:30]])
                    except OSError:
                        pass
    else:
        _, v_out, v_err = run_argv(["nginx", "-v"], timeout_secs=6)
        version_text = (v_out + " " + v_err).strip()
        if validate:
            rc, out, err = run_argv(["nginx", "-t"], timeout_secs=8)
            validation = {
                "checked": rc is not None,
                "valid": rc == 0,
                "exit_code": rc,
                "output": redact_text((out + "\n" + err).strip())[:1600],
            }
        if os.path.isfile(cfg_path):
            cfg_text = read_text(cfg_path, 131072)
        for sub in ("/etc/nginx/conf.d", "/etc/nginx/sites-enabled"):
            if os.path.isdir(sub):
                try:
                    included_files.extend([f"{sub}/{n}" for n in sorted(os.listdir(sub))[:30]])
                except OSError:
                    pass

    redacted = redact_text(cfg_text)
    key_directives = []
    for lineno, raw_line in enumerate(redacted.splitlines(), 1):
        s = raw_line.strip()
        if not s or s.startswith("#"):
            continue
        if re.match(
            r"^(worker_processes|worker_connections|worker_rlimit_nofile|keepalive_timeout|"
            r"client_max_body_size|proxy_buffer|proxy_buffers|proxy_busy_buffers_size|"
            r"ssl_session_cache|ssl_protocols|gzip|upstream\s+|server_name\s+)",
            s,
        ):
            key_directives.append({"line": lineno, "directive": s})

    return {
        "deployment_mode": mode,
        "container_name": cinfo["name"] if cinfo else None,
        "version": version_text,
        "config_path": cfg_path,
        "sha256": hashlib.sha256(cfg_text.encode("utf-8", errors="replace")).hexdigest() if cfg_text else None,
        "validation": validation,
        "key_directives": key_directives[:80],
        "included_files": included_files[:50],
    }


def dispatch(req):
    profile = req.get("profile", "")
    params = req.get("params") or {}
    target_cfg = req.get("target") or {}

    if profile == "system_health":
        return profile_system_health(params)
    if profile == "process_resources":
        return profile_process_resources(params)
    if profile == "process_memory":
        return profile_process_memory(params)
    if profile == "docker_memory":
        return profile_docker_memory(params)
    if profile == "docker_health":
        return profile_docker_health(params)
    if profile == "cgroup_memory":
        return profile_cgroup_memory(params)
    if profile == "network_connections":
        return profile_network_connections(params)
    if profile == "disk_usage":
        return profile_disk_usage(params)
    if profile == "system_logs":
        return profile_system_logs(params)
    if profile == "oom_analysis":
        return profile_oom_analysis(params)
    if profile == "haproxy_memory":
        return profile_haproxy_memory(params, target_cfg)
    if profile == "haproxy_runtime":
        return profile_haproxy_runtime(params, target_cfg)
    if profile == "haproxy_config":
        return profile_haproxy_config(params, target_cfg)
    if profile == "nginx_config":
        return profile_nginx_config(params)

    raise DiagError("unsupported_profile", f"Unsupported diagnostic profile: {profile}")


if __name__ == "__main__":
    try:
        req = json.load(sys.stdin)
        data = dispatch(req)
        print(json.dumps({"ok": True, "profile": req.get("profile"), "data": data}, allow_nan=False))
    except DiagError as exc:
        print(json.dumps({"ok": False, "error_code": exc.code, "error": exc.message}))
    except Exception as exc:
        print(json.dumps({"ok": False, "error_code": "diagnostic_failed", "error": str(exc)[:300]}))
