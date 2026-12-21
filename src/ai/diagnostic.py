"""Fixed OpsLink diagnostic program. Input is data on stdin, never executable code."""

import csv
import hashlib
import http.client
import json
import os
import re
import socket
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path

RUNTIME = {
    "get_haproxy_info": b"show info\n",
    "get_haproxy_pools": b"show pools\n",
    "get_haproxy_stats": b"show stat\n",
    "get_haproxy_activity": b"show activity\n",
    "get_haproxy_connection_summary": b"show info\n",
}
FIELDS = {
    "Name",
    "VmRSS",
    "VmSize",
    "VmSwap",
    "RssAnon",
    "RssFile",
    "RssShmem",
    "Threads",
    "NSpid",
    "Pss",
    "Pss_Anon",
    "Pss_File",
    "Private_Clean",
    "Private_Dirty",
    "Shared_Clean",
    "Shared_Dirty",
    "Swap",
    "Anonymous",
}
MEM = {
    "MemAvailable",
    "MemTotal",
    "Cached",
    "Slab",
    "SReclaimable",
    "SwapFree",
    "SwapTotal",
    "AnonPages",
}
RUNTIME_FIELDS = {
    "Version",
    "CurrConns",
    "Maxconn",
    "Maxsock",
    "ConnRate",
    "SessRate",
    "CurrSslConns",
    "SslRate",
    "PoolAlloc_MB",
    "PoolUsed_MB",
    "PoolFailed",
    "Uptime_sec",
    "Nbthread",
    "Memmax_MB",
    "BytesOutRate",
    "Idle_pct",
    "CumConns",
    "TotalBytesOut",
    "Process_num",
    "Pid",
}


class Unavailable(Exception):
    pass


def require(value, code="unavailable"):
    if not value:
        raise Unavailable(code)


def command(argv):
    p = subprocess.run(
        argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=6, check=False
    )
    require(p.returncode == 0 and len(p.stdout) < 262144)
    return p.stdout.decode(errors="replace").strip()


def read(path, limit=16384):
    try:
        with open(path, "r", errors="replace") as fp:
            return fp.read(limit)
    except OSError:
        return ""


def kv(text, fields):
    pairs = {}
    for line in text.splitlines():
        k, _, val = line.partition(":")
        if k in fields:
            val = val.strip()
            pairs[k] = (
                int(val.split()[0]) if re.fullmatch(r"\d+(?: kB)?", val) else val[:100]
            )
    return pairs


def identity(pid):
    root = Path("/proc") / str(pid)
    data = read(root / "stat").rpartition(") ")[2].split()
    require(len(data) > 19, "process_gone")
    return {"pid": pid, "uid": root.stat().st_uid, "start_ticks": int(data[19])}


def process(target):
    pid = target["pid"]
    require(type(pid) is int and 0 < pid <= 4194304)
    before = identity(pid)
    require(before == target, "pid_changed")
    root = Path("/proc") / str(pid)
    data = kv(read(root / "status"), FIELDS)
    data.update(kv(read(root / "smaps_rollup"), FIELDS))
    data["statm_pages"] = [int(n) for n in read(root / "statm").split() if n.isdigit()]
    if "Private_Clean" in data and "Private_Dirty" in data:
        data["USS_estimate"] = data["Private_Clean"] + data["Private_Dirty"]
    try:
        data["fd_count"] = len(os.listdir(root / "fd"))
    except OSError:
        data["fd_count"] = None
    require(identity(pid) == before, "pid_changed")
    return dict(before, memory_kib=data)


def top():
    found = []
    for name in os.listdir("/proc")[:8192]:
        if not name.isdecimal():
            continue
        try:
            ident = identity(int(name))
            data = kv(read(Path("/proc") / name / "status"), {"Name", "VmRSS"})
            if data.get("VmRSS") and identity(int(name)) == ident:
                found.append(dict(ident, **data))
        except (OSError, Unavailable):
            continue
    return sorted(found, key=lambda p: p["VmRSS"], reverse=True)[:16]


def cgroup(ident):
    pid = ident["pid"]
    for line in read(Path("/proc") / str(pid) / "cgroup").splitlines():
        parts = line.split(":", 2)
        if len(parts) < 3:
            continue
        _, ctrl, path = parts
        if ctrl and "memory" not in ctrl.split(","):
            continue
        base = Path("/sys/fs/cgroup/memory" if ctrl else "/sys/fs/cgroup")
        root = (base / path.lstrip("/")).resolve()
        if root != base and base not in root.parents:
            continue
        result = {"version": 1 if ctrl else 2}
        for filename in [
            "memory.current",
            "memory.max",
            "memory.usage_in_bytes",
            "memory.limit_in_bytes",
            "memory.stat",
            "memory.events",
            "memory.pressure",
            "memory.failcnt",
        ]:
            data = read(root / filename, 4096).strip()
            if data:
                if filename in ("memory.stat", "memory.events"):
                    data = {
                        k: int(v)
                        for k, v in (
                            s.split() for s in data.splitlines() if len(s.split()) == 2
                        )
                        if v.isdecimal()
                        and k
                        in (
                            "anon",
                            "file",
                            "inactive_file",
                            "active_file",
                            "slab",
                            "sock",
                            "shmem",
                            "kernel",
                            "kernel_stack",
                            "oom",
                            "oom_kill",
                            "max",
                            "high",
                            "cache",
                            "rss",
                            "total_inactive_file",
                        )
                    }
                result[filename] = (
                    int(data) if isinstance(data, str) and data.isdecimal() else data
                )
        cur = result.get("memory.current", result.get("memory.usage_in_bytes"))
        stats = result.get("memory.stat", {})
        inactive = stats.get("inactive_file", stats.get("total_inactive_file"))
        if isinstance(cur, int) and inactive is not None:
            result["working_set_bytes"] = max(0, cur - inactive)
        require(identity(pid) == ident, "pid_changed")
        if len(result) > 1:
            return result
    return {"status": "unavailable"}


def runtime(path, tool):
    require(
        path and os.path.isabs(path) and stat.S_ISSOCK(os.lstat(path).st_mode),
        "socket_unavailable",
    )
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(2)
        sock.connect(path)
        # A listener inherited on reload may retain the original peer PID.
        # Authenticate the process that actually wrote each response.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        peer_pid = None
        sock.sendall(RUNTIME[tool])
        sock.shutdown(socket.SHUT_WR)
        buf = bytearray()
        while len(buf) < 32768:
            chunk, control, flags, _ = sock.recvmsg(4096, socket.CMSG_SPACE(12))
            if not chunk:
                break
            require(not flags & socket.MSG_CTRUNC, "missing_peer")
            peers = [
                struct.unpack("3i", data)[0]
                for level, kind, data in control
                if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS
            ]
            require(len(peers) == 1 and peer_pid in (None, peers[0]), "peer_changed")
            peer_pid = peers[0]
            buf.extend(chunk)
    require(len(buf) < 32768 or tool == "get_haproxy_pools", "truncated")
    text = buf.decode(errors="replace").strip()
    require(
        text
        and "unknown command" not in text.lower()
        and "permission denied" not in text.lower(),
        "unsupported",
    )
    if RUNTIME[tool] == b"show info\n":
        info = kv(text, RUNTIME_FIELDS)
        require("Version" in info, "unsupported")
        info["peer_pid"] = peer_pid
        return info
    if tool == "get_haproxy_stats":
        keys = (
            "pxname",
            "svname",
            "scur",
            "smax",
            "stot",
            "status",
            "rate",
            "ereq",
            "econ",
            "eresp",
            "hrsp_5xx",
        )
        rows = [
            {k: r.get(k) for k in keys}
            for r in csv.DictReader(text.lstrip("# ").splitlines())
        ]
        require(0 < len(rows) <= 64, "incomplete_stats")
        return rows
    return {"output": text[:6400], "truncated": len(text) > 6400}


def container(name, with_process):
    require(re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", name), "invalid_container")
    fmt = r'{"id":"{{.Id}}","name":{{json .Name}},"image":{{json .Config.Image}},"pid":{{.State.Pid}},"started":{{json .State.StartedAt}},"running":{{.State.Running}},"oom":{{.State.OOMKilled}},"restart_count":{{.RestartCount}},"memory_limit":{{.HostConfig.Memory}},"cpu_quota":{{.HostConfig.CpuQuota}},"health":"{{if index .State "Health"}}{{.State.Health.Status}}{{else}}none{{end}}"}'
    info = json.loads(
        command(["docker", "container", "inspect", "--format", fmt, "--", name])
    )
    require(
        name in (info["name"].lstrip("/"), info["id"], info["id"][:12]),
        "ambiguous_container",
    )
    cid = info["id"]
    require(re.fullmatch("[a-f0-9]{64}", cid))
    if info["running"]:
        stats = json.loads(
            command(
                ["docker", "stats", "--no-stream", "--format", "{{json .}}", "--", cid]
            )
        )
        info["stats"] = {
            k: stats.get(k)
            for k in ("CPUPerc", "MemUsage", "MemPerc", "NetIO", "BlockIO", "PIDs")
        }
        if with_process:
            init = identity(info["pid"])
            info["cgroup"] = cgroup(init)

            def pids():
                return {
                    int(n)
                    for n in command(["docker", "top", cid, "-eo", "pid"]).split()
                    if n.isdecimal()
                }

            members = pids()
            info["processes"] = [process(identity(n)) for n in sorted(members)[:8]]
            require(
                identity(init["pid"]) == init and members == pids(), "container_changed"
            )
        require(
            command(
                [
                    "docker",
                    "container",
                    "inspect",
                    "--format",
                    "{{.Id}} {{.State.StartedAt}}",
                    "--",
                    name,
                ]
            )
            == cid + " " + info["started"],
            "container_changed",
        )
    return info


def host():
    return {
        "memory_kib": kv(read("/proc/meminfo"), MEM),
        "pressure": read("/proc/pressure/memory", 512).strip() or None,
        "load": read("/proc/loadavg", 128).split()[:3],
    }


def proxy_sample(path):
    info = runtime(path, "get_haproxy_info")
    # This metric is only for a native service whose socket peer and
    # process identity are visible in the same PID namespace.
    pid = info["peer_pid"]
    require(pid > 0 and pid == info.get("Pid"), "pid_namespace_mismatch")
    ident = identity(pid)
    data = process(ident)["memory_kib"]
    require(data.get("Name") == "haproxy" and data.get("VmRSS"), "pid_changed")
    rows = runtime(path, "get_haproxy_stats")
    frontend = [r for r in rows if r["svname"] == "FRONTEND"]
    backend = [r for r in rows if r["svname"] == "BACKEND"]
    healthy = (
        bool(frontend)
        and all(r["status"] == "OPEN" for r in frontend)
        and all(r["status"] == "UP" for r in backend)
    )
    errors = sum(
        int(r[k] or 0) for r in rows for k in ("ereq", "econ", "eresp", "hrsp_5xx")
    )
    require(ident == identity(pid), "pid_changed")
    return {
        "id": "@host",
        "identity": ident,
        "kib": data["VmRSS"],
        "pss_kib": data.get("Pss"),
        "metric": "haproxy_rss_kib",
        "connections": info.get("CurrConns"),
        "rate": info.get("ConnRate"),
        "health": "healthy" if healthy else "unhealthy",
        "errors": errors,
        "version": info["Version"],
        "maxconn": info.get("Maxconn"),
        "pool_alloc_mb": info.get("PoolAlloc_MB"),
        "pool_used_mb": info.get("PoolUsed_MB"),
    }


def reload_identity(target):
    require(target.get("allow_reload") is True, "disabled")
    conf = target["config"]
    state = diagnostic({"tool": "validate_haproxy_config", "target": target})
    worker = proxy_sample(target["socket"])["identity"]
    pid = worker["pid"]
    master = kv(read(Path("/proc") / str(pid) / "status"), {"PPid"})["PPid"]
    require(master > 1 and master != pid, "invalid_parent")
    master_id = identity(master)
    root = Path("/proc") / str(master)
    exe = (root / "exe").resolve(strict=True)
    require(
        exe.name == "haproxy"
        and exe == (Path("/proc") / str(pid) / "exe").resolve(strict=True)
    )
    # Only the exact foreground single-file master configuration is supported.
    # Never transmit argv, even when it does not match.
    argv = (root / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
    require(Path(os.fsdecode(argv[0])).name == "haproxy")
    args = argv[1:]
    if args[:1] == [b"-sf"]:
        args = args[1:]
        while args and args[0].isdigit():
            args = args[1:]
        require(
            len(args) > 2
            and args[0] == b"-x"
            and re.fullmatch(rb"sockpair@\d+", args[1])
        )
        args = args[2:]
    require(args == [b"-W", b"-db", b"-f", os.fsencode(conf)], "unsupported_master")
    require(master_id == identity(master) and worker == identity(pid))
    return {
        "master": master_id,
        "worker": worker,
        "sha256": state["sha256"],
        "config": conf,
        "socket": target["socket"],
    }


def local_health(target):
    # The endpoint is provisioned by the operator. Never follow redirects or
    # forward a model-provided URL, credential, response body or header.
    port = target.get("health_port")
    path = target.get("health_path", "/health")
    require(
        type(port) is int
        and 1 <= port <= 65535
        and isinstance(path, str)
        and re.fullmatch(r"/[a-zA-Z0-9_/-]{0,160}", path)
        and "//" not in path,
        "invalid_health_target",
    )
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request("GET", path, headers={"Connection": "close"})
        with conn.getresponse() as response:
            return response.status
    except (OSError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def check_log(path, previous):
    require(
        path and os.path.isabs(path) and os.path.realpath(path) == path,
        "log_unavailable",
    )
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as log:
        attrs = os.fstat(log.fileno())
        require(stat.S_ISREG(attrs.st_mode), "log_unavailable")
        cursor = {"dev": attrs.st_dev, "inode": attrs.st_ino, "offset": attrs.st_size}
        if not previous:
            return {"cursor": cursor}
        start = previous["offset"]
        length = attrs.st_size - start
        if (
            previous["dev"] != attrs.st_dev
            or previous["inode"] != attrs.st_ino
            or not 0 <= length <= 65536
        ):
            return {"cursor": cursor, "status": "log_window_unavailable"}
        log.seek(start)
        fragment = log.read(length)
        require(len(fragment) == length, "log_window_unavailable")
        failures = sum(
            bool(
                re.search(rb"\b(error|fatal|panic|alert|oom|emerg|crit)\b", line, re.I)
            )
            for line in fragment.splitlines()
        )
        return {
            "cursor": cursor,
            "from": previous,
            "bytes": length,
            "new_error_lines": failures,
        }


def cpu_tick():
    fields = read("/proc/stat", 256).splitlines()[0].split()[1:9]
    values = list(map(int, fields))
    return sum(values), values[3] + values[4]


def diagnostic(req):
    tool = req["tool"]
    target = req.get("target") or {}
    instance = req.get("instance")
    if instance and tool in (
        "get_container_cgroup_stats",
        "get_container_processes",
        "inspect_container_safe",
        "get_container_health",
        "get_container_metrics",
        "get_container_resource_limits",
    ):
        ident = identity(1)
        return {
            **instance,
            "scope": "container_pid_namespace",
            "processes": top() if tool == "get_container_processes" else None,
            "cgroup": cgroup(ident),
        }
    if tool == "get_haproxy_reload_status":
        return reload_identity(target)
    if tool == "get_haproxy_memory":
        return proxy_sample(target.get("socket"))
    if tool in RUNTIME:
        return runtime(target.get("socket"), tool)
    if tool in ("get_haproxy_config_summary", "validate_haproxy_config"):
        path = target.get("config")
        require(
            path
            and os.path.isabs(path)
            and os.path.realpath(path) == path
            and stat.S_ISREG(os.stat(path).st_mode)
            and os.stat(path).st_size <= 262144,
            "config_unavailable",
        )
        raw = Path(path).read_bytes()
        if tool == "validate_haproxy_config":
            command(["haproxy", "-c", "-f", path])
        return {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "validated": tool == "validate_haproxy_config",
            "settings": [
                [n, line]
                for n, line in enumerate(raw.decode().splitlines(), 1)
                if re.fullmatch(
                    r"\s*(maxconn|nbthread|tune\.(?:bufsize|maxrewrite|pool-high-fd-ratio)|timeout (?:client|server|connect))\s+\d+[smh]*\s*",
                    line,
                )
            ][:60],
        }
    if tool == "get_top_memory_processes":
        return {"processes": top()}
    if tool == "get_memory_pressure":
        return host()
    if tool in ("get_process_memory", "get_process_smaps_rollup", "get_cgroup_memory"):
        p = process(req["identity"])
        if tool == "get_cgroup_memory":
            p["cgroup"] = cgroup(req["identity"])
        return p
    if tool in (
        "inspect_container_safe",
        "get_container_processes",
        "get_container_metrics",
        "get_container_cgroup_stats",
        "get_container_health",
        "get_container_resource_limits",
    ):
        return container(
            req["container"],
            tool in ("get_container_processes", "get_container_cgroup_stats"),
        )
    require(
        tool
        in (
            "sample_host_metrics",
            "sample_process_metrics",
            "sample_container_metrics",
            "sample_haproxy_metrics",
        ),
        "unsupported",
    )
    count, interval = req["count"], req["interval"]
    require(
        2 <= count <= 6 and 1 <= interval <= 5 and (count - 1) * interval <= 20,
        "invalid_window",
    )
    samples = []
    start_cpu = cpu_tick()
    watched = tool in ("sample_container_metrics", "sample_haproxy_metrics")
    prior = req.get("prior_log")
    if watched and target.get("error_log") and not prior:
        prior = check_log(target["error_log"], None)["cursor"]
    for _ in range(count):
        row = {"time": time.time()}
        if tool == "sample_haproxy_metrics":
            require(req["container"] == "@host", "use_container_metrics")
            row.update(proxy_sample(target.get("socket")))
            if instance:
                cg = cgroup(row["identity"])
                current = cg.get("memory.current", cg.get("memory.usage_in_bytes"))
                require(isinstance(current, int), "missing_cgroup")
                row.update(
                    id=instance["id"],
                    started=instance["started"],
                    oom=False,
                    rss_kib=row["kib"],
                    cgroup_bytes=current,
                    working_set_bytes=cg.get("working_set_bytes"),
                    oom_kills=cg.get("memory.events", {}).get("oom_kill"),
                )
                if target.get("memory_metric") != "haproxy_rss_kib":
                    row.update(metric="cgroup_current_kib", kib=current / 1024)
                if samples:
                    require(row["oom_kills"] == samples[0]["oom_kills"], "oom_kill")
            require(
                not samples or samples[0]["identity"] == row["identity"], "pid_changed"
            )
        elif tool == "sample_host_metrics":
            mem = host()["memory_kib"]
            row["kib"] = mem["MemTotal"] - mem["MemAvailable"]
        elif tool == "sample_process_metrics":
            row["kib"] = process(req["identity"])["memory_kib"]["VmRSS"]
        else:
            data = container(req["container"], True)
            require(
                not samples
                or (samples[0]["id"], samples[0]["started"])
                == (data["id"], data["started"]),
                "container_changed",
            )
            cg = data["cgroup"]
            current = cg.get("memory.current", cg.get("memory.usage_in_bytes"))
            require(current is not None)
            row.update(
                id=data["id"],
                started=data["started"],
                health=data["health"],
                oom=data["oom"],
                kib=current / 1024,
                working_set_bytes=cg.get("working_set_bytes"),
            )
        if target.get("socket") and tool != "sample_haproxy_metrics":
            info = runtime(target["socket"], "get_haproxy_info")
            row["connections"] = info.get("CurrConns")
            row["rate"] = info.get("ConnRate")
        if tool == "sample_container_metrics":
            row["metric"] = "cgroup_current_kib"
            if target.get("socket"):
                stats = runtime(target["socket"], "get_haproxy_stats")
                row["errors"] = sum(
                    int(r[k] or 0)
                    for r in stats
                    for k in ("ereq", "econ", "eresp", "hrsp_5xx")
                )
                if any(
                    r["status"] not in ("OPEN", "UP")
                    for r in stats
                    if r["svname"] in ("FRONTEND", "BACKEND")
                ):
                    row["health"] = "unhealthy"
        samples.append(row)
        if len(samples) < count:
            time.sleep(interval)
    result = {"samples": samples}
    end_cpu = cpu_tick()
    delta = end_cpu[0] - start_cpu[0]
    if delta > 0:
        result["host_cpu_busy_pct"] = round(
            100 * (1 - (end_cpu[1] - start_cpu[1]) / delta), 1
        )
    if watched and "health_port" in target:
        result["http_status"] = local_health(target)
    if watched and target.get("error_log"):
        result["log"] = check_log(target["error_log"], prior)
    return result


if __name__ == "__main__":
    try:
        result = diagnostic(json.load(sys.stdin))
        print(json.dumps({"ok": True, "data": result}, allow_nan=False))
    except Unavailable as exc:
        print(json.dumps({"ok": False, "status": str(exc)}))
    except Exception:
        print('{"ok":false,"status":"unavailable"}')
