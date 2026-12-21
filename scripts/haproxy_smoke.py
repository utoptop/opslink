"""Run inside an isolated Python + HAProxy test image only."""

import hashlib
import importlib.util
import json
import os
import subprocess
import time
import uuid
from pathlib import Path
from tempfile import TemporaryDirectory

spec = importlib.util.spec_from_file_location("probe", "/work/src/ai/diagnostic.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
with TemporaryDirectory() as root:
    config = Path(root) / "haproxy.cfg"
    sock = root + "/runtime.sock"
    config.write_text(f"""global
    stats socket {sock} mode 600 level user
    stats socket {root}/operator.sock mode 600 level operator
    maxconn 64
defaults
    mode http
    timeout connect 3s
    timeout client 5s
    timeout server 5s
frontend local
    bind 127.0.0.1:18651
    http-request return status 200 content-type text/plain string ok
""")
    service = subprocess.Popen(["haproxy", "-db", "-f", str(config)])
    try:
        for i in range(100):
            if os.path.exists(sock):
                break
            time.sleep(0.05)
        target = {"config": str(config), "socket": sock}

        def check(tool, **args):
            data = {"tool": tool, "target": target, **args}
            result = subprocess.run(
                ["python3", "-I", "-B", "/work/src/ai/diagnostic.py"],
                input=json.dumps(data),
                text=True,
                capture_output=True,
                timeout=30,
                check=True,
            )
            return json.loads(result.stdout)

        for tool in list(probe.RUNTIME) + [
            "validate_haproxy_config",
            "get_haproxy_config_summary",
            "get_memory_pressure",
            "get_top_memory_processes",
        ]:
            res = check(tool)
            if tool == "get_haproxy_activity" and not res["ok"]:
                assert res["status"] == "unsupported"
                print("show activity unavailable with level user")
                res = check(tool, target={"socket": root + "/operator.sock"})
            assert res["ok"], (tool, res)
            print(
                tool,
                len(json.dumps(res)),
                res["data"].get("Version", "") if isinstance(res["data"], dict) else "",
            )
        ident = probe.identity(service.pid)
        row = check("get_process_memory", identity=ident)["data"]
        assert row["memory_kib"]["VmRSS"] > 0
        print(
            "RSS KiB",
            row["memory_kib"]["VmRSS"],
            "PSS KiB",
            row["memory_kib"].get("Pss"),
        )
        assert (
            check("get_process_memory", identity=dict(ident, start_ticks=0))["status"]
            == "pid_changed"
        )
        assert check("get_haproxy_info", target={})["status"] == "socket_unavailable"
        assert check("show info; shutdown", target=target)["status"] == "unsupported"
        assert check("get_cgroup_memory", identity=ident)["ok"]
        result = check("sample_process_metrics", identity=ident, count=3, interval=1)
        assert len(result["data"]["samples"]) == 3 and all(
            "connections" in r for r in result["data"]["samples"]
        )
        print("samples", result["data"]["samples"])
        assert probe.local_health({"health_port": 18651}) == 200
        assert probe.local_health({"health_port": 18652}) is None
        log = Path(root) / "proxy.log"
        log.write_text("error before sample\n")
        before = probe.check_log(str(log), None)["cursor"]
        with log.open("a") as handle:
            handle.write("ERROR test_secret_not_to_forward\nnormal\n")
        after = probe.check_log(str(log), before)
        assert after["new_error_lines"] == 1 and "test_secret" not in json.dumps(after)
        log.rename(log.with_suffix(".old"))
        log.write_text("next\n")
        assert probe.check_log(str(log), before)["status"] == "log_window_unavailable"
        print("loopback health, closed port, incremental log counts and rotation OK")
        original = config.read_bytes()

        def apply(old, new, h):
            request = {
                "id": str(uuid.uuid4()),
                "path": str(config),
                "sha256": h,
                "line": 4,
                "before": old,
                "after": new,
            }
            reply = subprocess.run(
                ["python3", "-I", "-B", "/work/src/ai/config_patch.py"],
                input=json.dumps(request),
                text=True,
                capture_output=True,
                timeout=12,
                check=True,
            )
            return json.loads(reply.stdout)

        base = hashlib.sha256(original).hexdigest()
        line = "    maxconn 64"
        assert apply(line, "    maxconn 32", "0" * 64)["status"] == "failed"
        assert config.read_bytes() == original
        invalid = apply(line, "    maxconn 9h", base)
        assert invalid["status"] == "failed" and config.read_bytes() == original, (
            invalid
        )
        previous = config.stat()
        ok = apply(line, "    maxconn 32", base)
        assert (
            ok["status"] == "succeeded" and Path(ok["backup"]).read_bytes() == original
        ), ok
        assert check("validate_haproxy_config")["data"]["sha256"] == ok["new_hash"]
        assert (
            config.stat().st_mode == previous.st_mode
            and config.stat().st_uid == previous.st_uid
        )
        assert apply(line, "    maxconn 50", base)["status"] == "failed"
        rollback = apply("    maxconn 32", line, ok["new_hash"])
        assert rollback["status"] == "succeeded" and config.read_bytes() == original
        print(
            "candidate syntax, version conflict, backup, metadata, atomic swap, inverse patch OK"
        )
    finally:
        service.terminate()
        service.wait(timeout=8)
