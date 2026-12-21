"""Local integration. No external endpoints, no user data, no mounted credentials."""

import contextlib
import http.cookiejar
import json
import os
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def docker(*args, stdin=None):
    return subprocess.check_output(
        ["docker", "--context", "desktop-linux", *args], input=stdin, text=True
    ).strip()


class Model(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        msgs = body["messages"]
        history.append(msgs)
        toolresults = {
            m["tool_call_id"]: json.loads(m["content"])
            for m in msgs
            if m["role"] == "tool"
        }

        def call(i, name, **args):
            return {
                "index": i,
                "id": name,
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(args)},
            }

        if msgs[1]["content"].startswith(("解决本机", "解决 Docker")):
            container = msgs[1]["content"].startswith("解决 Docker")
            target = {"container": "HAProxy"} if container else {}
            sample = (
                "sample_container_metrics" if container else "sample_haproxy_metrics"
            )
            preflight = (
                "validate_haproxy_config" if container else "get_haproxy_reload_status"
            )
            completed = [
                json.loads(m["content"])
                for m in msgs
                if m["role"] == "tool" and m["tool_call_id"].startswith("action")
            ]

            def propose(command, kind, title, **kwargs):
                proposal = call(
                    0,
                    "propose_action",
                    title=title,
                    command=command,
                    reason="Single CPU test environment, measured memory exceeds configured objective",
                    action_kind=kind,
                    risk_level="high",
                    rollback_plan="independent approval to restore the preceding configuration and reload",
                    **kwargs,
                )
                proposal["id"] = "action" + str(len(completed))
                return {"tool_calls": [proposal]}

            if not toolresults:
                delta = {
                    "tool_calls": [
                        call(0, "get_haproxy_config_summary", **target),
                        call(1, preflight, **target),
                        call(2, sample, count=3, interval=1, **target),
                    ]
                }
            elif (
                not completed
                and toolresults[sample].get("assessment", {}).get("status")
                == "above_goal"
                and toolresults[preflight]["ok"]
            ):
                cfg = toolresults["get_haproxy_config_summary"]["data"]
                patch = {
                    **target,
                    "sha256": cfg["sha256"],
                    "line": 4,
                    "before": "    nbthread 12",
                    "after": "    nbthread 1",
                }
                delta = propose(
                    "haproxy-config-patch",
                    "config_patch",
                    "匹配测试环境单核配额",
                    patch=patch,
                )
            elif len(completed) == 1 and completed[0].get("verification", {}).get(
                "config_valid"
            ):
                delta = propose(
                    "docker restart HAProxy" if container else "haproxy-master-reload",
                    "docker_action" if container else "shell_command",
                    "只重载已核验配置",
                )
            elif (
                len(completed) == 2
                and completed[-1].get("verification", {}).get("passed")
                and not container
                and "followup" not in toolresults
            ):
                time.sleep(4 if container else 2)
                followup = call(0, sample, count=3, interval=1, **target)
                followup["id"] = "followup"
                delta = {"tool_calls": [followup]}
            else:
                delta = {"content": "已结束本次观测，请参照窗口核验结果。"}
        elif msgs[1]["content"].startswith("诊断本机"):
            if not toolresults:
                delta = {
                    "tool_calls": [
                        call(0, "sample_haproxy_metrics", count=3, interval=1),
                        call(1, "get_haproxy_stats"),
                    ]
                }
            elif "propose_action" not in toolresults:
                # Deliberately ask for an unneeded restart to exercise the server gate.
                delta = {
                    "tool_calls": [
                        call(
                            0,
                            "propose_action",
                            title="不必要的重启",
                            command="systemctl restart haproxy",
                            reason="fixture",
                            action_kind="shell_command",
                            risk_level="high",
                            rollback_plan="review first",
                        )
                    ]
                }
            else:
                delta = {"content": "当前观测窗口内存低于目标，服务健康，无需变更。"}
        elif msgs[1]["content"].startswith("测试独立"):
            if not toolresults:
                delta = {"tool_calls": [call(0, "get_haproxy_config_summary")]}
            elif "propose_action" not in toolresults:
                delta = {
                    "tool_calls": [
                        call(
                            0,
                            "propose_action",
                            title="单独回滚审批",
                            command="haproxy-config-patch",
                            reason="受控测试恢复旧值",
                            action_kind="config_patch",
                            risk_level="high",
                            rollback_plan="重新审批",
                            patch=inverse,
                        )
                    ]
                }
            else:
                delta = {"content": "已收到回滚决定。"}
        elif msgs[1]["content"].startswith("解决 dm"):
            if not toolresults:
                delta = {
                    "tool_calls": [
                        call(0, "get_host_metrics", refresh=True),
                        call(1, "get_metric_history", minutes=60),
                        call(2, "inspect_container_safe", container="HAProxy"),
                        call(3, "get_container_metric_history", container="HAProxy"),
                        call(4, "get_haproxy_info", container="HAProxy"),
                    ]
                }
            else:
                delta = {
                    "content": "证据不足。先确认容器部署与权限，补充等负载采样后再判断。"
                }
        elif not toolresults:
            delta = {
                "tool_calls": [
                    call(0, "get_haproxy_config_summary"),
                    call(1, "get_haproxy_info"),
                    call(2, "sample_host_metrics", count=2, interval=1),
                ]
            }
        elif "propose_action" not in toolresults:
            cfg = toolresults["get_haproxy_config_summary"]["data"]
            patch = dict(
                sha256=cfg["sha256"],
                line=3,
                before="    maxconn 64",
                after="    maxconn 32",
            )
            delta = {
                "tool_calls": [
                    call(
                        0,
                        "propose_action",
                        title="隔离配置校验",
                        command="haproxy-config-patch",
                        reason="Fixture requests exact limit",
                        action_kind="config_patch",
                        risk_level="high",
                        rollback_plan="reverse patch",
                        patch=patch,
                    )
                ]
            }
        else:
            delta = {"content": "已核对磁盘配置，尚未重载。"}
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        self.wfile.write(
            (
                "data: "
                + json.dumps({"choices": [{"delta": delta}]})
                + "\n\ndata: [DONE]\n\n"
            ).encode()
        )


op = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
)


def api(path, data=None, headers=None):
    req = urllib.request.Request(
        base + path,
        headers={"Content-Type": "application/json", **(headers or {})},
        data=json.dumps(data).encode() if data is not None else None,
    )
    with op.open(req, timeout=40) as r:
        if "text/event-stream" in r.headers.get("content-type", ""):
            return [json.loads(line[5:]) for line in r if line.startswith(b"data:")]
        return json.load(r)


@contextlib.contextmanager
def run(targets):
    p = subprocess.Popen(
        ["target/debug/aegis-ssh"],
        env={
            "PATH": os.environ["PATH"],
            "AEGIS_BIND": bind,
            "AEGIS_DATA_DIR": directory,
            "OPSLINK_DIAGNOSTICS": "true",
            "OPSLINK_DIAGNOSTIC_TARGETS": json.dumps(targets),
            "AEGIS_MONITOR_BG_SECS": "300",
        },
        stdout=subprocess.DEVNULL,
    )
    try:
        for _ in range(150):
            try:
                if api("/health")["status"] == "ok":
                    break
            except OSError:
                time.sleep(0.05)
        assert p.poll() is None
        yield
    finally:
        p.terminate()
        p.wait(timeout=15)


history = []
if __name__ == "__main__":
    with (
        tempfile.TemporaryDirectory() as directory,
        ThreadingHTTPServer(("127.0.0.1", 0), Model) as server,
    ):
        threading.Thread(target=server.serve_forever, daemon=True).start()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            bind = "127.0.0.1:" + str(s.getsockname()[1])
        base = "http://" + bind + "/api/v1"
        cid = docker(
            "run",
            "-d",
            "--rm",
            "--pull=never",
            "-p",
            "127.0.0.1::22",
            "--memory=256m",
            "--cpus=1",
            "opslink-test/sshd:local",
            "sh",
            "-ec",
            r"""
ssh-keygen -A
adduser -D fixture
cat > /home/fixture/demo.cfg <<'END'
global
    stats socket /home/fixture/runtime.sock mode 600 level user
    maxconn 64
    nbthread 12
defaults
    mode http
    timeout connect 3s
    timeout client 5s
    timeout server 5s
frontend lab
    bind 127.0.0.1:18771
    http-request return status 200
END
chown fixture /home/fixture/demo.cfg
su fixture -c 'haproxy -W -db -f /home/fixture/demo.cfg 2>>/home/fixture/proxy.log' &
exec /usr/sbin/sshd -D -e -o PermitRootLogin=no -o AllowTcpForwarding=no -o AllowUsers=fixture
""",
        )
        try:
            time.sleep(0.5)
            password = secrets.token_hex(20)
            docker("exec", "-i", cid, "chpasswd", stdin="fixture:" + password + "\n")
            port = int(docker("port", cid, "22/tcp").split(":")[-1])
            user = {"username": "owner", "password": secrets.token_hex(20)}
            with run({}):
                api("/auth/setup", user)
                pid = api(
                    "/ai/providers",
                    dict(
                        name="fixture",
                        provider_type="openai",
                        model="local",
                        api_key="fixture",
                        proxy_mode="direct",
                        base_url="http://127.0.0.1:%d/v1" % server.server_port,
                    ),
                )["id"]
                host = api(
                    "/hosts",
                    dict(
                        name="dm",
                        hostname="127.0.0.1",
                        port=port,
                        username="fixture",
                        auth_type="password",
                        password=password,
                    ),
                )["id"]
            target = {
                host: {
                    "@host": {
                        "config": "/home/fixture/demo.cfg",
                        "socket": "/home/fixture/runtime.sock",
                        "allow_patch": True,
                        "allow_reload": True,
                        "error_log": "/home/fixture/proxy.log",
                        "health_port": 18771,
                        "health_path": "/health",
                        "memory_goal_kib": 65536,
                    }
                }
            }
            with run(target):
                api("/auth/login", user)
                frames = api(
                    "/ai/chat",
                    dict(
                        provider_id=pid,
                        host_ids=[host],
                        messages=[
                            dict(
                                role="user",
                                content="隔离试验，只把 maxconn 64 调整为 32 并检查文件，无需重载。",
                            )
                        ],
                    ),
                )
                assert frames[-1]["status"] == "waiting_approval", frames[-3:]
                task = frames[-1]["message_id"]
                prop = api("/ai/proposals")[0]
                assert "-    maxconn 64\n+    maxconn 32" in prop["config_diff"]
                assert len(history) == 2 and "maxconn 64" in docker(
                    "exec", cid, "cat", "/home/fixture/demo.cfg"
                )
            with run(target):
                api("/auth/login", user)
                frames = api(
                    "/ai/proposals/" + prop["id"] + "/approve",
                    {},
                    {"X-OpsLink-Confirm": prop["id"]},
                )
                assert frames[-1]["status"] == "succeeded", frames
                for _ in range(100):
                    res = api("/ai/tasks/" + task)
                    if res["status"] == "partially_completed":
                        break
                    time.sleep(0.15)
                assert (
                    res["status"] == "partially_completed"
                    and res["verification"]["config_valid"]
                ), res
                assert len(history) == 3
                result = json.loads(history[-1][-1]["content"])
                assert (
                    result["status"] == "succeeded"
                    and result["new_hash"] != result["old_hash"]
                )
                assert len([m for m in history[-1] if m["role"] == "user"]) == 1
                assert "maxconn 32" in docker(
                    "exec", cid, "cat", "/home/fixture/demo.cfg"
                )
                assert "maxconn 64" in docker("exec", cid, "cat", result["backup"])
                print(
                    "3 model requests, 1 approval, 1 change, readback OK, no reload. Evidence:",
                    [(e["tool"], e["ok"]) for e in res["evidence"]],
                )
                case = api(
                    "/ai/chat",
                    dict(
                        provider_id=pid,
                        host_ids=[host],
                        messages=[
                            dict(
                                role="user",
                                content="解决 dm 服务器 HAProxy 内存占用过高的问题。",
                            )
                        ],
                    ),
                )
                assert case[-1]["status"] == "partially_completed", case[-1]
                details = api("/ai/tasks/" + case[-1]["message_id"])
                assert not details["approvals"] and len(details["evidence"]) == 5
                assert not next(
                    e
                    for e in details["evidence"]
                    if e["tool"] == "inspect_container_safe"
                )["ok"]
                print("dm missing container evidence: blocked, zero approvals")
                inverse = result["rollback_patch"]
                for decision in ("reject", "approve"):
                    frames = api(
                        "/ai/chat",
                        dict(
                            provider_id=pid,
                            host_ids=[host],
                            messages=[
                                dict(role="user", content="测试独立回滚 " + decision)
                            ],
                        ),
                    )
                    assert frames[-1]["status"] == "waiting_approval", frames[-2:]
                    ref = frames[-1]["message_id"]
                    rollback_id = api("/ai/tasks/" + ref)["approvals"][0]["id"]
                    assert rollback_id != prop["id"]
                    api(
                        "/ai/proposals/" + rollback_id + "/" + decision,
                        {},
                        {"X-OpsLink-Confirm": rollback_id},
                    )
                    for _ in range(100):
                        updated = api("/ai/tasks/" + ref)
                        if updated["status"] == "partially_completed":
                            break
                        time.sleep(0.1)
                    assert updated["status"] == "partially_completed", updated
                    assert (
                        "maxconn 32" if decision == "reject" else "maxconn 64"
                    ) in docker("exec", cid, "cat", "/home/fixture/demo.cfg")
                    print(
                        "independent rollback",
                        decision,
                        updated["approvals"][0]["status"],
                    )
                frames = api(
                    "/ai/chat",
                    {
                        "provider_id": pid,
                        "host_ids": [host],
                        "messages": [
                            {
                                "role": "user",
                                "content": "仅用于测试审批期间文件版本变化。",
                            }
                        ],
                    },
                )
                assert frames[-1]["status"] == "waiting_approval"
                ref = frames[-1]["message_id"]
                drift_id = api("/ai/tasks/" + ref)["approvals"][0]["id"]
                docker(
                    "exec",
                    "-u",
                    "fixture",
                    cid,
                    "sh",
                    "-ec",
                    "echo '# edited independently' >> /home/fixture/demo.cfg",
                )
                drift = api(
                    "/ai/proposals/" + drift_id + "/approve",
                    {},
                    {"X-OpsLink-Confirm": drift_id},
                )
                assert (
                    drift[-1]["status"] == "failed"
                    and drift[-1]["execution"]["error_type"] == "configuration_conflict"
                ), drift
                content = docker("exec", cid, "cat", "/home/fixture/demo.cfg")
                assert "maxconn 64" in content and "# edited independently" in content
                for _ in range(90):
                    if api("/ai/tasks/" + ref)["status"] == "partially_completed":
                        break
                    time.sleep(0.1)
                assert api("/ai/tasks/" + ref)["status"] == "partially_completed"
                print("intervening configuration edit preserved")
                docker(
                    "exec",
                    "-d",
                    "-u",
                    "fixture",
                    cid,
                    "python3",
                    "-I",
                    "-B",
                    "-c",
                    r"""
import socket,time
def connect():return socket.create_connection(("127.0.0.1",18771),1)
start=time.monotonic()
live=[connect() for _ in range(4)]
while time.monotonic()-start<55:
    for i,sock in enumerate(live):
        try:
            sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            if b"200" not in sock.recv(4096):raise ConnectionError()
        except OSError:
            sock.close()
            live[i]=connect()
    with connect() as client:
        client.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        assert b"200" in client.recv(4096)
    time.sleep(.1)
""",
                )
                time.sleep(2)
                frames = api(
                    "/ai/chat",
                    dict(
                        provider_id=pid,
                        host_ids=[host],
                        messages=[
                            dict(
                                role="user",
                                content="诊断本机 HAProxy 内存占用，判断是否需要修复。",
                            )
                        ],
                    ),
                )
                details = api("/ai/tasks/" + frames[-1]["message_id"])
                sample = details["evidence"][0]["result"]
                print(
                    "active HAProxy",
                    sample.get("assessment", sample),
                    [
                        (i["connections"], i["rate"])
                        for i in sample.get("data", {}).get("samples", [])
                    ],
                )
                assert (
                    sample["assessment"]["status"] == "within_goal"
                    and not details["approvals"]
                    and details["status"] == "completed"
                ), details
            # Independent objective for a CPU-limited test fixture. Never patch
            # unless the real preflight samples exceed it.
            target[host]["@host"]["memory_goal_kib"] = 24576
            with run(target):
                api("/auth/login", user)
                start = len(history)
                frames = api(
                    "/ai/chat",
                    dict(
                        provider_id=pid,
                        host_ids=[host],
                        messages=[
                            dict(
                                role="user",
                                content="解决本机 HAProxy 内存超标，确认线程数与单核配额匹配。",
                            )
                        ],
                    ),
                )
                ref = frames[-1]["message_id"]
                for index in range(2):
                    details = api("/ai/tasks/" + ref)
                    print(
                        "approval",
                        index,
                        details["status"],
                        [
                            (
                                i["tool"],
                                i["result"].get("status"),
                                i["result"].get("assessment"),
                            )
                            for i in details["evidence"]
                        ],
                    )
                    assert details["status"] == "waiting_approval", frames[-1]
                    approval = details["approvals"][index]["id"]
                    reply = api(
                        "/ai/proposals/" + approval + "/approve",
                        {},
                        {"X-OpsLink-Confirm": approval},
                    )
                    assert reply[-1]["status"] == "succeeded", reply[-1]
                    for _ in range(180):
                        details = api("/ai/tasks/" + ref)
                        if details["status"] in (
                            "waiting_approval",
                            "completed",
                            "failed",
                            "partially_completed",
                        ):
                            break
                        time.sleep(0.1)
                print("after reload", details["status"], details.get("verification"))
                assert (
                    details["status"] == "completed"
                    and details["verification"]["comparison"]["comparable"]
                ), details
                assert (
                    len(history) - start == 5
                    and len([m for m in history[-1] if m["role"] == "user"]) == 1
                )
                assert (
                    len(details["approvals"]) == 2
                    and details["approvals"][0]["id"] != details["approvals"][1]["id"]
                )
        finally:
            docker("stop", "-t", "1", cid)
            server.shutdown()
