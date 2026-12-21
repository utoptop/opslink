"""Local Docker only. Run from the repository root with tiktoken installed."""

import concurrent.futures
import http.cookiejar
import json
import secrets
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import tiktoken

enc = tiktoken.get_encoding("o200k_base")


def docker(*args):
    return subprocess.check_output(
        ["docker", "--context", "desktop-linux", *args], text=True
    ).strip()


class Endpoint(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["content-length"])))
        system = req["messages"][0]["content"]
        if "dm" in system:
            section = (
                system.split("AUTO-INJECTED")[-1] if "AUTO-INJECTED" in system else ""
            )
            print(
                "system",
                len(enc.encode(system)),
                "snapshot block",
                len(enc.encode(section)),
                "tools",
                len(req.get("tools", [])),
                flush=True,
            )
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        time.sleep(2.8)
        delta = {"content": "local fixture response"}
        if req["messages"][-1]["content"] == "recovery":
            args = {
                "title": "offline fixture",
                "reason": "test durable approval",
                "action_kind": "shell_command",
                "command": "systemctl restart offline-demo",
                "risk_level": "high",
                "rollback_plan": "independent review",
            }
            delta = {
                "tool_calls": [
                    {
                        "index": 0,
                        "id": "restore",
                        "type": "function",
                        "function": {
                            "name": "propose_action",
                            "arguments": json.dumps(args),
                        },
                    }
                ]
            }
        if req["messages"][-1].get("tool_call_id") == "restore":
            result = json.loads(req["messages"][-1]["content"])
            assert result["status"] == "failed" and result["exit_code"] is None
            deliveries.append(result["execution_id"])
        if req["messages"][-1]["content"] == "tools":
            delta = {
                "tool_calls": [
                    {
                        "index": i,
                        "id": "t" + str(i),
                        "type": "function",
                        "function": {
                            "name": "get_metric_history",
                            "arguments": json.dumps({"minutes": i + 5}),
                        },
                    }
                    for i in range(4)
                ]
            }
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


def call(url, obj=None, headers=None):
    res = op.open(
        urllib.request.Request(
            api + url,
            headers={"Content-Type": "application/json", **(headers or {})},
            data=json.dumps(obj).encode() if obj else None,
        ),
        timeout=40,
    )
    raw = res.read()
    if url.endswith("/approve") or (
        url == "/ai/chat" and obj["messages"][-1]["content"] == "recovery"
    ):
        return [
            json.loads(row[5:]) for row in raw.splitlines() if row.startswith(b"data:")
        ]
    if url == "/ai/chat":
        assert b"local fixture response" in raw, raw[-240:]
        return
    return json.loads(raw) if raw else None


def measure(stage):
    print(
        stage,
        docker(
            "stats",
            cid,
            "--no-stream",
            "--format",
            "{{.MemUsage}} {{.CPUPerc}} {{.NetIO}}",
        ),
        flush=True,
    )


def chat(what):
    obj = dict(provider_id=p, messages=[dict(role="user", content=what)])
    if what in ("ops", "tools"):
        obj["host_ids"] = [hid]
    if what == "long":
        obj["messages"] = [
            dict(role=["user", "assistant"][i % 2], content="example text " * 150)
            for i in range(38)
        ] + obj["messages"]
    call("/ai/chat", obj)


with (
    ThreadingHTTPServer(("0.0.0.0", 0), Endpoint) as server,
    concurrent.futures.ThreadPoolExecutor(6) as pool,
):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    restore = "--recovery" in sys.argv[2:]
    deliveries = []
    cid = docker(
        "run",
        "--pull=never",
        "-d",
        "--memory=256m",
        "--memory-swap=256m",
        "--read-only",
        *([] if restore else ["--tmpfs", "/data:uid=65532,gid=65532"]),
        "-p",
        "127.0.0.1::8080",
        sys.argv[1],
    )
    try:
        api = "http://" + docker("port", cid, "8080/tcp") + "/api/v1"
        time.sleep(1)
        print(call("/health"))
        measure("idle")
        account = {"username": "tester", "password": secrets.token_urlsafe(24)}
        call("/auth/setup", account)
        p = call(
            "/ai/providers",
            dict(
                name="local",
                provider_type="openai",
                model="mock",
                base_url="http://host.docker.internal:%d/v1" % server.server_port,
                api_key="test",
                proxy_mode="direct",
            ),
        )["id"]
        hid = call(
            "/hosts",
            dict(
                name="dm",
                hostname="127.0.0.1",
                port=1,
                username="test",
                password="fixture",
                auth_type="password",
            ),
        )["id"]
        key = call("/hosts/" + hid + "/agent", dict(action="issue"))["token"]
        sample = (
            Path("src/monitor/collector.rs")
            .read_text()
            .split('const SAMPLE_1: &str = r#"')[1]
            .split('"#;')[0]
        )
        a, b = sample.split("===AEGIS_DOCKER_STATS===")
        sample = (
            a
            + "".join(
                f"{i:016x}\tworker{i}\tdemo:1\trunning\tUp 1 hour\t\t2026-01-01\n"
                for i in range(20, 50)
            )
            + "===AEGIS_DOCKER_STATS==="
            + b
        )
        call(
            "/agent/push",
            dict(sample=sample, version="local"),
            {"Authorization": "Bearer " + key},
        )
        if restore:
            frames = call(
                "/ai/chat",
                {
                    "provider_id": p,
                    "host_ids": [hid],
                    "messages": [{"role": "user", "content": "recovery"}],
                },
            )
            assert frames[-1]["status"] == "waiting_approval"
            ref = frames[-1]["message_id"]
            prop = call("/ai/tasks/" + ref)["approvals"][0]["id"]
            measure("waiting_approval")
            docker("restart", "-t", "2", cid)
            time.sleep(1)
            api = "http://" + docker("port", cid, "8080/tcp") + "/api/v1"
            call("/auth/login", account)
            assert call("/ai/tasks/" + ref)["status"] == "waiting_approval"
            response = call(
                "/ai/proposals/" + prop + "/approve",
                {"confirmed": True},
                {"X-OpsLink-Confirm": prop},
            )
            assert response[-1]["status"] == "failed"
            measure("recovery")
            for _ in range(90):
                state = call("/ai/tasks/" + ref)
                if state["status"] == "partially_completed":
                    break
                time.sleep(0.2)
            assert state["status"] == "partially_completed" and len(deliveries) == 1
            assert deliveries == [state["approvals"][0]["execution"]["execution_id"]]
            print("restart + one delivery + offline result OK")
        for stage, n in (
            [] if restore else [("ops", 1), ("chat", 4), ("long", 1), ("tools", 1)]
        ):
            jobs = [pool.submit(chat, stage) for _ in range(n)]
            time.sleep(0.32)
            measure(stage + str(n))
            for j in jobs:
                j.result()
        time.sleep(2)
        measure("after")
        print(
            docker("inspect", "--format", "{{.State.OOMKilled}} {{.RestartCount}}", cid)
        )
    finally:
        docker("rm", "-f", "-v", cid)
        server.shutdown()
