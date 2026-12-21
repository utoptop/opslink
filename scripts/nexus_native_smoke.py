"""Run on the Docker host with --fixture, --live or --unified-live and a release digest.
Both live modes read the dedicated token and run at most one short model turn.
--live requires native routes. --unified-live explicitly tests unified-only access.
Do not log bodies.
"""

import contextlib
import http.cookiejar
import json
import os
import re
import secrets
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def client(base, admin=False):
    session = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    )

    def call(path, payload=None):
        headers = {"Content-Type": "application/json"}
        if admin:
            headers["X-Nexus"] = "console"
        req = urllib.request.Request(
            base + path,
            headers=headers,
            data=json.dumps(payload).encode() if payload is not None else None,
        )
        with session.open(req, timeout=75) as reply:
            if reply.headers.get_content_type() == "text/event-stream":
                return [
                    json.loads(line[5:]) for line in reply if line.startswith(b"data:")
                ]
            return json.load(reply)

    return call


@contextlib.contextmanager
def instance(image, kind):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        bind = "127.0.0.1:" + str(sock.getsockname()[1])
    base = "http://" + bind
    cid = docker(
        "run",
        "--rm",
        "-d",
        "--pull=never",
        "--network",
        "host",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--memory",
        "256m",
        "--tmpfs",
        "/data:rw,uid=65532,gid=65532,mode=700,size=24m",
        "-e",
        kind + "_BIND=" + bind,
        "-e",
        kind + "_SECURE_COOKIE=false",
        "-e",
        "OPSLINK_AGENT_MAX_ROUNDS=1",
        "-e",
        "OPSLINK_AGENT_MAX_TOOL_CALLS=1",
        image,
    )
    try:
        health = client(base)
        for _ in range(60):
            if docker("inspect", "--format", "{{.State.Running}}", cid) != "true":
                raise RuntimeError("startup")
            try:
                report = health("/api/v1/health" if kind == "AEGIS" else "/healthz")
                break
            except OSError:
                time.sleep(0.15)
        else:
            raise RuntimeError("readiness")
        if kind == "AEGIS":
            assert report["version"] == "0.10.0"
        yield base, cid
    finally:
        subprocess.run(
            ["docker", "stop", "-t", "4", cid], stdout=subprocess.DEVNULL, check=False
        )


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        assert self.path == "/v1/models"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"data":[{"id":"deepseek-chat"}]}')

    def do_POST(self):
        assert self.path == "/v1/chat/completions"
        assert self.headers.get("authorization") == "Bearer fixture-private"
        req = json.loads(self.rfile.read(int(self.headers["content-length"])))
        assert req["model"] == "deepseek-chat" and req["stream"]
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        self.wfile.write(
            b'data: {"choices":[{"delta":{"content":"OK"}}],"usage":{"prompt_tokens":44,"completion_tokens":2,"total_tokens":46,"prompt_cache_hit_tokens":16}}\n\ndata: [DONE]\n\n'
        )


def probe(image, gateway, token, fixture, unified=False):
    with instance(image, "AEGIS") as (url, _):
        api = client(url + "/api/v1")
        assert not api("/auth/status")["initialized"]
        api("/auth/setup", {"username": "probe", "password": secrets.token_hex(24)})
        settings = {
            "provider_type": "nexus",
            "api_key": token,
            "base_url": gateway + "/v1",
            "proxy_mode": "direct",
        }
        models = api("/ai/models/detect", settings)["result"]["models"]

        def eligible(m):
            nx = m.get("nexus") or {}
            routes = nx.get("native_routes") or {}
            return bool(
                {"generate", "messages", "chat", "responses"} & routes.keys()
            ) and not re.search(
                "embed|audio|image|tts|vision-only|video|moderation|rerank",
                m["id"],
                re.IGNORECASE,
            )

        expected = "unified" if unified else "native"
        targets = list(filter(eligible, models))
        if unified:
            targets = [
                m
                for m in models
                if (m.get("nexus") or {}).get("native_protocol") == "openai"
                and "responses" in (m["nexus"].get("unified_routes") or [])
                and not m["nexus"].get("native_routes")
                and not re.search(
                    "embed|audio|image|tts|vision-only|video|moderation|rerank",
                    m["id"],
                    re.IGNORECASE,
                )
            ]
        print("models", len(models), expected, len(targets), flush=True)
        if not targets:
            print("BLOCKED", expected, "no eligible route, no inference sent")
            raise SystemExit(3)

        def order(m):
            model = m["id"].lower()
            if unified and "astra" in model:
                return -1
            for n, label in enumerate(
                [
                    "flash-lite",
                    "flash",
                    "nano",
                    "mini",
                    "deepseek-chat",
                    "haiku",
                    "astra",
                ]
            ):
                if label in model:
                    return n
            return 10

        choice = min(targets, key=order)
        pid = api(
            "/ai/providers", dict(settings, model=choice["id"], name="Nexus probe")
        )["id"]
        endpoint = "/ai/providers/" + pid + "/nexus?view="
        for view in ["quota", "usage/today", "usage/month", "cache/stats"]:
            try:
                row = api(endpoint + view)
                print(view, "ok" if isinstance(row, dict) else "missing")
            except urllib.error.HTTPError as e:
                print(view, e.code)
        events = api(
            "/ai/chat",
            {
                "provider_id": pid,
                "session_id": "native-probe",
                "messages": [
                    {"role": "user", "content": "Reply with OK only. No tools."}
                ],
            },
        )
        done = events[-1]
        task = api("/ai/tasks/" + done["message_id"])
        assert len(task["usage"]) == 1
        usage = task["usage"][0]
        meta = usage["meta"]
        print(
            "result",
            task["status"],
            "registered",
            choice["nexus"]["native_protocol"],
            "mode",
            meta.get("mode"),
            "endpoint",
            meta.get("endpoint"),
            "HTTP",
            [r["status"] for r in meta.get("attempts", [])],
            "receipt",
            meta.get("receipt", False),
            "reported",
            not usage["estimated"],
            "input",
            usage["input"],
            "output",
            usage["output"],
            "snapshot",
            meta["context"]["snapshot"],
            "latency_ms",
            usage["ms"],
        )
        assert done.get("content", "").strip() and task["status"] == "success"
        assert meta["context"]["snapshot"] == 0 and not task["approvals"]
        assert meta.get("receipt") and meta["mode"] == expected
        if meta["receipt"]:
            assert meta["protocol"] == choice["nexus"]["native_protocol"]
            receipt = api(endpoint + "request&request_id=" + meta["request_id"])
            assert (
                receipt["task_id"] == task["id"]
                and receipt["application_id"] == "opslink"
            )
        if fixture:
            assert meta["receipt"] and usage["input"] == 44 and usage["output"] == 2
        print(expected.upper() + "_OK", "fixture" if fixture else "live")


def main():
    mode, digest = sys.argv[1:]
    assert mode in ["--live", "--unified-live", "--fixture"] and re.fullmatch(
        "sha256:[0-9a-f]{64}", digest
    )
    image = "utoptop/opslink@" + digest
    if mode != "--fixture":
        p = "/A/service-run/opslink/.nexus-token"
        if not os.path.isfile(p) or not os.stat(p).st_size:
            print("NEXUS_TOKEN_PENDING")
            raise SystemExit(3)
        with os.fdopen(os.open(p, os.O_RDONLY | os.O_NOFOLLOW), "r") as f:
            assert stat.S_ISREG(os.fstat(f.fileno()).st_mode)
            token = f.read(512).strip()
        if token.lower().startswith("authorization:"):
            token = token.partition(":")[2].strip()
        if token.lower().startswith("bearer "):
            token = token[7:].strip()
        probe(
            image,
            "http://127.0.0.1:8787",
            token,
            False,
            unified=mode == "--unified-live",
        )
    else:
        temp_nx = docker("inspect", "-f", "{{.Image}}", "nexus-ai-nexus-ai-1")
        with (
            instance(temp_nx, "NEXUS") as (url, cid),
            ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server,
        ):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            admin = client(url + "/admin", True)
            code = docker("exec", cid, "/usr/local/bin/nexus-ai", "--setup-code")
            admin(
                "/session",
                {"name": "probe", "password": secrets.token_hex(20), "setup": code},
            )
            admin(
                "/providers",
                {
                    "name": "fixture",
                    "kind": "deepseek",
                    "key": "fixture-private",
                    "base": f"http://127.0.0.1:{server.server_port}/v1",
                    "policy": "all",
                },
            )
            models = admin("/state")["models"]
            assert len(models) == 1
            token = admin(
                "/tokens",
                {
                    "name": "temporary",
                    "enabled": True,
                    "models": [models[0]["id"]],
                    "scopes": ["native", "usage", "extension", "models", "chat"],
                },
            )["token"]
            probe(image, url, token, True)
            server.shutdown()


if __name__ == "__main__":
    try:
        main()
    except Exception as error:  # noqa: BLE001 - never include credentials or bodies in failures
        import traceback

        print(
            "FAILED",
            type(error).__name__,
            getattr(error, "code", None),
            "line",
            traceback.extract_tb(error.__traceback__)[-1].lineno,
        )
        sys.exit(1)
