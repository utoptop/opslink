"""Failure injection for the real local server, synthetic SSE only. No external I/O."""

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
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

counts = Counter()


class Upstream(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        messages = json.loads(self.rfile.read(int(self.headers["content-length"])))[
            "messages"
        ]
        test = messages[1]["content"]
        counts[test] += 1
        step = counts[test]
        if test == "non-stream":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(
                json.dumps(
                    {
                        "choices": [{"message": {"content": "fixture"}}],
                        "usage": {
                            "prompt_tokens": 200,
                            "completion_tokens": 5,
                            "prompt_tokens_details": {"cached_tokens": 40},
                            "completion_tokens_details": {"reasoning_tokens": 2},
                        },
                    }
                ).encode()
            )
            return
        if test == "limited" and step == 1 or test == "bad":
            self.send_response(429 if test == "limited" else 400)
            self.end_headers()
            self.wfile.write(b'{"error":"fixture"}')
            return
        if test in ("pause", "cancel", "timeout") and step == 1:
            time.sleep(4)
        delta = {"content": "fixture"}
        if test in (
            "malformed",
            "no-id",
            "slow-ssh",
            "loop",
            "rounds",
            "scope",
            "unsafe",
            "long",
            "call-budget",
        ):
            args = {"minutes": step + 5 if test == "rounds" else 5}
            if test == "slow-ssh":
                args = {"refresh": True}
            if test == "scope":
                args["host"] = "not-an-authorized-host"
            if test == "long":
                args["padding"] = "x" * 65537
            if test == "unsafe":
                args = {
                    "title": "fixture",
                    "reason": "test",
                    "rollback_plan": "none",
                    "action_kind": "shell_command",
                    "risk_level": "low",
                    "command": "printf unauthorized > /tmp/forbidden",
                }
            call = {
                "type": "function",
                "index": 0,
                "id": "" if test == "no-id" else "item" + str(step),
                "function": {
                    "name": "propose_action"
                    if test == "unsafe"
                    else "get_host_metrics"
                    if test == "slow-ssh"
                    else "get_metric_history",
                    "arguments": "{" if test == "malformed" else json.dumps(args),
                },
            }
            if step == 1 or test in ("loop", "rounds"):
                delta = {"tool_calls": [call]}
                if test == "call-budget":
                    delta["tool_calls"].append(dict(call, id="second", index=1))
        if test == "empty":
            delta = {}
        if test == "oversized":
            delta = {"content": "x" * 4200000}
        if test == "output-budget":
            delta = {"content": "x" * 60}
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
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


def client():
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    )


admin = client()


def api(path, data=None, opener=admin):
    req = urllib.request.Request(
        base + path,
        data=json.dumps(data).encode() if data is not None else None,
        headers={"Content-Type": "application/json"},
    )
    with opener.open(req, timeout=35) as reply:
        if "text/event-stream" in reply.headers.get("content-type", ""):
            return [json.loads(line[5:]) for line in reply if line.startswith(b"data:")]
        payload = reply.read()
        return json.loads(payload) if payload else None


@contextlib.contextmanager
def launch(**limits):
    env = {
        "PATH": os.environ["PATH"],
        "AEGIS_BIND": bind,
        "AEGIS_DATA_DIR": work,
        "AEGIS_MONITOR_BG_SECS": "300",
        **{"OPSLINK_AGENT_" + k: str(v) for k, v in limits.items()},
    }
    proc = subprocess.Popen(
        ["target/debug/aegis-ssh"], env=env, stdout=subprocess.DEVNULL
    )
    try:
        for _ in range(160):
            try:
                if api("/health")["status"] == "ok":
                    break
            except OSError:
                time.sleep(0.05)
        assert proc.poll() is None
        if not counts:
            api("/auth/setup", user)
        else:
            api("/auth/login", user)
        yield
    finally:
        proc.terminate()
        proc.wait(timeout=12)


def check(test, status, expected):
    frames = api(
        "/ai/chat",
        {
            "provider_id": provider,
            "host_ids": [host],
            "session_id": "fixture-" + test,
            "messages": [{"role": "user", "content": test}],
        },
    )
    task = api("/ai/tasks/" + frames[-1]["message_id"])
    print(test, task["status"], counts[test], flush=True)
    assert (
        task["status"] == status and counts[test] == expected and not task["approvals"]
    ), task
    return task


with (
    tempfile.TemporaryDirectory() as work,
    ThreadingHTTPServer(("127.0.0.1", 0), Upstream) as server,
    ThreadPoolExecutor(2) as pool,
):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        bind = "127.0.0.1:" + str(sock.getsockname()[1])
    base = "http://" + bind + "/api/v1"
    user = {"username": "owner", "password": secrets.token_hex(20)}
    with launch(MAX_NO_PROGRESS=2, MAX_ROUNDS=4):
        provider = api(
            "/ai/providers",
            {
                "name": "local",
                "model": "fixture",
                "provider_type": "openai",
                "proxy_mode": "direct",
                "api_key": "fixture",
                "base_url": f"http://127.0.0.1:{server.server_port}/v1",
            },
        )["id"]
        host = api(
            "/hosts",
            {
                "name": "dm",
                "hostname": "127.0.0.1",
                "port": 1,
                "username": "test",
                "auth_type": "password",
                "password": "fixture",
            },
        )["id"]
        recorded = check("limited", "completed", 2)
        endpoint = "/ai/tasks/" + recorded["id"] + "/events"
        events = api(endpoint)
        assert [e["id"] for e in events] == sorted(set(e["id"] for e in events))
        assert len(events) > 2
        with ThreadPoolExecutor(2) as readers:
            late = readers.submit(api, endpoint + "?after=" + str(events[-2]["id"]))
            earlier = readers.submit(api, endpoint + "?after=" + str(events[0]["id"]))
            assert late.result() == events[-1:] and earlier.result() == events[1:]
        assert counts["limited"] == 2
        print("concurrent event replay with overlapping cursors OK")
        # Replay a historic user prompt in a new turn, preserving the original.
        sid = "fixture-limited"
        original = api("/ai/sessions/" + sid)["messages"]
        assert len(original) == 2
        replay = api(
            "/ai/chat",
            {
                "session_id": sid,
                "provider_id": provider,
                "host_ids": [host],
                "messages": [{"role": "user", "content": original[0]["content"]}],
            },
        )
        assert replay[-1]["message_id"] != recorded["id"] and counts["limited"] == 3
        saved = api("/ai/sessions/" + sid)["messages"]
        assert len(saved) == 4 and saved[:2] == original
        assert len(api("/ai/usage?session=" + sid)["messages"]) == 2
        print("historical regeneration, independent usage and original messages OK")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(4)
            offline = host
            host = api(
                "/hosts",
                dict(
                    name="slow",
                    hostname="127.0.0.1",
                    port=listener.getsockname()[1],
                    username="guest",
                    auth_type="password",
                    password="fixture",
                ),
            )["id"]
            start = time.monotonic()
            failed = check("slow-ssh", "partially_completed", 2)
            assert (
                14 <= time.monotonic() - start <= 33 and not failed["evidence"][0]["ok"]
            )
            host = offline
        for name in [
            "bad",
            "malformed",
            "no-id",
            "empty",
            "long",
            "unsafe",
            "oversized",
        ]:
            check(name, "failed", 1)
        nonstream = check("non-stream", "completed", 1)
        assert nonstream["usage"][0]["meta"]["cached_tokens"] == 40
        assert nonstream["usage"][0]["meta"]["reasoning_tokens"] == 2
        totals = api("/ai/usage?session=fixture-non-stream")["session"][0]
        assert (
            totals["input"] == 200 and totals["output"] == 5 and totals["requests"] == 1
        )
        check("loop", "failed", 3)
        check("rounds", "budget_exceeded", 4)
        task = check("scope", "partially_completed", 2)
        assert task["evidence"][0]["ok"] is False
        viewer = client()
        other = {"username": "observer", "password": secrets.token_hex(20)}
        api("/auth/users", {**other, "action": "create", "role": "viewer"})
        api("/auth/login", other, viewer)
        for path, body in [
            ("/ai/tasks", None),
            ("/ai/usage?session=fixture-non-stream", None),
            ("/ai/tasks/" + task["id"], None),
            ("/ai/tasks/" + task["id"], {"action": "resume"}),
            ("/ai/tasks/" + task["id"] + "/events", None),
        ]:
            try:
                api(path, body, viewer)
                raise AssertionError("viewer access")
            except urllib.error.HTTPError as err:
                assert err.code in (401, 403, 404, 409), err
        print("viewer blocked for list, detail, actions, stream")
        for action in ("pause", "cancel"):
            pending = pool.submit(
                check, action, "paused" if action == "pause" else "cancelled", 1
            )
            for _ in range(100):
                if counts[action] > 0:
                    break
                time.sleep(0.03)
            current = api("/ai/tasks?session=fixture-" + action)[0]
            endpoint = "/ai/tasks/" + current["id"]
            api(endpoint, {"action": action})
            pending.result()
            if action == "pause":
                api(endpoint, {"action": "resume"})
                for _ in range(120):
                    if api(endpoint)["status"] == "completed":
                        break
                    time.sleep(0.05)
                assert counts[action] == 2 and api(endpoint)["status"] == "completed"
                print("manual resume once")
    with launch(MAX_TOOL_CALLS=1, MAX_ACTIVE=2, MAX_OUTPUT=7):
        for label in ("call-budget", "timeout", "output-budget"):
            check(label, "budget_exceeded", 1)
    with launch(TOKEN_BUDGET=1):
        check("token-budget", "budget_exceeded", 0)
    with launch(COST_BUDGET=0.0001, INPUT_PER_MILLION=2, OUTPUT_PER_MILLION=10):
        check("cost-budget", "budget_exceeded", 0)
    server.shutdown()
