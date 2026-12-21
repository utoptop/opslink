"""Run installed MCP clients with local, deterministic model responses.

Only the clients, OpsLink, its API and the SSH/PTY transport are under test.
Neither the model fixture nor the SSH server ever executes a shell command.
See docs/CLIENT_CLI_SMOKE.md for dependencies and test boundaries.
"""

import argparse
import asyncio
import contextlib
import http.server
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import asyncssh

sys.path.insert(0, str(Path(__file__).resolve().parent))
from client_protocol_smoke import ROOT, Service, terminal

PROMPT = "Use only OpsLink MCP on the isolated SSH fixture. Run the monitoring, approval and PTY checks."
TOOLS = (
    "hosts_list",
    "fleet_status",
    "host_metrics",
    "server_exec",
    "request_wait",
    "terminal_list",
    "terminal_send",
    "terminal_tail",
    "request_status",
)


@contextlib.contextmanager
def loopback_host(s, seen):
    """Record exact inputs. Canned responses only, including on the PTY."""
    password = secrets.token_hex(24)
    key = asyncssh.generate_private_key("ssh-ed25519")

    class Fixture(asyncssh.SSHServer):
        def password_auth_supported(self):
            return True

        def validate_password(self, username, supplied):
            return username == "fixture" and secrets.compare_digest(password, supplied)

    async def reply(proc):
        if proc.command is None:
            if await proc.stdin.read(128) == b"printf terminal\r":
                seen.append("terminal")
                proc.stdout.write(b"fixture-pty-output\n")
                await proc.stdin.read()
        elif proc.command == "printf approved":
            seen.append("ssh")
            proc.stdout.write(b"fixture-ssh-output\n")
        else:
            proc.exit(1)
            return
        proc.exit(0)

    loop = asyncio.new_event_loop()
    server = loop.run_until_complete(
        asyncssh.create_server(
            Fixture,
            "127.0.0.1",
            0,
            encoding=None,
            line_editor=False,
            server_host_keys=[key],
            process_factory=reply,
        )
    )
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(loop.run_forever)
            try:
                login = {
                    "hostname": "127.0.0.1",
                    "port": server.get_port(),
                    "username": "fixture",
                    "password": password,
                    "auth_type": "password",
                }
                host = s.api("/hosts", dict(login, name="fixture"), admin=True, status=201)["id"]
                s.api("/hosts", dict(login, name="unassigned", port=1), admin=True, status=201)
                s.api(
                    f"/hosts/{host}/trust-key",
                    {
                        "algorithm": "ssh-ed25519",
                        "fingerprint": key.get_fingerprint(),
                    },
                    admin=True,
                )
                yield host
            finally:
                loop.call_soon_threadsafe(server.close)
                loop.call_soon_threadsafe(loop.stop)
    finally:
        tasks = asyncio.all_tasks(loop)
        for task in tasks:
            task.cancel()
        if tasks:
            loop.run_until_complete(asyncio.gather(*tasks, return_exceptions=True))
        loop.close()


def seed_sample(s, host):
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    data = {
        "host_id": host,
        "sampled_at": stamp,
        "os_info": "fixture",
        "cpu_cores": 2,
        "cpu_percent": 27.5,
        "load1": 0,
        "load5": 0,
        "load15": 0,
        "mem_total_kb": 2048,
        "mem_available_kb": 1024,
        "mem_used_kb": 1024,
        "mem_used_percent": 50,
        "swap_total_kb": 0,
        "swap_used_kb": 0,
        "swap_used_percent": 0,
        "disks": [],
        "networks": [],
        "ports": [],
        "docker_available": False,
        "containers": [],
    }
    with contextlib.closing(sqlite3.connect(s.directory / "aegis.db")) as db, db:
        db.execute(
            "INSERT INTO host_metrics(host_id,sampled_at,cpu_percent,mem_used_percent,payload_json) "
            "VALUES(?,?,27.5,50,?)",
            (host, stamp, json.dumps(data)),
        )
    return stamp


def scenario(s, owner, key, host, tab, stamp, seen):
    """Only this test controller has the admin session. The CLI gets one scoped key."""
    result = yield "hosts_list", {}
    assert result["hosts"] == [{"host_id": host, "name": "fixture"}]
    target = {"host_id": host}
    fleet = yield "fleet_status", {}
    (row,) = fleet["hosts"]
    assert row["host_id"] == host and row["freshness"] == "fresh"
    sample = yield "host_metrics", target
    for metric in (row, sample):
        assert metric["sampled_at"] == stamp
        assert metric["cpu_percent"] == 27.5 and metric["mem_used_percent"] == 50

    pending = yield "server_exec", dict(target, request_id="approved", command="printf approved")
    assert pending["status"] == "pending" and pending["mode"] == "approval" and not seen
    approval = "/clients/requests/" + pending["id"]
    assert s.api(approval, {"approve": True}, admin=True)["status"] == "running"
    completed = yield "request_wait", {"request_id": "approved"}
    assert completed["status"] == "success" and "fixture-ssh-output" in completed["result"]["stdout"]
    assert seen == ["ssh"]

    s.api(f"/terminals/{tab}/control", {"enabled": True}, admin=True)
    tabs = yield "terminal_list", target
    assert [x["terminal_id"] for x in tabs["terminals"]] == [tab]
    timer = "/clients/" + key["id"] + "/turbo"
    assert s.api(timer, {"minutes": 5, "password": owner["password"]}, admin=True)["turbo_until"]
    tty = dict(target, terminal_id=tab)
    ack = yield "terminal_send", dict(tty, command="printf terminal", request_id="pty")
    assert ack["mode"] == "turbo" and ack["status"] in ("running", "success")
    sent = yield "request_wait", {"request_id": "pty"}
    assert sent["status"] == "success" and sent["result"]["sent"]
    assert sent["result"]["exit_verified"] is False
    for _ in range(5):
        output = yield "terminal_tail", tty
        if "fixture-pty-output" in output["output"][0]["output_redacted"]:
            break
        time.sleep(0.1)
    else:
        raise AssertionError("PTY response not observed by the client")
    assert seen == ["ssh", "terminal"]
    assert s.api(timer, {"minutes": 0}, admin=True)["turbo_until"] is None
    s.api(f"/terminals/{tab}/control", {"enabled": False}, admin=True)
    refused = yield "server_exec", dict(target, request_id="refused", command="printf approved")
    assert refused["mode"] == "approval" and refused["status"] == "pending"
    s.api("/clients/requests/" + refused["id"], {"approve": False}, admin=True)
    final = yield "request_status", {"request_id": "refused"}
    assert final["status"] == "rejected" and seen == ["ssh", "terminal"]


def codex_response(request, turn, tool, args):
    """Respond using only the MCP namespace or flat name advertised by Codex."""
    response = {
        "id": f"resp_{turn}",
        "object": "response",
        "model": request["model"],
        "status": "in_progress",
        "output": [],
    }
    frames = []

    def emit(kind, **fields):
        event = {"type": "response." + kind, "sequence_number": len(frames), **fields}
        frames.append(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n")

    emit("created", response=response)
    if tool:
        namespace = "mcp__opslink"
        names = {t.get("name"): t for t in request["tools"]}
        item = {
            "type": "function_call",
            "call_id": f"call_{turn}",
            "id": f"fc_{turn}",
            "arguments": json.dumps(args),
        }
        if namespace in names:
            assert tool in {t["name"] for t in names[namespace]["tools"]}, tool
            item.update(namespace=namespace, name=tool)
        else:
            name = namespace + "__" + tool
            assert name in names, name
            item.update(name=name)
    else:
        item = {
            "type": "message",
            "id": f"msg_{turn}",
            "role": "assistant",
            "content": [{"type": "output_text", "text": "OPSLINK_DONE", "annotations": []}],
        }
    emit("output_item.added", output_index=0, item={**item, "status": "in_progress"})
    item.update(status="completed")
    emit("output_item.done", output_index=0, item=item)
    response.update(status="completed", output=[item])
    emit("completed", response=response)
    return "".join(frames).encode()


def gemini_response(request, tool, args):
    if tool:
        names = [fun["name"] for t in request["tools"] for fun in t.get("functionDeclarations", [])]
        (name,) = [n for n in names if n.endswith("opslink_" + tool) or n == tool]
        part = {"functionCall": {"name": name, "args": args}}
    else:
        part = {"text": "OPSLINK_DONE"}
    result = {
        "candidates": [{"content": {"role": "model", "parts": [part]}, "finishReason": "STOP", "index": 0}],
        "usageMetadata": {"promptTokenCount": 12, "candidatesTokenCount": 6, "totalTokenCount": 18},
    }
    return f"data: {json.dumps(result)}\n\n".encode()


@contextlib.contextmanager
def model(client, steps, token, calls):
    # Raw model prompts and CLI logs stay in memory. No browser session or
    # OpsLink key may be included in tool output sent to this fixture.
    failures = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            try:
                data = self.rfile.read(int(self.headers["Content-Length"]))
                assert token.encode() not in data and token not in str(self.headers)
                request = json.loads(data)
                if client == "codex":
                    assert self.path == "/v1/responses"
                    outputs = [x["output"] for x in request["input"] if x["type"] == "function_call_output"]
                else:
                    assert ":streamGenerateContent" in self.path
                    outputs = [
                        p["functionResponse"]["response"].get("output", "")
                        for m in request["contents"]
                        for p in m.get("parts", [])
                        if "functionResponse" in p
                    ]
                assert len(outputs) == len(calls), (
                    f"Unexpected tool result count {len(outputs)} for {calls} with {len(request.get('tools', []))} tools"
                )
                last = outputs[-1] if outputs else None
                if last is not None:
                    # Strip Codex timing or Gemini untrusted-context framing.
                    assert "{" in last, f"Missing JSON from {calls[-1]}"
                    last, _ = json.JSONDecoder().raw_decode(last[last.index("{") :])
                try:
                    turn = len(calls) + 1
                    tool, args = steps.send(last)
                except StopIteration:
                    tool, args = None, {}
                if tool:
                    calls.append(tool)
                response = (
                    codex_response(request, turn, tool, args)
                    if client == "codex"
                    else gemini_response(request, tool, args)
                )
            except (AssertionError, LookupError, ValueError, TypeError, OSError) as exc:
                failures.append(exc)
                self.send_error(400)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

    with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()
            if failures:
                raise failures[0] from None


def render_template(mode, mcp):
    """Use the same template generator as the web page, without exposing the key to Node."""
    node = shutil.which("node")
    if not node:
        raise SystemExit("Install Node.js 22.18+ to load clientTemplates.ts.")
    js = """import {template} from './web/src/components/clientTemplates.ts';
            const [mode, origin] = process.argv.slice(1);
            process.stdout.write(template(mode, origin, (_, en) => en).text);"""
    text = subprocess.check_output(
        [node, "--input-type=module", "--eval", js, mode, mcp.removesuffix("/api/v1/client/mcp")],
        timeout=8,
        env={"PATH": os.defpath},
        cwd=ROOT,
        text=True,
    )
    if mode == "Codex":
        assert tomllib.loads(text) == {
            "mcp_servers": {"opslink": {"url": mcp, "bearer_token_env_var": "OPSLINK_API_KEY"}}
        }
    else:
        server = {"httpUrl": mcp, "trust": False} if mode == "Gemini CLI" else {"serverUrl": mcp}
        server["headers"] = {"Authorization": "Bearer YOUR_OPSLINK_KEY"}
        assert json.loads(text) == {"mcpServers": {"opslink": server}}
    return text


def run_cli(client, home, base, mcp, token):
    work = home / "work"
    work.mkdir()
    env = {
        "HOME": str(home),
        "PATH": os.defpath,
        "TERM": "dumb",
        "HTTP_PROXY": "http://127.0.0.1:1",
        "HTTPS_PROXY": "http://127.0.0.1:1",
        "NO_PROXY": "127.0.0.1,localhost",
        "TMPDIR": str(home),
        "LANG": "en_US.UTF-8",
    }
    executable = shutil.which(client)
    if not executable:
        raise SystemExit(f"Install {client} or add its directory to PATH.")
    if client == "gemini":
        config = render_template("Gemini CLI", mcp)
        env.update(
            PATH=os.path.dirname(shutil.which("node")) + os.pathsep + os.defpath,
            GEMINI_API_KEY="local-test-only",
            GOOGLE_GEMINI_BASE_URL=base,
            GEMINI_TELEMETRY_ENABLED="false",
            GEMINI_CLI_HOME=str(home),
        )
        cfg = home / ".gemini"
        cfg.mkdir()
        settings = {
            "general": {"enableAutoUpdate": False, "enableAutoUpdateNotification": False},
            "privacy": {"usageStatisticsEnabled": False},
            "security": {"auth": {"selectedType": "gemini-api-key"}},
            **json.loads(config.replace("YOUR_OPSLINK_KEY", token)),
        }
        (cfg / "settings.json").write_text(json.dumps(settings))
        (cfg / "trustedFolders.json").write_text(json.dumps({str(work.resolve()): "TRUST_FOLDER"}))
        (cfg / "policies").mkdir()
        (cfg / "policies" / "test.toml").write_text(
            "".join(
                f'[[rule]]\nmcpName = "opslink"\ntoolName = "{tool}"\ndecision = "allow"\npriority = 950\n'
                for tool in TOOLS
            )
        )
        args = ["-p", PROMPT, "--model", "gemini-2.5-flash", "--output-format", "stream-json"]
    else:
        config = render_template("Codex", mcp)
        env.update(CODEX_HOME=str(home), OPSLINK_API_KEY=token)
        (home / "config.toml").write_text(f"""
model_provider = "loopback"
model = "gpt-5.2"
approval_policy = "never"
sandbox_mode = "read-only"
check_for_update_on_startup = false
[analytics]
enabled = false
[model_providers.loopback]
name = "Test stub"
base_url = "{base}/v1"
wire_api = "responses"
request_max_retries = 0
stream_max_retries = 0
{config}
required = true
[mcp_servers.opslink.tools.server_exec]
approval_mode = "approve"
[mcp_servers.opslink.tools.terminal_send]
approval_mode = "approve"
[projects.{json.dumps(str(work.resolve()))}]
trust_level = "trusted"
""")
        args = ["exec", "--ephemeral", "--skip-git-repo-check", "--json", PROMPT]
    print(
        client,
        subprocess.check_output([executable, "--version"], env=env, cwd=work, text=True).strip(),
        flush=True,
    )
    result = subprocess.run(
        [executable, *args],
        timeout=60,
        check=False,
        capture_output=True,
        text=True,
        cwd=work,
        env=env,
        stdin=subprocess.DEVNULL,
    )
    assert token not in result.stderr + result.stdout, "Credential in CLI output"
    assert result.returncode == 0 and "OPSLINK_DONE" in result.stdout, f"{client} did not finish cleanly"


def check_antigravity_config():
    """The CLI lists saved connections without running a model or contacting the server."""
    cli = shutil.which("agy")
    if not cli:
        raise SystemExit("Install agy or add its directory to PATH.")
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        cfg = home / ".gemini" / "config"
        cfg.mkdir(parents=True)
        url = "http://127.0.0.1:1/api/v1/client/mcp"
        (cfg / "mcp_config.json").write_text(render_template("Antigravity", url))
        env = {
            "HOME": tmp,
            "XDG_CONFIG_HOME": str(home / ".config"),
            "PATH": os.defpath,
            "HTTP_PROXY": "http://127.0.0.1:1",
            "HTTPS_PROXY": "http://127.0.0.1:1",
            "NO_PROXY": "127.0.0.1",
        }
        version = subprocess.check_output([cli, "--version"], env=env, cwd=tmp, text=True, timeout=8).strip()
        out = subprocess.check_output([cli, "mcp", "list"], env=env, cwd=tmp, text=True, timeout=8)
        assert all(field in out for field in ["opslink", url, "enabled"]) and "YOUR_OPSLINK_KEY" not in out
        print(f"agy {version}: MCP config import OK (no sign-in or tool call)")


def test_client(client):
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as home:
        s = Service(Path(tmp))
        owner = {"username": "fixture", "password": secrets.token_urlsafe(30)}
        calls, seen = [], []
        with s.run():
            s.api("/auth/setup", owner, admin=True)
            with loopback_host(s, seen) as host, terminal(s, host) as tab:
                stamp = seed_sample(s, host)
                key = s.api(
                    "/clients",
                    {
                        "name": client,
                        "scopes": ["monitor", "terminal", "operate"],
                        "host_ids": [host],
                        "days": 1,
                        "password": owner["password"],
                        "otp": "",
                    },
                    admin=True,
                )
                steps = scenario(s, owner, key, host, tab, stamp, seen)
                with model(client, steps, key["token"], calls) as base:
                    run_cli(
                        client, Path(home), base, f"http://127.0.0.1:{s.port}/api/v1/client/mcp", key["token"]
                    )
                assert set(calls) == set(TOOLS)
                rows = s.api("/clients/calls?key_id=" + key["id"], admin=True)["calls"]
                assert [x["tool"] for x in reversed(rows)] == calls
                assert {x["protocol"] for x in rows} == {"mcp"}
                assert [x["status"] for x in rows if x["tool"] == "server_exec"] == ["rejected", "success"]
                assert next(x for x in rows if x["tool"] == "terminal_send")["status"] == "success"
                assert "printf" not in json.dumps(rows)
                assert s.api("/clients/" + key["id"], admin=True, method="DELETE")["revoked"]
                s.api("/client/tools", token=key["token"], status=401)
                print(
                    f"{client}: {len(calls)} MCP calls, fleet isolation, monitoring, approval, SSH, Turbo "
                    "PTY, reply, rejection, history and revocation OK",
                    flush=True,
                )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("clients", nargs="+", choices=["codex", "gemini", "agy"])
    for client in parser.parse_args().clients:
        if client == "agy":
            check_antigravity_config()
        else:
            test_client(client)
