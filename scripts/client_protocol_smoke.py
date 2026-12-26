"""Exercise the actual OpsLink binary and stdio adapter with disposable data.

Run with Python 3.10+ after cargo build. No browser, real SSH server, external
models or provisioned credentials. All HTTP requests stay on 127.0.0.1.
Add --ssh with asyncssh installed for a loopback SSH and PTY fixture.
"""
import contextlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(os.environ.get("OPSLINK_BINARY", ROOT / "target/debug/aegis-ssh")).resolve()
BRIDGE = ROOT / "scripts/opslink_mcp.py"
ORIGIN = "https://ops.example.org"
VERSION = "2026-07-28"
META = {
    "io.modelcontextprotocol/protocolVersion": VERSION,
    "io.modelcontextprotocol/clientCapabilities": {},
    "io.modelcontextprotocol/clientInfo": {"name": "fixture", "version": "1"},
}


class Service:
    def __init__(self, directory):
        self.cfg = directory / "opslink.toml"
        self.directory = directory
        self.cookie = ""
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.cfg.write_text(
            f'[server]\nbind="127.0.0.1:{self.port}"\npublic_url="{ORIGIN}"\n'
            f'data_dir={json.dumps(str(directory))}\nlog="error"\n[monitor]\nbackground_secs=300\n'
        )

    @contextlib.contextmanager
    def run(self):
        self.cookie = ""
        with subprocess.Popen([BINARY, "--config", self.cfg], cwd=self.directory) as proc:
            try:
                for _ in range(100):
                    assert proc.poll() is None, "OpsLink failed to start"
                    try:
                        if self.api("/health")["status"] == "ok":
                            break
                    except OSError:
                        time.sleep(0.15)
                else:
                    raise RuntimeError("OpsLink startup timeout")
                yield self
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        proc.kill()

    def api(self, path, data=None, *, status=200, token=None, admin=False, method=None, headers=None):
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if token:
            h["Authorization"] = "Bearer " + token
        if admin and self.cookie:
            h["Cookie"] = self.cookie
        h.update(headers or {})
        body = data if data is None or isinstance(data, bytes) else json.dumps(data).encode()
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", self.port, timeout=18)) as conn:
            conn.request(method or ("GET" if body is None else "POST"), "/api/v1" + path, body, h)
            response = conn.getresponse()
            payload = response.read()
            assert response.status == status, (path, response.status, status)
            if admin:
                for header, value in response.getheaders():
                    if header.lower() == "set-cookie" and value.startswith("aegis_session="):
                        self.cookie = value.partition(";")[0]
            if token:
                assert token.encode() not in payload, "API key leaked in response"
            if not payload or "application/json" not in response.getheader("Content-Type", ""):
                return None
            return json.loads(payload)


def rpc(method, rid, params=None):
    msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
    if rid is not None:
        msg["id"] = rid
    return msg


LOG_TOOLS = {"container_logs", "service_logs", "task_logs", "job_logs"}


def check_protocol(s, key, target, other):
    token = key["token"]
    me = s.api("/client/whoami", token=token)
    assert me["key_id"] == key["id"] and me["host_ids"] == [target] and not me["direct"]
    s.api("/clients", token=token, status=401)
    s.api("/client/tools", admin=True, status=401)
    s.api("/client/mcp", token=token, status=405)
    s.api("/client/mcp", rpc("ping", 1), status=401)
    assert s.api("/client/mcp", b"{", token=token, status=400)["error"]["code"] == -32700

    schema = s.api("/client/openapi.json")
    # The public reference grows with the tool registry. Check the shape and
    # identity of each operation, then compare the authenticated view to the
    # actual grant rather than freezing an obsolete number of paths.
    prefix = "/api/v1/client/tools/"
    assert schema["security"] == [{"OpsLinkKey": []}]
    public_tools = set()
    for path, methods in schema["paths"].items():
        assert set(methods) == {"post"}
        op = methods["post"]
        name = op["operationId"]
        assert name and name not in public_tools and path == prefix + name
        public_tools.add(name)
        assert op["requestBody"]["content"]["application/json"]["schema"]["type"] == "object"
        assert op["responses"]["200"]["content"]["application/json"]["schema"]["type"] == "object"
    assert {"hosts_list", "host_metrics", "server_exec", "cloud_api_call", "github_api_call"} <= public_tools
    assert LOG_TOOLS <= public_tools
    assert schema["openapi"] == "3.1.0" and schema["servers"][0]["url"] == ORIGIN
    assert schema["components"]["securitySchemes"]["OpsLinkKey"]["scheme"] == "bearer"
    assert schema["paths"]["/api/v1/client/tools/server_exec"]["post"]["x-openai-isConsequential"]
    assert not schema["paths"]["/api/v1/client/tools/hosts_list"]["post"]["x-openai-isConsequential"]
    assert all(secret not in json.dumps(schema) for secret in [token, target, other])

    catalog = s.api("/client/tools", token=token)["tools"]
    names = [entry["name"] for entry in catalog]
    assert "hosts_list" in names and "host_metrics" in names and "server_exec" not in names
    assert len(names) == len(set(names))
    assert LOG_TOOLS.isdisjoint(names)
    assert set(names) == set(me["effective_tools"]) < public_tools
    scoped = s.api("/client/openapi.json", token=token)
    assert set(scoped["paths"]) == {prefix + name for name in names}
    for tool in catalog:
        operation = scoped["paths"][prefix + tool["name"]]["post"]
        assert operation["operationId"] == tool["name"]
        assert operation["requestBody"]["content"]["application/json"]["schema"] == tool["inputSchema"]
        assert operation["responses"]["200"]["content"]["application/json"]["schema"] == tool["outputSchema"]
        assert operation["x-openai-isConsequential"] is False
    exported = s.api("/client/openai", token=token)
    assert exported == s.api("/client/openai?format=responses", token=token)
    wrapped = s.api("/client/openai?format=chat", token=token)
    assert "format" in s.api("/client/openai?format=unknown", token=token, status=400)["error"]
    assert exported["annotations"] == wrapped["annotations"] == {c["name"]: c["annotations"] for c in catalog}
    oai = exported["tools"]
    gem = s.api("/client/gemini", token=token)["tools"][0]["functionDeclarations"]
    assert [tool["name"] for tool in oai] == names == [tool["name"] for tool in gem]
    assert len(wrapped["tools"]) == len(oai)
    for o, w, g, c in zip(oai, wrapped["tools"], gem, catalog):
        assert set(o) == {"name", "description", "type", "strict", "parameters"}
        assert w == {"type": "function", "function": {k: v for k, v in o.items() if k != "type"}}
        assert c["annotations"]["readOnlyHint"] and o["description"].startswith("Read-only.")
        assert o["parameters"] == g["parametersJsonSchema"] == c["inputSchema"]
    hosts = s.api("/client/tools/hosts_list", {}, token=token)
    assert target in json.dumps(hosts) and other not in json.dumps(hosts)
    s.api("/client/tools/host_metrics", {"host_id": other}, token=token, status=403)
    assert s.api("/client/tools/server_exec", {"host_id": target}, token=token, status=403)["code"] == "CLIENT_SCOPE"
    assert s.api("/client/tools/nonexistent_tool", {}, token=token, status=404)["code"] == "NOT_FOUND"
    assert "host_id" in s.api("/client/tools/host_metrics", {}, token=token, status=400)["error"]
    assert "bogus" in s.api("/client/tools/hosts_list", {"bogus":1}, token=token, status=400)["error"]
    event = {"type": "function_call", "call_id": "call_one", "name": "hosts_list", "arguments": "{}"}
    output = s.api("/client/openai/call", event, token=token)
    assert output["type"] == "function_call_output" and output["call_id"] == "call_one"
    assert json.loads(output["output"]) == hosts
    chat = {"type": "function", "id": "call_two", "function": {"name": "hosts_list", "arguments": "{}"}}
    output = s.api("/client/openai/call", chat, token=token)
    assert output["role"] == "tool" and output["tool_call_id"] == "call_two"
    assert json.loads(output["content"]) == hosts
    gem_call = {"functionCall": {"id": "three", "name": "hosts_list", "args": {}}}
    output = s.api("/client/gemini/call", gem_call, token=token)
    assert output == {"functionResponse": {"id": "three", "name": "hosts_list", "response": hosts}}
    s.api("/client/openai/call", dict(event, arguments="["), token=token, status=400)
    s.api("/client/openai/call", dict(event, name="server_exec"), token=token, status=403)
    s.api("/client/gemini/call", {"functionCall": {"name": "host_metrics", "args": {"host_id": other}}},
          token=token, status=403)
    print("Per-key scope, Actions, OpenAI Responses/Chat Completions and Gemini native round trips OK")

    def mcp(request, **kwargs):
        return s.api("/client/mcp", request, token=token, **kwargs)

    init = rpc("initialize", "init", {"clientInfo": {"name": "probe", "version": "1"},
                                   "capabilities": {}, "protocolVersion": "2025-11-25"})
    notify = rpc("notifications/initialized", None)
    listing = rpc("tools/list", 2)
    assert mcp(init)["result"]["protocolVersion"] == "2025-11-25"
    assert mcp(notify, status=202) is None
    assert mcp(listing)["result"]["tools"] == catalog
    # Remote MCP uses a Bearer credential without ambient browser cookies.
    # A cross-origin request carrying both must never inherit admin access.
    foreign = {"Origin": "https://other.example.org"}
    mcp(listing, status=403, headers=foreign, admin=True)
    for origin in ("null", "https://other.example.org/path"):
        mcp(listing, status=403, headers={"Origin": origin})
    assert mcp(listing, headers=foreign)["result"]["tools"] == catalog
    outside = rpc("tools/call", "outside", {"name": "host_metrics", "arguments": {"host_id": other}})
    denied = mcp(outside, headers=foreign)["result"]
    assert denied["isError"] and denied["structuredContent"]["error"]["code"] == "CLIENT_SCOPE"
    s.api("/client/mcp", listing, admin=True, headers=foreign, status=403)
    hidden = rpc("tools/call", "no", {"name": "server_exec", "arguments": {"host_id": target}})
    hidden_error = mcp(hidden, status=400)["error"]
    assert hidden_error["code"] == -32602 and hidden_error["data"]["status"] == 403
    invalid = mcp(rpc("tools/call", "bad", {"name":"host_metrics","arguments":{}}))["result"]
    assert invalid["isError"] and invalid["structuredContent"]["error"]["status"] == 400
    assert "host_id" in invalid["content"][0]["text"]

    hdr = {"MCP-Protocol-Version": VERSION, "Mcp-Method": "server/discover"}
    discover = rpc("server/discover", 3, {"_meta": META})
    assert VERSION in mcp(discover, headers=hdr)["result"]["supportedVersions"]
    hdr.update({"Mcp-Method": "tools/call", "Mcp-Name": "hosts_list"})
    call = rpc("tools/call", 4, {"name": "hosts_list", "arguments": {}, "_meta": META})
    result = mcp(call, headers=hdr)["result"]
    assert not result["isError"] and json.loads(result["content"][0]["text"]) == hosts
    assert result["resultType"] == "complete"
    hdr["Mcp-Name"] = "other"
    assert mcp(call, headers=hdr, status=400)["error"]["code"] == -32020
    print("Legacy and current MCP, malformed JSON, Origin and header checks OK")

    reqs = [init, notify, listing, discover, call]
    proc = subprocess.run(
        [sys.executable, "-I", "-B", BRIDGE],
        env={"OPSLINK_API_KEY": token, "OPSLINK_MCP_URL": f"http://127.0.0.1:{s.port}/api/v1/client/mcp"},
        input="".join(json.dumps(q) + "\n" for q in reqs), text=True, timeout=12, capture_output=True,
    )
    assert proc.returncode == 0 and token not in proc.stdout + proc.stderr
    replies = [json.loads(line) for line in proc.stdout.splitlines()]
    assert [item["id"] for item in replies] == ["init", 2, 3, 4]
    assert all("result" in item for item in replies)
    assert replies[-1]["result"] == result
    s.api("/clients/calls",token=token,status=401)
    log=s.api("/clients/calls?key_id="+key["id"],admin=True)
    assert {r["protocol"] for r in log["calls"]}=={"openai","rest","gemini","mcp"}
    assert any(r["status"]=="denied" for r in log["calls"])
    assert all(r["key_id"]==key["id"] and r["duration_ms"]>=0 for r in log["calls"])
    assert token not in json.dumps(log) and other not in json.dumps(log)
    before=log["calls"][1]["id"]
    page=s.api("/clients/calls?before="+str(before),admin=True)
    assert page["calls"] and max(r["id"] for r in page["calls"])<before
    print("Owner-only activity, per-key and cursor filters, denied attempts and redaction OK")
    print("Local stdio bridge, mixed protocol modes, no token echoes OK")


@contextlib.contextmanager
def terminal(s, host):
    """Hold the PTY's HTTP upgrade open and read the first server frame only."""
    import base64

    key = base64.b64encode(secrets.token_bytes(16)).decode()
    request = (f"GET /api/v1/ws/terminal/{host} HTTP/1.1\r\nHost: 127.0.0.1:{s.port}\r\n"
               "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
               f"Sec-WebSocket-Key: {key}\r\nCookie: {s.cookie}\r\n\r\n")
    with socket.create_connection(("127.0.0.1", s.port), timeout=8) as ws, ws.makefile("rb") as stream:
        ws.sendall(request.encode())
        assert stream.readline().startswith(b"HTTP/1.1 101 ")
        while stream.readline().strip():
            pass
        opcode, length = stream.read(2)
        assert opcode == 0x81 and length <= 126
        if length == 126:
            length = int.from_bytes(stream.read(2), "big")
        frame = json.loads(stream.read(length))
        assert frame["type"] == "ready" and not frame["shared"]
        yield frame["terminal_id"]


def check_actions(s, owner):
    """A loopback SSH fixture records canned requests and never runs a shell."""
    import asyncio
    import asyncssh
    from concurrent.futures import ThreadPoolExecutor

    fixture_key = asyncssh.generate_private_key("ssh-ed25519")
    password = secrets.token_hex(16)
    seen = []

    class Fixture(asyncssh.SSHServer):
        def password_auth_supported(self):
            return True

        def validate_password(self, username, supplied):
            return username == "fixture" and secrets.compare_digest(password, supplied)

    async def execute(proc):
        if proc.command is None:
            raw = await proc.stdin.read(128)
            if raw == b"printf tab\r":
                seen.append("tab")
                proc.stdout.write(b"terminal-reply\n")
                await proc.stdin.read()
            proc.exit(0)
        elif proc.command in ("printf reviewed", "printf direct"):
            seen.append(proc.command)
            proc.stdout.write(b"isolated-test-reply\n")
            proc.exit(0)
        else:
            proc.exit(1)

    def wait_for(token, rid):
        for _ in range(50):
            result = s.api("/client/tools/request_status", {"request_id": rid}, token=token)
            if result["status"] not in ("pending", "running"):
                return result
            time.sleep(0.1)
        raise RuntimeError("Operations timeout")

    loop = asyncio.new_event_loop()
    server = loop.run_until_complete(asyncssh.create_server(
        Fixture, "127.0.0.1", 0, encoding=None, line_editor=False, server_host_keys=[fixture_key],
        process_factory=execute,
    ))
    with ThreadPoolExecutor(max_workers=1) as pool:
        pool.submit(loop.run_forever)
        try:
            host = s.api("/hosts", {
                "name": "ssh-fixture", "hostname": "127.0.0.1", "port": server.get_port(),
                "username": "fixture", "auth_type": "password", "password": password,
            }, admin=True, status=201)["id"]
            s.api(f"/hosts/{host}/trust-key", {
                "algorithm": "ssh-ed25519", "fingerprint": fixture_key.get_fingerprint(),
            }, admin=True)
            opts = dict(name="review", scopes=["operate", "terminal"], host_ids=[host], days=1,
                        password=owner["password"], otp="")
            review = s.api("/clients", opts, admin=True)
            hints = s.api("/client/openai?format=chat", token=review["token"])["annotations"]["server_exec"]
            assert hints["destructiveHint"] and not hints["readOnlyHint"]
            direct = s.api("/clients", dict(opts, name="direct", direct=True), admin=True)
            args = dict(host_id=host, request_id="approval_1", command="printf reviewed")
            tool = "/client/tools/server_exec"
            pending = s.api(tool, args, token=review["token"])
            assert pending["status"] == "pending"
            assert s.api(tool, args, token=review["token"])["id"] == pending["id"]
            s.api(tool, dict(args, command="printf direct"), token=review["token"], status=409)
            s.api("/client/tools/request_status", {"request_id": "approval_1"},
                  token=direct["token"], status=404)
            approval = "/clients/requests/" + pending["id"]
            s.api(approval, {"approve": True}, token=review["token"], status=401)
            assert not seen
            s.api(approval,token=review["token"],status=401)
            assert s.api(approval,admin=True)["mode"]=="approval"
            with ThreadPoolExecutor(max_workers=1) as watcher:
                waiting=watcher.submit(s.api,"/client/tools/request_wait", {"request_id":"approval_1"}, token=review["token"])
                time.sleep(0.2)
                assert not waiting.done()
                assert s.api(approval, {"approve": True}, admin=True)["status"] == "running"
                assert waiting.result(timeout=6)["status"]=="success"
            assert "isolated-test-reply" in s.api(approval,admin=True)["result"]["stdout"]
            print("Wait for approval and owner-only execution result OK")
            result = wait_for(review["token"], "approval_1")
            assert result["status"] == "success" and "isolated-test-reply" in result["result"]["stdout"]
            assert s.api(tool, args, token=review["token"])["status"] == "success"
            s.api(approval, {"approve": True}, admin=True, status=409)
            deny = s.api(tool, dict(args, request_id="deny_1"), token=review["token"])
            s.api("/clients/requests/" + deny["id"], {"approve": False}, admin=True)
            assert wait_for(review["token"], "deny_1")["status"] == "rejected"
            assert seen == ["printf reviewed"]
            print("Default approval, duplicate submission, second approval, cross-key isolation and refusal OK")

            direct_args = dict(args, request_id="direct_1", command="printf direct")
            event = {"type": "function_call", "call_id": "test",
                     "name": "server_exec", "arguments": json.dumps(direct_args)}
            direct_call = s.api("/client/openai/call", event, token=direct["token"])
            assert json.loads(direct_call["output"])["request_id"] == "direct_1"
            assert wait_for(direct["token"], "direct_1")["status"] == "success"
            assert s.api(tool, direct_args, token=direct["token"])["status"] == "success"
            assert seen == ["printf reviewed", "printf direct"]
            print("Direct OpenAI function request completed exactly once via loopback SSH")

            with terminal(s, host) as tab:
                token = direct["token"]
                tab_args = dict(host_id=host, terminal_id=tab)
                send = dict(tab_args, command="printf tab", request_id="tab_1")
                s.api("/client/tools/terminal_send", send, token=token, status=400)
                s.api(f"/terminals/{tab}/control", {"enabled": True}, admin=True)
                tabs = s.api("/client/tools/terminal_list", {"host_id": host}, token=token)["terminals"]
                assert len(tabs) == 1 and tabs[0]["terminal_id"] == tab
                pending=s.api("/client/tools/terminal_send",dict(send,request_id="tab_old"),token=review["token"])
                for enabled in (False,True):
                    s.api(f"/terminals/{tab}/control", {"enabled":enabled}, admin=True)
                s.api("/clients/requests/"+pending["id"],{"approve":True},admin=True)
                assert wait_for(review["token"],"tab_old")["status"]=="failed" and "tab" not in seen
                part = {"functionCall": {"name": "terminal_send", "args": send, "id": "tab_call"}}
                ack = s.api("/client/gemini/call", part, token=token)["functionResponse"]
                assert ack["id"] == "tab_call" and wait_for(token, "tab_1")["status"] == "success"
                for _ in range(25):
                    tail = s.api("/client/tools/terminal_tail", tab_args, token=token)
                    if "terminal-reply" in json.dumps(tail):
                        break
                    time.sleep(0.1)
                else:
                    raise RuntimeError("No shared terminal reply")
                s.api(f"/terminals/{tab}/control", {"enabled": False}, admin=True)
                s.api("/client/tools/terminal_send", dict(send, request_id="tab_2"), token=token, status=400)
                assert seen == ["printf reviewed", "printf direct", "tab"]
                print("Live PTY, explicit AI opt-in, Gemini tool send, shared terminal result and control off OK")
            path="/clients/"+review["id"]+"/turbo"
            start={"minutes":5,"password":owner["password"]}
            s.api(path,start,token=review["token"],status=401)
            s.api(path,dict(start,minutes=90),admin=True,status=400)
            s.api(path,{"minutes":5},admin=True,status=401)
            hold=s.api(tool,dict(args,request_id="pending_before_turbo"),token=review["token"])
            until=s.api(path,start,admin=True)["turbo_until"]
            assert 290<until-time.time()<=301
            assert s.api("/client/whoami",token=review["token"])["turbo_until"]==until
            assert s.api("/clients/requests/"+hold["id"],admin=True)["status"]=="pending"
            s.api("/clients/requests/"+hold["id"],{"approve":False},admin=True)
            turbo=s.api(tool,dict(args,request_id="turbo_1"),token=review["token"])
            assert turbo["mode"]=="turbo"
            assert wait_for(review["token"],"turbo_1")["status"]=="success"
            assert s.api(path,{"minutes":0},admin=True)["turbo_until"] is None
            assert seen.count("printf reviewed")==2
            assert s.api(tool,dict(args,request_id="turbo_1"),token=review["token"])["mode"]=="turbo"
            assert seen.count("printf reviewed")==2
            s.api(path,start,admin=True)
            with sqlite3.connect(s.directory/"aegis.db") as db:
                db.execute("UPDATE client_keys SET turbo_until=unixepoch()-1 where id=?",(review["id"],))
            db.close()
            assert s.api("/client/whoami",token=review["token"])["turbo_until"] is None
            records=s.api("/clients/calls?key_id="+review["id"],admin=True)["calls"]
            assert any(r["request_id"]=="turbo_1" and r["status"]=="success" for r in records)
            assert all(s not in json.dumps(records) for s in ("printf reviewed","isolated-test-reply",review["token"]))
            print("Turbo approval isolation, recheck, expiry, disable, exactly-once behavior, terminal grant rotation OK")
            revoked = s.api(tool, dict(args, request_id="cancel_1"), token=review["token"])
            assert revoked["mode"]=="approval" and revoked["status"]=="pending"
            for key in [review, direct]:
                s.api("/clients/" + key["id"], admin=True, method="DELETE")
            with sqlite3.connect(s.directory / "aegis.db") as db:
                state = db.execute("SELECT status,payload FROM client_requests WHERE id=?", (revoked["id"],))
                assert state.fetchone() == ("rejected", "")
                assert not db.execute("SELECT 1 FROM client_requests WHERE result LIKE '%isolated-test-reply%'").fetchone()
            db.close()
            print("Revoke cancelled pending request and completed result was encrypted at rest")
        finally:
            loop.call_soon_threadsafe(server.close)
            loop.call_soon_threadsafe(loop.stop)
    loop.close()



def main():
    with tempfile.TemporaryDirectory() as tmp:
        s = Service(Path(tmp))
        owner = {"username": "fixture", "password": secrets.token_urlsafe(30)}
        with s.run():
            s.api("/auth/setup", owner, admin=True)
            assert s.cookie
            hosts = [s.api("/hosts", {
                "name": "test-" + name, "hostname": "127.0.0.1", "port": 1,
                "username": "ops", "auth_type": "password", "password": secrets.token_hex(24),
            }, admin=True, status=201)["id"] for name in ("one", "two")]
            opts = dict(name="probe", scopes=["monitor"], host_ids=hosts[:1], days=7,
                        password=owner["password"], otp="")
            key = s.api("/clients", opts, admin=True)
            assert key["token"].startswith("olk_")
            # API access must never grant a cookie or a second credential.
            s.api("/clients", opts, token=key["token"], status=401)
            s.api("/client/whoami", admin=True, status=401)
            overview = s.api("/clients", admin=True)
            assert key["token"] not in json.dumps(overview) and overview["keys"][0]["id"] == key["id"]
            check_protocol(s, key, *hosts)
            logs = s.api("/clients", dict(opts, name="logs-reader", scopes=["logs"]), admin=True)
            hints = s.api("/client/openai?format=chat", token=logs["token"])["annotations"]
            assert set(hints) == LOG_TOOLS | {"hosts_list"}
            assert all(h["readOnlyHint"] and not h["destructiveHint"] for h in hints.values())
            assert s.api("/client/tools/fleet_status",{},token=key["token"])["hosts"][0]["freshness"]=="missing"
            s.api("/clients/"+key["id"]+"/turbo",{"minutes":5,"password":owner["password"]},admin=True,status=403)
            snap=dict(host_id=hosts[0],sampled_at=time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime(time.time()-7200)),os_info="fixture",cpu_cores=1,cpu_percent=37.5,
                      load1=0.,load5=0.,load15=0.,mem_total_kb=100,mem_available_kb=35,mem_used_kb=65,mem_used_percent=65.,
                      swap_total_kb=0,swap_used_kb=0,swap_used_percent=0.,disks=[],networks=[],ports=[],containers=[],docker_available=False)
            with sqlite3.connect(s.directory/"aegis.db") as db:
                db.execute("insert into host_metrics(host_id,sampled_at,cpu_percent,mem_used_percent,payload_json) values(?,?,?,?,?)",
                           (hosts[0],snap["sampled_at"],37.5,65.,json.dumps(snap)))
            db.close()
            cached=s.api("/monitor/fleet?cached=true",admin=True)
            assert cached["online_hosts"]==0 and cached["total_hosts"]==2
            history = {row["host_id"]: row for row in cached["hosts"]}
            assert set(history) == set(hosts)
            assert history[hosts[0]]["freshness"] == "stale" and history[hosts[0]]["snapshot"]["cpu_percent"] == 37.5
            assert history[hosts[1]]["freshness"] == "missing" and history[hosts[1]]["snapshot"] is None
            # An earlier scheduler pass may already have reported the offline fixtures.
            for row in history.values():
                if row["collection_status"] in {"ssh_unreachable", "collection_failed"}:
                    assert row["error"] and row["error"] == row["error_reason"]
                else:
                    assert row["collection_status"] in {"stale", "unknown"} and not row["error"]
            current=s.api("/monitor/fleet?refresh=true&host_ids="+hosts[0],admin=True)["hosts"][0]
            assert current["error"] and current["snapshot"]["cpu_percent"]==37.5
            [machine]=s.api("/client/tools/fleet_status",{},token=key["token"])["hosts"]
            assert machine["freshness"]=="stale" and machine["host_id"]==hosts[0] and machine["cpu_percent"]==37.5
            print("Cached snapshot before SSH, failed refresh preservation, historical vs missing, scoped fleet OK")
            if '--ssh' in sys.argv:
                check_actions(s, owner)
            restart_key=s.api("/clients",dict(opts,name="ephemeral",scopes=["terminal"]),admin=True)
            start="/clients/"+restart_key["id"]+"/turbo"
            data={"minutes":15,"password":owner["password"]}
            s.api(start,data,admin=True)
            s.api("/auth/lock",admin=True,method="POST")
            assert s.api("/client/whoami",token=restart_key["token"])["turbo_until"] is None
            assert s.api("/auth/login/start",owner,admin=True)["authenticated"]
            assert not s.api("/client/whoami",token=restart_key["token"])["turbo_until"]
            assert all(not k["turbo_until"] for k in s.api("/clients",admin=True)["keys"])
            s.api(start,data,admin=True)
            print("Vault lock terminates Turbo, new unlock cannot revive expired grant OK")
        with sqlite3.connect(Path(tmp) / "aegis.db") as db:
            assert not db.execute("SELECT 1 FROM client_keys WHERE digest=?", (key["token"],)).fetchone()
        db.close()
        with s.run():
            assert not s.api("/client/whoami",token=restart_key["token"])["turbo_until"]
            assert s.api("/client/tools/fleet_status",{},token=key["token"])["hosts"][0]["freshness"]=="stale"
            assert s.api("/client/whoami", token=key["token"])["key_id"] == key["id"]
            assert s.api("/auth/login/start", owner, admin=True)["authenticated"]
            with sqlite3.connect(Path(tmp) / "aegis.db") as fixture:
                fixture.execute("UPDATE hosts SET hostname='host-changed.invalid' WHERE id=?", hosts[:1])
            fixture.close()
            assert s.api("/client/whoami", token=key["token"])["host_ids"] == []
            s.api("/client/tools/host_metrics",{"host_id":hosts[0]},token=key["token"],status=403)
            assert s.api("/clients/" + key["id"], admin=True, method="DELETE")["revoked"]
            s.api("/client/tools", token=key["token"], status=401)
            s.api("/client/mcp", rpc("tools/list", 3), token=key["token"], status=401)
            disabled=s.api("/clients",dict(opts,name="disabled"),admin=True)
            with sqlite3.connect(Path(tmp) / "aegis.db") as fixture:
                fixture.execute("UPDATE users SET disabled=1 WHERE username=?", (owner["username"],))
                fixture.execute("UPDATE users SET disabled=0 WHERE username=?", (owner["username"],))
            fixture.close()
            s.api("/client/whoami", token=disabled["token"],status=401)
        print("Issuer, restart, host reassignment and revocation across transports OK")


if __name__ == "__main__":
    main()
