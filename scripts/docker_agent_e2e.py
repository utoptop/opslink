"""Local-only, authenticated SSH fixture. Never delegates a shell or mounts a Docker socket."""

import asyncio
import sys
import secrets
import time
import tempfile
import threading
import socket
import shlex
import contextlib
from pathlib import Path
import asyncssh

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agent_e2e as f
from agent_e2e import api, docker, run

traffic = r"""import socket,time
def connect():return socket.create_connection(("127.0.0.1",18771),1)
start=time.monotonic()
live=[connect() for _ in range(4)]
while time.monotonic()-start<180:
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
"""
start = r"""
mkdir -p /home/fixture
if [ ! -e /home/fixture/demo.cfg ];then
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
fi
python3 -I -B -c "$1" &
exec haproxy -db -f /home/fixture/demo.cfg 2>>/home/fixture/proxy.log
"""
password = secrets.token_hex(24)


class SSH(asyncssh.SSHServer):
    def password_auth_supported(self):
        return True

    def validate_password(self, user, pw):
        return user == "fixture" and secrets.compare_digest(password, pw)


scripts = [
    Path("src/ai/" + s + ".py").read_text() for s in ("diagnostic", "config_patch")
]
ids = []


async def execute(process):
    args = shlex.split(process.command or "")
    read = (
        args[:2] == ["docker", "exec"]
        and len(args) == 9
        and args[2] == "-i"
        and args[3] in ids
        and args[4:8] == ["python3", "-I", "-B", "-c"]
        and args[8] in scripts
    )
    inspect = (
        len(args) == 7
        and args[:4] == ["docker", "container", "inspect", "--format"]
        and args[-2] == "--"
        and args[-1] in ["HAProxy", *ids]
        and all(x not in args[4] for x in ("Config", "Env", "Mounts"))
    )
    restart = len(args) == 3 and args[:2] == ["docker", "restart"] and args[2] in ids
    if not (read or inspect or restart):
        print("Denied", str(args[:2])[:64])
        process.exit(1)
        return
    cmd = await asyncio.create_subprocess_exec(
        "docker",
        "--context",
        "desktop-linux",
        *args[1:],
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err = await cmd.communicate(await process.stdin.read() if read else b"")
    if err:
        print(err[:200])
    process.stdout.write(out)
    process.exit(cmd.returncode)


def create(name="HAProxy"):
    cid = docker(
        "run",
        "-d",
        "--name",
        name,
        "--pull=never",
        "--network=none",
        "--memory=256m",
        "--cpus=1",
        "opslink-test/haproxy:local",
        "sh",
        "-ec",
        start,
        "sh",
        "import time;time.sleep(.4);" + traffic,
    )
    ids.append(cid)
    return cid


def exercise(port):
    with (
        tempfile.TemporaryDirectory() as f.directory,
        f.ThreadingHTTPServer(("127.0.0.1", 0), f.Model) as server,
    ):
        threading.Thread(target=server.serve_forever, daemon=True).start()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            f.bind = "127.0.0.1:" + str(s.getsockname()[1])
        f.base = "http://" + f.bind + "/api/v1"
        cid = create()
        near = create("HAProxy-SNI")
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
                "HAProxy": dict(
                    in_container=True,
                    config="/home/fixture/demo.cfg",
                    socket="/home/fixture/runtime.sock",
                    allow_patch=True,
                    error_log="/home/fixture/proxy.log",
                    health_port=18771,
                    health_path="/health",
                    memory_goal_kib=24576,
                    memory_metric="haproxy_rss_kib",
                )
            }
        }

        def launch():
            frames = api(
                "/ai/chat",
                dict(
                    provider_id=pid,
                    host_ids=[host],
                    messages=[
                        dict(
                            role="user",
                            content="解决 Docker 容器 HAProxy，禁止变更其他服务。",
                        )
                    ]
                    + [
                        dict(role=r, content="context fixture " * 18)
                        for i in range(16)
                        for r in ("assistant", "user")
                    ]
                    + [
                        dict(
                            role="user",
                            content="解决 Docker 容器 HAProxy 内存超标，确认线程数与单核配额匹配。",
                        )
                    ],
                ),
            )
            ref = frames[-1]["message_id"]
            if frames[-1]["status"] != "waiting_approval":
                print(str(api("/ai/tasks/" + ref))[:4300])
            assert frames[-1]["status"] == "waiting_approval", frames[-1]
            return ref

        def approve(ref, idx):
            details = api("/ai/tasks/" + ref)
            approval = details["approvals"][idx]["id"]
            return api(
                "/ai/proposals/" + approval + "/approve",
                {},
                {"X-OpsLink-Confirm": approval},
            )[-1]

        time.sleep(2)
        with run(target):
            api("/auth/login", user)
            ref = launch()
        with run(target):
            api("/auth/login", user)

            def step(ref, idx):
                result = approve(ref, idx)
                assert result["status"] == "succeeded", result
                for _ in range(320):
                    details = api("/ai/tasks/" + ref)
                    if details["status"] in [
                        "waiting_approval",
                        "completed",
                        "failed",
                        "partially_completed",
                    ]:
                        break
                    time.sleep(0.1)
                print(idx, details["status"], details.get("verification"))
                return details

            assert step(ref, 0)["status"] == "waiting_approval"
            details = step(ref, 1)
            if details["status"] != "completed":
                print(details["evidence"])
            assert len(f.history) == 4
            assert all(
                "禁止变更" in m[1]["content"]
                and any(
                    "匹配" in str(row.get("content"))
                    for row in m
                    if row["role"] == "user"
                )
                for m in f.history
            )
            assert all(
                u["meta"]["context"]["omitted_messages"] > 0 for u in details["usage"]
            )
            assert details["evidence"][-1]["result"]["verification"]["window"]["ok"]
            assert (
                details["status"] == "completed"
                and details["verification"]["comparison"]["comparable"]
            ), str(details["evidence"])[-2400:]
            assert "nbthread 1\n" in docker(
                "exec", cid, "cat", "/home/fixture/demo.cfg"
            )
            assert "nbthread 12" in docker(
                "exec", near, "cat", "/home/fixture/demo.cfg"
            )
            docker("rename", cid, "opslink-" + cid[:12])
            cid = create()
            time.sleep(3)
            ref = launch()
            docker("rename", cid, "opslink-" + cid[:12])
            fresh = create()
            result = approve(ref, 0)
            assert result["status"] == "failed", result
            assert "nbthread 12" in docker(
                "exec", fresh, "cat", "/home/fixture/demo.cfg"
            )
            print("replacement rejected, similar-name untouched")
            # The approved edit must survive a service restart, but a new log
            # error must prevent a successful remote restart being called a fix.
            time.sleep(3)
            ref = launch()
            waiting = step(ref, 0)
            assert waiting["status"] == "waiting_approval"
            assert len(waiting["approvals"]) == 2
            docker(
                "exec",
                fresh,
                "sh",
                "-ec",
                "echo 'ERROR isolated health fixture' >>/home/fixture/proxy.log",
            )
        with run(target):
            api("/auth/login", user)
            assert api("/ai/tasks/" + ref)["status"] == "waiting_approval"
            failed = step(ref, 1)
            window = failed["evidence"][-1]["result"]["verification"]["window"]
            assert window["data"]["log"]["new_error_lines"] == 1
            assert window["data"]["http_status"] == 200
            assert failed["status"] == "partially_completed"
            assert failed["verification"]["passed"] is False
            assert len(failed["approvals"]) == 2
            assert "nbthread 1\n" in docker(
                "exec", fresh, "cat", "/home/fixture/demo.cfg"
            )
            print(
                "restart after second approval request, new error detected, no silent rollback"
            )
        server.shutdown()


async def main():
    async with await asyncssh.create_server(
        SSH,
        "127.0.0.1",
        0,
        server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")],
        process_factory=execute,
        encoding=None,
    ) as server:
        try:
            await asyncio.to_thread(exercise, server.get_port())
        finally:
            for cid in ids:
                with contextlib.suppress(Exception):
                    docker("rm", "-f", cid)


if __name__ == "__main__":
    asyncio.run(main())
