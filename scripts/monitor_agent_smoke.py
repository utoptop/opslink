"""Exercise three real Linux monitoring agents across lock, logout and hub restart.

Run with OPSLINK_TEST_IMAGE=opslink-test:3.0.1 python3 -I -B scripts/monitor_agent_smoke.py.
Uses the local python:3.13-alpine test image, with outbound networking disabled.
The two containers share only an isolated loopback network. The agent runner
reads the disposable SQLite database in read-only mode to verify fresh writes
while no administrator is logged in. The temporary installer travels by pipe.

Use --ssh with asyncssh installed and a local cargo build for the separate
one-click SSH delivery test. Its loopback server never executes a command.
"""

import base64
import contextlib
import http.cookiejar
import json
import os
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = "http://127.0.0.1:8080"
STAGE = "Prepare direct enrollment"
JUMP_STAGE = "Prepare one-hop enrollment"
RESTART = "Restart the isolated server"
RUNNER = "python:3.13-alpine"


def check_ssh():
    """Exercise the deployment API through russh and a fake remote installer."""
    import asyncio
    import queue
    from concurrent.futures import ThreadPoolExecutor

    import asyncssh

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from client_protocol_smoke import ORIGIN, ROOT, Service

    key = asyncssh.generate_private_key("ssh-ed25519")
    password = secrets.token_hex(20)
    deliveries = queue.Queue()
    attempts = []

    class Fixture(asyncssh.SSHServer):
        def password_auth_supported(self):
            return True

        def validate_password(self, username, supplied):
            return username == "fixture" and secrets.compare_digest(password, supplied)

    async def receive(process):
        # Only stdin should carry the request. Never print the installer.
        if not process.command or "/bin/sh -s" not in process.command:
            process.exit(1)
            return
        blob = await process.stdin.read()
        encoded = blob.split(b"\nREQUEST\n", 1)[0].splitlines()[-1]
        payload = json.loads(base64.b64decode(encoded, validate=True))
        assert payload["url"] == ORIGIN and payload["host_id"] == host
        assert payload["token"] not in process.command and password not in process.command
        assert "__OPSLINK_SAMPLE__" not in payload["agent"]
        attempts.append(payload["token"])
        deliveries.put(payload["token"])
        if len(attempts) == 2:
            process.exit(1)
        else:
            process.stdout.write(b"OPSLINK_AGENT_OK systemd\n")
            process.exit(0)

    def state():
        [row] = hub.api("/agent/installations", admin=True)["hosts"]
        assert all(token not in json.dumps(row) for token in attempts)
        return row

    def wait_status(job, status):
        for _ in range(60):
            row = state()
            if row["job"] == job and row["status"] == status:
                return row
            time.sleep(0.1)
        raise AssertionError("Unexpected installation status")

    sample = (
        (ROOT / "src/monitor/collector.rs").read_text().split('const SAMPLE_1: &str = r#"')[1].split('"#;')[0]
    )

    def push(token, expected=204, **changes):
        body = {"sample": sample, "version": "test", **changes}
        hub.api("/agent/push", body, token=token, status=expected)

    loop = asyncio.new_event_loop()
    server = loop.run_until_complete(
        asyncssh.create_server(
            Fixture,
            "127.0.0.1",
            0,
            encoding=None,
            line_editor=False,
            server_host_keys=[key],
            process_factory=receive,
        )
    )
    with ThreadPoolExecutor(max_workers=1) as pool, tempfile.TemporaryDirectory() as tmp:
        pool.submit(loop.run_forever)
        try:
            hub = Service(Path(tmp))
            with hub.run():
                owner = {"username": "admin", "password": secrets.token_hex(20)}
                hub.api("/auth/setup", owner, admin=True)
                host = hub.api(
                    "/hosts",
                    {
                        "name": "fixture",
                        "hostname": "127.0.0.1",
                        "port": server.get_port(),
                        "username": "fixture",
                        "password": password,
                        "auth_type": "password",
                    },
                    admin=True,
                    status=201,
                )["id"]
                route = f"/hosts/{host}/agent"
                deploy = {
                    "action": "deploy",
                    "confirm": "fixture",
                    "stamp": state()["stamp"],
                    "fingerprint": key.get_fingerprint(),
                }
                hub.api(route, deploy, admin=True, status=409)
                hub.api(
                    f"/hosts/{host}/trust-key",
                    {
                        "algorithm": "ssh-ed25519",
                        "fingerprint": key.get_fingerprint(),
                    },
                    admin=True,
                )
                for field in ("stamp", "fingerprint", "confirm"):
                    hub.api(route, {**deploy, field: "stale"}, admin=True, status=409)
                assert not attempts
                first = hub.api(route, deploy, admin=True)["job"]
                token = deliveries.get(timeout=10)
                hub.api(route, deploy, admin=True, status=409)
                push(token, 400, probe=True, sample="===AEGIS_OS===\n===AEGIS_MEM===\nMemTotal: 0 kB")
                push(token, probe=True)
                push(token, 400, sample="===AEGIS_OS===\n===AEGIS_MEM===\nMemTotal: 0 kB")
                assert not wait_status(first, "running")["registered"]
                push(token)
                assert wait_status(first, "success")["live"]
                hub.api(route, deploy, admin=True, status=409)
                print("SSH checked target, stdin delivery, duplicate prevention and staged activation OK")

                # A failed replacement preserves the active agent. A revoked
                # in-flight request cannot later claim the host with a sample.
                second = hub.api(route, dict(deploy, replace=True), admin=True)["job"]
                failed = deliveries.get(timeout=10)
                assert wait_status(second, "failed")["live"]
                push(failed, 401)
                time.sleep(3.1)
                push(token)
                third = hub.api(route, dict(deploy, replace=True), admin=True)["job"]
                cancelled = deliveries.get(timeout=10)
                assert wait_status(third, "running")["live"]
                assert hub.api(route, {"action": "revoke"}, admin=True)["revoked"]
                assert not wait_status(third, "cancelled")["registered"]
                push(cancelled, 401)
                assert len(attempts) == 3 and len(set(attempts)) == 3
                print("Failed replacement kept old agent, revocation cancelled in-flight activation OK")
        finally:
            loop.call_soon_threadsafe(server.close)
            loop.call_soon_threadsafe(loop.stop)
    loop.close()


def exercise():
    client = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    )

    def api(path, body=None, expected=200, method=None):
        req = urllib.request.Request(
            BASE + "/api/v1/" + path,
            method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
        )
        try:
            res = client.open(req, timeout=8)
        except urllib.error.HTTPError as err:
            assert err.code == expected, (path, err.code)
            err.close()
            return
        with res:
            assert res.status == expected, (path, res.status)
            return res.read() if path == "agent/download" else json.load(res)

    def healthy():
        for _ in range(100):
            try:
                report = api("health")
                assert report["status"] == "ok"
                print("Healthy", report["version"])
                return report["version"]
            except OSError:
                time.sleep(0.2)
        raise RuntimeError("Server did not start")

    def assert_session(authenticated, unlocked):
        status = api("auth/status")
        assert status["authenticated"] is authenticated
        assert status["vault_unlocked"] is unlocked

    def counts():
        return {
            host: (count, stamp)
            for host, count, stamp in db.execute(
                "SELECT host_id,count(*),max(sampled_at) FROM host_metrics "
                "WHERE mem_total_kb>0 AND json_extract(payload_json,'$.os_info') LIKE 'Linux%' "
                "GROUP BY host_id"
            )
        }

    def progress(stage, active, samples=1):
        before = counts()
        for _ in range(230):
            now = counts()
            if all(
                h in now
                and now[h][0] >= before.get(h, (0, ""))[0] + samples
                and now[h][1] > before.get(h, (0, ""))[1]
                for h in active
            ):
                break
            time.sleep(0.2)
        else:
            raise AssertionError("Missing fresh Linux metrics during " + stage)
        assert all(p.poll() is None for p in processes if p is not revoked)
        print(stage, "fresh cumulative sample counts", [now[h][0] for h in active])

    version = healthy()
    owner = {"username": "testadmin", "password": secrets.token_hex(24)}
    api("auth/setup", owner)
    assert_session(True, True)
    hosts = []
    processes = []
    revoked = None
    with contextlib.ExitStack() as stack:
        db = stack.enter_context(contextlib.closing(sqlite3.connect("file:/data/aegis.db?mode=ro", uri=True)))
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        script = directory / "agent.py"
        script.write_bytes(api("agent/download"))
        os.umask(0o077)
        for i in range(3):
            h = api(
                "hosts",
                {
                    "name": f"fixture-{i}",
                    "username": "offline",
                    "hostname": "127.0.0.1",
                    "port": i + 1,
                    "jump_host_id": hosts[0] if i == 1 else None,
                    "auth_type": "password",
                    "password": secrets.token_hex(24),
                },
                201,
            )["id"]
            hosts.append(h)
            api(f"hosts/{h}/metrics/policy", {"interval_secs":10}, method="PUT")
            if i < 2:
                # Request the same first-time enrollment as an operator with
                # machine access. Never run the systemd installer in this test.
                api("auth/logout", {})
                print(STAGE if i == 0 else JUMP_STAGE)
                payload = json.loads(base64.b64decode(input(), validate=True))
                assert payload["host_id"] == h and payload["agent"] == script.read_text()
                assert payload["url"] == "https://opslink.invalid"
                token = payload["token"]
                assert_session(False, False)
                api("auth/login/start", owner)
                api(f"hosts/{h}/agent", {"action": "issue"}, 409)
            else:
                token = api(f"hosts/{h}/agent", {"action": "issue"})["token"]
            file = directory / f"token-{i}"
            file.write_text(token)
            agent_env = {
                "PATH": os.environ["PATH"],
                "OPSLINK_URL": BASE,
                "OPSLINK_TOKEN_FILE": str(file),
                "OPSLINK_INTERVAL": "5",
            }
            # The installation preflight must never take ownership or consume
            # a sampling slot. Verify that a real report can follow immediately.
            subprocess.run(
                [sys.executable, "-I", "-B", script, "--once", "--probe"],
                env=agent_env,
                timeout=40,
                check=True,
                stdout=subprocess.DEVNULL,
            )
            assert db.execute("SELECT last_seen FROM agents WHERE host_id=?", (h,)).fetchone() == (
                None if i < 2 else (None,)
            )
            if i < 2:
                assert db.execute("SELECT count(*) FROM agent_installs WHERE host_id=?", (h,)).fetchone() == (
                    1,
                )
            assert h not in counts()
            proc = subprocess.Popen(
                [sys.executable, "-I", "-B", script],
                env=agent_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
            )
            stack.enter_context(proc)
            stack.callback(proc.terminate)
            processes.append(proc)

        progress("Unlocked", hosts)
        assert db.execute("SELECT count(*) FROM agent_installs").fetchone() == (0,)
        states = api("agent/installations")["hosts"]
        assert len(states) == 3 and all(h["live"] for h in states)
        assert all(h["status"] == "success" for h in states if h["id"] in hosts[:2])
        print(
            "Direct and one-hop CLI, missing/wrong jump rejection, duplicate rejection, probe and activation OK"
        )
        api("auth/lock", {})
        assert_session(True, False)
        api("agent/download", expected=423)
        api("agent/installations", expected=423)
        api(f"hosts/{hosts[0]}/agent", {"action": "deploy"}, 423)
        api(f"hosts/{hosts[0]}/agent", {"action": "issue"}, 423)
        progress("Locked", hosts)
        assert_session(True, False)
        api("auth/login/start", owner)
        assert_session(True, True)
        api("auth/logout", {})
        assert_session(False, False)
        api("agent/download", expected=401)
        api("agent/installations", expected=401)
        progress("Logged out", hosts)
        assert_session(False, False)
        print(RESTART)
        # The outer process leaves the agents running while the server is down.
        assert input() == "restart complete"
        assert healthy() == version
        assert_session(False, False)
        progress("After restart without login", hosts, samples=2)
        assert_session(False, False)
        assert db.execute("SELECT count(distinct host_id) FROM metric_archive").fetchone() == (3,)
        assert db.execute(
            "SELECT count(*) FROM agents WHERE version=? AND last_seen IS NOT NULL",
            (version,),
        ).fetchone() == (3,)
        api("auth/login/start", owner)
        fleet = api("monitor/fleet/history?range=30d")
        assert {h["host_id"] for h in fleet["hosts"]} == set(hosts)
        assert all(len(h["points"]) >= 5 for h in fleet["hosts"])
        assert all(h["points"][-1]["cpu_percent"] is not None for h in fleet["hosts"])

        revoked = processes[0]
        assert api(f"hosts/{hosts[0]}/agent", {"action": "revoke"})["revoked"]
        prior = counts()[hosts[0]]
        api("auth/logout", {})
        progress("After revocation", hosts[1:], samples=2)
        assert counts()[hosts[0]] == prior
        # Check rejection with a valid Linux sample and the revoked host's token.
        res = subprocess.run(
            [sys.executable, "-I", "-B", script, "--once"],
            env={
                "PATH": os.environ["PATH"],
                "OPSLINK_URL": BASE,
                "OPSLINK_TOKEN_FILE": str(directory / "token-0"),
            },
            capture_output=True,
            timeout=40,
            check=False,
        )
        assert res.returncode and b"401" in res.stdout
        assert counts()[hosts[0]] == prior
        print("Revoked credential rejected, other hosts continued, 30-day history OK")


def main():
    command = ["docker", "--context", os.getenv("OPSLINK_DOCKER_CONTEXT", "desktop-linux")]
    image = os.getenv("OPSLINK_TEST_IMAGE", "opslink-test:3.0.1")

    def docker(*args):
        return subprocess.check_output([*command, *args], text=True, timeout=35).strip()

    with contextlib.ExitStack() as stack:
        config = Path(stack.enter_context(tempfile.TemporaryDirectory())) / "opslink.toml"
        config.write_text('[server]\ndata_dir="/data"\n[monitor]\nbackground_secs=300\n')
        config.chmod(0o644)
        # The local enrollment command requires an HTTPS public URL, whereas
        # the test client and its HttpOnly cookie use the private loopback.
        enrollment = config.with_name("enrollment.toml")
        enrollment.write_text('[server]\ndata_dir="/data"\npublic_url="https://opslink.invalid"\n')
        enrollment.chmod(0o644)
        volume = docker("volume", "create")
        stack.callback(docker, "volume", "rm", volume)
        common = ["run", "--pull=never", "-d", "--read-only", "--cap-drop=ALL", "--memory=256m"]
        runner = docker(
            *common,
            "--network=none",
            "--tmpfs=/tmp",
            "--user=65532:65532",
            "-v",
            volume + ":/data:ro",
            RUNNER,
            "sleep",
            "300",
        )
        stack.callback(docker, "rm", "-f", runner)
        server = docker(
            *common,
            "--network=container:" + runner,
            "-v",
            volume + ":/data",
            "-v",
            str(enrollment) + ":/etc/opslink/enrollment.toml:ro",
            "-v",
            str(config) + ":/etc/opslink/opslink.toml:ro",
            image,
        )
        stack.callback(docker, "rm", "-f", server)

        def stage(jump):
            cli = [
                *command,
                "exec",
                server,
                "/usr/local/bin/aegis-ssh",
                "--config",
                "/etc/opslink/enrollment.toml",
                "--prepare-agent",
                "fixture-1" if jump else "fixture-0",
                "127.0.0.1",
                "2" if jump else "1",
            ]
            expected = ["offline", "fixture-0"] if jump else ["offline"]
            invalid = [["offline"], ["offline", "wrong-jump"]] if jump else [["other"]]

            def prepare(args, allowed):
                result = subprocess.run(
                    [*cli, *args], check=False, timeout=12, capture_output=True, text=True
                )
                assert (result.returncode == 0) == allowed
                if allowed:
                    return result.stdout.split("\nREQUEST\n", 1)[0].splitlines()[-1]
                assert not result.stdout

            # Missing and incorrect jump names must fail before a credential
            # exists. A second correct call is rejected once staging starts.
            for args in invalid:
                prepare(args, False)
            payload = prepare(expected, True)
            prepare(expected, False)
            return payload

        # A pipe synchronizes enrollment and restart with the private runner.
        with subprocess.Popen(
            [
                *command,
                "exec",
                "-i",
                runner,
                "python3",
                "-I",
                "-B",
                "-u",
                "-c",
                Path(__file__).read_text(),
                "--inside",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        ) as probe:
            for line in probe.stdout:
                if line.strip() in (STAGE, JUMP_STAGE):
                    print(stage(line.strip() == JUMP_STAGE), file=probe.stdin, flush=True)
                elif line.strip() == RESTART:
                    docker("stop", "-t", "6", server)
                    time.sleep(11)  # At least one interval without a server.
                    docker("start", server)
                    print("restart complete", file=probe.stdin, flush=True)
                else:
                    print(line.rstrip(), flush=True)
            assert probe.wait(timeout=10) == 0, "Monitor smoke test failed"


if __name__ == "__main__":
    if "--ssh" in sys.argv:
        check_ssh()
    elif "--inside" in sys.argv:
        exercise()
    else:
        main()
