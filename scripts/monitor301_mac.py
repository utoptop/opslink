"""macOS only. Exercise the shipped agent with a temporary HOME and local HTTP.

The installer is restricted to a temporary directory. launchctl is stubbed.
The actual sampler and authenticated loopback server run across vault lock,
logout and a controller restart. No Docker socket, real login item or SSH.
"""
import base64
from contextlib import ExitStack, closing
import json
import os
from pathlib import Path
import plistlib
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from client_protocol_smoke import Service, BINARY


def test():
    assert sys.platform == "darwin" and os.getuid() != 0
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        home = Path(tmp).resolve()
        library = home / "Library"
        library.mkdir(mode=0o700)
        agent_dir = library / "OpsLinkMonitor"
        plist = library / "LaunchAgents/org.opslink.monitor.plist"
        stub = home / "launchctl-fixture"
        stub.write_text("""#!/bin/sh
set -eu
cd "$(dirname "$0")"
case "$1" in
  print) case "$2" in */org.opslink.monitor) test -f active ;; gui/*) exit 0 ;; *) exit 1 ;; esac ;;
  bootstrap) test -f "$3"; test ! -f fail; touch active ;;
  bootout) test -f "$3"; unlink active ;;
  *) exit 1 ;;
esac
""")
        stub.chmod(0o700)
        hub = Service(home)
        owner = {"username": "admin", "password": secrets.token_urlsafe(24)}
        start = stack.enter_context(ExitStack())
        start.enter_context(hub.run())
        def admin(path, *args, **kwargs):
            return hub.api(path, *args, admin=True, **kwargs)
        admin("/auth/setup", owner)
        host = admin("/hosts", dict(name="mac", hostname="127.0.0.1", port=1, username="mac",
                     auth_type="password", password=secrets.token_urlsafe(24)), status=201)["id"]
        route = "/hosts/" + host
        admin(route + "/metrics/policy", dict(interval_secs=10), method="PUT")
        key = admin("/clients", dict(name="observer", days=1, scopes=["monitor"], host_ids=[host],
                                    password=owner["password"]))["token"]
        admin("/auth/logout", {})
        template = subprocess.check_output([BINARY, "--config", hub.cfg, "--prepare-agent",
                                             "mac", "127.0.0.1", "1", "mac"], text=True)
        encoded = template.split("\nREQUEST\n", 1)[0].splitlines()[-1]
        payload = json.loads(base64.b64decode(encoded, validate=True))
        assert payload["host_id"] == host and payload["url"] == "https://ops.example.org"
        payload["url"] = "http://127.0.0.1:" + str(hub.port)
        # Replace exactly the four OS integration points in the in-memory test copy.
        template = template.replace('Path(pwd.getpwuid(os.getuid()).pw_dir)', "Path(" + repr(str(home)) + ")")
        template = template.replace('"/bin/launchctl"', repr(str(stub)))
        template = template.replace("/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin",
                                    "/usr/bin:/bin:/usr/sbin:/sbin")
        payload["agent"] = payload["agent"].replace("netstat -an -p tcp", "true")
        assert "/bin/launchctl" not in template and "pwd.getpwuid" not in template and str(stub) in template
        def deploy(expect, **changes):
            body = base64.b64encode(json.dumps({**payload, **changes}).encode()).decode()
            p = subprocess.run(["/bin/sh", "-s"], text=True, capture_output=True,
                               input=template.replace(encoded, body), timeout=60)
            assert payload["token"] not in (p.stdout + p.stderr)
            assert p.stdout.strip() == "OPSLINK_AGENT_" + expect, p.stdout.strip()[:80]
            assert p.returncode == int(expect.startswith("ERROR"))
        deploy("ERROR probe", token="A" * 52)
        assert not agent_dir.exists() and not plist.exists()
        (home / "fail").touch()
        deploy("ERROR launchd")
        assert not agent_dir.exists() and not plist.exists()
        (home / "fail").unlink()
        deploy("OK launchd")
        deploy("ERROR conflict", host_id="wrong")
        config = plistlib.loads(plist.read_bytes())
        assert config["KeepAlive"] and config["RunAtLoad"] and (home / "active").exists()
        assert payload["token"] not in str(config)
        assert (agent_dir / "token").stat().st_mode & 0o777 == 0o600
        assert (agent_dir / "token").read_text().strip() == payload["token"]
        print("macOS staging, refused probe, bootstrap rollback, host binding and token permissions OK")
        def count():
            with closing(sqlite3.connect((home / "aegis.db").as_uri() + "?mode=ro", uri=True)) as db:
                return db.execute("SELECT count(*) FROM host_metrics WHERE host_id=?", (host,)).fetchone()[0]
        assert not count()
        def latest():
            return hub.api("/client/tools/fleet_status", {}, token=key)["hosts"][0]
        def wait_for_samples(label, before):
            for _ in range(90):
                assert proc.poll() is None
                if count() > before:
                    row = latest()
                    assert row["freshness"] == "fresh" and row["collection_status"] == "online"
                    assert row["cpu_percent"] is not None and row["mem_used_percent"] > 0
                    assert row["docker_status"] == "not_installed"
                    assert row["disk_max_percent"] is not None
                    print(label, count(), "native samples, CPU RAM disk and Docker state OK")
                    return
                time.sleep(.3)
            raise RuntimeError("No fresh native sample")
        proc = subprocess.Popen(config["ProgramArguments"], env=config["EnvironmentVariables"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.enter_context(proc)
        stack.callback(proc.terminate)
        wait_for_samples("Staged without web session", 0)
        admin("/auth/login/start", owner)
        active = admin("/agent/installations")
        assert active["hosts"][0]["live"] and active["hosts"][0]["version"] == active["version"]
        assert all(m["filesystem"] != "devfs" for m in admin(route + "/metrics/latest")["disks"])
        admin("/auth/lock", {})
        wait_for_samples("Locked", count())
        admin("/auth/logout", {})
        wait_for_samples("Logged out", count())
        start.close()
        time.sleep(1)
        with hub.run():
            assert not admin("/auth/status")["authenticated"]
            wait_for_samples("Restarted", count())
            admin("/auth/login/start", owner)
            assert admin(route + "/agent", {"action": "revoke"})["revoked"]
            admin("/auth/lock", {})
            assert latest()["collection_status"] == "vault_locked"
            print("Revocation takes effect; locked SSH distinct from offline agent")


if __name__ == "__main__":
    test()
