"""Loopback HTTP + SSH only. No command is executed by the SSH fixture.

Run with Python 3.10+, asyncssh and a compiled OpsLink. Tests authorization
failure, malformed output, automatic recovery, Docker capabilities and
recovery of cached state after restart. Uses isolated temporary files.
"""
import asyncio
import secrets
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import asyncssh
from client_protocol_smoke import Service

SAMPLE = """===AEGIS_OS===
Darwin 25.0.0 arm64
===AEGIS_CPU===
8
12.5
===AEGIS_MEM===
MemTotal: 16384 kB
MemAvailable: 8192 kB
===AEGIS_APFS===
/dev/disk3s1s1
/dev/disk3s5
===AEGIS_DISK===
Filesystem 1024-blocks Used Available Capacity Mounted on
devfs 512 512 0 100% /dev
/dev/disk3s1s1 100000 12000 55000 18% /
/dev/disk3s5 100000 33000 55000 38% /System/Volumes/Data
===AEGIS_DOCKER===
"""


def test():
    pin = asyncssh.generate_private_key("ssh-ed25519")
    password = secrets.token_urlsafe(32)
    allowed = threading.Event()
    active = threading.Event()
    result = "DOCKER_NONE"

    class Local(asyncssh.SSHServer):
        def password_auth_supported(self):
            return True

        def validate_password(self, user, provided):
            return allowed.is_set() and user == "fixture" and secrets.compare_digest(password, provided)

    async def echo(proc):
        if "===AEGIS_MEM===" not in proc.command:
            proc.exit(70)
            return
        data = SAMPLE + result if active.is_set() else "===AEGIS_OS===\nDarwin\n"
        proc.stdout.write(data.encode())
        proc.exit(0)

    loop = asyncio.new_event_loop()
    server = loop.run_until_complete(asyncssh.create_server(
        Local, "127.0.0.1", 0, server_host_keys=[pin], encoding=None, process_factory=echo))
    with ThreadPoolExecutor(max_workers=1) as pool, tempfile.TemporaryDirectory() as tmp:
        pool.submit(loop.run_forever)
        try:
            s = Service(Path(tmp))
            admin = dict(username="monitoradmin", password=secrets.token_urlsafe(32))

            def refresh():
                return s.api("/monitor/fleet?refresh=true", admin=True)["hosts"][0]

            def latest():
                return s.api("/client/tools/fleet_status", {}, token=token)["hosts"][0]

            def incidents():
                return s.api("/monitor/incidents", admin=True)

            with s.run():
                s.api("/auth/setup", admin, admin=True)
                host = s.api("/hosts", dict(name="Mac fixture", hostname="127.0.0.1", port=server.get_port(),
                             username="fixture", auth_type="password", password=password), status=201, admin=True)["id"]
                s.api(f"/hosts/{host}/trust-key", dict(algorithm="ssh-ed25519", fingerprint=pin.get_fingerprint()), admin=True)
                s.api(f"/hosts/{host}/metrics/policy", dict(interval_secs=10, duration=0), method="PUT", admin=True)
                token = s.api("/clients", dict(name="monitor", host_ids=[host], days=1,
                              password=admin["password"]), admin=True)["token"]
                assert refresh()["collection_status"] == "ssh_unreachable"
                assert latest()["freshness"] == "missing" and latest()["error_reason"]
                allowed.set()
                assert refresh()["collection_status"] == "collection_failed"
                assert len(incidents()) == 1 and incidents()[0]["resolved_at"] is None
                active.set()
                started = time.monotonic()
                while time.monotonic() - started < 30:
                    if latest()["collection_status"] == "online":
                        break
                    time.sleep(.5)
                row = latest()
                assert row["collection_status"] == "online" and row["freshness"] == "fresh"
                assert row["stale_after_secs"] == 30 and row["age_secs"] < 10
                assert row["disk_max_percent"] == 45 and row["docker_status"] == "not_installed"
                assert row["containers_total"] is None
                assert len(incidents()) == 1 and incidents()[0]["resolved_at"]
                print("SSH failure, incomplete sample, one incident, automatic recovery after %.1fs, APFS and devfs OK"
                      % (time.monotonic() - started))
                for result, status, count in [
                    ("DOCKER_ERR", "connection_failed", None), ("DOCKER_UNSUPPORTED", "unsupported", None),
                    ("DOCKER_OK\n", "empty", 0), ("DOCKER_OK\nmalformed", "unknown", None),
                    ("DOCKER_OK\nabcdef123456\tapp\timage\trunning\tUp\t\t2026-01-01\n", "available", 1),
                ]:
                    assert refresh()["snapshot"]["docker_status"] == status
                    current = latest()
                    assert current["docker_status"] == status and current["containers_total"] == count
                    for tool in ("host_metrics", "containers_list"):
                        view = s.api("/client/tools/" + tool, {"host_id": host}, token=token)
                        assert view["docker_status"] == status
                        assert view["freshness"] == "fresh" and view["error_reason"] is None
                history = s.api("/monitor/fleet/history", admin=True)["hosts"][0]
                assert history["points"][-1]["containers"][0]["mem_mib"] is None
                assert history["freshness"] == "fresh"
                print("Docker capability/status codes, missing stats and Web/API parity OK")
            with s.run():
                assert latest()["docker_status"] == "available"
                cached = s.api("/client/tools/metrics_history", {"host_id": host, "range": "1h"}, token=token)
                assert cached["freshness"] == "fresh" and cached["sampled_at"] == cached["items"][0]["sampled_at"]
                print("Cached capability and freshness survive process restart")
        finally:
            loop.call_soon_threadsafe(server.close)
            loop.call_soon_threadsafe(loop.stop)
    loop.close()


if __name__ == "__main__":
    test()
