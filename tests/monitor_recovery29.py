"""Isolated SSH recovery, missing metrics, policy and lock regression.

Run with asyncssh and a local build. The SSH fixture never executes the
command received over the network. Its response uses the read-only sampler
from this source tree with a restricted, local-only PATH.
"""
import asyncio
import secrets
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import asyncssh

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from client_protocol_smoke import Service

script = (ROOT / "src/monitor/collector.rs").read_text().split('r#"', 1)[1].split('"#;', 1)[0]
loop = asyncio.new_event_loop()
password = secrets.token_hex(24)
host_key = asyncssh.generate_private_key("ssh-ed25519")
unavailable = False
connections = []
attempts = []


class Node(asyncssh.SSHServer):
    def connection_made(self, conn):
        connections.append(conn)

    def password_auth_supported(self):
        return True

    def validate_password(self, user, given):
        return user == "fixture" and not unavailable and secrets.compare_digest(password, given)


async def receive(proc):
    if proc.command != script:
        proc.exit(69)
        return
    attempts.append(time.monotonic())
    proc.stdout.write(sample)
    proc.exit(0)


def await_condition(read, ok, duration=26):
    start = time.monotonic()
    while time.monotonic() - start < duration:
        item = read()
        if ok(item):
            return item
        time.sleep(.3)
    raise AssertionError("monitor did not converge")


def check():
    global unavailable
    srv = loop.run_until_complete(asyncssh.create_server(
        Node, "127.0.0.1", 0, server_host_keys=[host_key],
        encoding=None, process_factory=receive, line_editor=False,
    ))
    with ThreadPoolExecutor(max_workers=1) as worker, tempfile.TemporaryDirectory() as tmp:
        worker.submit(loop.run_forever)
        try:
            hub = Service(Path(tmp))
            with hub.run():
                def admin(path, *args, **kwargs):
                    return hub.api(path, *args, admin=True, **kwargs)
                admin("/auth/setup", {"username": "owner", "password": secrets.token_hex(22)})
                host = admin("/hosts", {
                    "name": "loopback", "hostname": "127.0.0.1", "port": srv.get_port(),
                    "username": "fixture", "auth_type": "password", "password": password,
                }, status=201)["id"]
                base = "/hosts/" + host
                admin(base + "/trust-key", {
                    "algorithm": "ssh-ed25519", "fingerprint": host_key.get_fingerprint(),
                })
                admin(base + "/metrics/policy", {"interval_secs": 1}, status=400, method="PUT")
                admin(base + "/metrics/policy", {"interval_secs": 10, "duration": 0}, method="PUT")

                def latest():
                    return admin("/monitor/fleet?cached=true")["hosts"][0]

                first = admin("/monitor/fleet?refresh=true")["hosts"][0]
                assert first["collection_status"] == "online", first.get("error_reason")
                snap = first["snapshot"]
                assert snap["cpu_cores"] > 0 and snap["mem_total_kb"] > 0
                assert snap["docker_available"] is False and snap["unavailable"]["docker"]
                assert snap["disks"] and not any(d["filesystem"] == "devfs" for d in snap["disks"])
                assert not any(i["message"].startswith("Disk /dev ") for i in admin("/monitor/incidents"))
                assert first["stale_after_secs"] == 30
                print("Native sample through SSH", snap["os_info"], "excludes devfs, Docker missing, interval 10 s")
                unavailable = True
                for conn in connections:
                    loop.call_soon_threadsafe(conn.abort)
                time.sleep(.2)
                failed = admin("/monitor/fleet?refresh=true")["hosts"][0]
                assert failed["collection_status"] == "ssh_unreachable"
                assert failed["snapshot"]["sampled_at"] == first["sampled_at"]
                unavailable = False
                recovered = await_condition(latest, lambda r: r["collection_status"] == "online" and r["sampled_at"] > first["sampled_at"])
                incident = [i for i in admin("/monitor/incidents") if "SSH" in i["message"]]
                assert len(incident) == 1 and incident[0]["resolved_at"]
                assert len(connections) >= 3
                print("Automatic SSH recovery and incident resolution after", round(attempts[-1]-attempts[0], 2), "s")
                admin("/auth/lock", {})
                assert latest()["freshness"] == "fresh"
                assert admin(base+"/metrics/latest")["freshness"] == "fresh"
                assert admin(base+"/metrics/summary?range=1h")["aggregates"]["ram"]["count"] >= 2
                admin("/monitor/fleet?refresh=true", status=423)
                print("Locked: cache readable, forced SSH denied")
        finally:
            loop.call_soon_threadsafe(srv.close)
            loop.call_soon_threadsafe(loop.stop)
    loop.run_until_complete(srv.wait_closed())
    loop.close()


if __name__ == "__main__":
    began = time.monotonic()
    sample = subprocess.run(["/bin/sh", "-c", script], env={"PATH":"/usr/bin:/usr/sbin:/bin:/sbin"},
                            check=True, capture_output=True, timeout=10).stdout
    print("Native sampling latency ms", round((time.monotonic()-began)*1000, 2))
    check()
