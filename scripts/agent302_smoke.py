"""Loopback-only panel enrollment contract. Never run any generated installation command."""
import base64
from contextlib import closing
import http.client
import json
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import tempfile
import time

from client_protocol_smoke import BINARY, ORIGIN, Service


SAMPLE = """===AEGIS_OS===
Linux 6.8.0 x86_64
===AEGIS_UPTIME===
500.25
===AEGIS_CPU===
cpu 20 0 50 70 0 0 0 0
cpu0 20 0 50 70 0 0 0 0
===AEGIS_LOAD===
0.1 0.2 0.3
===AEGIS_MEM===
MemTotal: 4096 kB
MemAvailable: 3000 kB
===AEGIS_DISK===
Filesystem 1024-blocks Used Available Capacity Mounted on
/dev/vda1 10000 4500 5500 45% /
===AEGIS_AGENT===
{"rss_bytes":3903488,"cpu_percent":0.15,"uptime_secs":25}
===AEGIS_DOCKER===
DOCKER_NONE
"""


def test():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        s = Service(root)
        owner = {"username": "admin", "password": secrets.token_urlsafe(24)}
        identities = [base64.b32encode(secrets.token_bytes(32)).decode().rstrip("=") for _ in range(3)]
        old, new, rogue = identities
        codes = []

        def state():
            [row] = s.api("/agent/installations", admin=True)["hosts"]
            assert all(secret not in json.dumps(row) for secret in identities + codes)
            return row

        def database(sql):
            with closing(sqlite3.connect(root / "aegis.db")) as db, db:
                return db.execute(sql).fetchall()

        def count():
            return database("SELECT count(*) FROM host_metrics")[0][0]

        def reject(path, data=None, headers=None, *, admin=False):
            h = {"Content-Type": "application/json", **(headers or {})}
            if admin:
                h["Cookie"] = s.cookie
            with closing(http.client.HTTPConnection("127.0.0.1", s.port, timeout=8)) as conn:
                conn.request("GET" if data is None else "POST", "/api/v1" + path,
                             None if data is None else json.dumps(data), h)
                reply = conn.getresponse()
                assert reply.status in {400, 401, 403, 404, 405, 409, 410, 423, 429}, (path, reply.status)
                body = reply.read()
                assert all(secret.encode() not in body for secret in identities + codes)

        def deploy(replace=False, docker=False):
            return dict(action="deploy", stamp=state()["stamp"], confirm="fixture",
                        replace=replace, docker=docker)

        def enroll(replace=False, docker=False):
            v = s.api(route, deploy(replace, docker), admin=True)
            code = re.search(r"OPSLINK_REGISTRATION=([A-Z2-7]{52})\b", v["run"])[1]
            assert code in v["compose"] and code not in codes
            assert v["expires"] > int(time.time()) and v["job"]
            for plan in (v["run"], v["compose"]):
                assert ORIGIN in plan and "utoptop/opslink-agent:" in plan
                assert ("docker.sock" in plan) == docker
                assert all(secret not in plan for secret in identities)
            codes.append(code)
            assert not any(secret in str(database("SELECT digest FROM agent_installs")) for secret in codes)
            return code

        def push(key, code=None, *, accepted=False, **patch):
            headers = {"X-OpsLink-Enrollment": code} if code else {}
            body = dict(version="3.0.2", runtime="rust-docker-v1", collection_ms=9, sample=SAMPLE)
            body.update(patch)
            before = count()
            if accepted:
                s.api("/agent/push", body, headers=headers, token=key, status=204)
            else:
                reject("/agent/push", body, dict(headers, Authorization="Bearer " + key))
            assert count() == before + int(accepted)

        with s.run():
            s.api("/auth/setup", owner, admin=True)
            host = s.api("/hosts", dict(name="fixture", hostname="127.0.0.1", port=1,
                         username="fixture", auth_type="password", password=secrets.token_hex(20)),
                         status=201, admin=True)["id"]
            route = f"/hosts/{host}/agent"
            reject("/agent/download", admin=True)
            reject(route, {"action": "issue"}, admin=True)
            reject(route, deploy())
            reject(route, dict(deploy(), stamp="stale"), admin=True)
            reject(route, dict(deploy(), confirm="another"), admin=True)
            expired = enroll()
            reject(route, deploy(), admin=True)
            database("UPDATE agent_installs SET expires=unixepoch()-1")
            push(old, expired)
            assert not state()["registered"]
            first = enroll()
            push(old)
            push(first)
            push(old, first, runtime="unknown")
            push(old, first, accepted=True)
            assert state()["registered"]
            push(rogue, first)
            assert len(database("SELECT digest FROM agents")) == 1
            s.api("/auth/logout", {}, admin=True)
            print("Panel-only Docker plans, expiry, identity binding, runtime guard and replay OK")

        cli = subprocess.run([BINARY, "--config", s.cfg, "--prepare-agent", "fixture",
                              "127.0.0.1", "1", "fixture"], cwd=root, capture_output=True, timeout=8)
        assert cli.returncode != 0 and b"OPSLINK_REGISTRATION=" not in cli.stdout

        with s.run():
            database("UPDATE agents SET last_seen=unixepoch()-10")
            push(old, accepted=True)
            assert not s.api("/auth/status")["authenticated"]
            s.api("/auth/login/start", owner, admin=True)
            reject(route, deploy(), admin=True)
            second = enroll(replace=True, docker=True)
            database("UPDATE agents SET last_seen=unixepoch()-10")
            push(old, accepted=True)
            push(rogue, expired)
            push(new, second, accepted=True)
            database("UPDATE agents SET last_seen=unixepoch()-10")
            push(old)
            push(rogue, second)
            push(new, accepted=True)
            assert s.api(route, {"action": "revoke"}, admin=True)["revoked"]
            assert not state()["registered"]
            push(new)
            push(new, second)
            for table in ("agents", "agent_installs", "jobs", "audit_logs"):
                rows = str(database("SELECT * FROM " + table))
                assert all(secret not in rows for secret in identities + codes)
            assert not database("PRAGMA foreign_key_check")
            print("Restart while locked, rotation after first sample, old token rejection and revoke OK")


if __name__ == "__main__":
    test()
