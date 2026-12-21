"""Disposable loopback-only test. Set OPSLINK_BINARY as in client_benchmark.py.

Uses an in-process SSH responder with fixed strings, ephemeral key material,
and temporary storage. No shell command is interpreted by the responder.
"""
import contextlib
import json
import secrets
import sqlite3
import tempfile
import time
from pathlib import Path

from client_benchmark import Service, fixture

TOOL = "/client/tools/"
COMMAND = TOOL + "server_exec"


def test():
    owner = dict(username="fixtureadmin", password=secrets.token_urlsafe(30))
    seen = []

    async def echo(proc):
        if proc.command == "printf boundary":
            block = ("中" * 16384).encode()
            proc.stdout.write(block[:17])
            proc.stdout.write(block[17:])
            proc.stderr.write(("😃" * 8193).encode())
        elif proc.command in ("printf once", "printf approved"):
            seen.append(proc.command)
            proc.stdout.write("独立运行 😃\n".encode())
        elif "opslink-pg-" in proc.command:
            proc.stdout.write(b"healthy\n")
        else:
            proc.stdout.write(b"diagnosis\n")
        proc.exit(0)

    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as servers:
        root = Path(tmp)
        data = root / "data"
        data.mkdir()
        secret = root / "external"
        key_bytes = secrets.token_bytes(32)
        secret.write_bytes(key_bytes)
        secret.chmod(0o600)
        s = Service(data)
        with s.cfg.open("a") as out:
            out.write(f'[unattended]\nenabled=true\nkey_file={json.dumps(str(secret))}\n')

        def action(name, key=None, expected=200, **values):
            path = "/clients/" + (key or direct)["id"] + "/unattended"
            body = dict(action=name, host_id=host, fingerprint=fp, password=owner["password"])
            return s.api(path, dict(body, **values), admin=True, status=expected)

        def wait(request_id, key):
            for _ in range(2):
                report = s.api(TOOL + "request_wait", dict(request_id=request_id), token=key["token"])
                if report["status"] != "running":
                    assert report["status"] == "success", report["status"]
                    return report
            raise RuntimeError("Timed out waiting for disposable job")

        def probe(key, status=200):
            r = s.api(TOOL + "server_diagnose", dict(host_id=host, check="cpu"),
                      token=key["token"], status=status)
            if status == 200:
                assert r["exit_code"] == 0
            if status == 423:
                assert r["code"] == "VAULT_LOCKED"

        with s.run():
            s.api("/auth/setup", owner, admin=True)
            host, fp = servers.enter_context(fixture(s, echo))
            options = dict(name="test", days=1, scopes=["monitor", "diagnose", "shell"],
                           host_ids=[host], password=owner["password"])
            direct = s.api("/clients", dict(options, direct=True), admin=True)
            manual = s.api("/clients", options, admin=True)
            review = s.api("/clients", dict(options, name="review"), admin=True)
            readonly = s.api("/clients", dict(options, name="readonly", scopes=["monitor"]), admin=True)
            database = s.api("/clients", dict(options, name="database", scopes=["database"], direct=True),
                             admin=True)
            s.api("/projects/catalog/projects", dict(name="Fixture"), admin=True)
            env = s.api("/projects/catalog", admin=True)["environments"][0]["id"]
            pg = f"/projects/environments/{env}/postgres"
            service = s.api(pg, dict(name="Demo", confirm="Demo", host_id=host, fingerprint=fp,
                                    username="demo", database_name="demodb"), admin=True)
            for _ in range(60):
                if s.api(pg, admin=True)[0]["status"] == "healthy":
                    break
                time.sleep(.1)
            else:
                raise AssertionError("Loopback PostgreSQL service was not initialized")
            path = "/clients/" + direct["id"] + "/unattended"
            s.api(path, token=direct["token"], status=401)
            s.api(path, dict(host_id=host, action="grant", fingerprint=fp), token=direct["token"], status=401)
            action("grant", readonly, expected=403)
            s.api(path, admin=True, headers={"Origin": "https://other.example.org"}, status=403)
            summary = s.api(path, admin=True)
            assert summary["configured"] and summary["ready"] and summary["hosts"][0]["status"] == "manual"
            action("grant", expected=409, fingerprint="SHA256:wrong")
            action("grant", expected=401, password="not-the-password")
            action("grant")
            action("grant", review)
            action("grant", database)
            assert s.api(path, admin=True)["hosts"][0]["status"] == "enabled"
            s.api("/auth/lock", admin=True, method="POST")
            assert s.api("/client/whoami", token=manual["token"])["key_id"] == manual["id"]
            probe(manual, 423)
            probe(direct)
            args = dict(host_id=host, request_id="once", command="printf once")
            s.api(COMMAND, args, token=direct["token"])
            assert wait("once", direct)["result"]["stdout"] == "独立运行 😃\n"
            assert s.api("/auth/login/start", owner, admin=True)["authenticated"]
            s.api("/auth/logout", admin=True, method="POST")
            probe(manual, 423)
            probe(direct)
            pending = s.api(COMMAND, dict(args, request_id="review", command="printf approved"),
                            token=review["token"])
            assert pending["status"] == "pending"
            print("Separate per-key grants, administrator recheck, manual lock and logout OK")

        with s.run():
            assert not s.cookie
            probe(manual, 423)
            probe(direct)
            s.api(COMMAND, args, token=database["token"], status=403)
            s.api(TOOL + "postgres_action", dict(host_id=host, database_id=service["id"],
                  database_action="check", request_id="check"), token=database["token"])
            assert wait("check", database)["result"]["verified"]
            print("Database-only grant checked a simulated existing instance, shell denied")
            existing = s.api(COMMAND, args, token=direct["token"])
            assert existing["status"] == "success" and seen == ["printf once"]
            s.api(COMMAND, dict(args, command="printf changed"), token=direct["token"], status=409)
            s.api(TOOL + "request_status", dict(request_id="once"), token=manual["token"], status=404)
            s.api(COMMAND, dict(args, command="printf boundary", request_id="boundary"), token=direct["token"])
            result = wait("boundary", direct)["result"]
            assert result["stdout"] == "中" * (32768 // 3)
            assert result["stderr"] == "😃" * (32768 // 4)
            assert result["stdout_bytes"] == 49152 and result["stderr_bytes"] == 32772
            assert result["truncated"] and result["stdout_truncated"] and result["stderr_truncated"]
            print("Fresh process without Web login, idempotent request replay, 48 KiB UTF-8 and stderr OK")
            secret.chmod(0o644)
            probe(direct, 423)
            secret.chmod(0o600)
            secret.write_bytes(secrets.token_bytes(32))
            probe(direct, 423)
            secret.write_bytes(key_bytes)
            probe(direct)
            assert s.api("/auth/login/start", owner, admin=True)["authenticated"]
            assert s.api("/clients/requests/" + pending["id"], dict(approve=True), admin=True)["status"] == "running"
            assert wait("review", review)["result"]["stdout"] == "独立运行 😃\n"
            assert seen == ["printf once", "printf approved"]
            action("lock")
            probe(direct, 423)
            assert s.api(TOOL + "request_status", dict(request_id="once"),
                         token=direct["token"])["result_locked"]
            probe(review)
            late = s.api(COMMAND, dict(args, request_id="late", command="printf approved"),
                         token=review["token"])
            assert late["status"] == "pending"
            action("lock", review)
            action("unlock", review)
            assert s.api(TOOL + "request_status", dict(request_id="late"),
                         token=review["token"])["state"] == "cancelled"
            assert seen == ["printf once", "printf approved"]
            action("unlock")
            action("rotate")
            probe(direct)
            assert wait("once", direct)["result"]["stdout"] == "独立运行 😃\n"
            action("revoke")
            action("revoke", database)
            rotated = s.api("/clients/" + review["id"] + "/rotate",
                            dict(password=owner["password"]), admin=True)
            s.api("/auth/logout", admin=True, method="POST")
            probe(direct, 423)
            probe(review, 401)
            probe(rotated, 423)
            with sqlite3.connect(data / "aegis.db") as db:
                assert db.execute("SELECT count(*) FROM client_ssh_grants").fetchone() == (0,)
                assert not db.execute("PRAGMA foreign_key_check").fetchall()
                audited = {r[0] for r in db.execute("SELECT action FROM audit_logs WHERE action LIKE 'ssh.%'")}
                assert {"ssh.grant", "ssh.lock", "ssh.unlock", "ssh.rotate", "ssh.revoke"} <= audited
            print("Key file checks, approved job, lock, rotate, revoke and audit OK")
        for f in data.glob("aegis.db*"):
            raw = f.read_bytes()
            for forbidden in (key_bytes, direct["token"].encode(), owner["password"].encode(), "独立运行".encode()):
                assert forbidden not in raw


if __name__ == "__main__":
    test()
