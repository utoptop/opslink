"""Isolated OpsLink 3.0 v1 bearer lifecycle and queue regressions.

Run after cargo build with Python 3.10+, asyncssh and psutil. The disposable
SSH responder never interprets commands. No credentials or hosts are imported.
"""
import asyncio
import contextlib
import json
import secrets
import sqlite3
import tempfile
import threading
import time
from pathlib import Path
from client_benchmark import Service, fixture


def test():
    password = secrets.token_urlsafe(32)
    owner = dict(username="clientadmin", password=password)
    seen = []
    unblock = threading.Event()
    started = threading.Event()

    async def echo(proc):
        command = proc.command or ""
        if command == "hold":
            started.set()
            for _ in range(500):
                if unblock.is_set():
                    break
                await asyncio.sleep(.02)
        if command in ("once", "never", "low", "urgent", "new"):
            seen.append(command)
        proc.stdout.write("离线验证🙂".encode())
        proc.exit(0)

    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        data = Path(tmp) / "data"
        data.mkdir()
        secret = Path(tmp) / "external"
        secret.write_bytes(secrets.token_bytes(32))
        secret.chmod(0o600)
        service = Service(data)
        with service.cfg.open("a") as cfg:
            cfg.write(f'[unattended]\nenabled=true\nkey_file={json.dumps(str(secret))}\n')
        api = service.api

        def issue(**fields):
            options = dict(name="fixture", host_ids=[host], days=3, password=password)
            return api("/clients", dict(options, **fields), admin=True)

        def change(key, status=200, **fields):
            return api("/clients/" + key["id"], fields, admin=True, status=status, method="PATCH")

        def rotate(key, status=200, **fields):
            return api("/clients/" + key["id"] + "/rotate", dict(password=password, **fields),
                       admin=True, status=status)

        def call(key, tool, status=200, **fields):
            return api("/client/tools/" + tool, fields, token=key["token"], status=status)

        def run(key, command, rid=None):
            return call(key, "server_exec", host_id=host, request_id=rid or command, command=command)

        def grant(key):
            api("/clients/" + key["id"] + "/unattended",
                dict(action="grant", fingerprint=fp, host_id=host, password=password), admin=True)

        def me(key, status=200):
            return api("/client/whoami", token=key["token"], status=status)

        def update_tags(other, tags):
            with contextlib.closing(sqlite3.connect(data / "aegis.db")) as db, db:
                db.execute("UPDATE hosts SET tags=? WHERE id=?", (json.dumps(tags), other))

        with service.run():
            api("/auth/setup", owner, admin=True)
            host, fp = stack.enter_context(fixture(service, echo))
            base = issue()
            assert me(base)["scopes"] == ["monitor"]
            dynamic = issue(host_ids=[], host_tags=["qa"])
            assert call(dynamic, "hosts_list")["hosts"] == []
            key = issue(scopes=["monitor", "diagnose", "terminal", "containers", "shell"],
                        tools=["hosts_list", "fleet_status", "terminal_list", "server_diagnose",
                               "server_exec", "container_action"],
                        actions=dict(server_diagnose=["cpu"], container_action=["restart"]),
                        priority=2, host_tags=["qa"])
            kid = key["id"]
            api("/clients/" + kid, dict(disabled=True), token=key["token"], method="PATCH", status=401)
            change(key, 400, password=password, actions=dict(container_action=["drop"]))
            change(key, 400, password=password, scopes=["monitor"])
            change(key, 400, password=password, host_ids=["not-found"])
            change(key, 409, password=password, version=1, name="stale")
            change(key, password=password, name="renamed", version=0)
            current = next(k for k in api("/clients", admin=True)["keys"] if k["id"] == kid)
            assert current["version"] == 1 and current["name"] == "renamed"
            assert key["token"] not in json.dumps(current)
            other, _ = stack.enter_context(fixture(service, echo))
            update_tags(other, ["qa"])
            assert me(key)["static_host_ids"] == [host] and set(me(key)["host_ids"]) == {host, other}
            assert {r["host_id"] for r in call(key, "fleet_status")["hosts"]} == {host, other}
            assert [r["host_id"] for r in call(dynamic, "hosts_list")["hosts"]] == [other]
            call(key, "server_diagnose", 403, check="cpu", host_id=other)
            call(key, "server_diagnose", 403, check="overview", host_id=host)
            call(key, "terminal_tail", 403, host_id=host, terminal_id="x")
            call(key, "terminal_send", 403, host_id=host, terminal_id="x", command="never", request_id="x")
            call(key, "container_action", 403, host_id=host, action="start", container_id="test", request_id="x")
            defs = {v["name"]: v for v in api("/client/tools", token=key["token"])["tools"]}
            assert "terminal_list" in defs and "terminal_send" not in defs
            assert defs["server_diagnose"]["inputSchema"]["properties"]["check"]["enum"] == ["cpu"]
            assert defs["container_action"]["inputSchema"]["properties"]["action"]["enum"] == ["restart"]
            update_tags(other, [])
            assert me(key)["host_ids"] == [host] and not call(dynamic, "hosts_list")["hosts"]
            print("Default monitor, owner-only changes, version check, live tags, terminal/action restrictions OK")

            call(key, "server_exec", 400, request_id=key["token"], command="never", host_id=host)
            api("/client/mcp", dict(jsonrpc="2.0", id=key["token"], method="ping"), token=key["token"], status=400)
            grant(key)
            pending = run(key, "never", "old-pending")
            assert pending["state"] == "pending_approval" and pending["priority"] == 2
            rotate(key, 400, grace_seconds=3601)
            rotate(key, 400, grace_seconds=240, direct=True)
            new = rotate(key, version=1, grace_seconds=240)
            assert new["previous_until"] > time.time()
            assert me(key)["overlap_token"] and not me(new)["overlap_token"]
            assert run(new, "never", "old-pending")["id"] == pending["id"]
            assert run(new, "new")["state"] == "pending_approval"
            api("/clients/" + kid + "/turbo", dict(minutes=5, password=password), admin=True, status=409)
            api("/auth/logout", admin=True, method="POST")
            for who in (key, new):
                assert call(who, "server_diagnose", host_id=host, check="cpu")["exit_code"] == 0

        with service.run():
            for who in (key, new):
                assert not me(who)["web_vault_unlocked"]
                assert call(who, "server_diagnose", host_id=host, check="cpu")["exit_code"] == 0
            api("/auth/login/start", owner, admin=True)
            change(new, end_overlap=True)
            me(key, 401)
            assert call(new, "request_status", request_id="old-pending")["state"] == "cancelled"
            assert call(new, "request_status", request_id="new")["state"] == "pending_approval"
            change(new, disabled=True)
            me(new, 401)
            change(new, 401, disabled=False, password="wrong-password")
            change(new, disabled=False, password=password)
            assert call(new, "request_status", request_id="new")["state"] == "cancelled"
            assert api("/clients/" + kid + "/unattended", admin=True)["hosts"][0]["status"] == "manual"
            short = rotate(new, grace_seconds=1)
            time.sleep(1.1)
            me(new, 401)
            assert me(short)["key_id"] == kid
            immediate = rotate(short)
            me(short, 401)
            latest = rotate(immediate, grace_seconds=180)
            change(latest, password=password, days=2, scopes=["monitor"], tools=[], actions={})
            me(immediate, 401)
            call(latest, "server_exec", 403, host_id=host, command="never", request_id="deleted")
            api("/clients/" + kid, admin=True, method="DELETE")
            me(latest, 401)
            print("Cross-restart handover, unattended SSH, expiry, disable/enable, revoke, pending cleanup OK")

            direct = dict(scopes=["shell"], direct=True)
            low = issue(**direct, priority=0)
            urgent = issue(**direct, priority=2)
            run(low, "hold")
            assert started.wait(5)
            try:
                assert run(low, "never")["state"] == "queued"
                current = rotate(low, grace_seconds=90)
                run(current, "low")
                run(urgent, "urgent")
                change(current, end_overlap=True)
                assert call(current, "request_status", request_id="never")["state"] == "cancelled"
            finally:
                unblock.set()
            for k, rid in ((current, "low"), (urgent, "urgent")):
                assert call(k, "request_wait", request_id=rid)["state"] == "success"
            assert seen == ["urgent", "low"]
            once = run(current, "once")
            after = rotate(current, grace_seconds=90)
            assert run(after, "once")["id"] == once["id"]
            assert call(after, "request_wait", request_id="once")["state"] == "success"
            call(after, "server_exec", 409, host_id=host, command="different", request_id="once")
            assert seen.count("once") == 1
            with contextlib.closing(sqlite3.connect(data / "aegis.db")) as db:
                assert db.execute("PRAGMA foreign_key_check").fetchall() == []
                for table in ("client_keys", "client_previous", "client_access", "audit_logs", "client_calls"):
                    rows = repr(db.execute(f"SELECT * FROM {table}").fetchall())
                    assert all(k["token"] not in rows for k in (key, new, after, low, current))
            print("Priority, queued token withdrawal, idempotency across overlap, no plaintext in audit or key tables OK")


if __name__ == "__main__":
    test()
