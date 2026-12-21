"""OpsLink 3.0 disposable cloud account checks. No cloud sync or external provider calls.

Run with OPSLINK_BINARY pointing to a locally built executable. Provider RPC fixtures
and reconciliation are covered by Rust tests in src/api/workspaces/cloud/tests.rs.
"""
import json
from pathlib import Path
import secrets
import sqlite3
import tempfile
import time

from client_protocol_smoke import Service


def failover(service, owner, reader):
    # Fixture only. Seed a completed cloud inventory and three pinned, credential-less
    # loopback hosts. No key is issued and no probe can be dispatched from this script.
    with sqlite3.connect(service.directory / "aegis.db") as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("""INSERT INTO client_keys(id,owner,name,digest,hint,scopes,expires)
                      VALUES('probe',?,'Local fixture','unusable','test','["network"]',unixepoch()+600)""",
                   [owner["username"]])
        db.executescript("""
            INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,encrypted,status,last_sync)
            VALUES('personal','fixture','default','Fixture','cloudflare','','unusable','synced',unixepoch());
            INSERT INTO ws_resources(ws,id,group_id,kind,name,external_id,state) VALUES
            ('personal','a','default','cloud_dns','fixture.example.org','a','discovered'),
            ('personal','aaaa','default','cloud_dns','fixture.example.org','aaaa','discovered');
            INSERT INTO ws_cloud_items VALUES
            ('personal','fixture','a','a','{"type":"A","address":"192.0.2.1"}'),
            ('personal','fixture','aaaa','aaaa','{"type":"AAAA","address":"2001:db8::1"}');
        """)
        for port, host in enumerate(("primary", "backup", "witness"), 54001):
            db.execute("""INSERT INTO hosts(id,name,hostname,port,username,auth_type,created_at,updated_at)
                       VALUES(?,?,'127.0.0.1',?,'fixture','password',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)""",
                       [host, host, port])
            db.execute("INSERT INTO known_hosts VALUES('127.0.0.1',?,'test',?,'','')", [port, host])
            db.execute("INSERT INTO client_targets VALUES('probe',?)", [host])
        db.execute("""INSERT INTO ws_edges VALUES('personal','a','primary','resolves_to',1),
                   ('personal','aaaa','primary','resolves_to',1)""")
    path = "/workspaces/personal/failover"
    policy = dict(key_id="probe", dns4="a", dns6="aaaa", primary="primary", backup="backup",
                  witness="witness", threshold=2, recovery_threshold=3, cooldown_secs=300,
                  primary_v4="192.0.2.1", primary_v6="2001:db8::1",
                  backup_v4="192.0.2.2", backup_v6="2001:db8::2")
    service.api(path, token=reader, status=403)
    service.api(path, dict(policy, threshold=1), admin=True, status=400)
    service.api(path, dict(policy, key_id="outside"), admin=True, status=403)
    created = service.api(path, policy, admin=True)
    assert created["advisory_only"] and created["status"] == "witness_stale"
    service.api(path, policy, admin=True, status=409)
    result = service.api(path, admin=True)["items"][0]
    assert result["recommendation"] is None and result["requires_approval"]
    item = path + "/" + created["id"]
    service.api(item, method="DELETE", token=reader, status=403)
    assert service.api(item, method="DELETE", admin=True)["removed"]
    assert not service.api(path, admin=True)["items"]


def cloud_plans(service, reader):
    # The account has no valid encrypted credentials. No provider requests are possible.
    with sqlite3.connect(service.directory / "aegis.db") as db:
        db.execute("""INSERT INTO ws_resources(ws,id,group_id,kind,name,external_id,state)
                      VALUES('personal','zone','default','cloud_domain','example.org','zone','active')""")
        zone = "a" * 32
        db.execute("""INSERT INTO ws_cloud_items(ws,account,resource,source_id,details)
                      VALUES('personal','fixture','zone',?,?)""",
                   ["cloud_domain:" + zone, json.dumps(dict(zone_id=zone))])
    ws = "/workspaces/personal"
    api = service.api
    cfg = dict(name="Proposer", group_ids=["default"],
               permissions=["cloud.propose", "plan.read", "inventory.read", "cloud.read"])
    sid = api(ws + "/services", cfg, admin=True)["id"]
    key = api(ws + "/keys", dict(cfg, service_id=sid, days=1), admin=True)["token"]
    api(ws + "/policy", dict(approvals=1, production_approvals=1, max_batch=5,
                             window_start=0, window_end=24), admin=True)
    plans = ws + "/plans"
    dns = dict(operation="dns_create", name="www.example.org", type="A", content="192.0.2.1",
               ttl=1, proxied=False)
    body = dict(action="cloud", request_id="create-1", targets=["zone"], config=dns)
    api(plans, body, token=reader, status=403)
    api(plans, dict(body, config=dict(dns, name="outside.org")), token=key, status=400)
    api(plans, dict(body, config=dict(dns, force=True)), token=key, status=400)
    api(plans, dict(body, targets=["zone", "a"]), token=key, status=400)
    plan = api(plans, body, token=key)
    spec = api("/workspaces/openapi.json")
    assert spec["paths"]["/api/v1/workspaces/{id}/plans"]["post"]["x-risk"] == "high"
    try:
        import jsonschema
    except ImportError:
        pass
    else:
        for kind, value in (("Proposal", body), ("Plan", plan)):
            jsonschema.Draft202012Validator(dict(spec, **{
                "$ref": "#/components/schemas/" + kind})).validate(value)
    assert plan["status"] == "pending_approval" and plan["plan"]["effect"] == "provider_write"
    assert plan["plan"]["diff"][0]["cloud"]["after"]["content"] == dns["content"]
    assert api(plans, body, token=key)["id"] == plan["id"]
    api(plans, dict(body, config=dict(dns, content="192.0.2.2")), token=key, status=409)
    path = plans + "/" + plan["id"]
    vote = dict(action="approve", version=plan["version"])
    api(path, dict(vote, confirm_external=True), token=key, status=403)
    api(path, vote, admin=True, status=400)
    with sqlite3.connect(service.directory / "aegis.db") as db:
        db.execute("UPDATE ws_cloud_accounts SET version=version+1 WHERE id='fixture'")
    api(path, dict(vote, confirm_external=True), admin=True, status=409)
    assert api(path, dict(vote, action="cancel"), admin=True)["status"] == "cancelled"
    with sqlite3.connect(service.directory / "aegis.db") as db:
        assert not db.execute("SELECT 1 FROM ws_audit WHERE action='cloud.write'").fetchall()
    # Final approval can enqueue, but the unusable fixture credential must fail before sending.
    plan = api(plans, dict(body, request_id="create-2"), token=key)
    vote = dict(action="approve", version=plan["version"], confirm_external=True)
    assert api(plans + "/" + plan["id"], vote, admin=True)["status"] == "queued"
    for _ in range(80):
        p = next(x for x in api(plans, token=key)["items"] if x["id"] == plan["id"])
        if p["status"] == "failed":
            assert p["result"]["sent"] is False
            break
        time.sleep(0.1)
    else:
        raise AssertionError("credential failure was not handled")
    return key, plan["id"]


def test():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        data = root / "data"
        data.mkdir()
        secret = root / "service-key"
        secret.write_bytes(secrets.token_bytes(32))
        secret.chmod(0o600)
        service = Service(data)
        with service.cfg.open("a") as config:
            config.write(f'[unattended]\nenabled=true\nkey_file={json.dumps(str(secret))}\n')
        owner = dict(username="fixtureadmin", password=secrets.token_urlsafe(32))
        ws = "/workspaces/personal"
        path = ws + "/cloud"
        token, rotated = (secrets.token_urlsafe(30) for _ in range(2))
        sensitive = [token, rotated]

        def api(route, body=None, key=None, status=200):
            value = service.api(route, body, token=key, admin=not key, status=status)
            assert all(v not in json.dumps(value) for v in sensitive), "cloud credential returned"
            return value

        def state():
            with sqlite3.connect(data / "aegis.db") as db:
                return db.execute("SELECT encrypted,delegated,enabled FROM ws_cloud_accounts WHERE id=?",
                                  [current["id"]]).fetchone()

        def change(action, **kw):
            nonlocal current
            body = dict(action=action, version=current["version"], **kw)
            updated = api(item, body)["account"]
            assert updated["version"] == current["version"] + 1
            current = updated

        with service.run():
            api("/auth/setup", owner)
            private = api(ws + "/groups", dict(project="fixture", name="Other", environment="test"))["id"]
            cfg = dict(name="Reader", group_ids=["default"], permissions=["cloud.read", "cloud.sync"])
            sid = api(ws + "/services", cfg)["id"]
            issued = api(ws + "/keys", dict(cfg, service_id=sid, days=1))
            reader, reader_id = issued["token"], issued["id"]
            deadline = int(time.time()) + 7200
            create = dict(name="Shared", group_id="default", provider="cloudflare",
                          credential=dict(token=token), expires=deadline)
            api(path, dict(create, endpoint="https://example.org"), status=400)
            api(path, dict(create, extra=["r2"]), status=400)
            api(path, dict(create, name=token), status=400)
            api(path, dict(create, expires=1), status=400)
            api(path, create, key=reader, status=403)
            scp = dict(create, provider="netcup", region="scp", name="Netcup server")
            api(path, dict(scp, expires=None), status=400)
            api(path, dict(scp, region="example.org"), status=400)
            added = api(path, scp)["account"]
            assert api(path + "/" + added["id"], dict(action="remove", version=added["version"]))["removed"]
            current = api(path, create)["account"]
            item = path + "/" + current["id"]
            assert state()[1] is None and not current["delegated"]
            api(path, create, status=409)
            other = api(path, dict(create, group_id=private))["account"]["id"]
            assert len(api(path)["accounts"]) == 2
            assert len(api(path, key=reader)["accounts"]) == 1
            api(path + "/" + other, key=reader, status=403)
            api(item, dict(action="grant", version=1), key=reader, status=403)
            change("grant")
            master, delegated, enabled = state()
            assert delegated and enabled and master != delegated
            api(item, dict(action="disable", version=1), status=409)
            change("rename", name="Rotated DNS")
            assert state()[0] == master
            change("rotate", credential=dict(token=rotated))
            assert state()[0] != master and state()[1] is None
            assert current["expires"] == deadline
            change("grant")
            change("disable")
            assert not state()[2] and state()[1] is None
            change("enable")
            change("grant")
            change("revoke")
            assert state()[1] is None
            api(item, dict(action="grant", service_id=sid, interval_secs=60,
                           version=current["version"]), status=400)
            api(item, dict(action="grant", service_id="absent", interval_secs=300,
                           version=current["version"]), status=403)
            change("grant", service_id=sid, interval_secs=86400)
            assert current["scheduled_at"] and current["interval_secs"] == 86400
            assert current["service_id"] == sid
            assert api(item, key=reader)["items"] == []
            api("/auth/lock", {})
            api(item, dict(action="rename", version=current["version"], name="No"), status=423)
            assert api(item, key=reader)["account"]["delegated"]

        for file in data.glob("aegis.db*"):
            content = file.read_bytes()
            assert all(v.encode() not in content for v in sensitive), "plaintext cloud credential persisted"
        with service.run():
            assert api(item, key=reader)["account"]["delegated"]
            assert api("/auth/login/start", owner)["authenticated"]
            assert current["scheduled_at"]
            api(ws + "/services", dict(action="disable", id=sid))
            current = api(item)["account"]
            assert not current["delegated"] and current["scheduled_at"] is None
            api(ws + "/services", dict(action="enable", id=sid))
            assert not api(item)["account"]["delegated"]
            api(ws + "/keys", dict(action="enable", id=reader_id))
            change("grant")
            assert api(item, dict(action="remove", version=current["version"]))["removed"]
            assert state() is None
            api(item, key=reader, status=403)
            assert not api(path, key=reader)["accounts"]
            assert len(api(path)["accounts"]) == 1
            failover(service, owner, reader)
            proposer, plan_id = cloud_plans(service, reader)
            with sqlite3.connect(data / "aegis.db") as db:
                assert not db.execute("PRAGMA foreign_key_check").fetchall()
                assert db.execute("SELECT count(*) FROM ws_audit WHERE action LIKE 'cloud.%'").fetchone()[0] > 10
        # Emulate a process exit after the persisted dispatch marker.
        with sqlite3.connect(data / "aegis.db") as db:
            db.execute("UPDATE ws_plans SET status='running',result=? WHERE id=?",
                       [json.dumps(dict(sent=True)), plan_id])
            db.execute("UPDATE ws_cloud_accounts SET lease=?,lease_until=unixepoch()+120 WHERE id='fixture'",
                       [plan_id])
        with service.run():
            plans = api(ws + "/plans", key=proposer)["items"]
            assert next(p for p in plans if p["id"] == plan_id)["status"] == "unknown"
            assert api(path + "/fixture", key=proposer)["account"]["status"] == "failed"
        print("cloud30 loopback OK — lifecycle, encryption, service grants, lock, restart, tenant scope, audit, DNS advisories, cloud proposal replay/approval/drift")


if __name__ == "__main__":
    test()
