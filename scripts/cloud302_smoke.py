"""Exercise cloud tools over loopback REST/MCP. No credentials or calls to cloud providers."""
import json
import secrets
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from jsonschema import Draft202012Validator
from client_protocol_smoke import Service, rpc

ACCOUNTS, RESOURCES, STATUS = "cloud_accounts_list", "cloud_resources_list", "cloud_sync_status"
TOOLS = {ACCOUNTS, RESOURCES, STATUS}
CANARY = "never-expose-" + secrets.token_hex(16)


def seed(folder, workspace, group, hidden_group):
    with closing(sqlite3.connect(folder / "aegis.db")) as db, db:
        db.execute("PRAGMA foreign_keys=ON")
        for ws, grp, account, provider, count in [
            ("personal", "default", "personal-only", "tencent", 1),
            (workspace, hidden_group, "hidden", "netcup", 1),
            (workspace, group, "dns", "cloudflare", 51),
            (workspace, group, "ecs", "aliyun", 1),
        ]:
            success = account != "ecs"
            summary = {"key": CANARY, "_sync": {"success": success, "duration_ms": 97,
                                                "finished_at": 1700000000, "error": None if success else CANARY}}
            db.execute("""INSERT INTO ws_cloud_accounts
                (ws,id,group_id,name,provider,region,encrypted,status,last_sync,summary)
                VALUES(?,?,?,?,?,'',?,?,1700000000,?)""",
                       (ws, account, grp, account, provider, CANARY, "synced" if success else "failed",
                        json.dumps(summary)))
            for i in range(count):
                rid = f"{account}-{i:03}"
                kind = "cloud_dns" if account == "dns" else "cloud_instance"
                db.execute("""INSERT INTO ws_resources(ws,id,group_id,kind,name,external_id,state)
                              VALUES(?,?,?,?,?,?,'discovered')""", (ws, rid, grp, kind, rid, rid))
                db.execute("INSERT INTO ws_cloud_items VALUES(?,?,?,?,?)",
                           (ws, account, rid, rid, json.dumps({"secret": CANARY})))


def test():
    with tempfile.TemporaryDirectory() as tmp, Service(Path(tmp)).run() as s:
        owner = dict(username="fixture", password=secrets.token_urlsafe(32))

        def admin(route, body):
            return s.api(route, body, admin=True)

        admin("/auth/setup", owner)
        cfg = dict(days=1, host_ids=[], password=owner["password"], scopes=["cloud.read"])
        personal = admin("/clients", dict(cfg, name="personal"))["token"]
        limited = admin("/clients", dict(cfg, name="restricted", tools=[ACCOUNTS]))["token"]
        space = admin("/workspaces", {"name": "Team"})["id"]
        ws = "/workspaces/" + space
        group, hidden = [admin(ws + "/groups", dict(name=name, project=name, environment="test"))["id"]
                         for name in ("shared", "private")]
        policy = dict(name="Reader", permissions=["cloud.read", "inventory.read"], group_ids=[group])
        service = admin(ws + "/services", policy)["id"]
        issued = admin(ws + "/keys", dict(policy, days=1, service_id=service, permissions=["cloud.read"]))
        team = issued["token"]
        host = s.api("/hosts", dict(name="local", hostname="127.0.0.1", port=1, username="fixture",
                                    auth_type="password", password=secrets.token_urlsafe(20)),
                     admin=True, status=201)["id"]
        admin(ws + "/resources", dict(group_id=group, kind="host", external_id=host))
        static = admin(ws + "/keys", dict(policy, name="Static", days=1, service_id=service,
                                          permissions=["cloud.read"], host_ids=[host]))["token"]
        seed(s.directory, space, group, hidden)
        admin("/auth/logout", {})
        assert not s.api("/auth/status")["authenticated"]

        def catalog(token):
            rest = s.api("/client/tools", token=token)["tools"]
            assert s.api("/client/mcp", rpc("tools/list", 1), token=token)["result"]["tools"] == rest
            return {t["name"]: t for t in rest}

        def invoke(token, name, **args):
            result = s.api("/client/tools/" + name, args, token=token)
            assert CANARY not in json.dumps(result)
            return result

        for token, expected, ids in [(personal, "personal", {"personal-only"}), (team, space, {"dns", "ecs"})]:
            tools = catalog(token)
            assert set(tools) == TOOLS
            for name, spec in tools.items():
                assert spec["annotations"]["readOnlyHint"] and not spec["annotations"]["destructiveHint"]
                result = invoke(token, name)
                Draft202012Validator(spec["outputSchema"]).validate(result)
                assert result["workspace_id"] == expected
                request = rpc("tools/call", 2, {"name": name, "arguments": {}})
                mcp = s.api("/client/mcp", request, token=token)["result"]
                assert CANARY not in json.dumps(mcp)
                assert not mcp["isError"] and mcp["structuredContent"] == result
                if name != RESOURCES:
                    assert {a["account_id"] for a in result["accounts"]} == ids
                    if name == STATUS:
                        for account in result["accounts"]:
                            ok = account["account_id"] != "ecs"
                            assert account["success"] is ok and account["duration_ms"] == 97
                            assert bool(account["error"]) != ok
        assert set(catalog(static)) == TOOLS
        assert invoke(static, ACCOUNTS) == invoke(team, ACCOUNTS)
        first = invoke(team, RESOURCES, provider="cloudflare", resource_type="cloud_dns")
        assert len(first["items"]) == first["limit"] == first["next_offset"] == 50
        last = invoke(team, RESOURCES, account_id="dns", offset=50, limit=1)
        assert last["next_offset"] is None and len(last["items"]) == 1
        assert {r["id"] for r in first["items"] + last["items"]} == {f"dns-{i:03}" for i in range(51)}
        assert len(invoke(team, RESOURCES, resource_type="cloud_instance")["items"]) == 1
        assert set(catalog(limited)) == {ACCOUNTS}
        s.api("/client/tools/" + RESOURCES, {}, token=limited, status=403)
        for name in TOOLS:
            s.api("/client/tools/" + name, {"account_id": "hidden"}, token=team, status=403)
        for args in ({"offset": -1}, {"limit": 0}, {"workspace_id": "personal"}):
            s.api("/client/tools/" + RESOURCES, args, token=team, status=400)
        assert admin("/auth/login/start", owner)["authenticated"]
        admin(ws + "/keys", dict(policy, action="edit", id=issued["id"], version=1,
                                 service_id=service, permissions=["inventory.read"]))
        assert not catalog(team)
        s.api("/client/tools/" + ACCOUNTS, {}, token=team, status=403)
        admin(ws + "/services", dict(action="disable", id=service))
        s.api("/client/tools/" + ACCOUNTS, {}, token=team, status=401)
        print("Cloud REST and MCP: locked cache, personal and team isolation, redaction, paging and revocation OK")


if __name__ == "__main__":
    test()
