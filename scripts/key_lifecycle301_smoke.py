"""3.0.1. Ephemeral loopback only. Checks policy discovery, atomic cleanup and audit retention."""
from contextlib import ExitStack, closing
from pathlib import Path
import secrets
import sqlite3
import tempfile

from client_benchmark import Service, fixture


def test():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        server = Service(root)
        admin = dict(username="owner", password=secrets.token_urlsafe(30))
        api = server.api

        def issue(name, **kwargs):
            return api("/clients", dict(name=name, host_ids=hosts, password=admin["password"],
                                        days=2, **kwargs), admin=True)

        def retire(keys, status=200):
            return api("/clients/cleanup", dict(ids=[k["id"] for k in keys]), admin=True, status=status)

        def who(key, status=200):
            return api("/client/whoami", token=key["token"], status=status)

        def test_discovery(key, enabled, allowed):
            token = key["token"]
            identity = who(key)
            catalog = api("/client/tools", token=token)
            assert catalog["policy_version"] == identity["policy_version"]
            assert set(catalog["static_host_ids"]) == set(identity["host_ids"]) == set(allowed)
            names = [t["name"] for t in catalog["tools"]]
            assert names == identity["effective_tools"]
            assert ("network_probe" in names) == enabled
            for protocol in ("openai", "gemini"):
                payload = api("/client/" + protocol, token=token)
                assert ("network_probe" in str(payload)) == enabled
            if enabled:
                probe = next(t for t in catalog["tools"] if t["name"] == "network_probe")
                assert probe["inputSchema"]["properties"]["probe"]["enum"] == ["dns"]
            api("/client/tools/network_probe",
                dict(probe="tcp", host_id=hosts[0], target_id=hosts[1]), token=token, status=403)

        async def reject(proc):
            proc.exit(1)

        with server.run(), ExitStack() as stack:
            api("/auth/setup", admin, admin=True)
            hosts = [stack.enter_context(fixture(server, reject))[0] for _ in range(2)]
            reader = issue("read")
            admin_scopes = issue("legacy", scopes=["monitor", "operate", "diagnose"])
            test_discovery(reader, False, hosts)
            test_discovery(admin_scopes, False, hosts)
            probe = issue("net", scopes=["network_probe"], actions=dict(network_probe=["dns"]))
            test_discovery(probe, True, hosts)
            assert who(probe)["scopes"] == ["network"]
            assert "server_exec" not in who(probe)["effective_tools"]
            api("/clients/" + probe["id"],
                dict(scopes=["monitor"], host_ids=hosts[:1], password=admin["password"],
                     actions={}, version=0), admin=True, method="PATCH")
            test_discovery(probe, False, hosts[:1])
            api("/clients/" + probe["id"],
                dict(scopes=["network_probe"], host_ids=hosts, password=admin["password"],
                     actions=dict(network_probe=["dns"]), version=1), admin=True, method="PATCH")
            test_discovery(probe, True, hosts)
            print("Explicit network-only key, enforced action filter, host and tool discovery refreshed OK")

            # Keep call and request records linked to an inert key id after deleting credentials.
            token = admin_scopes["token"]
            pending = api("/client/tools/server_exec",
                          dict(command="fixture", request_id="fixture", host_id=hosts[0]), token=token)
            assert pending["state"] == "pending_approval"
            api("/clients/" + admin_scopes["id"], admin=True, method="DELETE")
            who(admin_scopes, 401)
            with closing(sqlite3.connect(root / "aegis.db")) as db, db:
                db.execute("UPDATE client_keys SET expires=unixepoch()-1 WHERE id=?", (reader["id"],))
            api("/clients/cleanup", {"ids": [reader["id"]]}, token=token, status=401)
            retire([], 400)
            retire([reader, reader], 400)
            retire([reader, probe], 409)
            assert len(api("/clients", admin=True)["keys"]) == 3
            assert retire([reader, admin_scopes]) == {"deleted": 2}
            retire([reader], 409)
            assert [k["id"] for k in api("/clients", admin=True)["keys"]] == [probe["id"]]
            assert api("/clients/calls?key_id=" + admin_scopes["id"], admin=True)["calls"]
            print("Inactive-only batch cleanup, atomic rejection, bearer denial and call history OK")

            def team(name):
                path = "/workspaces/" + api("/workspaces", {"name": name}, admin=True)["id"]
                group = api(path + "/groups", dict(name="test", project="test", environment="test"),
                            admin=True)["id"]
                args = dict(name=name, group_ids=[group], permissions=["inventory.read", "monitor.read"])
                svc = api(path + "/services", args, admin=True)["id"]
                return path, dict(args, service_id=svc, days=1)

            w, fields = team("test")
            w2, fields2 = team("other")
            keys = w + "/keys"
            service_key = api(keys, fields, admin=True)
            other_key = api(w2 + "/keys", fields2, admin=True)
            k_id = service_key["id"]
            other_id = other_key["id"]
            token = service_key["token"]
            before = api(w, admin=True)["keys"][0]
            assert "monitor.read" in api(w, token=token)["permissions"]
            edit = dict(fields, action="edit", id=k_id, permissions=["inventory.read"], version=1)
            del edit["days"]
            api(keys, edit, admin=True)
            api(keys, edit, admin=True, status=409)
            assert "monitor.read" not in api(w, token=token)["permissions"]
            after = api(w, admin=True)["keys"][0]
            assert after["version"] == 2 and after["expires"] == before["expires"]
            api(keys, dict(action="delete", id=k_id), admin=True, status=409)
            api(keys, dict(action="cleanup", ids=[k_id]), token=token, status=403)
            api(keys, dict(action="revoke", id=k_id), admin=True)
            api(w2 + "/keys", dict(action="revoke", id=other_id), admin=True)
            api(keys, dict(action="cleanup", ids=[k_id, other_id]), admin=True, status=409)
            assert len(api(w, admin=True)["keys"]) == 1
            more = api(keys, fields, admin=True)["id"]
            api(keys, dict(action="revoke", id=more), admin=True)
            assert api(keys, dict(action="cleanup", ids=[k_id, more]), admin=True) == {"deleted": 2}
            assert api(w2 + "/keys", dict(action="delete", id=other_id), admin=True) == {"deleted": 1}
            assert not api(w, admin=True)["keys"]
            api(w, token=token, status=401)
            print("Workspace version/expiry, service access changes, cross-tenant rejection and deletion OK")

        with server.run():
            who(reader, 401)
            who(admin_scopes, 401)
            who(probe)
            api(w, token=token, status=401)
            with closing(sqlite3.connect(root / "aegis.db")) as db:
                count = lambda sql: db.execute(sql).fetchone()[0]
                assert not db.execute("PRAGMA foreign_key_check").fetchall()
                assert count("SELECT count(*) FROM audit_logs WHERE action='key.delete'") == 2
                assert count("SELECT count(*) FROM ws_audit WHERE action='key.delete'") == 3
                assert count("SELECT count(*) FROM client_requests WHERE status='rejected'") == 1
                assert count("SELECT count(*) FROM client_keys WHERE digest='deleted:'||id AND hint=''") == 2
                assert count("SELECT count(*) FROM ws_keys") == 0
            print("Restart preserves withdrawn credentials, request linkage and both audit trails OK")


if __name__ == "__main__":
    test()
