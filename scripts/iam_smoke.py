"""Check IAM against a disposable, real Rust server. No external providers."""
from concurrent.futures import ThreadPoolExecutor
from http.cookiejar import CookieJar
from pathlib import Path
import argparse
import json
import secrets
import socket
import tempfile
import urllib.error
import urllib.request

from control_upgrade_smoke import server


def browser(port):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPCookieProcessor(CookieJar()))

    def send(path, data=None, expected=200):
        body = json.dumps(data).encode() if data is not None else None
        request = urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/{path}", data=body,
                                         headers={"Content-Type": "application/json",
                                                  "User-Agent": "Chrome/123 Linux"})
        try:
            with opener.open(request, timeout=30) as res:
                assert res.status == expected, (path, res.status, expected)
                return json.loads(res.read() or "null")
        except urllib.error.HTTPError as err:
            assert err.code == expected, (path, err.code, expected)
            return err.code

    return send


def run(binary):
    with tempfile.TemporaryDirectory(prefix="opslink-iam-") as tmp:
        root = Path(tmp)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        config = root / "opslink.toml"
        config.write_text(f'[server]\nbind="127.0.0.1:{port}"\ndata_dir={json.dumps(str(root/"data"))}\n')
        with server(binary, config, port) as owner:
            owner("auth/setup", {"username": "rootuser", "password": secrets.token_urlsafe(24)})
            dev, other, reviewer = (browser(port) for _ in range(3))
            for name, agents in (("developer", [dev, other]), ("reviewer", [reviewer])):
                login = {"username": name, "password": secrets.token_urlsafe(24)}
                owner("auth/users", dict(login, role="viewer", workspace_only=True, action="create"))
                for agent in agents:
                    agent("auth/login", login)
                    agent("auth/status")
            sessions = dev("iam/sessions")["sessions"]
            assert len(sessions) == 2 and sessions[0]["current"]
            assert all(s["device"] == "Chrome · Linux" and len(s["id"]) == 32 for s in sessions)
            reviewer("iam/sessions", {"id": sessions[1]["id"]}, 403)
            assert dev("iam/sessions", {"id": sessions[1]["id"]})["revoked"] == 1
            other("iam", expected=401)
            print("Session ownership, device classification, immediate revocation passed.")

            org, twin = [owner("iam/organizations", {"name": "Identical"})["id"] for _ in range(2)]
            path = f"iam/organizations/{org}"

            def submit(action, **fields):
                return owner(path, dict(fields, revision=owner(path)["revision"], action=action))

            a, b, x = [owner("workspaces", {"name": name, "organization_id": org_id})["id"]
                       for name, org_id in (("A", org), ("B", org), ("X", twin))]
            submit("member.set", username="developer", role="operator", disabled=False, denies=[])
            uid = dev("iam")["user_id"]
            team = submit("team.set", name="Engineers", user_ids=[uid], denies=["cloud.read"])["id"]
            submit("team.bind", team_id=team, workspace_id=a, role="operator")
            owner(f"workspaces/{b}/members", {"username": "developer", "action": "add", "role": "viewer"})
            for ws, plan in [(a, True), (b, False)]:
                live = dev(f"workspaces/{ws}")["permissions"]
                assert ("plan.create" in live) == plan and "cloud.read" not in live
                preview = dev(path + f"/effective?username=developer&workspace_id={ws}")
                assert live == preview["permissions"]
            dev(f"workspaces/{x}", expected=403)
            dev(f"iam/organizations/{twin}", expected=403)
            dev(path + f"/effective?username=rootuser&workspace_id={a}", expected=403)
            submit("member.set", username="developer", role="viewer", disabled=False, denies=[])
            assert "plan.create" not in dev(f"workspaces/{a}")["permissions"]
            submit("member.set", username="developer", role="viewer", disabled=True, denies=[])
            dev(f"workspaces/{a}", expected=403)
            assert not dev("workspaces")["spaces"]
            submit("member.set", username="developer", role="viewer", disabled=False, denies=[])
            print("Organization boundaries, direct and team grants, live deny and downgrade passed.")

            invite = {"token": submit("member.invite", username="reviewer", role="admin")["token"]}
            dev("iam/join", invite, 403)
            reviewer("iam/join", invite)
            reviewer("iam/join", invite, 403)
            edit = {"username": "developer", "action": "update", "role": "auditor"}
            pending = owner(f"workspaces/{b}/members", edit)
            assert pending["pending"] and pending == owner(f"workspaces/{b}/members", edit)
            assert dev(f"workspaces/{b}")["role"] == "viewer"
            review = dict(action="review", approve=True, id=pending["id"], revision=owner(path)["revision"])
            dev(path, review, 403)
            # A second session is unnecessary. Race requests with the same reviewer.
            def approve(_):
                try:
                    return reviewer(path, review)["ok"]
                except AssertionError as exc:
                    assert exc.args[0] == (path, 409, 200)
                    return False

            with ThreadPoolExecutor(max_workers=2) as pool:
                assert sorted(pool.map(approve, range(2))) == [False, True]
            assert dev(f"workspaces/{b}")["role"] == "auditor"
            assert "audit.read" not in dev(f"workspaces/{b}")["permissions"]
            events = reviewer(path + "/audit?limit=2")
            assert events["next_before"] and len(events["items"]) == 2
            assert invite["token"] not in json.dumps(reviewer(path + "/audit"))
            submit("member.remove", username="developer")
            assert not dev("workspaces")["spaces"]
            print("Bound one-time invite, legacy endpoint approval, race, audit and removal passed.")
            submit("member.remove", username="reviewer")
            try:
                submit("role.create", name="after-demotion", permissions=["inventory.read"])
                raise AssertionError("Removing the last reviewer must not disable approval")
            except urllib.error.HTTPError as err:
                assert err.code == 400
            owner("auth/lock", {})
            for endpoint, body in (("members", edit), ("keys", {"action": "rotate", "id": "missing"})):
                try:
                    owner(f"workspaces/{b}/{endpoint}", body)
                    raise AssertionError("Locked admin unexpectedly permitted")
                except urllib.error.HTTPError as err:
                    assert err.code == 423
            print("Review policy survives reviewer removal and locked sessions cannot manage access.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/debug/aegis-ssh"))
    run(parser.parse_args().binary.resolve(strict=True))
