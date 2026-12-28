"""Reproducible loopback measurements with generated identities in a disposable database."""
import json
from pathlib import Path
import secrets
import socket
import sqlite3
import statistics
import tempfile
import time

from control_upgrade_smoke import server


def run():
    with tempfile.TemporaryDirectory(prefix="opslink-iam-bench-") as temp:
        root = Path(temp)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        config = root / "opslink.toml"
        config.write_text(f'[server]\nbind="127.0.0.1:{port}"\ndata_dir={json.dumps(temp)}\n')
        binary = Path("target/debug/aegis-ssh").resolve(strict=True)
        login = {"username": "benchmark", "password": secrets.token_urlsafe(24)}
        with server(binary, config, port) as call:
            call("auth/setup", login)
            org = call("iam/organizations", {"name": "Scale"})["id"]
            ws = call("workspaces", {"name": "A", "organization_id": org})["id"]
        db = sqlite3.connect(root / "aegis.db")
        db.execute("PRAGMA foreign_keys=ON")
        with db:
            db.executemany("INSERT INTO users(username,role,password) VALUES(?,'viewer','disabled-hash')",
                           [(f"member{i:04d}",) for i in range(1000)])
            db.execute("INSERT INTO iam_members(org,user_id,role) SELECT ?,id,'operator' FROM iam_users WHERE username LIKE 'member%'", [org])
            for i in range(20):
                team = f"team{i}"
                db.execute("INSERT INTO iam_teams VALUES(?,?,?,'[\"cloud.read\"]')", (org, team, team))
                db.execute("INSERT INTO iam_team_members SELECT ?,?,id FROM iam_users WHERE username LIKE 'member%' AND CAST(substr(username,-4) AS INTEGER)%20=?",
                           (org, team, i))
                db.execute("INSERT INTO iam_team_spaces VALUES(?,?,?,'operator')", (org, team, ws))
            assert not db.execute("PRAGMA foreign_key_check").fetchall()
        db.close()
        with server(binary, config, port) as call:
            call("auth/login", login)
            detail = f"iam/organizations/{org}"
            for label, path in [("organizations", "iam"), ("directory", detail),
                                ("effective", detail + f"/effective?username=member0001&workspace_id={ws}")]:
                samples = []
                for i in range(35):
                    start = time.perf_counter()
                    response = call(path)
                    elapsed = 1000 * (time.perf_counter() - start)
                    if i >= 5:
                        samples.append(elapsed)
                    if label == "directory":
                        assert len(response["members"]) == 1001 and len(response["teams"]) == 20
                    if label == "effective":
                        assert "plan.create" in response["permissions"] and "cloud.read" not in response["permissions"]
                    if label == "organizations":
                        assert response["organizations"][0]["id"] == org
                print(f"{label} n={len(samples)} median={statistics.median(samples):.2f}ms p95={sorted(samples)[28]:.2f}ms")


if __name__ == "__main__":
    run()
