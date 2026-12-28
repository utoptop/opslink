"""Exercise the real OpsLink v29 -> v33 PostgreSQL 19 primary upgrade.

Usage: python3 scripts/postgres_upgrade_smoke.py /path/to/v29/aegis-ssh
Requires a local postgres:19-alpine image and both server binaries. Only the
disposable fixture's randomly allocated loopback port is used. No production
environment variables, databases, passwords or host mounts are needed.
"""

import argparse
import base64
import contextlib
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request


@contextlib.contextmanager
def database(socket_path):
    env = os.environ.copy()
    for name in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
        env.pop(name, None)
    password = secrets.token_hex(24)

    def docker(*args, start=False):
        return subprocess.check_output(
            ["docker", f"--host=unix://{socket_path}", *args], text=True,
            env={**env, "POSTGRES_PASSWORD": password} if start else env, timeout=90,
        ).strip()

    cid = docker(
        "run", "--rm", "--pull=never", "-d", "-p", "127.0.0.1::5432",
        "--tmpfs", "/var/lib/postgresql:rw,size=256m",
        "-e", "POSTGRES_PASSWORD", "postgres:19-alpine", start=True,
    )
    try:
        port = int(docker("port", cid, "5432/tcp").split(":")[-1])

        def sql(query, db="postgres"):
            return docker("exec", cid, "psql", "-AtX", "-U", "postgres", "-d", db,
                          "-v", "ON_ERROR_STOP=1", "-c", query)

        def restore(destination):
            archive = "/var/lib/postgresql/fixture.dump"
            docker("exec", cid, "pg_dump", "-U", "postgres", "-Fc", "-f", archive, "postgres")
            docker("exec", cid, "createdb", "-U", "postgres", destination)
            docker("exec", cid, "pg_restore", "-U", "postgres", "-e", "--single-transaction",
                   "-d", destination, archive)
            counts = "SELECT relation,count(*) FROM opslink.records GROUP BY relation ORDER BY relation"
            assert sql(counts) == sql(counts, destination)

        for _ in range(90):
            if docker("exec", cid, "sh", "-c", "pg_isready -q -h 127.0.0.1 -U postgres && echo yes || echo no") == "yes":
                break
            time.sleep(.25)
        else:
            raise TimeoutError("local PostgreSQL startup")
        assert 190000 <= int(sql("SHOW server_version_num")) < 200000
        print("PostgreSQL", sql("SHOW server_version"))
        yield f"postgresql://postgres:{password}@127.0.0.1:{port}", sql, restore
    finally:
        docker("stop", "-t", "3", cid)


@contextlib.contextmanager
def server(binary, root, db_url, name):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        addr = f"127.0.0.1:{sock.getsockname()[1]}"
    data = root / name
    cfg = root / f"{name}.toml"
    with cfg.open("x") as out:
        cfg.chmod(0o600)
        out.write(f'[server]\nbind="{addr}"\ndata_dir={json.dumps(str(data))}\nlog="error"\n')
        out.write(f'[database]\nengine="postgres"\nurl="{db_url}?sslmode=disable"\n')
    client = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
    )

    def call(path, payload=None, method=None):
        req = urllib.request.Request(
            f"http://{addr}{path}", data=None if payload is None else json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"}, method=method,
        )
        with client.open(req, timeout=45) as response:
            return json.load(response)

    cmd = [binary, "--config", cfg]
    proc = subprocess.Popen(cmd, cwd=root, stdout=subprocess.DEVNULL)
    try:
        for _ in range(240):
            if proc.poll() is not None:
                raise RuntimeError("OpsLink failed to start")
            try:
                if call("/api/v1/health")["status"] == "ok":
                    break
            except OSError:
                pass
            time.sleep(.125)
        else:
            raise TimeoutError("OpsLink startup")
        yield call
    finally:
        proc.terminate()
        proc.wait(timeout=20)


def run(previous, binary, socket_path):
    if previous.samefile(binary):
        raise ValueError("Provide separate v29 and v33 binaries")
    with tempfile.TemporaryDirectory(prefix="opslink-pg-") as tmp, database(socket_path) as (base, sql, restore):
        root = Path(tmp)
        owner = {"username": "fixture", "password": secrets.token_hex(24)}
        secret = secrets.token_hex(32)
        masked = "http://fixture:***@127.0.0.1:1/"
        settings = "/api/v1/ai/settings"

        def verify_version(expected, db="postgres"):
            assert sql("SELECT version FROM opslink.meta WHERE singleton", db) == str(expected)
            assert sql("SELECT max((body->>'version')::int) FROM opslink.records WHERE relation='schema_migrations'", db) == str(expected)

        def verify_registration(db, *, upgraded):
            # PostgreSQL restore requires the exact set of columns. v33 must
            # republish pre-existing rows with the new private-by-default flag.
            visibility = "f.body->'public' = '0'::jsonb" if upgraded else "NOT (f.body ? 'public')"
            assert sql(f"""
                SELECT count(*) FROM opslink.records f JOIN opslink.records s
                  ON s.relation='sessions' AND s.body->>'token_hash'=f.body->>'session'
                WHERE f.relation='github_registration_flows'
                  AND f.body->>'digest'=repeat('a',64) AND {visibility}
            """, db) == "1"

        with server(previous, root, base + "/postgres", "previous") as call:
            verify_version(29)
            assert call("/api/v1/auth/setup", owner)["authenticated"]
            saved = call(settings, {"global_proxy_url": masked.replace("***", secret)}, "PUT")
            assert saved["global_proxy_masked"] == masked
            cipher = sql("SELECT body->>'encrypted_global_proxy_url' FROM opslink.records WHERE relation='ai_settings'")
            assert cipher and secret not in cipher
            # Real pending and exchanged v29 grants must both be invalidated
            # persistently, including across primary restart and dump restore.
            host = call("/api/v1/hosts", {
                "name": "fixture", "hostname": "127.0.0.1", "port": 1, "username": "fixture",
                "auth_type": "password", "password": secrets.token_hex(20),
            })
            redirect = "https://fixture.invalid/callback"
            client = call("/oauth/register", {"client_name": "fixture", "redirect_uris": [redirect]})
            verifier = secrets.token_urlsafe(48)
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
            request = {
                "approved": True, "client_id": client["client_id"], "redirect_uri": redirect,
                "response_type": "code", "code_challenge_method": "S256", "code_challenge": challenge,
                "new_key": {"name": "fixture", "host_preset": "readonly", "host_ids": [host["id"]]},
            }
            result = call("/api/v1/oauth/authorize/decision", request)
            code = urllib.parse.parse_qs(urllib.parse.urlsplit(result["redirect_to"]).query)["code"][0]
            assert call("/oauth/token", {
                "grant_type": "authorization_code", "client_id": client["client_id"],
                "code": code, "code_verifier": verifier, "redirect_uri": redirect,
            })["access_token"]
            request["new_key"]["name"] = "pending"
            assert call("/api/v1/oauth/authorize/decision", request)["approved"]
        tokens = "SELECT count(*) FROM opslink.records WHERE relation='oauth_tokens' AND body->>'revoked_at' IS NULL"
        pending = "SELECT count(*) FROM opslink.records WHERE relation='oauth_auth_codes' AND body->>'used_at' IS NULL"
        assert sql(tokens) == sql(pending) == "1"
        # Seed a pending v29 registration in the stopped, disposable primary.
        # Reuse a real fixture session without exporting its token or requiring
        # an HTTPS public URL, GitHub credentials or a browser redirect.
        sql("""
            INSERT INTO opslink.records(relation,row_id,body)
            SELECT 'github_registration_flows',1,jsonb_build_object(
                'digest',repeat('a',64),'session',body->>'token_hash',
                'expires',extract(epoch FROM now())::bigint+600)
            FROM opslink.records WHERE relation='sessions' ORDER BY row_id LIMIT 1
        """)
        verify_registration("postgres", upgraded=False)
        print("v29 encrypted settings, OAuth state and pending GitHub registration verified")
        restore("rollback")
        for stage, db in [("upgrade", "postgres"), ("restart", "postgres"), ("restore", "restored")]:
            if stage == "restore":
                restore("restored")
            with server(binary, root, base + "/" + db, stage) as call:
                verify_version(33, db)
                verify_registration(db, upgraded=True)
                assert sql(tokens, db) == sql(pending, db) == "0"
                assert call("/api/v1/ready")["status"] == "ready"
                assert call("/api/v1/auth/login", owner)["authenticated"]
                assert call(settings)["global_proxy_masked"] == masked
                if stage == "upgrade":
                    other = subprocess.run(
                        [binary, "--config", root / "upgrade.toml"], capture_output=True, timeout=30,
                    )
                    assert other.returncode != 0 and b"Another OpsLink instance" in other.stderr
                    assert call("/api/v1/control")["revision"] == 0
                    call("/api/v1/control", {"paused": True, "revision": 0}, "PUT")
                state = call("/api/v1/control")
                assert state["paused"] and state["revision"] == 1 and state["active_keys"] == 2
                print("v33", stage, "verified: private GitHub registration, login, decryption, OAuth invalidation and control state")
        with server(previous, root, base + "/rollback", "rollback") as call:
            verify_version(29, "rollback")
            verify_registration("rollback", upgraded=False)
            assert call("/api/v1/auth/login", owner)["authenticated"]
            assert call(settings)["global_proxy_masked"] == masked
            assert sql(tokens, "rollback") == sql(pending, "rollback") == "1"
            print("Pre-upgrade pg_dump rollback verified using the original v29 binary")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path)
    parser.add_argument("--binary", type=Path, default=Path("target/debug/aegis-ssh"))
    parser.add_argument("--docker-socket", type=Path, default=Path("/var/run/docker.sock"))
    args = parser.parse_args()
    run(args.previous.resolve(strict=True), args.binary.resolve(strict=True), args.docker_socket)
