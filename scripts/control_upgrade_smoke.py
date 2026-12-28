"""Rehearse schema 29, 30, 31 or 32 -> 33 -> rollback using only disposable databases and a local account."""

import argparse
import contextlib
import http.client
import http.cookiejar
import json
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.request


def version(db):
    with contextlib.closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
        assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert not conn.execute("PRAGMA foreign_key_check").fetchall()
        return conn.execute("SELECT max(version) FROM schema_migrations").fetchone()[0]


@contextlib.contextmanager
def server(binary, config, port):
    proc = subprocess.Popen(
        [binary, "--config", config], cwd=config.parent, stdout=subprocess.DEVNULL
    )
    client = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
    )

    def api(path, data=None):
        payload = json.dumps(data).encode() if data is not None else None
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v1/{path}", data=payload,
            headers={"Content-Type": "application/json"}
        )
        with client.open(req, timeout=30) as response:
            return json.load(response)

    try:
        for _ in range(120):
            if proc.poll() is not None:
                raise RuntimeError("server exited unexpectedly")
            try:
                if api("health")["status"] == "ok":
                    break
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(.1)
        else:
            raise TimeoutError("server startup")
        yield api
    finally:
        proc.terminate()
        proc.wait(timeout=15)


def run(old, new):
    with tempfile.TemporaryDirectory(prefix="opslink-rehearsal-") as tmp:
        root = Path(tmp)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        key = secrets.token_hex(32)
        owner = {"username": "rehearsal", "password": secrets.token_urlsafe(32)}

        def config(name):
            path = root / (name + ".toml")
            with path.open("x") as f:
                path.chmod(0o600)
                f.write(f'[server]\nbind="127.0.0.1:{port}"\ndata_dir={json.dumps(str(root/name))}\n')
                f.write(f'[backup]\nkey="{key}"\n')
            return path

        main, recovery = config("main"), config("recovery")
        db = root / "main/aegis.db"
        with server(old, main, port) as call:
            call("auth/setup", owner)
            assert call("auth/status")["authenticated"]
        source = version(db)
        assert source in (29, 30, 31, 32)
        with server(new, main, port) as call:
            assert call("ready")["status"] == "ready"
            call("auth/login", owner)
            assert call("control")["revision"] == 0
        assert version(db) == 33
        backup, = (root / "main/backups").glob(f"pre-v{source}-*.ops")
        output = root / "recovery/aegis.db"
        output.parent.mkdir()
        restore = [new, "--config", main, "--restore", backup, output]
        subprocess.run(restore, check=True)
        assert version(output) == source
        assert subprocess.run(restore, stderr=subprocess.DEVNULL).returncode != 0
        with server(old, recovery, port) as call:
            call("auth/login", owner)
            assert call("auth/status")["authenticated"]
        print(f"Verified v{source} -> v33 -> v{source}, snapshot restore, overwrite rejection and owner login.")


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("previous", type=Path, help="path to pre-upgrade v29, v30, v31 or v32 binary")
    args.add_argument("--binary", type=Path, default=Path("target/debug/aegis-ssh"))
    opts = args.parse_args()
    run(opts.previous.resolve(strict=True), opts.binary.resolve(strict=True))
