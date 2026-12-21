"""Exercise 2.8.1 -> 3.0.2 (v23) and cold restore with disposable, locally generated data only."""

import contextlib
import http.cookiejar
import json
import os
import re
import secrets
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from history_smoke import INSERT_METRIC, HistoryFixture

V23 = "--from-301" in sys.argv
V22 = "--from-30" in sys.argv
V21 = "--from-29" in sys.argv
OLD = "opslink-test:3.0.1" if V23 else "opslink-test:3.0.0" if V22 else "opslink-test:2.9.0" if V21 else "utoptop/opslink@sha256:211231b69868d4878b8e5fcb3be98e8084e803f4c60e71630d8bc3664c7c46b9"
NEW = os.environ.get("OPSLINK_TEST_IMAGE", "opslink-test:3.0.2")
PYTHON = "python:3.13-alpine"


def docker(*args):
    return subprocess.check_output(
        ["docker", "--context", "desktop-linux", *args], text=True
    ).strip()


@contextlib.contextmanager
def empty_volume():
    name = docker("volume", "create")
    assert re.fullmatch("[a-f0-9]{64}", name)
    try:
        yield name
    finally:
        docker("volume", "rm", name)


@contextlib.contextmanager
def app(version, volume):
    compatible = Path(config_dir) / "opslink.toml"
    compatible.write_text('[server]\ndata_dir="/data"\n[auth]\nlogin_cache_secs=1800\n[monitor]\nbackground_secs=300\nretention_hours=24\n')
    compatible.chmod(0o644)
    mount = ["-v", str(compatible) + ":/etc/opslink/opslink.toml:ro"]
    container = docker(
        "run",
        "--pull=never",
        "-d",
        "--memory=256m",
        "--memory-swap=256m",
        "--read-only",
        "--security-opt=no-new-privileges",
        "--cap-drop=ALL",
        "-v",
        volume + ":/data",
        "-p",
        "127.0.0.1::8080",
        *mount,
        version,
    )
    try:
        base = "http://" + docker("port", container, "8080/tcp") + "/api/v1"
        client = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        )

        def call(path, obj=None, method=None, *, token=None):
            req = urllib.request.Request(
                base + path,
                method=method,
                headers={"Content-Type": "application/json", **({"Authorization":"Bearer "+token} if token else {})},
                data=None if obj is None else json.dumps(obj).encode(),
            )
            http = urllib.request.build_opener(urllib.request.ProxyHandler({})) if token else client
            with http.open(req, timeout=8) as response:
                return json.load(response)

        for _ in range(60):
            try:
                report = call("/health")
                assert report["version"] == (
                    ("3.0.1" if V23 else "3.0.0" if V22 else "2.9.0" if V21 else "2.8.1") if version == OLD else "3.0.2"
                )
                break
            except OSError:
                time.sleep(0.2)
        else:
            raise RuntimeError("no healthy container")
        yield call
        print(report["version"], docker("stats", "--no-stream", "--format", "{{.MemUsage}} · {{.CPUPerc}}", container), "after scenario")
    finally:
        docker("stop", "-t", "4", container)
        docker("rm", container)


def check(volume, version, *, upgraded=False):
    output = docker(
        "run",
        "--pull=never",
        "--rm",
        "--network=none",
        "--read-only",
        "--tmpfs=/tmp",
        "-v",
        volume + ":/original:ro",
        PYTHON,
        "python3",
        "-I",
        "-B",
        "-c",
        r"""
import sqlite3,shutil,sys
from pathlib import Path
shutil.copytree('/original','/tmp/check')
db=sqlite3.connect('/tmp/check/aegis.db')
assert db.execute('pragma integrity_check').fetchone()[0]=='ok'
assert db.execute('pragma foreign_key_check').fetchall()==[]
version=db.execute('select max(version) from schema_migrations').fetchone()[0]
assert version==int(sys.argv[1])
history = db.execute("select id,status from project_releases where status!='planned' order by id").fetchall()
assert history==[(s,s) for s in ('failed','reviewed','success')]
assert db.execute("select count(*) from metric_archive").fetchone()==(14,)
assert db.execute("select count(*) from metric_archive where unixepoch(sampled_at)<unixepoch()-2592000").fetchone()==(0,)
assert db.execute("select count(*) from agents where digest is not null").fetchone()==(1,)
if sys.argv[2] == "True":
    assert db.execute("select count(*) from agent_installs").fetchone()==(0,)
    assert db.execute("select count(*) from sqlite_master where type='trigger' and name='agent_target_changed'").fetchone()==(1,)
    assert db.execute("select count(*) from client_keys where turbo_until is null").fetchone()==(2,)
    assert db.execute("select mode from client_requests").fetchone()==('direct',)
    assert db.execute("select count(*) from client_calls").fetchone()==(0,)
    assert db.execute("select count(*) from sso_links where vault_wrap is not null").fetchone()==(1,)
    assert (Path('/tmp/check/sso.key').stat().st_mode & 0o777)==0o600
    assert not db.execute("select 1 from project_releases where status='planned'").fetchall()
    assert db.execute("select count(*) from projects").fetchone()==(1,)
    assert db.execute("select count(*) from project_environments").fetchone()==(1,)
else:
    assert db.execute("pragma table_info(agent_installs)").fetchall()
    assert db.execute("select count(*) from host_metrics").fetchone()==(16,)
if version>=15:
    for table in ('maintenance_claims','project_keys','project_releases','sso_links','sso_flows'):
        assert db.execute('pragma table_info('+table+')').fetchall()
    assert db.execute("select count(*) from project_keys").fetchone()==(1,)
    assert 'cache_secs' in [row[1] for row in db.execute('pragma table_info(sessions)')]
    assert db.execute('select count(*) from maintenance_claims').fetchone()==(0,)
    assert db.execute('select owner from ai_sessions').fetchall()==[('owner',)]
print('schema',version,'integrity OK, foreign keys OK')
""",
        str(version),
        str(upgraded),
    )
    print(output)


if "--benchmark" in sys.argv:
    for image in [OLD, NEW]:
        with tempfile.TemporaryDirectory() as config_dir, empty_volume() as volume, app(image, volume) as call:
            owner = {"username": "owner", "password": secrets.token_hex(20)}
            call("/auth/setup", owner)
            call("/ai/sessions", {"title": "probe"})
            call("/projects/keys", {"kind":"github", "label":"demo", "token":secrets.token_hex(24)})
            timings = []
            for i in range(55):
                start = time.perf_counter()
                for url in ["/auth/status", "/hosts", "/snippets", "/projects"]:
                    call(url)
                if i >= 5:
                    timings.append(1000*(time.perf_counter() - start))
            print(f"50 rounds, four sequential GETs per round, median {statistics.median(timings):.2f} ms, p95 {sorted(timings)[47]:.2f} ms")
    sys.exit(0)

with tempfile.TemporaryDirectory() as config_dir, empty_volume() as primary, empty_volume() as backup:
    owner = {"username": "owner", "password": secrets.token_hex(20)}
    with app(OLD, primary) as call:
        call("/auth/setup", owner)
        metrics = HistoryFixture(call)
        assert call(f"/hosts/{metrics.hosts[0]}/agent", {"action": "issue"})["token"]
        legacy = call("/clients", dict(password=owner["password"], name="pre-upgrade", days=1, scopes=["monitor"], host_ids=metrics.hosts))
        assert call("/client/whoami", token=legacy["token"])["key_id"] == legacy["id"]
        session = call("/ai/sessions", {"title": "migration-test"})
        key_id = call("/projects/keys", {"kind":"github", "label":"demo", "token":secrets.token_hex(24)})["id"]
    # Exercise boot-time preview cleanup independently from durable releases.
    docker("run", "--pull=never", "--rm", "--network=none", "--read-only",
           "-v", primary + ":/fixture", PYTHON, "python3", "-I", "-B", "-c", """
import json,sqlite3,sys
with sqlite3.connect('/fixture/aegis.db') as db:
    db.executemany(sys.argv[1], json.loads(sys.argv[2]))
    db.execute("insert into sso_links(provider,subject,username) values('github',?,'owner')", ('x'*64,))
    db.execute("insert into client_keys(id,owner,name,digest,hint,scopes,direct,expires) values('legacy','owner','old','fixture','fixture','[]',1,unixepoch()+86400)")
    db.execute("insert into client_requests(id,key_id,request_id,host_id,tool,digest,stamp,payload,status,finished,mode) values('q','legacy','op','host','server_exec','d','s','','success',unixepoch(),'direct')")
    for state in ('planned','success','failed','reviewed'):
        db.execute("INSERT INTO project_releases(id,project,repo,git_ref,revision,action,manifest,host_id,host_stamp,fingerprint,actor,status,created) VALUES(?, 'app', 'test/app', 'main', ?, 'pull', '', 'test', 'test', 'test', 'owner', ?, unixepoch()-1000)",(state,'2'*40,state))
""", INSERT_METRIC, json.dumps(metrics.rows))
    check(primary, 23 if V23 else 22 if V22 else 21 if V21 else 20)
    docker(
        "run",
        "--pull=never",
        "--rm",
        "--network=none",
        "--read-only",
        "-v",
        primary + ":/src:ro",
        "-v",
        backup + ":/copy",
        PYTHON,
        "cp",
        "-a",
        "/src/.",
        "/copy/",
    )
    for run in range(2):
        with app(NEW, primary) as call:
            assert call("/client/whoami", token=legacy["token"])["key_id"] == legacy["id"]
            auth = call("/auth/login/start", dict(owner,remember=True))
            assert auth["authenticated"] and auth["vault_unlocked"] and auth["login_cache_secs"]==1800
            assert call("/workspaces")["spaces"][0]["role"]=="owner"
            assets=call("/workspaces/personal/resources")["items"]
            assert {r["external_id"] for r in assets if r["kind"]=="host"}==set(metrics.hosts)
            metrics.check(call)
            assert call("/auth/methods")["linked"] == ["github"]
            assert not call("/auth/methods")["totp"]
            [key] = call("/projects")["keys"]
            assert key["id"] == key_id and "token" not in key and "ciphertext" not in key
            assert call("/ai/sessions")[0]["id"] == session["id"]
            if not run:
                project = call("/projects/catalog/projects", {"name":"migration check"})["id"]
            assert call("/projects/catalog")["projects"][0]["id"] == project
            policy = call("/ops/maintenance")["policy"]
            assert policy["mode"] == ("local" if run else "off")
            if not run:
                policy["mode"] = "local"
                assert call("/ops/maintenance", policy, method="PUT")["saved"]
        check(primary, 23, upgraded=True)
        if not run:
            # Emulate the 24-hour raw-data cutoff on the stopped test volume.
            # The second launch must serve older points from v20's archive.
            docker("run", "--pull=never", "--rm", "--network=none", "--read-only",
                   "-v", primary + ":/fixture", PYTHON, "python3", "-I", "-B", "-c", """
import sqlite3
with sqlite3.connect('/fixture/aegis.db') as db:
    db.execute("delete from host_metrics where unixepoch(sampled_at)<unixepoch()-86400")
    assert db.execute("select count(*) from host_metrics").fetchone()==(2,)
""")
    with app(OLD, backup) as call:
        assert call("/client/whoami", token=legacy["token"])["key_id"] == legacy["id"]
        call("/auth/login/start", owner)
        metrics.check(call)
        assert call("/projects")["keys"][0]["id"] == key_id
        assert call("/ai/sessions")[0]["id"] == session["id"]
    check(backup, 23 if V23 else 22 if V22 else 21 if V21 else 20)
    print(("3.0.1" if V23 else "3.0.0" if V22 else "2.9.0" if V21 else "2.8.1")+" -> 3.0.2 (v23) -> raw expiry -> restart v23 -> cold rollback login, session and raw samples OK")
