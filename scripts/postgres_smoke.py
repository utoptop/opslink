"""Isolated PostgreSQL primary acceptance test. Requires a local 19-alpine image."""

import contextlib
import http.cookiejar
import json
import os
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from history_smoke import INSERT_METRIC, HistoryFixture

BINARY = Path(os.environ.get("OPSLINK_BINARY", "target/debug/aegis-ssh")).resolve()


def docker(*args, env=None):
    return subprocess.check_output(["docker", "--context", os.environ.get("OPSLINK_DOCKER_CONTEXT", "desktop-linux"), *args], env=env, text=True).strip()


@contextlib.contextmanager
def pg():
    password = secrets.token_hex(24)
    cid = docker("run", "--pull=never", "--rm", "-d", "-p", "127.0.0.1::5432",
                 "--tmpfs", "/var/lib/postgresql:rw,size=256m",
                 "-e", "POSTGRES_PASSWORD", "postgres:19-alpine", env={**os.environ, "POSTGRES_PASSWORD":password})
    try:
        port = int(docker("port", cid, "5432/tcp").split(":")[-1])
        for _ in range(80):
            if subprocess.call(["docker", "--context", os.environ.get("OPSLINK_DOCKER_CONTEXT", "desktop-linux"), "exec", cid, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"], stdout=subprocess.DEVNULL) == 0:
                break
            time.sleep(.2)
        def sql(statement):
            return docker("exec", cid, "psql", "-AtX", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-c", statement)
        def restore_copy():
            # This sandbox runs the database on tmpfs, without a persistent host dump.
            archive = "/var/lib/postgresql/opslink-test.dump"
            docker("exec", cid, "pg_dump", "-U", "postgres", "-Fc", "-f", archive, "postgres")
            docker("exec", cid, "createdb", "-U", "postgres", "restored")
            docker("exec", cid, "pg_restore", "-U", "postgres", "-e", "--single-transaction",
                   "-d", "restored", archive)
            check = "SELECT relation,count(*) FROM opslink.records GROUP BY relation ORDER BY relation"
            assert sql(check) == docker("exec",cid,"psql","-AtX","-U","postgres","-d","restored","-c",check)
        print("PostgreSQL", sql("SHOW server_version"))
        yield f"postgresql://postgres:{password}@127.0.0.1:{port}/postgres?sslmode=disable", sql, restore_copy
    finally:
        docker("stop", "-t", "2", cid)


with tempfile.TemporaryDirectory() as tmp, pg() as (url, sql, restore_copy):
    data = Path(tmp)
    cfg = data / "opslink.toml"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    cfg.write_text(f'[server]\nbind="127.0.0.1:{port}"\ndata_dir="{tmp}"\nlog="error"\n'
                   '[monitor]\nbackground_secs=300\nretention_hours=24\n')
    cmd = [str(BINARY), "--config", str(cfg)]
    user = {"username": "testowner", "password": secrets.token_hex(20)}

    def once(message, *flags, ok=False):
        p = subprocess.run(cmd + list(flags), check=False, capture_output=True, text=True, timeout=15)
        assert (p.returncode == 0) == ok and message in (p.stdout + p.stderr), (p.stdout + p.stderr).replace(url, "[url]")

    @contextlib.contextmanager
    def app():
        client = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

        def call(path, obj=None, method=None):
            req = urllib.request.Request(f"http://127.0.0.1:{port}/api/v1"+path,
                data=None if obj is None else json.dumps(obj).encode(), method=method, headers={"Content-Type": "application/json"})
            with client.open(req, timeout=10) as res:
                return json.load(res)

        proc = subprocess.Popen(cmd)
        try:
            for _ in range(75):
                assert proc.poll() is None, "OpsLink startup failed"
                try:
                    if call("/health")["status"] == "ok":
                        break
                except OSError:
                    time.sleep(.2)
            else:
                raise RuntimeError("OpsLink health timeout")
            yield call, proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=8)

    with app() as (call, _):
        call("/auth/setup", user)
        metrics = HistoryFixture(call)
        session = call("/ai/sessions", {"title": "import-test"})
        key = call("/projects/keys", {"kind": "github", "label": "sample", "token": secrets.token_hex(24)})["id"]
    with sqlite3.connect(data / "aegis.db") as db:
        db.executemany(INSERT_METRIC, metrics.rows)
        assert db.execute("PRAGMA quick_check").fetchone() == ("ok",)
    db.close()
    with cfg.open("a") as f:
        f.write(f'[database]\nengine="postgres"\nurl="{url}"\n')
    once("SQLite data found")
    once("import committed", "--import-sqlite", ok=True)
    once("Refusing to import", "--import-sqlite")
    (data / "aegis.db").rename(data / "offline.db")
    print("SQLite import and overwrite safeguards OK")

    # Reconstruct the 2.4.0 storage shape while the application is stopped.
    # No client records existed in v16. One old account link is deliberately
    # missing the new key, rather than storing an explicit JSON null.
    meta = "SELECT version FROM opslink.meta WHERE singleton"
    migrations = "SELECT max((body->>'version')::int) FROM opslink.records WHERE relation='schema_migrations'"
    def without_v22():
        sql("""
            BEGIN;
            DELETE FROM opslink.records WHERE left(relation,3)='ws_' OR relation IN ('client_access','client_admissions','client_previous') OR
                 (relation='schema_migrations' AND body->>'version' IN ('22','23')) OR (relation='sqlite_sequence' AND left(body->>'name',3)='ws_');
            UPDATE opslink.meta SET version=21 WHERE singleton;
            COMMIT;
        """)

    def without_v21():
        without_v22()
        # Reconstruct exact old row shapes offline. The test database is a
        # dedicated throwaway PostgreSQL instance, not the application DB.
        sql("""
            BEGIN;
            DELETE FROM opslink.records WHERE relation IN ('metric_rollups','monitor_host_policy','client_ssh_grants')
                OR (relation='schema_migrations' AND body->>'version'='21');
            UPDATE opslink.records SET body = body - 'generation' WHERE relation='client_keys';
            UPDATE opslink.records SET body = body - ARRAY['phase','svc','wait_ms','child_job','generation'] WHERE relation='client_requests';
            UPDATE opslink.meta SET version=20 WHERE singleton;
            COMMIT;
        """)

    assert sql(meta) == sql(migrations) == "23"
    assert sql("SELECT count(*) FROM opslink.records WHERE relation IN ('client_keys','client_requests','client_targets','sso_links')") == "0"
    without_v21()
    sql("""
        BEGIN;
        DELETE FROM opslink.records WHERE relation='metric_archive'
             OR (relation='schema_migrations' AND body->>'version' IN ('17','18','19','20'));
        UPDATE opslink.meta SET version=16 WHERE singleton;
        INSERT INTO opslink.records (relation, row_id, body)
        VALUES ('sso_links', 1, jsonb_build_object(
            'username','testowner', 'provider','github', 'subject', repeat('a',64),
            'created', extract(epoch FROM now())::bigint));
        COMMIT;
    """)
    link = (" FROM opslink.records WHERE relation='sso_links' AND row_id=1"
            " AND body->>'username'='testowner' AND body->>'provider'='github'"
            " AND body->>'subject'=repeat('a',64)")
    assert sql(meta) == sql(migrations) == "16"
    assert sql("SELECT NOT (body ? 'vault_wrap')" + link) == "t"
    wrapped = "SELECT coalesce(length(body->>'vault_wrap'),0)>0" + link

    with app() as (call, proc):
        assert sql(meta) == sql(migrations) == "23"
        assert sql("SELECT body->'vault_wrap'='null'::jsonb" + link) == "t"
        assert not (data / "sso.key").exists()
        once("Another OpsLink instance")
        auth = call("/auth/login/start", user)
        assert auth["authenticated"] and auth["vault_unlocked"]
        assert call("/auth/methods")["linked"] == ["github"]
        assert sql(wrapped) == "t"
        assert (data / "sso.key").stat().st_size == 32
        print("2.4.0 PostgreSQL v16 fixture upgraded to v23, SSO link migrated on first unlock OK")
        assert call("/ai/sessions")[0]["id"] == session["id"]
        assert call("/projects")["keys"][0]["id"] == key
        created = call("/projects/catalog/projects", {"name": "生产项目", "description": "test"})["id"]
        assert sql("SELECT body->>'name' FROM opslink.records WHERE relation='projects'") == "生产项目"
        assert sql("SELECT count(*) FROM opslink.records WHERE relation='project_environments'") == "1"
        proc.kill()
        proc.wait(timeout=5)
    with app() as (call, proc):
        assert call("/auth/login/start", user)["authenticated"]
        assert sql(meta) == sql(migrations) == "23"
        assert sql(wrapped) == "t"
        assert call("/auth/methods")["linked"] == ["github"]
        assert len(list(data.glob(".opslink-cache-*"))) == 1
        cur = call("/projects/catalog")
        assert cur["projects"][0]["id"] == created
        env = cur["environments"][0]
        call(f"/projects/catalog/environments/{env['id']}?version={env['version']}", method="DELETE")
        assert sql("SELECT count(*) FROM opslink.records WHERE relation='project_environments'") == "0"
        print("Committed writes, second writer rejection, crash recovery, deletes OK")
        assert "t" in sql("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND datname=current_database() AND backend_type='client backend'")
        assert proc.wait(timeout=17) != 0
    # Repeat with the exact v17 column sets. Both changed tables must sync back.
    without_v21()
    sql("""
        BEGIN;
        DELETE FROM opslink.records WHERE relation='metric_archive'
             OR (relation='schema_migrations' AND body->>'version' IN ('18','19','20'));
        UPDATE opslink.meta SET version=17 WHERE singleton;
        INSERT INTO opslink.records (relation,row_id,body) VALUES
          ('client_keys',1,jsonb_build_object('id','k','owner','testowner','name','old','digest','fixture','hint','fixture','scopes','[]','direct',1,'created',1,'expires',4102444800,'last_used',NULL,'revoked',NULL)),
          ('client_requests',1,jsonb_build_object('id','r','key_id','k','request_id','op','host_id','host','tool','server_exec','digest','fixture','stamp','s','payload','','result',NULL,'started',1,'status','success','created',1,'finished',1));
        COMMIT;
    """)
    with app() as (call, _):
        assert call("/auth/login/start", user)["authenticated"]
        assert sql("SELECT body ? 'turbo_until' FROM opslink.records WHERE relation='client_keys'")=="t"
        assert sql("SELECT body->>'mode' FROM opslink.records WHERE relation='client_requests'")=="direct"
        print("PostgreSQL v17 to v23 with original client keys and operation records OK")
        assert not call("/projects/catalog")["environments"]
        assert not (data / "aegis.db").exists()
        assert sql(meta) == sql(migrations) == "23"
        assert sql(wrapped) == "t"
        assert sql("SELECT count(*) FROM opslink.records WHERE relation='schema_migrations' AND body->>'version'='18'") == "1"
    print("Connection loss stopped writer and restart restored committed state OK")

    # Starting at v18 with high-resolution data only, the app must publish
    # the archive to the PostgreSQL primary, not just the temporary cache.
    without_v21()
    sql("""
        BEGIN;
        DELETE FROM opslink.records WHERE relation='metric_archive'
             OR (relation='schema_migrations' AND body->>'version' IN ('19','20'));
        UPDATE opslink.meta SET version=18 WHERE singleton;
        COMMIT;
    """)
    assert sql(meta) == sql(migrations) == "18"
    raw_count = "SELECT count(*) FROM opslink.records WHERE relation='host_metrics'"
    archive_count = "SELECT count(*) FROM opslink.records WHERE relation='metric_archive'"
    assert sql(raw_count) == "16" and sql(archive_count) == "0"
    with app() as (call, _):
        assert call("/auth/login/start", user)["authenticated"]
        assert sql(meta) == sql(migrations) == "23"
        assert sql(archive_count) == "14"
        metrics.check(call)
    # Mimic retention with this disposable server stopped and rebuild from
    # PostgreSQL. Only the most recent sample on each host remains raw.
    sql("""DELETE FROM opslink.records WHERE relation='host_metrics'
        AND (body->>'sampled_at')::timestamptz < now() - interval '24 hours'""")
    assert sql(raw_count) == "2"
    with app() as (call, _):
        assert call("/auth/login/start", user)["authenticated"]
        assert sql(archive_count) == "14"
        metrics.check(call)
    print("PostgreSQL v18 to v23, archive persistence and recovery after raw-data expiry OK")

    # Import one previously active 2.7 identity, not a new legacy registration.
    # Fixed BLAKE3 test vector for the disposable offline v19 database only.
    destination = metrics.hosts[0]
    token = "A" * 52
    assert destination.replace("-", "").isalnum()
    without_v21()
    sql(f"""
        BEGIN;
        DELETE FROM opslink.records WHERE relation='schema_migrations' AND body->>'version'='20';
        UPDATE opslink.meta SET version=19 WHERE singleton;
        INSERT INTO opslink.records (relation, row_id, body)
        SELECT 'agents', 1, jsonb_build_object(
            'host_id', body->>'id', 'version', '2.7.0',
            'digest','e35001428aabe5a64cc592dd512c598084be5658e8ea52d28868649e77f91b10',
            'created', extract(epoch FROM now())::bigint-120,
            'last_seen', extract(epoch FROM now())::bigint-30)
        FROM opslink.records WHERE relation='hosts' AND body->>'id'='{destination}';
        COMMIT;
    """)
    assert sql(meta) == sql(migrations) == "19"
    agents = "SELECT count(*) FROM opslink.records WHERE relation='agents'"
    assert sql(agents) == "1"
    collector = (Path(__file__).resolve().parents[1] / "src/monitor/collector.rs").read_text()
    sample = collector.split('const SAMPLE_1: &str = r#"')[1].split('"#;')[0]

    def push(expected):
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v1/agent/push",
            data=json.dumps({"sample": sample, "version": "2.7.0"}).encode(),
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + token},
        )
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=8) as response:
                assert response.status == expected
        except urllib.error.HTTPError as err:
            assert err.code == expected
            err.close()

    with app() as (call, _):
        assert sql(meta) == sql(migrations) == "23"
        assert not call("/auth/status")["authenticated"]
        push(204)
        assert sql(raw_count) == "3"
        assert sql(agents + " AND body->>'version'='2.7.0'") == "1"
    with app() as (call, _):
        assert call("/auth/login/start", user)["authenticated"]
        rows = call(f"/hosts/{destination}/metrics/history?range=30d")
        assert rows[-1]["containers"][0]["name"] == "nginx-gw"
        host = {"name": "updated", "hostname": "127.0.0.1", "port": 1, "username": "fixture", "auth_type": "password"}
        call(f"/hosts/{destination}", host, method="PUT")
        assert sql(agents) == "1"
        call(f"/hosts/{destination}", dict(host, port=4), method="PUT")
        assert sql(agents) == "0"
    with app() as (call, _):
        assert not call("/auth/status")["authenticated"]
        push(401)
        assert sql(raw_count) == "3"
        assert sql(agents) == "0"
    print("PostgreSQL v19 to v23, pre-login agent ingestion, target edit and persistent revocation OK")

    without_v21()
    assert sql(meta) == sql(migrations) == "20"
    assert sql("SELECT count(*) FROM opslink.records WHERE relation='metric_rollups'") == "0"
    with app() as (call, _):
        assert sql(meta) == sql(migrations) == "23"
        assert sql("SELECT body->>'generation' FROM opslink.records WHERE relation='client_keys'") == "0"
        assert sql("SELECT body->>'status' FROM opslink.records WHERE relation='client_requests'") == "success"
        assert sql("SELECT count(*) FROM opslink.records WHERE relation='metric_rollups'") == "3"
        assert call("/auth/login/start", user)["authenticated"]
        dest = f"/hosts/{destination}/metrics"
        policy = {"interval_secs": 30, "cpu": 84, "disk": 91, "duration": 120}
        assert call(dest+"/policy", policy, method="PUT")["effective"]["cpu"] == 84
        summary = call(dest+"/summary?range=30d&limit=2")
        assert summary["aggregates"]["cpu"]["count"] == 7, summary
        assert summary["representative_samples"] == 6
        assert summary["aggregates"]["cpu"]["min"] == 11
        assert summary["aggregates"]["cpu"]["max"] == 17
        assert summary["aggregates"]["cpu"]["avg"] == 14
        page = call(dest+"/summary?limit=2&cursor="+summary["next_cursor"])
        assert page["to"] == summary["to"]
        assert page["items"][0]["sampled_at"] < summary["items"][-1]["sampled_at"]
        call("/auth/lock", {})
        assert call(dest+"/policy")["effective"]["disk"] == 91
        assert call("/monitor/fleet?cached=true")["total_hosts"] == 2
        assert call(dest+"/summary?range=30d")["aggregates"]["cpu"]["count"] == 7
    with app() as (call, _):
        assert call("/auth/login/start", user)["authenticated"]
        assert call(dest+"/policy")["effective"]["duration"] == 120
        assert call(dest+"/summary?range=30d")["aggregates"] == summary["aggregates"]
    print("PostgreSQL v20 to v23, metric rollups, cursor, host policies, locked reads and previous keys OK")

    without_v22()
    with app() as (call, _):
        assert sql(meta) == sql(migrations) == "23"
        assert call("/auth/login/start", user)["authenticated"]
        assert call("/workspaces")["spaces"][0]["id"] == "personal"
        team = call("/workspaces", {"name":"PG roundtrip","organization":"Fixture"})["id"]
    with app() as (call, _):
        assert call("/auth/login/start",user)["authenticated"]
        assert call("/workspaces/"+team)["role"] == "owner"
        assert call("/workspaces/"+team+"/audit?export=true")["items"][0]["action"] == "team.create"
    print("PostgreSQL v21 to v23 workspace projection, restart, audit replay OK")

    restore_copy()
    restored_url = url.replace("/postgres?", "/restored?")
    assert restored_url != url and url in cfg.read_text()
    cfg.write_text(cfg.read_text().replace(url, restored_url))
    with app() as (call, _):
        assert call("/auth/login/start", user)["authenticated"]
        assert call(dest+"/policy")["effective"]["duration"] == 120
        assert call(dest+"/summary?range=30d")["aggregates"] == summary["aggregates"]
    print("Fresh PostgreSQL restore from custom archive, relation counts, login, policies and rollups OK")

