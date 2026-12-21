"""Exercise paginated history and status on temporary SQLite over loopback HTTP."""
from contextlib import closing
import json
from pathlib import Path
import secrets
import sqlite3
import sys
import tempfile
import time
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))
from client_protocol_smoke import Service
from history_smoke import _stamp, _snapshot, INSERT_METRIC


def test():
    with tempfile.TemporaryDirectory() as tmp:
        hub = Service(Path(tmp))
        owner = dict(username='owner', password=secrets.token_urlsafe(32))

        def admin(path, *args, **kwargs):
            return hub.api(path, *args, admin=True, **kwargs)

        with hub.run():
            admin('/auth/setup', owner)
            host = admin('/hosts', dict(name='mac-test', hostname='127.0.0.1', port=1, username='user',
                         auth_type='password', password=secrets.token_urlsafe(24)), status=201)['id']
            route = '/hosts/' + host
            admin(route + '/metrics/policy', dict(interval_secs=10), method='PUT')
            key = admin('/clients', dict(name='reader', days=1, scopes=['monitor'], host_ids=[host],
                                         password=owner['password']))['token']

        dbfile = Path(tmp) / 'aegis.db'
        now = int(time.time()) - 1
        with closing(sqlite3.connect(dbfile)) as db, db:
            for age in (1200, 600, 300, 0):
                stamp = _stamp(now - age)
                snap = _snapshot(host, stamp, 30)
                snap.update(os_info='Darwin', containers=[], docker_available=False,
                            docker_status='not_installed')
                snap["disks"] = [
                    dict(filesystem="devfs", mount_point="/dev", total_kb=10, used_kb=10,
                         available_kb=0, used_percent=100),
                    dict(filesystem="/dev/disk3s1", mount_point="/", total_kb=100, used_kb=42,
                         available_kb=58, used_percent=42),
                ]
                db.execute(INSERT_METRIC, (host, stamp, 30, json.dumps(snap)))
            # Legacy rows included /dev in disk_max_percent.
            db.execute("UPDATE host_metrics SET disk_max_percent=100")
            db.execute("INSERT INTO agents(host_id,digest,last_seen) VALUES(?,?,?)",
                       (host, secrets.token_hex(32), now))

        with hub.run():
            def page(**params):
                return hub.api('/client/tools/metrics_history', dict(host_id=host, **params), token=key)

            def fleet():
                return hub.api('/client/tools/fleet_status', {}, token=key)['hosts'][0]

            def current(p, age):
                assert p["freshness"] == "fresh" and p["sampled_at"] == _stamp(now)
                assert p["age_secs"] < 30 and p["collection_status"] == "online"
                if age is None:
                    assert p["page_freshness"] == "missing"
                    assert p["page_sampled_at"] is None and p["page_age_secs"] is None
                    assert not p["items"]
                else:
                    assert p["page_freshness"] == ("fresh" if age == 0 else "stale")
                    assert p["page_sampled_at"] == _stamp(now - age) == p["items"][0]["sampled_at"]
                    assert age <= p["page_age_secs"] < age + 30

            first = page(range="1h", limit=1)
            current(first, 0)
            assert fleet()["disk_max_percent"] == first["items"][0]["disk"] == 42
            assert fleet()["containers_total"] is None
            current(page(cursor=first["next_cursor"], limit=1), 300)
            historical = {"from": _stamp(now - 750), "to": _stamp(now - 450)}
            current(page(**historical), 600)
            current(page(**{"from": _stamp(now - 5000), "to": _stamp(now - 4900)}), None)
            admin('/auth/login/start', owner)
            current(admin(route + '/metrics/summary?' + urlencode(historical)), 600)
            admin('/auth/lock', {})
            assert fleet()['collection_status'] == 'online' and fleet()['docker_status'] == 'not_installed'
            print("History freshness stays host-scoped across cursors, past dates, empty ranges and Web/API")
            with closing(sqlite3.connect(dbfile)) as db, db:
                db.execute('UPDATE agents SET last_seen=unixepoch()-90')
            assert fleet()["collection_status"] == "offline"
            assert page(limit=1)["collection_status"] == "offline"
            with closing(sqlite3.connect(dbfile)) as db, db:
                db.execute("DELETE FROM agents")
            assert fleet()["collection_status"] == "vault_locked"
            assert page(limit=1)["collection_status"] == "vault_locked"
            print("Locked vault, offline push agent and Docker unavailable distinguished on fresh cache")


if __name__ == '__main__':
    test()
