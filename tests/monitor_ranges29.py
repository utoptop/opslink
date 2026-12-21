"""Use a temporary loopback instance to exercise dense history and measure hot reads."""
import json
import math
import secrets
import sqlite3
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from client_protocol_smoke import Service
from history_smoke import HistoryFixture, INSERT_METRIC, _snapshot, _stamp


def benchmark(run):
    run()
    elapsed = []
    for _ in range(30):
        t = time.perf_counter()
        run()
        elapsed.append((time.perf_counter()-t)*1000)
    elapsed.sort()
    print("30 loopback reads, error count 0, p50/p95/p99 ms",
          *(round(elapsed[math.ceil(n*len(elapsed))-1], 2) for n in (.50, .95, .99)))


with tempfile.TemporaryDirectory() as tmp:
    hub = Service(Path(tmp))
    with hub.cfg.open("a") as config:
        config.write("retention_hours=48\n")
    with hub.run():
        def admin(path, *args, **kwargs):
            return hub.api(path, *args, admin=True, **kwargs)
        user = {"username":"testadmin", "password":secrets.token_hex(20)}
        admin("/auth/setup", user)
        one,two = HistoryFixture(lambda path,body:admin(path,body,status=201)).hosts
        token = admin("/clients", {
            "name": "read-only", "scopes": ["monitor"], "host_ids": [one], "days": 1, "password": user["password"],
        })["token"]

    end = int(time.time()) // 1800 * 1800
    with sqlite3.connect(hub.directory / "aegis.db") as db:
        def row(i):
            ts = _stamp(end - (4320-i)*20)
            cpu = i % 60
            sample = _snapshot(one, ts, cpu)
            # Account for the payload size of a busy multi-container host.
            sample["containers"] *= 12
            return one, ts, cpu, json.dumps(sample)
        db.executemany(INSERT_METRIC, (row(i) for i in range(4320)))
        assert db.execute("SELECT count(*) FROM metric_rollups").fetchone() == (48,)
        assert db.execute("PRAGMA quick_check").fetchone() == ("ok",)
        print("4320 dense samples, 48 aggregate buckets, fixture KiB", db.execute(
            "SELECT sum(length(payload_json))/1024 FROM host_metrics").fetchone()[0])
    db.close()
    with hub.run():
        admin("/auth/login/start", user)
        route = f"/hosts/{one}/metrics/summary?"
        admin(route + "range=31d", status=400)
        admin(route + "limit=501", status=400)
        admin(route + "range=1h&from=bad", status=400)
        query = {"from": _stamp(end-3600), "to": _stamp(end-20), "limit": 20}
        page = admin(route+urlencode(query))
        assert page["aggregates"]["cpu"] == {"min":0,"max":59,"avg":29.5,"count":180}
        assert page["aggregates"]["disk"]["avg"] is None and page["aggregates"]["rx"]["avg"] is None
        admin(f"/hosts/{two}/metrics/summary?cursor="+page["next_cursor"],status=400)
        api = "/client/tools/metrics_history"
        seen = [r["sampled_at"] for r in page["items"]]
        while page["next_cursor"]:
            page = hub.api(api, {"host_id": one, "cursor": page["next_cursor"], "limit": 20}, token=token)
            seen.extend(r["sampled_at"] for r in page["items"])
        assert seen == [_stamp(end-n*20) for n in range(1,181)]
        partial = admin(route+urlencode({"from":_stamp(end-180), "to":_stamp(end-60)}))
        assert partial["aggregates"]["cpu"] == {"min":51,"max":57,"avg":54,"count":7}
        assert admin(route+"range=30d")["aggregates"]["cpu"]["count"] == 4320
        benchmark(lambda:admin(route+"range=30d&limit=120"))
    with sqlite3.connect(hub.directory / "aegis.db") as db:
        db.execute("DELETE FROM host_metrics")
    db.close()
    with hub.run():
        full = hub.api(api, {"host_id":one,"range":"30d"},token=token)
        assert full["aggregates"]["cpu"]["count"] == 4320
        assert full["aggregates"]["cpu"]["avg"] == 29.5
        assert len(full["items"]) == 48
        print("Time boundaries, exact stats, nulls, cursor target binding, aggregate survival after raw expiration OK")
