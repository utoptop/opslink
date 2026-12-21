"""Shared offline history fixture for upgrade_smoke.py and postgres_smoke.py.

Seed disconnected test hosts with actual timestamps spanning a month. Every
check uses the authenticated HTTP routes of the disposable OpsLink instance.
Run directly with python3 -I -B scripts/history_smoke.py after cargo build.
"""

import json
import secrets
import time
from datetime import datetime

INSERT_METRIC = """
INSERT INTO host_metrics (
    host_id, sampled_at, cpu_percent, mem_total_kb, mem_used_kb,
    mem_used_percent, container_running, container_total, payload_json
) VALUES (?, ?, ?, 102400, 51200, 50, 2, 2, ?)
"""


def _stamp(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(epoch))


def _snapshot(host, stamp, cpu):
    # Deliberately use identical names and short IDs on both hosts. Distinct
    # memory values expose accidental cross-host grouping even for tiny series.
    def container(name, short_id, memory):
        return {
            "id": short_id,
            "short_id": short_id,
            "name": name,
            "image": "fixture",
            "state": "running",
            "status": "Up",
            "ports": "",
            "created_at": stamp,
            "cpu_percent": "0.03%",
            "mem_usage": f"{memory} / 1GiB",
        }

    return {
        "host_id": host,
        "sampled_at": stamp,
        "os_info": "fixture",
        "cpu_cores": 2,
        "cpu_percent": cpu,
        "load1": 0,
        "load5": 0,
        "load15": 0,
        "mem_total_kb": 102400,
        "mem_used_kb": 51200,
        "mem_available_kb": 51200,
        "mem_used_percent": 50,
        "swap_total_kb": 0,
        "swap_used_kb": 0,
        "swap_used_percent": 0,
        "disks": [],
        "networks": [],
        "ports": [],
        "docker_available": True,
        "containers": [
            container("proxy", "aaaaaaaaaaaa", f"{cpu}MiB"),
            container("tiny", "bbbbbbbbbbbb", f"{128 if cpu < 50 else 256}KiB"),
        ],
    }


class HistoryFixture:
    def __init__(self, call):
        self.hosts = []
        self.rows = []
        self.expected = {}
        base = int(time.time())
        for index in range(2):
            host = call(
                "/hosts",
                {
                    "name": f"history-{index}",
                    "hostname": "127.0.0.1",
                    "port": index + 1,
                    "username": "fixture",
                    "auth_type": "password",
                    "password": secrets.token_hex(20),
                },
            )["id"]
            self.hosts.append(host)
            self.expected[host] = {}
            for i, age in enumerate(
                [31 * 24, 29 * 24, 15 * 24, 13 * 24, 8 * 24, 6 * 24, 3 * 24, 2]
            ):
                ts = base - age * 3600
                stamp = _stamp(ts)
                cpu = 10 + i + 50 * index
                self.rows.append(
                    (host, stamp, cpu, json.dumps(_snapshot(host, stamp, cpu)))
                )
                self.expected[host][ts] = (age, cpu)

    def check(self, call):
        for label, hours in (("24h", 24), ("7d", 168), ("14d", 336), ("30d", 720)):
            query = f"?range={label}&limit=120"
            fleet = call("/monitor/fleet/history" + query)
            assert fleet["range"] == label
            points = {h["host_id"]: h["points"] for h in fleet["hosts"]}
            assert set(points) == set(self.hosts)
            for host in self.hosts:
                expected = {
                    t: cpu
                    for t, (age, cpu) in self.expected[host].items()
                    if age < hours
                }
                single = call(f"/hosts/{host}/metrics/history" + query)
                for kind, samples in (("fleet", points[host]), ("host", single)):
                    times = [
                        datetime.fromisoformat(s["sampled_at"]).timestamp()
                        for s in samples
                    ]
                    assert times == list(expected), (kind, label, times, list(expected))
                    for ts, sample in zip(times, samples):
                        cpu = expected[ts]
                        assert sample["cpu_percent"] == cpu
                        containers = {c["name"]: c for c in sample["containers"]}
                        assert set(containers) == {"proxy", "tiny"}
                        tiny_kib = 128 if cpu < 50 else 256
                        if kind == "fleet":
                            assert containers["tiny"]["mem_mib"] == tiny_kib / 1024
                            assert containers["tiny"]["cpu_percent"] == 0.03
                            assert containers["proxy"]["mem_mib"] == cpu
                        else:
                            assert sample["host_id"] == host
                            assert containers["tiny"]["mem_usage"].startswith(
                                f"{tiny_kib}KiB"
                            )
                            assert containers["proxy"]["mem_usage"].startswith(
                                f"{cpu}MiB"
                            )
        first = self.hosts[0]
        filtered = call(f"/monitor/fleet/history?range=30d&host_ids={first}")
        assert [h["host_id"] for h in filtered["hosts"]] == [first]
        print(
            "Fleet and host history 24h/7d/14d/30d, 31-day exclusion, tiny containers and host filters OK"
        )


def main():
    import sqlite3
    import sys
    import tempfile
    from contextlib import closing
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from client_protocol_smoke import Service

    with tempfile.TemporaryDirectory() as tmp:
        service = Service(Path(tmp))
        path = service.directory / "aegis.db"
        owner = {"username": "fixture", "password": secrets.token_hex(20)}

        def call(route, data=None):
            return service.api(
                route, data, admin=True, status=201 if route == "/hosts" else 200
            )

        with service.run():
            call("/auth/setup", owner)
            fixture = HistoryFixture(call)
        with closing(sqlite3.connect(path)) as db, db:
            db.executemany(INSERT_METRIC, fixture.rows)
            assert db.execute("SELECT count(*) FROM metric_archive").fetchone() == (14,)
            db.execute(
                "DELETE FROM host_metrics WHERE unixepoch(sampled_at)<unixepoch()-86400"
            )
        with service.run():
            service.api("/monitor/fleet/history?range=30d", status=401)
            assert call("/auth/login/start", owner)["authenticated"]
            fixture.check(call)
            dense = call(
                "/hosts",
                {
                    "name": "dense",
                    "hostname": "127.0.0.1",
                    "port": 3,
                    "username": "fixture",
                    "auth_type": "password",
                    "password": secrets.token_hex(20),
                },
            )["id"]
        # Sample every 15 minutes for nearly 30 days. Keep two readings per
        # bucket for the most recent day and only the archived sample before it.
        last_bucket = int(time.time()) // 1800 * 1800
        first = last_bucket - 1438 * 1800
        last = last_bucket - 900
        with closing(sqlite3.connect(path)) as db, db:
            for epoch in range(first, last + 1, 900):
                stamp = _stamp(epoch)
                db.execute(
                    INSERT_METRIC,
                    (dense, stamp, 23, json.dumps(_snapshot(dense, stamp, 23))),
                )
            assert db.execute(
                "SELECT count(*) FROM metric_archive WHERE host_id=?", (dense,)
            ).fetchone() == (1438,)
            db.execute(
                "DELETE FROM host_metrics WHERE unixepoch(sampled_at)<unixepoch()-86400"
            )
        with service.run():
            assert call("/auth/login/start", owner)["authenticated"]
            routes = [f"/hosts/{dense}/metrics/history", "/monitor/fleet/history"]
            for route in routes:
                service.api(route + "?range=31d", admin=True, status=400)
            single = call(routes[0] + "?range=30d&limit=120")
            [host] = call(routes[1] + f"?range=30d&limit=120&host_ids={dense}")["hosts"]
            for points in (single, host["points"]):
                stamps = [s["sampled_at"] for s in points]
                assert 100 <= len(stamps) <= 120
                assert stamps == sorted(set(stamps))
                assert stamps[0] == _stamp(first) and stamps[-1] == _stamp(last)
                assert len({s[:10] for s in stamps}) >= 30
            service.api(f"/hosts/{dense}", admin=True, method="DELETE", status=204)
            service.api(routes[0] + "?range=30d", admin=True, status=404)
        with closing(sqlite3.connect(path)) as db:
            assert db.execute("SELECT count(*) FROM metric_archive").fetchone() == (14,)
            assert not db.execute("PRAGMA foreign_key_check").fetchall()
        print(
            "Dense 30-day coverage, endpoints, bounds, authentication and host deletion OK"
        )


if __name__ == "__main__":
    main()
