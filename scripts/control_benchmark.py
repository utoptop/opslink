"""Loopback-only readiness and authenticated overview load test on a disposable database."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
import json
import math
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time


def watch(port, cookie, pid, seconds):
    """Measure an idle SSE connection across server-initiated rotations."""
    start = time.monotonic()
    last = start
    worst = 0
    events = rotations = 0
    rss = []
    headers = {"Cookie": cookie, "Accept": "text/event-stream"}
    while time.monotonic() - start < seconds:
        stream = HTTPConnection("127.0.0.1", port, timeout=15)
        try:
            stream.request("GET", "/api/v1/control/events", headers=headers)
            with stream.getresponse() as response:
                if response.status != 200 or not response.getheader("Content-Type", "").startswith("text/event-stream"):
                    raise RuntimeError(f"stream HTTP {response.status}")
                while time.monotonic() - start < seconds:
                    line = response.readline(16384)
                    if not line:
                        if not events or events % 300:
                            raise RuntimeError(f"early EOF after {events} events")
                        rotations += 1
                        break
                    if not line.startswith(b"data:"):
                        continue
                    data = json.loads(line[5:])
                    if data["calls"] or data["paused"] or data["revision"] or data["cursor"] != 0:
                        raise RuntimeError("unexpected activity on isolated instance")
                    if data["reset"] != (events == 0):
                        raise RuntimeError("unexpected cursor reset")
                    headers["Last-Event-ID"] = str(data["cursor"])
                    now = time.monotonic()
                    worst = max(worst, now - last)
                    last = now
                    events += 1
                    status = Path(f"/proc/{pid}/status")
                    if status.is_file():
                        rss.append(next(int(l.split()[1]) for l in status.read_text().splitlines()
                                        if l.startswith("VmRSS:")))
        finally:
            stream.close()
    print(json.dumps({
        "endpoint": "control/events", "events": events, "rotations": rotations,
        "seconds": round(last - start, 2), "max_gap_ms": round(1000 * worst, 1),
        "rss_kib_first_peak_last": [rss[0], max(rss), rss[-1]] if rss else None,
    }))


def run(binary, workers, requests, seconds):
    with tempfile.TemporaryDirectory(prefix="opslink-control-") as directory:
        root = Path(directory)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        config = root / "opslink.toml"
        config.write_text(f'[server]\nbind="127.0.0.1:{port}"\ndata_dir={json.dumps(directory)}\n')
        process = subprocess.Popen(
            [binary, "--config", config], cwd=root, stdout=subprocess.DEVNULL
        )
        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=60)
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError("server exited")
                try:
                    conn.request("GET", "/api/v1/ready")
                    response = conn.getresponse()
                    if response.status == 200 and json.load(response)["status"] == "ready":
                        break
                except ConnectionError:
                    pass
                conn.close()
                time.sleep(0.1)
            else:
                raise RuntimeError("readiness timeout")
            conn.request("POST", "/api/v1/auth/setup", json.dumps({
                "username": "bench", "password": secrets.token_urlsafe(32)
            }), {"Content-Type": "application/json"})
            response = conn.getresponse()
            response.read()
            if response.status not in (200, 201):
                raise RuntimeError(f"setup failed ({response.status})")
            cookie = response.getheader("Set-Cookie").split(";")[0]
            conn.close()
            if seconds:
                watch(port, cookie, process.pid, seconds)
                return
            for endpoint in ("ready", "control"):
                def measure(count):
                    client = HTTPConnection("127.0.0.1", port, timeout=10)
                    elapsed = []
                    try:
                        for _ in range(count):
                            start = time.perf_counter()
                            client.request("GET", "/api/v1/" + endpoint, headers={"Cookie": cookie})
                            r = client.getresponse()
                            payload = json.load(r)
                            if r.status != 200 or not r.getheader("X-Request-Id"):
                                raise RuntimeError(f"{endpoint} HTTP {r.status}")
                            if endpoint == "ready" and payload.get("status") != "ready":
                                raise RuntimeError("not ready")
                            if endpoint == "control" and payload.get("paused") is not False:
                                raise RuntimeError("unexpected state")
                            elapsed.append(1000 * (time.perf_counter() - start))
                    finally:
                        client.close()
                    return elapsed

                with ThreadPoolExecutor(max_workers=workers) as pool:
                    start = time.perf_counter()
                    sizes = [requests // workers + (i < requests % workers) for i in range(workers)]
                    samples = sorted(t for batch in pool.map(measure, sizes) for t in batch)
                    duration = time.perf_counter() - start
                print(json.dumps({
                    "endpoint": endpoint, "workers": workers, "requests": len(samples),
                    "requests_per_second": round(len(samples) / duration, 1),
                    **{f"p{p}_ms": round(samples[math.ceil(len(samples)*p/100)-1], 3)
                       for p in (50, 95, 99)}
                }))
        finally:
            process.terminate()
            process.wait(timeout=15)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/debug/aegis-ssh"))
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--requests", type=int, default=500)
    parser.add_argument("--stream-seconds", type=int, default=0, help="measure idle SSE instead of request throughput")
    args = parser.parse_args()
    if args.stream_seconds < 0:
        parser.error("duration cannot be negative")
    if not 1 <= args.workers <= 32 or args.requests < args.workers:
        parser.error("use 1–32 workers with at least one request each")
    run(args.binary.resolve(strict=True), args.workers, args.requests, args.stream_seconds)
