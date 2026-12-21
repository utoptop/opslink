"""Compare completed queued tasks against actual SSH invocations on loopback only.

Use OPSLINK_BINARY to select the local binary. The temporary SSH fixture never
executes input or opens a shell. No host data, credential or task ID is exported.
"""
import asyncio
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import math
from pathlib import Path
import secrets
import tempfile
import time

from client_benchmark import fixture, Service


def main():
    seen = []
    count = 16
    markers = [f"local-task-{i}" for i in range(count)]

    async def reply(proc):
        if proc.command not in markers:
            proc.exit(69)
            return
        seen.append(proc.command)
        await asyncio.sleep(0.025)
        proc.stdout.write((proc.command + "\n").encode())
        proc.exit(0)

    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        svc = stack.enter_context(Service(Path(tmp)).run())
        version = svc.api("/health")["version"]
        owner = dict(username="owner", password=secrets.token_urlsafe(32))
        svc.api("/auth/setup", owner, admin=True)
        hosts = [stack.enter_context(fixture(svc, reply))[0] for _ in range(2)]
        token = svc.api("/clients", dict(name="fixture", days=1, host_ids=hosts,
                        password=owner["password"], scopes=["shell"], direct=True), admin=True)["token"]

        def execute(idx):
            start = time.perf_counter()
            data = dict(host_id=hosts[idx % len(hosts)], request_id=markers[idx], command=markers[idx])
            first = svc.api("/client/tools/server_exec", data, token=token)
            retry = svc.api("/client/tools/server_exec", data, token=token)
            assert first["id"] == retry["id"]
            result = svc.api("/client/tools/request_wait", dict(request_id=markers[idx]), token=token)
            assert first["id"] == result["id"]
            response = result.get("result") or {}
            ok = (result.get("state") == "success" and response.get("exit_code") == 0
                  and response.get("stdout", "").strip() == markers[idx])
            return ok, (time.perf_counter() - start) * 1000

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(execute, range(count)))
        denied = svc.api("/client/tools/server_exec",
                         dict(host_id=hosts[0], request_id="over-limit", command=markers[0]),
                         token=token, status=429)
        assert denied["code"] == "CLIENT_LIMIT"
        replay = svc.api("/client/tools/server_exec",
                         dict(host_id=hosts[0], request_id=markers[0], command=markers[0]), token=token)
        assert replay["state"] == "success"
        ordered = sorted(elapsed for _, elapsed in results)
        passed = sum(ok for ok, _ in results)
        print(json.dumps(dict(version=version, concurrency=4, hosts=len(hosts), tasks=count,
                              submissions=count * 2, excess=429, late_replay=True, successful=passed, invocations=len(seen),
                              completion_ms={f"p{q}": round(ordered[math.ceil(q * count / 100) - 1], 3)
                                             for q in (50, 95, 99)})))
        assert passed == count and Counter(seen) == Counter(markers)


if __name__ == "__main__":
    main()
