"""Local Docker Desktop test of the actual Docker CLI probe. No socket mounts."""

import importlib.util
import json
import os
import secrets
import subprocess
from pathlib import Path

os.environ["DOCKER_CONTEXT"] = "desktop-linux"
src = Path(__file__).resolve().parents[1] / "src" / "ai" / "diagnostic.py"
module = importlib.util.spec_from_file_location("probe", src)
probe = importlib.util.module_from_spec(module)
module.loader.exec_module(probe)
prefix = "opslink-test-" + secrets.token_hex(6)
names = [prefix + "-HAProxy", prefix + "-HAProxy-SNI"]
created = []


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def start(name):
    cid = docker(
        "run",
        "-d",
        "--rm",
        "--pull=never",
        "--name",
        name,
        "--network",
        "none",
        "--memory=128m",
        "--user=65532:65532",
        "--cap-drop=ALL",
        "--read-only",
        "--tmpfs=/tmp:mode=1777",
        "-e",
        "TEST_TOKEN=do-not-return-this-value",
        "opslink-test/haproxy:local",
        "sh",
        "-ec",
        'printf "global\\n    maxconn 20\\nfrontend lab\\n    bind 127.0.0.1:18287\\n" >/tmp/test.cfg; exec haproxy -db -f /tmp/test.cfg',
    )
    created.append(cid)
    return cid


try:
    ids = [start(n) for n in names]
    for name, cid in zip(names, ids, strict=True):
        data = probe.container(name, False)
        assert data["id"] == cid and data["running"] and data["stats"]["MemUsage"]
        assert data["memory_limit"] == 128 * 1024 * 1024
        assert "do-not-return" not in json.dumps(data)
        print(name.removeprefix(prefix), data["stats"])
    old = ids[0]
    docker("stop", "-t", "1", old)
    created.remove(old)
    new = start(names[0])
    assert probe.container(names[0], False)["id"] == new != old
    try:
        probe.container(old, False)
    except probe.Unavailable:
        print("old id unavailable after recreation")
    else:
        raise AssertionError("old identity was accepted")
finally:
    for cid in created:
        docker("stop", "-t", "1", cid)
