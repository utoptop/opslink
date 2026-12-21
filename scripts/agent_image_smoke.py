"""Offline Docker Desktop checks. Never run the panel's host deployment commands."""
import ast
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "3.0.2"


def docker(*args, stdin=None):
    return subprocess.check_output(["docker", "--context", "desktop-linux", *args],
                                   input=stdin, env=dict(os.environ, OPSLINK_DOCKER_GID="999"))


def templates(socket):
    source = (ROOT / "src/monitor/install.rs").read_text()
    run_extra = re.search(r'docker-run\.txt"\),\s*r#"(.*?)"#', source, re.S)[1]
    compose_extra = ast.literal_eval(re.search(r'docker-compose\.yml"\),\s*(".*?")\);', source, re.S)[1])

    def render(name, extra):
        doc = (ROOT / "agent" / name).read_text()
        for k, v in dict(ID="123", VERSION=VERSION, REG="A"*52, URL="https://example.invalid",
                         DOCKER=extra if socket else "").items():
            doc = doc.replace(f"__{k}__", v)
        assert "__" not in doc and ("docker.sock" in doc) == socket
        return doc.encode()

    subprocess.run(["sh", "-n"], input=render("docker-run.txt", run_extra), check=True)
    cfg = json.loads(docker("compose", "--env-file", "/dev/null", "-p", "agent-smoke", "-f", "-",
                            "config", "--format", "json", stdin=render("docker-compose.yml", compose_extra)))
    svc = cfg["services"]["opslink-agent"]
    assert svc["read_only"] and svc["user"] == "65532:65532" and svc["cap_drop"] == ["ALL"]
    mounts = {v["target"]: v for v in svc["volumes"]}
    assert all(mounts[f"/host/{p}"]["read_only"] for p in ("proc", "sys", "root"))
    assert ("/run/docker.sock" in mounts) == socket
    if socket:
        m = mounts["/run/docker.sock"]
        assert m["read_only"] and not m.get("bind", {}).get("create_host_path") and svc["group_add"] == ["999"]


def sample(arch, suffix):
    image = f"opslink-agent-test:{VERSION}{suffix}"
    cid = docker("create", "--pull=never", "--platform", f"linux/{arch}", "--network", "none",
                 "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=32",
                 "--mount", "type=volume,dst=/host/root,readonly,volume-nocopy",
                 "--mount", "type=bind,src=/proc,dst=/host/proc,readonly",
                 "--mount", "type=bind,src=/sys,dst=/host/sys,readonly",
                 "--tmpfs", "/var/lib/opslink-agent:uid=65532,gid=65532,mode=0700,size=1m,noexec",
                 image, "--check-sample").decode().strip()
    try:
        info = json.loads(docker("container", "inspect", cid))[0]
        assert info["Config"]["User"] == "65532:65532" and info["Platform"] == "linux"
        out = docker("start", "-a", cid)
        assert b"Sample OK" in out and docker("wait", cid).strip() == b"0"
        with tarfile.open(fileobj=io.BytesIO(docker("export", cid))) as tar:
            names = {Path(m.name).name.lower() for m in tar if not m.isdir()}
        assert "opslink-agent" in names and not names.intersection({"sh", "ash", "dash", "bash", "busybox"})
        assert not any("python" in name or name.endswith((".py", ".pyc")) for name in names)
        print(image, out.decode().strip(), "no Python or shell")
    finally:
        docker("rm", "-fv", cid)


if __name__ == "__main__":
    for enabled in (False, True):
        templates(enabled)
    sample("arm64", "")
    sample("amd64", "-amd64")
