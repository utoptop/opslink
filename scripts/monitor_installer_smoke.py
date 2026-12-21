"""Offline installer integration. Run in a disposable Python Linux container as root.

    docker run --rm -i --network=none --read-only --cap-drop=ALL \
      --tmpfs /run --tmpfs /var/lib --tmpfs /etc/systemd/system \
      --tmpfs /usr/local/lib/systemd/system --tmpfs /usr/local/bin-test:exec \
      -v "$PWD/src/monitor:/source:ro" python:3.12-alpine python3 -I -B - < scripts/monitor_installer_smoke.py

systemctl is stubbed. sh, the FIFO, both Python processes, and HTTP requests are real.
"""

import base64
import http.server
import json
import os
from pathlib import Path
import secrets
import subprocess
import threading

assert Path("/.dockerenv").exists() and Path("/usr/local/bin-test").is_dir()
root = Path("/var/lib/opslink-monitor")
assert not root.exists()
for mount in ('/run', '/var/lib', '/etc/systemd/system', '/usr/local/lib/systemd/system'):
    os.chmod(mount, 0o755)
Path("/run/systemd/system").mkdir(parents=True)
stub = Path("/usr/local/bin-test/systemctl")
stub.write_text("""#!/bin/sh
set -eu
src=/var/lib/opslink-monitor
name=opslink-monitor-agent.service
dir=/etc/systemd/system
if [ -d /run/current-system/sw ]; then dir=/usr/local/lib/systemd/system; fi
case "$1" in
  --version) echo systemd 252 ;;
  daemon-reload) ;;
  show)
    if [ "$3" = FragmentPath ] && [ -f "$dir/$5" ]; then echo "$dir/$5"; fi
    if [ "$3" = Wants ]; then echo "$name"; fi
    ;;
  is-enabled) test -L "$dir/multi-user.target.wants/$name"; echo enabled ;;
  is-active) echo active ;;
  stop)
    if [ -e /run/sampler.pid ]; then
      kill -TERM "$(cat /run/sampler.pid)" 2>/dev/null || true
      unlink /run/sampler.pid
    fi
    ;;
  start)
    if [ "$2" = opslink-monitor-sampler.service ] || [ ! -f /run/sampler.pid ]; then
      grep -q '^RuntimeDirectoryPreserve=no$' "$dir/opslink-monitor-sampler.service" || exit 1
      mkdir -p /run/opslink-samples
      /bin/sh "$src/sample-loop.sh" </dev/null >/dev/null 2>&1 &
      echo $! >/run/sampler.pid
    fi
    if [ "$2" = "$name" ]; then
      export OPSLINK_TOKEN_FILE="$src/token"
      export OPSLINK_URL="$(sed -n 's/^Environment=OPSLINK_URL=//p' "$dir/$name")"
      /bin/sh "$src/run.sh" probe
      python3 -I -B "$src/agent.py" --once
    fi
    ;;
  *) exit 1 ;;
esac
""")
stub.chmod(0o755)
requests = []


class Receiver(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        assert self.path == "/api/v1/agent/push"
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert "MemTotal:" in body["sample"] and "===AEGIS_DOCKER===" in body["sample"]
        auth = self.headers["Authorization"]
        requests.append((auth, body["probe"]))
        self.send_response(401 if auth == "Bearer " + "B" * 52 else 204)
        self.end_headers()


server = http.server.HTTPServer(("127.0.0.1", 0), Receiver)
threading.Thread(target=server.serve_forever, daemon=True).start()
site = "http://127.0.0.1:%d" % server.server_port
source = Path("/source")
sample = (source / "collector.rs").read_text().split('r#"', 1)[1].split('"#;', 1)[0]
agent = (source / "opslink_agent.py").read_text().replace("__OPSLINK_SAMPLE__", json.dumps(sample))
agent = agent.replace("__OPSLINK_VERSION__", "fixture")
template = (source / "install_agent.sh").read_text().replace("PATH=/run/current-system", "PATH=/usr/local/bin-test:/run/current-system")
assert template.count("__OPSLINK_PAYLOAD__") == 1


def deploy(token, result, url=site, host="demo"):
    payload = json.dumps(dict(agent=agent, token=token, host_id=host, url=url))
    body = template.replace("__OPSLINK_PAYLOAD__", base64.b64encode(payload.encode()).decode())
    run = subprocess.run(["/bin/sh", "-s"], input=body, capture_output=True, timeout=50, text=True)
    assert token not in run.stdout + run.stderr
    assert run.stdout.strip() == "OPSLINK_AGENT_" + result, (run.stdout,run.stderr)
    assert run.returncode == int(not result.startswith("OK"))


def stop():
    subprocess.run([str(stub), "stop"], check=True)


def token():
    return base64.b32encode(secrets.token_bytes(32)).decode().rstrip("=")


try:
    a = token()
    b = "B" * 52
    deploy(a, "ERROR endpoint", "https://invalid/\nExecStart=other")
    deploy(b, "ERROR probe")
    assert not root.exists()
    Path("/run/current-system/sw").mkdir(parents=True)
    units = Path("/usr/local/lib/systemd/system")
    deploy(a, "OK systemd")
    assert requests[-2:] == [("Bearer " + a, True), ("Bearer " + a, False)]
    for file in [*root.iterdir(), *units.glob("*.service")]:
        if file.name != "token":
            assert a not in file.read_text()
    assert (root / "token").stat().st_mode & 0o777 == 0o600
    deploy(token(), "ERROR conflict", host="different")
    (root / "foreign").touch()
    deploy(token(), "ERROR conflict")
    (root / "foreign").unlink()
    before = {f:f.read_bytes() for f in root.iterdir()}
    deploy(b, "ERROR probe")
    assert before == {f:f.read_bytes() for f in root.iterdir()}
    assert requests[-1] == ("Bearer " + a, False)
    new = token()
    deploy(new, "OK systemd")
    assert requests[-1] == ("Bearer " + new, False)
    print("Installer, probe, FIFO, authenticated reports, conflicts, rollback, rotation OK")
finally:
    stop()
    server.shutdown()
