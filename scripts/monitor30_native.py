"""Execute the shipped fixed read-only probes locally or in an offline disposable Linux container.

On macOS run python3 scripts/monitor30_native.py. With --linux use a preexisting
python:3.13-alpine image in the Docker Desktop context, without mounts.
No raw probe output, process names, network addresses or host paths are printed.
"""
import platform
import re
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1] / "src" / "monitor"
collector = (root / "collector.rs").read_text().split('MONITOR_SAMPLE_SCRIPT: &str = r#"', 1)[1].split('"#;', 1)[0]
tests = dict(re.findall(r'"(\w+)"\s*=>\s*\{\s*r#"(.*?)"#', (root / "platform.rs").read_text(), re.S))
assert set(tests) == {"overview", "cpu", "memory", "storage", "services", "docker"}
linux = "--linux" in sys.argv
runner = (["docker", "--context", "desktop-linux", "run", "--pull=never", "--rm", "--network=none",
           "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=65534:65534",
           "--memory=128m", "--pids-limit=32", "python:3.13-alpine"] if linux else []) + ["/bin/sh", "-c"]
os_name = "Linux" if linux else platform.system()


def invoke(script):
    return subprocess.run(runner + [script], capture_output=True, timeout=25)


for check in ("overview", "cpu", "memory", "storage"):
    result = invoke(tests[check])
    assert result.returncode == 0 and result.stdout and b"devfs " not in result.stdout, check
    assert b"invalid option" not in result.stderr and b"illegal option" not in result.stderr, check
if linux:
    result = invoke(tests["docker"])
    assert result.returncode == 69 and b"unavailable" in result.stderr

# Avoid querying local Docker or listing listening sockets during the native check.
probe = collector.split("printf '===AEGIS_DOCKER===")[0]
probe = "\n".join(line for line in probe.splitlines() if not line.startswith(("netstat -an", "ss -tul")))
result = invoke(probe)
assert result.returncode == 0
fields = re.split(r"^===AEGIS_(\w+)===\n", result.stdout.decode("utf8", "replace"), flags=re.M)
sections = dict(zip(fields[1::2], fields[2::2]))
assert sections["OS"].startswith(os_name)
assert "MemTotal:" in sections["MEM"] and "MemAvailable:" in sections["MEM"]
assert len(sections["LOAD"].split()) >= 3 and float(sections["UPTIME"].split()[0]) >= 0
assert "Filesystem" in sections["DISK"]
if os_name == "Darwin":
    cores, cpu = sections["CPU"].split()
    assert int(cores) > 0 and 0 <= float(cpu) <= 100
    assert sections["APFS"].strip()
else:
    assert sections["CPU"].startswith("cpu ")
print(os_name, "overview, CPU, memory, disk, uptime and load passed")
