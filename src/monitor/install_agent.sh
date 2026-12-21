#!/bin/sh
# Sent over a non-PTY SSH channel. Only the base64 payload on fd 3 is variable.
set +x
set -eu
umask 077
PATH=/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
export PATH
unset PYTHONHOME PYTHONPATH
case "$(uname -s):$(id -u)" in
    Darwin:0) echo 'OPSLINK_AGENT_ERROR user'; exit 1 ;;
    Darwin:*) set -- /usr/bin/python3 /opt/homebrew/bin/python3 /usr/local/bin/python3 ;;
    Linux:0) set -- /usr/bin/python3 /run/current-system/sw/bin/python3 /usr/local/bin/python3 /nix/store/*-python3-[0-9]*.*/bin/python3 ;;
    *) echo 'OPSLINK_AGENT_ERROR privilege'; exit 1 ;;
esac
for py in "$@"; do
    if [ -x "$py" ] && "$py" -I -B -c 'import sys;sys.exit(sys.version_info < (3,8))' 2>/dev/null; then break; fi
    py=''
done
if [ -z "$py" ]; then echo 'OPSLINK_AGENT_ERROR python'; exit 1; fi
exec "$py" -I -B - 3<<'REQUEST' <<'INSTALLER'
__OPSLINK_PAYLOAD__
REQUEST
import ast
import base64
import fcntl
import json
import os
import pwd
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path("/var/lib/opslink-monitor")
UNITS = Path("/usr/local/lib/systemd/system" if Path("/etc/NIXOS").exists() or Path("/run/current-system/sw").is_dir() else "/etc/systemd/system")
REPORTER = "opslink-monitor-agent.service"
SAMPLER = "opslink-monitor-sampler.service"
FIFO = "/run/opslink-samples/metrics"
MARKER = "# Managed by OpsLink monitor v1\n"
ERROR = "request"
ENV = {"PATH":os.environ["PATH"], "LC_ALL":"C", "SYSTEMD_PAGER":"cat"}


def check(ok, code):
    if not ok:
        raise Failure(code)


class Failure(Exception):
    pass


def ctl(*args, timeout=9, optional=False):
    result = subprocess.run(
        ["systemctl", *args], env=ENV, timeout=timeout, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
    )
    if not optional:
        check(result.returncode == 0, ERROR)
    return result.stdout.strip()


def safe_path(path, directory=False):
    st = path.lstat()
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    check(expected(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022, "conflict")
    return st


def mkdir(path, mode=0o755):
    if path.parent != path:
        mkdir(path.parent)
    if not os.path.lexists(path):
        path.mkdir(mode=mode)
        path.chmod(mode)
    safe_path(path, True)


def replace(path, blob, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(blob)
            out.flush()
            os.fchmod(out.fileno(), mode)
            os.fsync(out.fileno())
            os.replace(tmp, path)
        finally:
            if tmp.exists():
                tmp.unlink()


def validate(data):
    source = data["agent"]
    token = data["token"]
    url = data["url"].rstrip("/")
    host = data["host_id"]
    check(re.fullmatch(r"[A-Za-z0-9_-]{1,128}", host), "request")
    check(re.fullmatch(r"[A-Z2-7]{52}", token), "request")
    check(re.fullmatch(r"(?:https://(?:[a-zA-Z0-9.-]+|\[[a-fA-F0-9:]+\])|http://(?:localhost|127\.0\.0\.1|\[::1\]))(?::[0-9]{1,5})?", url), "endpoint")
    check(len(source) < 512000, "request")
    return source, token, url, host


def install_mac(data, home):
    """A per-user agent is independent of OpsLink login. Never run it as root."""
    import plistlib
    global ERROR
    source, token, url, host = validate(data)
    uid = os.getuid()
    check(uid != 0 and uid == os.geteuid(), "user")
    label = "org.opslink.monitor"
    domain = "gui/" + str(uid)
    library = home / "Library"
    agents = library / "LaunchAgents"
    root = library / "OpsLinkMonitor"
    plist = agents / (label + ".plist")
    def owned(path, directory=False):
        st = path.lstat()
        check((stat.S_ISDIR if directory else stat.S_ISREG)(st.st_mode)
              and st.st_uid == uid and not st.st_mode & 0o022, "conflict")

    def launch(*args, optional=False):
        rc = subprocess.run(["/bin/launchctl", *args], env=ENV, timeout=10,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL).returncode
        check(optional or rc == 0, "launchd")
        return rc == 0

    ERROR = "launchd"
    owned(home, True)
    owned(library, True)
    launch("print", domain)
    if not os.path.lexists(agents):
        agents.mkdir(mode=0o700)
    owned(agents, True)
    env = {
        "HOME": str(home), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin",
        "OPSLINK_URL": url, "OPSLINK_TOKEN_FILE": str(root / "token"),
    }
    cmd = [sys.executable, "-I", "-B", str(root / "agent.py")]
    cfg = dict(Label=label, ProgramArguments=cmd, EnvironmentVariables=env, RunAtLoad=True,
               KeepAlive=True, ThrottleInterval=15, ProcessType="Background")
    files = {root / "owner": (MARKER + host + "\n").encode(),
             root / "agent.py": source.encode(), root / "token": (token + "\n").encode(),
             plist: plistlib.dumps(cfg)}
    existing = os.path.lexists(root)
    running = launch("print", domain + "/" + label, optional=True)
    if existing:
        owned(root, True)
        check(set(root.iterdir()) == set(files) - {plist}, "conflict")
        for path in files:
            owned(path)
        check((root / "owner").read_bytes() == files[root / "owner"], "conflict")
        previous = plistlib.loads(plist.read_bytes())
        check(previous.get("Label") == label and previous.get("ProgramArguments", [None])[-1]
              == str(root / "agent.py"), "conflict")
    else:
        check(not running and not os.path.lexists(plist), "conflict")
    before = {p: p.read_bytes() for p in files} if existing else {}

    # Probe the actual TLS endpoint before disturbing any existing installation.
    ERROR = "probe"
    with tempfile.TemporaryDirectory(dir=library) as stage:
        script = Path(stage) / "agent.py"
        token_file = Path(stage) / "token"
        script.write_bytes(files[root / "agent.py"])
        token_file.write_bytes(files[root / "token"])
        probe = subprocess.run([*cmd[:-1], str(script), "--once", "--probe"],
                               env=dict(env, OPSLINK_TOKEN_FILE=str(token_file)), timeout=40,
                               stdin=subprocess.DEVNULL, capture_output=True)
        check(probe.returncode == 0, "probe")
    ERROR = "launchd"
    if running:
        launch("bootout", domain, str(plist))
    if not existing:
        root.mkdir(mode=0o700)
    try:
        for path, blob in files.items():
            replace(path, blob, 0o600)
        launch("bootstrap", domain, str(plist))
    except BaseException:
        signal.alarm(35)
        for path in files:
            if existing:
                replace(path, before[path], 0o600)
            else:
                path.unlink(missing_ok=True)
        if not existing:
            root.rmdir()
        if running:
            launch("bootstrap", domain, str(plist))
        raise


# Both Linux services share a private FIFO, not a Docker socket or credentials.
def prepare(data):
    source, token, url, host = validate(data)
    source_lines = source.splitlines(keepends=True)
    [field] = [x for x in ast.parse(source).body if isinstance(x, ast.Assign)
               and any(isinstance(t, ast.Name) and t.id == "SAMPLE" for t in x.targets)]
    sample = ast.literal_eval(field.value)
    check(isinstance(sample, str) and "===AEGIS_OS===" in sample and "===AEGIS_MEM===" in sample, "request")
    source_lines[field.lineno - 1:field.end_lineno] = ["SAMPLE = 'exec cat " + FIFO + "'\n"]
    reporter = "".join(source_lines)
    compile(reporter, "agent.py", "exec")
    common = """[Service]
Type=exec
DynamicUser=yes
User=opslink-monitor
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
RestrictSUIDSGID=yes
RestrictNamespaces=yes
LockPersonality=yes
UMask=0077
LimitCORE=0
Restart=always
RestartSec=8
TimeoutStopSec=5
Environment=PATH=""" + ENV["PATH"] + "\n"
    # Docker is restricted to the local sampling process. Only use the
    # socket's non-root group when the daemon is present at enrollment.
    docker = ""
    sock = Path("/run/docker.sock")
    if sock.is_socket():
        gid = sock.stat().st_gid
        check(gid != 0, "docker")
        docker = "SupplementaryGroups=%d\n" % gid
    sampler_unit = MARKER + """[Unit]
Description=OpsLink local metrics sampler
After=docker.service
StartLimitIntervalSec=0

""" + common + docker + """RestrictAddressFamilies=AF_UNIX AF_NETLINK
InaccessiblePaths=-/run/credentials
RuntimeDirectory=opslink-samples
RuntimeDirectoryMode=0700
# Preserve=restart would put the FIFO in a private mount inaccessible to
# the other DynamicUser service on recent systemd versions.
RuntimeDirectoryPreserve=no
ExecStart=/bin/sh /var/lib/opslink-monitor/sample-loop.sh
"""
    ca = ""
    for file in ("/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/certs/ca-bundle.crt"):
        if Path(file).is_file():
            ca = "Environment=SSL_CERT_FILE=" + file + "\n"
            break
    agent_unit = MARKER + """[Unit]
Description=OpsLink push-only monitoring agent
After=network-online.target opslink-monitor-sampler.service
Wants=network-online.target opslink-monitor-sampler.service
StartLimitIntervalSec=0

""" + common + ca + "Environment=OPSLINK_URL=" + url + """
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
InaccessiblePaths=-/run/docker.sock
LoadCredential=token:/var/lib/opslink-monitor/token
Environment=OPSLINK_TOKEN_FILE=%d/token
TimeoutStartSec=45
ExecStartPre=/bin/sh /var/lib/opslink-monitor/run.sh probe
ExecStart=/bin/sh /var/lib/opslink-monitor/run.sh report

[Install]
WantedBy=multi-user.target
"""
    run = """set -eu
cd /var/lib/opslink-monitor
if [ "$1" = probe ]; then
    [ -e pending ] || exit 0
    set -- --once --probe
else
    set --
fi
for py in /usr/bin/python3 /run/current-system/sw/bin/python3 /usr/local/bin/python3 /nix/store/*-python3-[0-9]*.*/bin/python3; do
    if [ -x "$py" ] && "$py" -I -B -c 'import sys;sys.exit(sys.version_info < (3,8))' 2>/dev/null; then
        exec "$py" -I -B agent.py "$@"
    fi
done
exit 1
"""
    loop = """set -eu
fifo=/run/opslink-samples/metrics
[ -p "$fifo" ] || mkfifo -m 600 "$fifo"
while :; do
    timeout -k 1 22 /bin/sh /var/lib/opslink-monitor/sample.sh > "$fifo"
    sleep 1
done
"""
    files = {
        ROOT / "owner": MARKER + host + "\n",
        ROOT / "token": token + "\n",
        ROOT / "agent.py": reporter,
        ROOT / "run.sh": run,
        ROOT / "sample-loop.sh": loop,
        ROOT / "sample.sh": sample,
        UNITS / SAMPLER: sampler_unit,
        UNITS / REPORTER: agent_unit
    }
    return {path:(value.encode(), 0o600 if path.name in {"token","owner"} else 0o644)
            for path,value in files.items()}


def install(data):
    global ERROR
    files = prepare(data)
    ERROR = "systemd"
    check(Path("/run/systemd/system").is_dir(), ERROR)
    version = ctl("--version").split()[1]
    check(version.isdigit() and int(version) >= 247, ERROR)
    wants = UNITS / "multi-user.target.wants"
    link = wants / REPORTER
    pending = ROOT / "pending"
    existing = os.path.lexists(ROOT)
    if not existing:
        try:
            pwd.getpwnam("opslink-monitor")
        except KeyError:
            pass
        else:
            raise Failure("conflict")
    if existing:
        safe_path(ROOT, True)
        check(set(ROOT.iterdir()) == {f for f in files if f.parent == ROOT}, "conflict")
        for f in files:
            check(os.path.lexists(f), "conflict")
            safe_path(f)
        check((ROOT / "owner").read_bytes() == files[ROOT / "owner"][0], "conflict")
    for name in (SAMPLER, REPORTER):
        path = UNITS / name
        fragment = ctl("show", "-p", "FragmentPath", "--value", name, optional=True)
        if existing:
            check(path.read_text().startswith(MARKER), "conflict")
            check(not fragment or fragment == str(path), "conflict")
        else:
            check(not fragment and not os.path.lexists(path), "conflict")
        check(not ctl("show", "-p", "DropInPaths", "--value", name, optional=True), "conflict")
    has_link = os.path.lexists(link)
    if has_link:
        check(existing and link.is_symlink() and os.readlink(link) == str(UNITS / REPORTER), "conflict")
    before = {p:(p.read_bytes(), stat.S_IMODE(p.stat().st_mode)) for p in files} if existing else {}
    ERROR = "storage"
    mkdir(wants)
    mkdir(ROOT)
    try:
        if existing:
            ctl("stop", REPORTER, SAMPLER, timeout=14)
        for p, (blob, mode) in files.items():
            replace(p, blob, mode)
        pending.touch(mode=0o600, exist_ok=False)
        if not has_link:
            link.symlink_to(UNITS / REPORTER)
        ERROR = "systemd"
        ctl("daemon-reload")
        for name in (REPORTER, SAMPLER):
            check(ctl("show", "-p", "FragmentPath", "--value", name) == str(UNITS / name), ERROR)
        # Immutable distributions load local wants via /usr/local/lib.
        if ctl("is-enabled", REPORTER, optional=True) != "enabled":
            check(REPORTER in ctl("show", "-p", "Wants", "--value", "multi-user.target").split(), ERROR)
        ERROR = "sampler"
        ctl("start", SAMPLER)
        for _ in range(50):
            if Path(FIFO).is_fifo():
                break
            time.sleep(.1)
        check(Path(FIFO).is_fifo(), ERROR)
        ERROR = "probe"
        ctl("start", REPORTER, timeout=48)
        check(ctl("is-active", REPORTER) == "active", ERROR)
        pending.unlink()
    except BaseException:
        previous, ERROR = ERROR, "rollback"
        signal.alarm(35)
        ctl("stop", REPORTER, SAMPLER, optional=True, timeout=15)
        if not has_link and link.is_symlink() and os.readlink(link) == str(UNITS / REPORTER):
            link.unlink()
        pending.unlink(missing_ok=True)
        for p in files:
            if existing:
                replace(p, *before[p])
            else:
                p.unlink(missing_ok=True)
        if not existing:
            ROOT.rmdir()
        ctl("daemon-reload")
        if existing:
            ctl("start", REPORTER, timeout=15)
        ERROR = previous
        raise


def interrupted(*_):
    raise Failure("timeout")


try:
    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGALRM):
        signal.signal(sig, interrupted)
    signal.alarm(70)
    with os.fdopen(3, "rb") as stream:
        payload = json.loads(base64.b64decode(stream.read(800000).strip(), validate=True))
    mac = sys.platform == "darwin"
    if mac:
        home = Path(pwd.getpwuid(os.getuid()).pw_dir)
        lock_path = home / ".opslink-monitor.lock"
    else:
        lock_path = "/run/opslink-monitor.lock"
    lock = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise Failure("busy")
    if mac:
        install_mac(payload, home)
    else:
        install(payload)
except Exception as exc:
    print("OPSLINK_AGENT_ERROR", str(exc) if isinstance(exc, Failure) else ERROR)
    sys.exit(1)
print("OPSLINK_AGENT_OK launchd" if mac else "OPSLINK_AGENT_OK systemd")
INSTALLER
