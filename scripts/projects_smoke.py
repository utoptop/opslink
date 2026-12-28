"""Verify release extraction and the GitHub→OpsLink→SSH path in disposable fixtures.

Usage: python3 -I -B scripts/projects_smoke.py [--shell-only] [--public] [--compose]
--shell-only requires just Python and GNU/Linux utilities, and always uses a fake Docker.
Requirements: local Docker socket, asyncssh, local debug binary and a cached debian:bookworm-slim.
No Docker socket or host directories are mounted, and the remote Compose command
is captured by a fixture. --compose also runs two built-in offline releases
with the host CLI. No downloaded repository workloads ever execute.
"""

from pathlib import Path
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor
import asyncio, io, secrets, json, subprocess, tarfile, os, sys, socket, http.cookiejar, urllib.request, urllib.error, urllib.parse

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "src/api/deploy_project.sh").read_text()
DOCKER = [
    "docker",
    "run",
    "--rm",
    "--interactive",
    "--pull=never",
    "--network=none",
    "--read-only",
    "--cap-drop=ALL",
    "--tmpfs",
    "/tmp:exec,mode=1777,size=96m",
    "--user",
    "65532:65532",
    "--env",
    "HOME=/tmp",
    "debian:bookworm-slim",
    "sh",
    "-c",
]


def archive(name, link=False):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tf:
        info = tarfile.TarInfo(name)
        if link:
            info.type = tarfile.SYMTYPE
            info.linkname = "../../outside"
            tf.addfile(info)
        else:
            payload = b"services:\n  fixture:\n    image: sample\n"
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))
    return out.getvalue()


def compose_config():
    """Exercise the real Compose parser with no daemon, socket or workload."""
    with TemporaryDirectory() as root:
        env = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR") if k in os.environ}
        env["DOCKER_HOST"] = "unix://" + root + "/not-mounted.sock"
        for contents, valid in [
            ('services:\n  api:\n    image: busybox:1\n    command: ["true"]\n', True),
            ("services:\n  api: invalid\n", False),
        ]:
            Path(root, "compose.yaml").write_text(contents)
            check = subprocess.run(
                [
                    "docker",
                    "compose",
                    "-p",
                    "ol-fixture",
                    "-f",
                    "compose.yaml",
                    "config",
                    "--quiet",
                ],
                cwd=root,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=20,
            )
            assert (check.returncode == 0) == valid, check.stderr[:300]
    print(
        "Real Compose parser accepted valid YAML and rejected invalid schema without a daemon"
    )


# This is the only Docker executable available to the shell-only fixture.
# No registry, daemon, SSH or user environment is needed to exercise rollback.
DOCKER_STUB = r"""#!/bin/sh
set -eu
echo "$*" >> "$HOME/commands"
case "$1" in
  ps) if test -f "$HOME/active"; then cat "$HOME/active"; fi ;;
  pull) test "${FAIL_PULL:-}" != 1 ;;
  image) test "$2" = inspect && test "${FAIL_INSPECT:-}" != 1 ;;
  compose)
    test -f "$5"
    dir=$(basename "$(dirname "$5")")
    case "$6" in
      config)
        case "$7" in
          --quiet) exit 0 ;;
          --images)
            if test "${UNPINNED:-}" = "$dir"; then echo "sample:latest"
            else printf 'ghcr.io/local/probe@sha256:%064d\n' 1; fi ;;
          --hash) test "$8" = '*'; printf 'probe %064d\n' 1 ;;
          *) exit 2 ;;
        esac ;;
      up)
        test "$7 $8 $9 ${10} ${11} ${12} ${13}" = "-d --no-build --pull never --wait --wait-timeout 120"
        echo "$5" > "$HOME/active"
        test "${FAIL_UP:-}" != "$dir" && test "${FAIL_UP:-}" != all ;;
      *) exit 4 ;;
    esac ;;
  *) exit 5 ;;
esac
"""


def shell_only():
    with TemporaryDirectory() as tmp:
        home = Path(tmp)
        docker = home / "docker"
        docker.write_text(DOCKER_STUB)
        docker.chmod(0o700)
        root = home / ".opslink/projects/ol-demo"

        def deploy(version, code, name="root/compose.yml", link=False, manifest="compose.yml", **env):
            data = archive(name, link)
            log = home / "commands"
            log.write_text("")
            run = subprocess.run(
                ["/bin/sh", "-c", SCRIPT, "sh", "ol-demo", version, manifest, str(len(data))],
                input=data, env={"HOME": tmp, "PATH": f"{tmp}:/usr/bin:/bin", **env}, timeout=10,
            )
            assert run.returncode == code, (version, code, run.returncode)
            calls = log.read_text().splitlines()
            assert not any("--build" in call or " down" in call for call in calls)
            return calls

        for version, name, link, code in [
            ("link", "root/compose.yml", True, 54),
            ("escape", "root/../escape", False, 54),
            ("module", "root/.gitmodules", False, 54),
            ("missing", "root/other", False, 55),
        ]:
            assert not deploy(version, code, name, link)
        assert not deploy("../outside", 50)
        assert not deploy("outside", 55, manifest="../bad.yml")
        assert not deploy("pull-only", 0, manifest="-")
        for calls in [
            deploy("latest", 60, UNPINNED="latest"),
            deploy("offline", 61, FAIL_PULL="1"),
            deploy("missing-image", 61, FAIL_INSPECT="1"),
        ]:
            assert not any(" up " in call for call in calls)
        calls = deploy("first", 0)
        pulled = next(i for i, c in enumerate(calls) if c.startswith("pull "))
        started = next(i for i, c in enumerate(calls) if " up " in c)
        assert pulled < started and "@sha256:" in calls[pulled]
        calls = deploy("second", 62, FAIL_UP="second")
        assert [c.split("/compose.yml")[0].split("/")[-1] for c in calls if " up " in c] == ["second", "first"]
        assert (root / ".current").read_text().strip() == "first"
        deploy("third", 0)
        assert (root / ".current").read_text().strip() == "third"
        assert (root / ".previous").read_text().strip() == "first"
        previous = root / "third/compose.yml"
        contents = previous.read_bytes()
        previous.write_bytes(contents + b"# drift\n")
        calls = deploy("drift", 64)
        assert not any(" up " in call for call in calls)
        previous.write_bytes(contents)
        deploy("interrupted", 59, FAIL_UP="all")
        assert (root / ".current").read_text().strip() == "third"
        (home / "active").write_text("/outside/compose.yml\n")
        assert not any(" up " in c for c in deploy("foreign", 57))
    print("Isolated shell extraction, digest, registry failure, drift and rollback checks OK")


def local():
    compose_config()
    stub = "cat >/tmp/docker <<'SH'\n" + DOCKER_STUB + "SH\nchmod +x /tmp/docker\nexport PATH=/tmp:$PATH\n"
    for name, link, code in [
        ("root/compose.yml", False, 0),
        ("root/compose.yml", True, 54),
        ("root/../escape", False, 54),
        ("root/.gitmodules", False, 54),
        ("root/other", False, 55),
    ]:
        data = archive(name, link)
        run = subprocess.run(
            [
                *DOCKER,
                stub + f"set -- ol-demo sample compose.yml {len(data)}\n" + SCRIPT,
            ],
            input=data,
        )
        assert run.returncode == code, (name, link, run.returncode)
    print(
        "Isolated Linux extraction, Compose call order, missing YAML and unsafe sources OK"
    )


def live_compose():
    """Start and upgrade our own fixed, networkless test service locally."""
    name = "ol-smoke-" + secrets.token_hex(10)
    with TemporaryDirectory() as base:
        docker = ["docker"]
        compose = docker + ["compose", "-p", name, "-f"]
        image = subprocess.check_output(
            docker + ["image", "inspect", "--format", "{{index .RepoDigests 0}}", "debian:bookworm-slim"],
            text=True, timeout=20,
        ).strip()
        assert "@sha256:" in image
        previous = ""
        prefix = None
        try:
            for version in ("first", "second"):
                root = Path(base, name, version)
                root.mkdir(parents=True)
                file = root / "compose.yaml"
                file.write_text(
                    "services:\n"
                    "  probe:\n"
                    f"    image: {image}\n"
                    "    pull_policy: never\n"
                    "    network_mode: none\n"
                    "    read_only: true\n"
                    "    user: '65532:65532'\n"
                    "    cap_drop: [ALL]\n"
                    "    command: ['sleep', '90']\n"
                    f"    labels: {{opslink.test: '{version}'}}\n"
                    "    healthcheck:\n"
                    "      test: ['CMD', 'true']\n"
                    "      interval: 1s\n"
                    "      timeout: 2s\n"
                )
                prefix = compose + [str(file)]
                check = lambda args: subprocess.check_output(
                    args, cwd=root, text=True, timeout=45
                ).strip()
                check(prefix + ["config", "--quiet"])
                check(prefix + ["up", "-d", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "30"])
                cid = check(prefix + ["ps", "-q", "probe"])
                assert cid and cid != previous
                fmt = '{{.State.Health.Status}} {{index .Config.Labels "opslink.test"}} {{.HostConfig.NetworkMode}}'
                assert check(docker + ["inspect", "-f", fmt, cid]) == f"healthy {version} none"
                previous = cid
        finally:
            if prefix:
                subprocess.run(prefix + ["down", "--timeout", "3"], check=True, timeout=30)
        assert not check(docker + ["ps", "-aq", "--filter", f"label=com.docker.compose.project={name}"])
    print("Real Compose project started, replaced, health checked and cleaned up")


def public():
    import asyncssh

    loop = asyncio.new_event_loop()
    password = secrets.token_urlsafe(24)
    key = asyncssh.generate_private_key("ssh-ed25519")
    released = []

    class Ssh(asyncssh.SSHServer):
        def password_auth_supported(self):
            return True

        def validate_password(self, username, pw):
            return username == "fixture" and secrets.compare_digest(password, pw)

    async def execute(proc):
        command = proc.command or ""
        if not command.startswith("set -- 'ol-hello-world-"):
            proc.exit(1)
            return
        cmd, script = command.split("\n", 1)
        assert password not in command and "github.com" not in command
        assert script.strip() == SCRIPT.strip()
        data = await proc.stdin.read()
        # Only allow the checked-in shell body, not an arbitrary SSH command.
        import re

        assert re.fullmatch(
            r"set -- 'ol-hello-world-[0-9a-f]{12}' '[0-9a-f-]{36}' '-' '[0-9]+'", cmd
        )
        run = await asyncio.create_subprocess_exec(
            *DOCKER, command, stdin=asyncio.subprocess.PIPE
        )
        await run.communicate(input=data)
        released.append(run.returncode)
        proc.exit(run.returncode)

    with ThreadPoolExecutor(max_workers=1) as pool, TemporaryDirectory() as tmp:
        server = loop.run_until_complete(
            asyncssh.create_server(
                Ssh,
                "127.0.0.1",
                0,
                server_host_keys=[key],
                encoding=None,
                process_factory=execute,
            )
        )
        pool.submit(loop.run_forever)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            bind = "127.0.0.1:" + str(sock.getsockname()[1])
        env = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR") if k in os.environ}
        # Permit a managed HTTPS egress proxy, but never inherit login credentials.
        proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
        if proxy:
            parsed = urllib.parse.urlsplit(proxy)
            if parsed.scheme in ("http", "https") and not parsed.username and not parsed.password:
                env["HTTPS_PROXY"] = proxy
                env["NO_PROXY"] = "127.0.0.1,localhost,::1"
        ca_bundle = os.environ.get("OPSLINK_GITHUB_CA_BUNDLE")
        ca = f'github_ca_bundle={json.dumps(ca_bundle)}\n' if ca_bundle else ""
        cfg = Path(tmp, "opslink.toml")
        cfg.write_text(
            f'[server]\nbind="{bind}"\ndata_dir={json.dumps(tmp)}\nlog="error"\n'
            + ca + '[monitor]\nbackground_secs=300\n'
        )
        app = subprocess.Popen([ROOT / "target/debug/aegis-ssh", "--config", cfg], env=env, cwd=tmp)
        try:
            import time

            client = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
            )

            def api(path, body=None, bearer=None):
                req = urllib.request.Request(
                    "http://" + bind + "/api/v1" + path,
                    headers={"Content-Type": "application/json", **({"Authorization":"Bearer "+bearer} if bearer else {})},
                    data=None if body is None else json.dumps(body).encode(),
                )
                try:
                    transport=urllib.request.build_opener(urllib.request.ProxyHandler({})) if bearer else client
                    with transport.open(req, timeout=40) as response:
                        return json.load(response)
                except urllib.error.HTTPError as err:
                    print(path, err.code)
                    raise

            for _ in range(40):
                try:
                    api("/health")
                    break
                except OSError:
                    time.sleep(0.15)
            owner=secrets.token_hex(18)
            api("/auth/setup", dict(username="fixture", password=owner))
            host = api(
                "/hosts",
                dict(
                    name="fixture",
                    hostname="127.0.0.1",
                    port=server.get_port(),
                    username="fixture",
                    auth_type="password",
                    password=password,
                ),
            )
            api(
                "/hosts/" + host["id"] + "/trust-key",
                dict(algorithm="ssh-ed25519", fingerprint=key.get_fingerprint()),
            )
            repo = "octocat/Hello-World"
            plan = api(
                "/projects/plan",
                dict(repo=repo, action="pull", git_ref="master", host_id=host["id"]),
            )
            job = api("/projects/" + plan["id"] + "/start", dict(confirm=repo))
            for _ in range(120):
                release = api("/projects")["releases"][0]
                if release["status"] != "running":
                    break
                time.sleep(0.5)
            assert (
                release["status"] == "success"
                and release["job"] == job["job"]
                and released == [0]
            ), (release["status"], release["report"], released)
            print(
                "GitHub public SHA pinned, isolated SSH transfer, extraction and job status OK"
            )
            if "--client" in sys.argv:
                api("/projects/catalog/projects",dict(name="Sample"))
                env = api("/projects/catalog")["environments"][0]["id"]
                service = api("/projects/catalog/services",dict(name="Example",environment_id=env,host_id=host["id"],repo=repo,git_ref="master",action="pull",manifest=""))["id"]
                access = api("/clients",dict(name="public-test",host_ids=[host["id"]],scopes=["projects","operate","monitor"],days=1,password=owner))["token"]
                def tool(name,**kwargs):
                    return api("/client/tools/"+name,kwargs,access)
                scope={"host_id":host["id"]}
                assert tool("projects_list",**scope)["items"][0]["id"]==service
                pin=tool("service_preview",service_id=service,**scope)
                assert pin["service_id"]==service and pin["repo"]==repo
                payload=dict(service_id=service,preview_id=pin["id"],repo=repo,revision=pin["revision"],request_id="testrelease",**scope)
                pending=tool("service_deploy",**payload)
                assert pending["status"]=="pending"
                assert tool("service_deploy",**payload)["id"]==pending["id"]
                assert api("/clients/requests/"+pending["id"],{"approve":True})["status"]=="running"
                for _ in range(120):
                    recorded=tool("request_status",request_id="testrelease")
                    if recorded["status"]!="running":
                        break
                    time.sleep(.5)
                assert recorded["status"]=="success" and recorded["result"]["state"]=="success" and recorded["result"]["verified"], recorded["status"]
                for _ in range(120):
                    item=next(x for x in tool("releases_list",**scope)["items"] if x["id"]==pin["id"])
                    if item["status"]!="running":
                        break
                    time.sleep(.6)
                assert item["status"]=="success" and item["revision"]==pin["revision"] and released==[0,0],item["status"]
                print("Scoped client service preview, approval, deduplication and pinned public release OK")
        finally:
            app.terminate()
            app.wait(timeout=20)
            loop.call_soon_threadsafe(server.close)
            loop.call_soon_threadsafe(loop.stop)
    loop.close()


if __name__ == "__main__":
    if "--shell-only" in sys.argv:
        shell_only()
        sys.exit(0)
    # Never start fixtures on a remote Docker context.
    endpoint = subprocess.check_output(
        ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
        text=True, timeout=10,
    ).strip()
    if not endpoint.startswith(("unix://", "npipe://")) or not os.environ.get("DOCKER_HOST", endpoint).startswith(("unix://", "npipe://")):
        raise SystemExit("A local Docker socket is required for disposable tests")
    local()
    if "--compose" in sys.argv:
        live_compose()
    if "--public" in sys.argv:
        public()
