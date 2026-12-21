"""Verify release extraction and the GitHub→OpsLink→SSH path in disposable fixtures.

Usage: python3 -I -B scripts/projects_smoke.py [--public] [--compose]
Requirements: asyncssh, local debug binary and a cached debian:bookworm-slim.
No Docker socket or host directories are mounted, and the remote Compose command
is captured by a fixture. --compose also runs two built-in offline releases
with the host CLI. No downloaded repository workloads ever execute.
"""

from pathlib import Path
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor
import asyncio, io, secrets, json, subprocess, tarfile, os, sys, socket, http.cookiejar, urllib.request, urllib.error

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "src/api/deploy_project.sh").read_text()
DOCKER = [
    "docker",
    "--context",
    "desktop-linux",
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


def local():
    compose_config()
    stub = r"""
cat >/tmp/docker <<'SH'
#!/bin/sh
case "$1" in
  ps) exit 0 ;;
  compose) test -f "$5" || exit 1
           case "$6" in
             config) test "$7" = --quiet ;;
             up) test "$7 $8 $9" = "-d --build --wait" ;;
             *) exit 5 ;;
           esac ;;
  *) exit 6 ;;
esac
SH
chmod +x /tmp/docker
export PATH=/tmp:$PATH
"""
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
    """Start and upgrade our own fixed, networkless test service on the Mac."""
    name = "ol-smoke-" + secrets.token_hex(10)
    with TemporaryDirectory() as base:
        docker = ["docker", "--context", "desktop-linux"]
        compose = docker + ["compose", "-p", name, "-f"]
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
                    "    image: debian:bookworm-slim\n"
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
                check(prefix + ["up", "-d", "--build", "--wait", "--wait-timeout", "30"])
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
        env.update(
            AEGIS_BIND=bind,
            AEGIS_DATA_DIR=tmp,
            AEGIS_SECURE_COOKIE="false",
            AEGIS_MONITOR_BG_SECS="300",
            RUST_LOG="error",
        )
        app = subprocess.Popen([ROOT / "target/debug/aegis-ssh"], env=env, cwd=ROOT)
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
                    print(path, err.code, err.read()[:250])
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
    local()
    if "--compose" in sys.argv:
        live_compose()
    if "--public" in sys.argv:
        public()
