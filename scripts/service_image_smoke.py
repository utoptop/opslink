"""Test the local Docker Desktop release against a loopback-only asyncssh fixture.
Creates only disposable volumes and an ephemeral password, never runs shell input.
"""
import contextlib
import secrets
import subprocess
import tempfile
import time
from pathlib import Path

from client_benchmark import Service, fixture
from build_identity import identity

def docker(*args):
    return subprocess.check_output(["docker", "--context", "desktop-linux", *args],
                                   text=True, timeout=40).strip()

def check():
    seen = []
    async def echo(proc):
        if proc.command == "fixture-release":
            seen.append(1)
            proc.stdout.write('检查成功😃\n'.encode())
        proc.exit(0)
    with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as cleanup:
        s = Service(Path(folder))
        s.cfg.write_text('[server]\ndata_dir="/data"\nlog="error"\n[monitor]\nbackground_secs=300\n'
                         '[unattended]\nenabled=true\nkey_file="/run/secrets/opslink-unattended"\n')
        s.cfg.chmod(0o644)
        def new_volume():
            v = docker("volume","create")
            cleanup.callback(docker, "volume","rm", v)
            return v
        secret, data = new_volume(), new_volume()
        docker("run","--pull=never","--rm","--network=none","--read-only","--cap-drop=ALL",
               "--cap-add=CHOWN","-v",secret+":/s","python:3.13-alpine","python3","-I","-B","-c",
               "import os,secrets; p='/s/opslink-unattended'; os.umask(0o377); "
               "open(p,'xb').write(secrets.token_bytes(32)); os.chown(p,65532,65532)")
        cid = docker("run","--pull=never","-d","--memory=256m","--read-only",
                     "--security-opt=no-new-privileges","--cap-drop=ALL",
                     "-v",secret+":/run/secrets:ro","-v",data+":/data",
                     "-v",str(s.cfg)+":/etc/opslink/opslink.toml:ro",
                     "-p","127.0.0.1::8080","opslink-test:3.0.1")
        cleanup.callback(docker,"rm","-f",cid)
        def ready():
            s.cookie = ""
            s.port=int(docker("port",cid,"8080/tcp").rsplit(":",1)[1])
            for _ in range(90):
                try:
                    status=s.api('/health')
                    assert status['version']=='3.0.1' and status['revision'] in {identity(), identity(tree_only=True)}
                    assert s.api('/auth/status')['authenticated'] is False
                    docker("exec",cid,"/usr/local/bin/aegis-ssh","--healthcheck")
                    return
                except OSError:
                    time.sleep(.12)
            raise RuntimeError('Local fixture unavailable')
        ready()
        user=dict(username="tester",password=secrets.token_urlsafe(32))
        s.api('/auth/setup',user,admin=True)
        host,fp=cleanup.enter_context(fixture(s,echo,desktop_guest=True))
        def issue():
            return s.api('/clients',dict(name='test',host_ids=[host],scopes=['shell'],days=1,
                                          direct=True,password=user['password']),admin=True)
        client, manual=issue(),issue()
        path='/clients/'+client['id']+'/unattended'
        assert s.api(path,admin=True)['ready']
        s.api(path,dict(action="grant",host_id=host,password=user['password'],fingerprint=fp),admin=True)
        s.api('/auth/logout',admin=True,method='POST')
        docker("restart","-t","8",cid)
        ready()
        command='/client/tools/server_exec'
        payload=dict(host_id=host,command='fixture-release',request_id='check')
        s.api(command,payload,token=manual['token'],status=423)
        assert not s.api('/client/whoami',token=client['token'])['web_vault_unlocked']
        first=s.api(command,payload,token=client['token'])
        response=s.api('/client/tools/request_wait',dict(request_id='check'),token=client['token'])
        assert response['state']=='success', (response['state'], response.get('result',{}).get('error'))
        assert response['result']['stdout']=='检查成功😃\n'
        assert s.api(command,payload,token=client['token'])['id']==first['id'] and seen==[1]
        assert not s.api('/auth/status')['vault_unlocked']
        print('Local nonroot image, protected volume, healthcheck, logout, restart, locked 423, delegated SSH and replay OK')

if __name__=="__main__":
    check()
