"""Localhost only. Run with OPSLINK_BINARY set. Needs asyncssh and psutil."""
import asyncio, asyncssh, contextlib, json, math, psutil, secrets, tempfile, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from client_protocol_smoke import Service, BINARY

@contextlib.contextmanager
def fixture(s, handler, sftp=None, handshakes=None, *, desktop_guest=False):
    key = asyncssh.generate_private_key('ssh-ed25519')
    password = secrets.token_urlsafe(30)
    class Local(asyncssh.SSHServer):
        def connection_made(self, connection):
            self.start=time.perf_counter()
        def auth_completed(self):
            if handshakes is not None:
                handshakes.append(round((time.perf_counter()-self.start)*1000,3))
        def password_auth_supported(self):
            return True
        def validate_password(self, username, candidate):
            return username == 'fixture' and secrets.compare_digest(password, candidate)
    loop = asyncio.new_event_loop()
    listener = loop.run_until_complete(asyncssh.create_server(Local, '127.0.0.1', 0,
        encoding=None, server_host_keys=[key], process_factory=handler, sftp_factory=sftp))
    with ThreadPoolExecutor(max_workers=1) as pool:
        pool.submit(loop.run_forever)
        try:
            host = s.api('/hosts', dict(name='local',hostname='host.docker.internal' if desktop_guest else '127.0.0.1',port=listener.get_port(),
                username='fixture',auth_type='password',password=password),admin=True,status=201)['id']
            fingerprint=key.get_fingerprint()
            s.api('/hosts/'+host+'/trust-key',dict(algorithm='ssh-ed25519',fingerprint=fingerprint),admin=True)
            yield host, fingerprint
        finally:
            loop.call_soon_threadsafe(listener.close)
            async def shutdown():
                await asyncio.sleep(.02)
                tasks=[t for t in asyncio.all_tasks() if t!=asyncio.current_task()]
                for t in tasks: t.cancel()
                await asyncio.gather(*tasks,return_exceptions=True)
            try: asyncio.run_coroutine_threadsafe(shutdown(),loop).result(timeout=4)
            finally: loop.call_soon_threadsafe(loop.stop)
    loop.close()

def bench():
    sample=(Path(__file__).resolve().parents[1]/'src/monitor/collector.rs').read_text().split('const SAMPLE_1: &str = r#"',1)[1].split('"#;',1)[0].encode()
    handshakes=[]
    async def echo(proc):
        proc.stdout.write(sample if "===AEGIS_MEM===" in proc.command else b'fixture\n')
        proc.exit(0)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        s = Service(root)
        owner=dict(username='bench',password=secrets.token_urlsafe(32))
        with s.run(), contextlib.ExitStack() as stack:
            proc=next(p for p in psutil.Process().children() if Path(p.exe()).name==BINARY.name)
            version=s.api('/health')['version']
            s.api('/auth/setup',owner,admin=True)
            h,_=stack.enter_context(fixture(s,echo,handshakes=handshakes))
            token=s.api('/clients',dict(name='test',days=1,scopes=['monitor','diagnose'],host_ids=[h],
                password=owner['password']),admin=True)['token']
            errors=0
            metrics={}
            proc.cpu_percent()
            for tool,args,n in [('fleet_status',{},80),('server_diagnose',dict(check='cpu',host_id=h),25)]:
                samples=[]
                for _ in range(n):
                    t=time.perf_counter()
                    try:
                        v=s.api('/client/tools/'+tool,args,token=token)
                        assert v.get('exit_code',0)==0
                    except Exception:
                        errors+=1
                        continue
                    samples.append(round((time.perf_counter()-t)*1000,3))
                metrics[tool]={'first_ms':samples[0],**{'p'+str(i):sorted(samples)[math.ceil(len(samples)*i/100)-1] for i in [50,95,99]}}
            cpu=proc.cpu_percent()
            start=time.perf_counter()
            snapshot=s.api('/monitor/fleet?refresh=true',admin=True)['hosts'][0]
            elapsed=round((time.perf_counter()-start)*1000,3)
            stamp=snapshot['snapshot']['sampled_at']
            import datetime
            age=round(time.time()-datetime.datetime.fromisoformat(stamp.replace('Z','+00:00')).timestamp(),3)
            print(json.dumps(dict(version=version,errors=errors,total=105,rss_bytes=proc.memory_info().rss,
                cpu_pct=cpu,handshakes_ms=handshakes,collection_ms=elapsed,age_s=age,db_bytes=sum(p.stat().st_size for p in root.glob('aegis.db*')),
                api_ms=metrics)))
            assert errors==0
if __name__=='__main__':
    bench()
