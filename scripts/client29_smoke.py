"""2.9 client acceptance. All services use ephemeral credentials and loopback.
Requires Python 3.10+, asyncssh, jsonschema, psutil, a built OpsLink binary.
"""
import asyncio, asyncssh, json, secrets, sqlite3, tempfile, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from jsonschema import Draft202012Validator
from client_benchmark import fixture, Service
from history_smoke import INSERT_METRIC, _snapshot, _stamp

def main():
    seen=[]
    async def emulate(p):
        cmd=p.command or ''
        seen.append(cmd)
        if cmd=='hold':
            await asyncio.sleep(2.5)
        if 'docker compose ls' in cmd:
            reply='[{"Name":"app","ConfigFiles":"/tmp/app/compose.yml"}]'
        elif 'docker inspect --format' in cmd or ' ps ' in cmd:
            reply='running'
        elif "<<'OPSLINK_PROBE'" in cmd:
            if " - dns " in cmd or " - tls " in cmd:
                p.exit(127 if ' - dns ' in cmd else 124)
                return
            reply='{"probe":"ping","ok":false,"error":"PermissionError","total_ms":0.2}'
        elif 'opslink-pg-' in cmd:
            await asyncio.sleep(.22)
            reply='healthy'
        else:
            reply='中文🙂任务'
        p.stdout.write(reply.encode())
        p.exit(2 if cmd=='false' else 0)
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        s=Service(root)
        home=root/'fs'
        home.mkdir()
        (home/'hello.txt').write_text('fixture\n')
        long_text = '中' * 10922 + '🙂尾行\n'
        (home/'page.txt').write_text(long_text, encoding='utf-8')
        (home/'sym').symlink_to('hello.txt')
        owner=dict(username='owner',password=secrets.token_urlsafe(32))
        with s.run():
            s.api('/auth/setup',owner,admin=True)
            with fixture(s,emulate,lambda c:asyncssh.SFTPServer(c,chroot=str(home))) as (h,fp),fixture(s,emulate) as (other,_):
                with sqlite3.connect(root/'aegis.db') as db:
                    for n in (1,2,3):
                        at=_stamp(time.time()-n*60)
                        db.execute(INSERT_METRIC,(h,at,25*n,json.dumps(_snapshot(h,at,25*n))))
                def issue(scopes,**kwargs):
                    return s.api('/clients',dict(name='fixture',host_ids=[h,other],password=owner['password'],
                        days=1,scopes=scopes,direct="shell" in scopes,**kwargs),admin=True)
                key=issue(['monitor','diagnose','terminal','projects','shell','files','containers','compose','deploy','database','network','logs'])
                token=key['token']
                definitions=s.api('/client/tools',token=token)['tools']
                assert len(definitions)==28
                schemas={d['name']:d for d in definitions}
                doc=s.api('/client/openapi.json')
                for name,d in schemas.items():
                    public=doc['paths']['/api/v1/client/tools/'+name]['post']
                    assert public['responses']['200']['content']['application/json']['schema']==d['outputSchema']
                    for typ in ('inputSchema','outputSchema'):
                        Draft202012Validator.check_schema(d[typ])
                    assert public['x-openai-isConsequential']==(not d['annotations']['readOnlyHint'])
                    denied=s.api('/client/tools/'+name,{},token=token,status=200 if name in ('fleet_status','hosts_list') else 400)
                    assert denied
                print('28 tools, all request/response schemas valid, mandatory argument rejection OK')
                def call(name,**args):
                    if name not in ('hosts_list','fleet_status','request_wait','request_status'):
                        args.setdefault('host_id',h)
                    v=s.api('/client/tools/'+name,args,token=token)
                    Draft202012Validator(schemas[name]['inputSchema']).validate(args)
                    Draft202012Validator(schemas[name]['outputSchema']).validate(v)
                    return v
                for name in ('hosts_list','fleet_status','host_metrics','containers_list','incidents_list','jobs_list','projects_list','releases_list','terminal_list','compose_list'):
                    call(name)
                assert call('container_logs',container_id='app-1')['exit_code']==0
                assert seen[-1]=='docker logs --timestamps --tail 200 app-1'
                assert call('service_logs',unit='app@2.service',lines=7)['stdout']=='中文🙂任务'
                assert '--lines=7 --unit=app@2.service' in seen[-1]
                for arg in (dict(unit='-q'),dict(unit='bad;id'),dict(unit='*'),dict(unit='test',lines=501)):
                    s.api('/client/tools/service_logs',dict(host_id=h,**arg),token=token,status=400)
                s.api('/client/tools/container_logs',dict(host_id=h,container_id='app;id'),token=token,status=400)
                s.api('/client/tools/container_logs',dict(host_id=h,container_id='app'),token=issue(['diagnose'])['token'],status=403)
                assert call('server_diagnose',check='overview')['exit_code']==0
                for op,code,status in [('dns','DIAGNOSTIC_RUNTIME',502),('tls','DIAGNOSTIC_TIMEOUT',504)]:
                    args=dict(host_id=h,target_id=other,probe=op)
                    assert s.api('/client/tools/network_probe',args,token=token,status=status)['code']==code
                    req=dict(jsonrpc='2.0',id=1,method='tools/call',params=dict(name='network_probe',arguments=args))
                    err=s.api('/client/mcp',req,token=token)['result']['structuredContent']['error']
                    assert err['code']==code and err['status']==status and err['message']
                assert call('network_probe',target_id=other,probe='ping')['untrusted']
                s.api('/client/tools/network_probe',dict(host_id=h,target_id=other,probe='tcp',port=25252),token=token,status=403)
                s.api('/client/tools/network_probe',dict(host_id=h,target_id=h,probe='tcp'),token=token,status=403)
                for span in ['1h','24h','7d','30d']:
                    v=call('metrics_history',range=span,limit=1)
                    assert v['aggregates']['cpu']==dict(min=25,max=75,avg=50,count=3)
                    assert call('metrics_history',cursor=v['next_cursor'])['items'][0]['cpu']==50
                def done(rid):
                    for _ in range(5):
                        v=call('request_wait',request_id=rid)
                        if v['status']!='running':return v
                    raise TimeoutError(rid)
                def run(name,rid,**args):
                    call(name,request_id=rid,**args)
                    v=done(rid)
                    assert v['state']=='success',(name,v['state'],v.get('result',{}).get('error'))
                    return v['result']
                assert run('file_read','read',path='/hello.txt')['content']=='fixture\n'
                first = run('file_read','read-page-1',path='/page.txt')
                assert first['bytes_read'] == first['next_offset'] == 32766 and first['truncated']
                second = run('file_read','read-page-2',path='/page.txt',offset=first['next_offset'],limit=4)
                assert second['content'] == '🙂' and second['next_offset'] == 32770
                last = run('file_read','read-page-3',path='/page.txt',offset=second['next_offset'])
                assert last['eof'] and last['next_offset'] is None and last['size'] == len(long_text.encode())
                assert first['content'] + second['content'] + last['content'] == long_text
                for invalid in ({'limit':32769},{'limit':3},{'offset':-1}):
                    s.api('/client/tools/file_read',dict(host_id=h,path='/page.txt',request_id='invalid',**invalid),token=token,status=400)
                assert len(run('file_list','list',path='/')['entries'])>=1
                call('file_read',request_id='sym',path='/sym')
                assert done('sym')['status']=='failed'
                for path in ('/proc/1/environ','/etc/shadow','/tmp/../private','/run/secrets/whatever','/etc/opslink-secrets/unattended-v1','/etc/shadow/','/opt/.env.staging','/srv/Opslink.toml.old'):
                    s.api('/client/tools/file_read',dict(host_id=h,path=path,request_id='invalid'),token=token,status=400)
                assert run('container_action','restart',container_id='demo',action='restart')['verified']
                assert run('compose_action','compose',project='app',compose_action='pull')['exit_code']==0
                s.api('/projects/catalog/projects',dict(name='Demo'),admin=True)
                env=s.api('/projects/catalog',admin=True)['environments'][0]['id']
                pg='/projects/environments/'+env+'/postgres'
                service=s.api(pg,dict(name='Fixture',confirm='Fixture',host_id=h,fingerprint=fp,username='demo',database_name='demodb'),admin=True)
                for _ in range(60):
                    if s.api(pg,admin=True)[0]['status']=='healthy':break
                    time.sleep(.1)
                result=run('postgres_action','backup',database_id=service['id'],database_action='backup')
                assert result['verified'] and result['status']=='success'
                assert s.api(pg,admin=True)[0]['last_backup']
                print('SSH, SFTP chroot, symlink refusal, approved targets, history, simulated Docker, Compose & async PostgreSQL backup verification OK')
                def slow():
                    return call('server_exec',request_id='one',command='hold')
                with ThreadPoolExecutor(max_workers=6) as pool:
                    assert len({r['id'] for r in pool.map(lambda _:slow(),range(6))})==1
                for _ in range(40):
                    if 'hold' in seen:break
                    time.sleep(.02)
                queued=call('server_exec',request_id='two',command='never')
                assert queued['state']=='queued',queued['state']
                assert s.api('/client/requests/two/cancel',{},token=token)['status']=='cancelled'
                assert done('two')['state']=='cancelled'
                assert run('server_exec','peer',host_id=other,command='peer')['stdout']=='中文🙂任务'
                assert call('request_status',request_id='one')['state']=='running'
                assert done('one')['status']=='success'
                assert 'never' not in seen and seen.count('hold')==1
                page=s.api('/client/requests/one/output?stream=stdout&offset=1&limit=2',token=token)
                assert page['text']=='文🙂' and page['next_offset']==3
                assert call('task_logs',request_id='peer',host_id=other,lines=1)['stdout']=='中文🙂任务'
                s.api('/client/tools/task_logs',dict(host_id=h,request_id='peer'),token=token,status=403)
                s.api('/client/tools/task_logs',dict(host_id=other,request_id='peer'),token=issue(['logs','shell'])['token'],status=404)
                call('server_exec',command='false',request_id='nonzero')
                fail=done('nonzero')
                assert fail['status']=='failed' and fail['result']['exit_code']==2
                assert s.api('/clients/metrics',admin=True)['calls']>10
                print('Concurrent replay, host isolation, queued cancellation, UTF-8 paging, nonzero exit and metrics OK')
                s.api('/auth/lock',admin=True,method='POST')
                assert call('request_status',request_id='one')['result_locked']
                assert call('task_logs',request_id='one')['result_locked']
                assert slow()['result_locked']
                s.api('/client/tools/server_exec',dict(host_id=h,command='different',request_id='one'),token=token,status=409)
                s.api('/client/tools/server_exec',dict(host_id=h,command='new',request_id='new'),token=token,status=423)
                s.api('/auth/login/start',owner,admin=True)
                call('server_exec',request_id='unfinished',command='hold')
                for _ in range(40):
                    if seen.count('hold')==2:break
                    time.sleep(.02)
                assert seen.count('hold')==2
                call('server_exec',request_id='never-started',command='not-run')
        with s.run():
            results=[s.api('/client/tools/request_status',dict(request_id=rid),token=token)['state'] for rid in ['unfinished','never-started']]
            assert results==['unknown','cancelled'],results
            assert 'not-run' not in seen
            print('Restart without Web session: running unknown, queued cancelled, no re-execution')
if __name__=='__main__':
    main()
