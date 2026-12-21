"""Independent grants. Temporary loopback SSH responders never execute a command."""
import json
import secrets
import sqlite3
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from client_benchmark import Service, fixture
from monitor30_smoke import SAMPLE

def main():
    counts=[0,0]
    seen=[]
    async def reply(p,i):
        if '===AEGIS_MEM===' in p.command:
            counts[i]+=1
            p.stdout.write((SAMPLE+'DOCKER_NONE').encode())
        else:
            seen.append((i,p.command))
            p.stdout.write('执行完成🙂\n'.encode())
        p.exit(0)
    with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
        root=Path(temp)
        data=root/'data'
        data.mkdir()
        secret=root/'service'
        secret.write_bytes(secrets.token_bytes(32))
        secret.chmod(0o400)
        s=Service(data)
        with s.cfg.open('a') as f:
            f.write('[unattended]\nenabled=true\nkey_file='+json.dumps(str(secret))+'\n')
        owner=dict(username='owner',password=secrets.token_hex(24))
        with s.run():
            s.api('/auth/setup',owner,admin=True)
            targets=[dict(zip(('host_id','fingerprint'),stack.enter_context(fixture(s,lambda p,i=i:reply(p,i))))) for i in range(2)]
            host=targets[0]['host_id']
            options=dict(name="limited",scopes=['shell','monitor'],days=1,direct=True,
                         host_ids=[t['host_id'] for t in targets],password=owner['password'])
            k=s.api('/clients',options,admin=True)
            token=k['token']
            path='/clients/'+k['id']+'/unattended'
            collection='/clients/collection'
            def change(p,op,items=targets,status=200,result=False):
                return s.api(p,dict(targets=items,action=op,purpose='result' if result else '',
                                  password=owner['password']),admin=True,status=status)
            def call(tool,status=200,**args):
                return s.api('/client/tools/'+tool,args,token=token,status=status)
            def execute(rid,status=200,index=0):
                return call('server_exec',status,request_id=rid,host_id=targets[index]['host_id'],command='fixture-'+rid)
            def wait(rid):
                return call('request_wait',request_id=rid)
            s.api(collection,token=token,status=401)
            for p in [path,collection]:
                change(p,'grant',[targets[0],dict(targets[1],fingerprint='bad')],409)
                change(p,'grant',[targets[0]]*2,400)
                assert all(r['status']=='manual' for r in s.api(p,admin=True)['hosts'])
            assert change(collection,'grant')['updated']==2
            change(path,'grant',result=True)
            execute('web')
            assert wait('web')['result']['exit_code']==0
            with sqlite3.connect(data/'aegis.db') as db:
                db.execute("UPDATE sessions SET expires_at='2000-01-01T00:00:00Z'")
            assert not s.api('/auth/status',admin=True)['authenticated']
            assert s.api('/auth/login/start',owner,admin=True)['authenticated']
            s.api('/auth/logout',admin=True,method='POST')
            execute('no-ssh',423)
            print('Batch atomicity, pin mismatch, duplicate, expired session, no execution grant OK')
        with s.run():
            execute('still-manual',423)
            assert wait('web')['result']['stdout']=='执行完成🙂\n'
            assert s.api('/client/requests/web/output?stream=stdout',token=token)['text']=='执行完成🙂\n'
            start=list(counts)
            for _ in range(90):
                if all(c>p for c,p in zip(counts,start)):break
                time.sleep(.2)
            assert all(c>p for c,p in zip(counts,start))
            assert all(x['collection_status']=='online' for x in call('fleet_status')['hosts'])
            s.api('/auth/login/start',owner,admin=True)
            change(path,'lock',result=True)
            assert wait('web')['result_locked']
            change(path,'unlock',result=True)
            change(path,'grant')
            change(collection,'lock')
            s.api('/auth/logout',admin=True,method='POST')
            assert all(x['collection_status']=='vault_locked' for x in call('fleet_status')['hosts'])
            for i in range(2):
                execute('batch'+str(i),index=i)
                assert wait('batch'+str(i))['result']['exit_code']==0
            print('Locked startup sampled both hosts. Web-origin result available independently, locked collection isolated from execution OK')
        with s.run():
            execute('batch0')
            assert len(seen)==3
            s.api('/auth/login/start',owner,admin=True)
            change(path,'lock')
            assert wait('batch1')['result']['exit_code']==0
            change(path,'revoke',result=True)
            assert wait('batch1')['result_locked']
            change(path,'grant',result=True)
            assert wait('batch1')['result_locked']
            change(path,'revoke')
            change(collection,'revoke')
            s.api('/auth/logout',admin=True,method='POST')
            execute('revoked',423)
            with sqlite3.connect(data/'aegis.db') as db:
                for table in ['client_ssh_grants','client_output_links','monitor_ssh_grants']:
                    assert db.execute('select count(*) from '+table).fetchone()==(0,)
                assert db.execute('pragma foreign_key_check').fetchall()==[]
                assert db.execute("select count(*) from audit_logs where action='collection.grant'").fetchone()==(2,)
                assert not db.execute("select 1 from client_requests where result like '%执行完成%'").fetchall()
            print('Replay, independent result after execution lock, revoke, no retroactive access, audit and encrypted output OK')

if __name__=='__main__':
    main()
