"""Exercise the shared scheduler and resource inventory with temporary loopback fixtures."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import asyncio, json, secrets, sqlite3, tempfile, time
from client_benchmark import Service, fixture

def test():
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        directory=Path(tmp)
        key=directory/'root'
        key.write_bytes(secrets.token_bytes(32))
        key.chmod(0o600)
        data=directory/'data'
        data.mkdir()
        s=Service(data)
        with s.cfg.open('a') as f:
            f.write(f'[unattended]\nenabled=true\nkey_file={json.dumps(str(key))}\n')
        admin=dict(username='owner',password=secrets.token_urlsafe(24))
        operator=dict(username='ops',password=secrets.token_urlsafe(24))
        seen=[]
        async def respond(p,idx):
            if '===AEGIS' not in p.command:
                seen.append(idx)
                if idx==0:
                    await asyncio.sleep(.8)
            p.stdout.write(b'checked\n')
            p.exit(1 if idx==0 else 0)

        def wait_for(path,pid,status):
            for _ in range(100):
                p=next(p for p in s.api(path+'/plans',admin=True)['items'] if p['id']==pid)
                if p['status']==status:
                    return p
                time.sleep(.05)
            raise AssertionError((p['status'],p['result']))

        with s.run():
            s.api('/auth/setup',admin,admin=True)
            cookie=s.cookie
            s.api('/auth/users',dict(operator,action='create',role='viewer',workspace_only=True),admin=True)
            hosts=[stack.enter_context(fixture(s,lambda p,i=i:respond(p,i))) for i in range(3)]
            teams=[]
            for idx,targets in enumerate((hosts[:2],hosts[2:])):
                path='/workspaces/'+s.api('/workspaces',dict(name='tenant-'+str(idx)),admin=True)['id']
                g=s.api(path+'/groups',dict(name='dev',project='demo',environment='test'),admin=True)['id']
                s.api(path+'/members',dict(username='ops',action='add',role='operator',group_ids=[g]),admin=True)
                ids=[]
                for host,fp in targets:
                    opts=dict(name='session',days=1,scopes=['diagnose'],host_ids=[host],password=admin['password'])
                    k=s.api('/clients',opts,admin=True)
                    s.api('/clients/'+k['id']+'/unattended',dict(action='grant',host_id=host,fingerprint=fp,password=admin['password']),admin=True)
                    rid=s.api(path+'/resources',dict(kind='host',external_id=host,group_id=g),admin=True)['id']
                    ids.append(rid)
                    s.api(path+'/bindings',dict(resource_id=rid,key_id=k['id']),admin=True)
                teams.append((path,g,ids))
            s.cookie=''
            s.api('/auth/login/start',operator,admin=True)
            def submit(pair):
                path,_,ids=pair
                return s.api(path+'/plans',dict(action='diagnose',request_id='op-1',targets=ids,config={'check':'overview'}),admin=True)
            with ThreadPoolExecutor(6) as pool:
                same=list(pool.map(submit,[teams[0]]*6))
            assert len({i['id'] for i in same})==1
            right=submit(teams[1])
            first=teams[0][0]
            second=teams[1][0]
            # Same actor, same client request ID in a different tenant is independent.
            assert right['id']!=same[0]['id']
            for team,p in ((first,right),(second,same[0])):
                s.api(team+'/plans/'+p['id'],dict(action='approve',version=p['version']),admin=True,status=403)
            s.cookie=cookie
            for team,p in ((first,same[0]),(second,right)):
                s.api(team+'/plans/'+p['id'],dict(action='approve',version=p['version']),admin=True)
            result=wait_for(second,right['id'],'success')
            assert len(result['result']['steps'])==1
            failed=wait_for(first,same[0]['id'],'failed')
            assert failed['result']['paused'] and failed['result']['steps'][0]['result']['exit_code']==1
            assert len(failed['result']['steps'])==1 and sorted(seen)==[0,2],seen
            print('6 concurrent submissions, two tenant queues, failure stops batch before host 2, independent success OK')
            scope=s.api(first+'/resources',admin=True)['scope']
            app=s.api(first+'/resources',dict(group_id=teams[0][1],kind='domain',name='app.invalid',external_id='app.invalid'),admin=True)['id']
            for rid in teams[0][2]:
                s.api(first+'/links',dict(source=rid,target=app,confirmed=True,relation='uses'),admin=True)
            page=s.api(first+'/resources',admin=True)
            assert page['shared']==[app] and len(page['edges'])==2
            assert s.api(second+'/resources?scope='+scope+'&cursor=9999',admin=True)['reset']
            s.api(first+'/resources',dict(id=app,remove=True,version=3),admin=True)
            tomb=s.api(first+'/resources?cursor='+str(page['cursor']),admin=True)
            assert tomb['items'][0]['deleted'] and not tomb['edges']
            flow=s.api(second+'/workflows',dict(action='create',name='review-incident',targets=teams[1][2],
                condition='incident',interval_secs=300,check='memory'),admin=True)
            print('Topology confirmed shared target, cursor reset, delete/tombstone and edge cleanup OK')
        with sqlite3.connect(data/'aegis.db') as c:
            c.execute("UPDATE ws_workflows SET next_run=1 WHERE id=?",[flow['id']])
            c.execute("INSERT INTO monitor_incidents(host_id,metric,severity,message,started_at,last_seen) VALUES(?,'cpu','warning','fixture',datetime('now'),datetime('now'))",[hosts[2][0]])
        with s.run():
            s.api('/auth/login/start',admin,admin=True)
            flow=s.api(second+'/workflows',admin=True)['items'][0]
            assert flow['last_status']=='pending_approval' and flow['last_event']>0
            assert sorted(seen)==[0,2]
        with s.run():
            s.api('/auth/login/start',admin,admin=True)
            assert s.api(second+'/workflows',admin=True)['items'][0]['previous']==flow['previous']
            assert len(s.api(second+'/plans',admin=True)['items'])==2 and len(seen)==2
        print('Incident creates exactly one pending plan after restart, no implicit execution or replay OK')

if __name__=='__main__':
    test()
