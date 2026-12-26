"""3.0 tenant boundaries, approvals, read-only SSH, crash recovery and backup.
All processes and data are disposable, SSH uses an in-process fixed responder.
"""
import contextlib
import json
import secrets
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path
from client_benchmark import Service, fixture, BINARY
from monitor30_smoke import SAMPLE


def test():
    with tempfile.TemporaryDirectory() as temp, contextlib.ExitStack() as stack:
        home = Path(temp)
        data = home / 'data'
        data.mkdir()
        key = home / 'service'
        key.write_bytes(secrets.token_bytes(32))
        key.chmod(0o600)
        s = Service(data)
        config = f'[backup]\nkey="{secrets.token_hex(32)}"\n[unattended]\nenabled=true\nkey_file={json.dumps(str(key))}\n'
        with s.cfg.open('a') as f:
            f.write(config)

        owner, operator, reviewer = [dict(username=u, password=secrets.token_urlsafe(28))
                                     for u in ('myowner', 'project.user', 'review.user')]
        seen = []

        async def responder(proc):
            # The collector runs independently of reviewed SSH diagnostics.
            if '===AEGIS_MEM===' in proc.command:
                proc.stdout.write((SAMPLE + 'DOCKER_NONE').encode())
            else:
                seen.append(proc.command)
                proc.stdout.write(b'private fixture command output\n')
            proc.exit(0)

        def login(u):
            s.cookie = ''
            assert s.api('/auth/login/start', u, admin=True)['authenticated']
            return s.cookie

        def call(path, body=None, code=200, token=None):
            return s.api('/workspaces'+path, body, admin=not token, status=code, token=token)

        def poll(pid, token=None, status='success'):
            for _ in range(100):
                p = next(i for i in call(w+'/plans', token=token)['items'] if i['id'] == pid)
                if p['status'] not in ('running','queued'):
                    assert p['status'] == status, (p['status'],p['result'])
                    return p
                time.sleep(.1)
            raise AssertionError('Timed out waiting for plan '+pid)

        def decide(p, code=200, action='approve'):
            return call(w+'/plans/'+p['id'], dict(action=action, version=p['version']), code)

        with s.run():
            s.api('/auth/setup', owner, admin=True)
            owner_cookie = s.cookie
            assert call('')['spaces'][0]['id'] == 'personal'
            other = subprocess.run([BINARY, '--config', s.cfg], capture_output=True, timeout=8)
            assert other.returncode and b'already in use' in other.stderr
            for u in (operator,reviewer):
                s.api('/auth/users',dict(u, action='create',role='viewer',workspace_only=True),admin=True)
            w, w2 = ['/'+call('',dict(name=n, organization='Fixture'))['id'] for n in ('alpha','beta')]
            g, excluded, g2 = [call(space+'/groups',dict(name=name,project='fixture',environment='test'))['id']
                               for space,name in ((w,'test'),(w,'other'),(w2,'second'))]
            plan_perm=['inventory.read','monitor.read','plan.create','plan.read','events.read']
            call(w+'/roles',dict(name='check',permissions=plan_perm))
            call(w+'/roles',dict(name='unsafe',permissions=['keys.manage']),403)
            invite = call(w+'/members',dict(action='invite',username=operator['username'],role='check',group_ids=[g]))['token']
            call(w+'/members',dict(action='add',username=reviewer['username'],role='admin'))
            reader = login(reviewer)
            call('/join',dict(token=invite),403)
            op = login(operator)
            assert call('')['workspace_only'] and not call('')['spaces']
            assert call('/join',dict(token=invite))['id'] == w[1:]
            call('/join',dict(token=invite),403)
            call(w2,code=403)
            call('/personal',code=403)
            call(w+'/members',dict(action='update',username=operator['username'],role='admin'),403)
            for route in ('/monitor/fleet?cached=true','/hosts','/ops/history','/clients','/projects/catalog'):
                s.api(route,admin=True,status=403)
            assert len(call(w)['groups'])==1 and call(w)['members']==[]
            s.cookie=owner_cookie
            host, fp=stack.enter_context(fixture(s,responder))
            resource=call(w+'/resources',dict(group_id=g,kind='host',external_id=host))['id']
            opts=dict(name='ssh',days=1,scopes=['monitor','diagnose'],host_ids=[host],password=owner['password'])
            k=s.api('/clients',opts,admin=True)
            binding=dict(resource_id=resource,key_id=k['id'])
            call(w+'/bindings',binding,423)
            s.api('/clients/'+k['id']+'/unattended',dict(action='grant',host_id=host,fingerprint=fp,password=owner['password']),admin=True)
            call(w+'/bindings',binding)
            call(w+'/services',dict(name='wrong',group_ids=[g2]),403)
            service=call(w+'/services',dict(name='robot',group_ids=[g],permissions=plan_perm))['id']
            scope=dict(service_id=service,group_ids=[g],permissions=plan_perm,name='ai')
            call(w+'/keys',scope,403)
            sk=call(w+'/keys',dict(scope,host_ids=[host]))
            read=call(w+'/keys',dict(scope,permissions=['inventory.read','monitor.read']))
            token=sk['token']
            call(w2,code=403,token=token)
            call(w+'/keys',dict(id=sk['id'],action='rotate'),403,token)
            call(w+'/audit',code=403,token=token)
            call(w+'/monitor',code=401,token='ows_'+'a'*43)
            assert call(w+'/monitor',token=token)['hosts'][0]['host_id']==host
            assert call(w+'/resources',token=token)['items'][0]['id']==resource
            assert not call(w,token=token)['keys']
            # Workspace tokens authenticate for cloud and GitHub tools only.
            denied = s.api('/client/tools/hosts_list', {}, token=token, status=403)
            assert denied['code'] == 'CLIENT_SCOPE' and host not in json.dumps(denied)
            s.api('/clients',token=token,status=401)
            first=call(w+'/resources',token=read['token'])
            def asset(name,group=g):
                return call(w+'/resources',dict(kind='service',name=name,external_id=name,group_id=group))['id']
            app=asset('demo')
            asset('invisible',excluded)
            delta=call(w+'/resources?cursor='+str(first['cursor']),token=read['token'])
            assert [r['id'] for r in delta['items']]==[app]
            assert len(call(w+'/resources',token=token)['items'])==1
            s.cookie=op
            assert len(call(w+'/resources')['items'])==2
            params=dict(request_id='test1',action='desired',targets=[app],config=dict(replicas=3))
            p=call(w+'/plans',params)
            assert call(w+'/plans',params)['id']==p['id']
            call(w+'/plans',dict(params,config=dict(replicas=4)),409)
            decide(p,403)
            s.cookie=owner_cookie
            call(w+'/plans/'+p['id'],dict(action='approve',version='bad'),409)
            decide(p)
            assert poll(p['id'])['result']['verified']
            assert call(w+'/versions/'+app)['items'][0]['config']['replicas']==3
            s.cookie=op
            rollback=call(w+'/plans',dict(params,action='rollback',request_id='undo',config={}))
            s.cookie=owner_cookie
            decide(rollback)
            poll(rollback['id'])
            assert call(w+'/versions/'+app)['items'][0]['config']=={}
            policy=dict(approvals=2,production_approvals=2,max_batch=2,window_start=0,window_end=24)
            call(w+'/policy',policy)
            s.cookie=op
            change=call(w+'/plans',dict(params,request_id='two'))
            s.cookie=owner_cookie
            assert decide(change)['status']=='pending_approval'
            decide(change,409)
            s.cookie=reader
            decide(change)
            poll(change['id'])
            s.cookie=owner_cookie
            call(w+'/policy',dict(policy,approvals=1))
            s.cookie=op
            stale=call(w+'/plans',dict(params,request_id='stale'))
            s.cookie=owner_cookie
            call(w+'/resources',dict(id=app,name='renamed',version=4))
            decide(stale,409)
            decide(stale,action='cancel')
            call(w+'/resources',dict(id=app,name='stale',version=4),409)
            s.cookie=reader
            issuer_key=call(w+'/keys',dict(scope,permissions=['inventory.read']))['token']
            call(w+'/resources',token=issuer_key)
            s.cookie=owner_cookie
            call(w+'/members',dict(action='disable',username=reviewer['username']))
            call(w+'/resources',token=issuer_key,code=401)
            call(w+'/members',dict(action='enable',username=reviewer['username']))
            call(w+'/resources',token=issuer_key,code=401)
            call(w2+'/members',dict(action='add',username=operator['username'],role='viewer',group_ids=[g2]))
            call(w+'/members',dict(action='disable',username=operator['username']))
            s.cookie=op
            call(w,code=403)
            assert call(w2)["role"]=="viewer" and len(call("")["spaces"])==1
            s.cookie=owner_cookie
            flow=dict(action='create',name='daily SSH',targets=[resource],check='cpu',condition='timer',interval_secs=86400)
            fid=call(w+'/workflows',flow)['id']
            planid=call(w+'/workflows',dict(action='run',id=fid))['plan_id']
            call(w+'/workflows',dict(action='run',id=fid),409)
            call(w+'/workflows',dict(action='disable',id=fid))
            poll(planid,status='cancelled')
            # A failed sample would legitimately open an incident and propose another plan.
            current = s.api('/monitor/fleet?refresh=true', admin=True)['hosts'][0]
            assert current['collection_status'] == 'online'
            fid=call(w+'/workflows',dict(flow,condition='incident'))['id']
            assert call(w+'/workflows',dict(action='run',id=fid))['status']=='no_new_incident'
            call(w+'/workflows',dict(action='disable',id=fid))
            assert not seen
            rotated=call(w+'/keys',dict(action='rotate',id=read['id'],overlap_secs=120))
            for t in [read['token'],rotated['token']]:
                assert call(w+'/resources',token=t)['items']
            call(w+'/keys',dict(action='revoke',id=read['id']))
            for t in [read['token'],rotated['token']]:
                call(w+'/resources',token=t,code=401)
            audit=call(w+'/audit?export=true&limit=500')
            assert audit['head']==audit['items'][-1]['digest']
            assert all(x['previous']==y['digest'] for x,y in zip(audit['items'][1:],audit['items']))
            assert token not in json.dumps([call(w),audit,call(w+'/events')])
            archive=home/'audit.jsonl'
            archive.write_text(json.dumps(audit)+'\n')
            verify=[BINARY,'--config',s.cfg,'--verify-audit',archive,audit['head']]
            subprocess.run(verify,check=True)
            audit['items'][0]['result']='edited'
            archive.write_text(json.dumps(audit)+'\n')
            assert subprocess.run(verify,capture_output=True).returncode
            assert s.api('/clients/metrics',admin=True)['http']['recent']>0
            s.api('/ops/run/backup',{},admin=True)
            for _ in range(75):
                snapshots=list((data/'backups').glob('*.ops'))
                if snapshots:
                    break
                time.sleep(.1)
            assert snapshots
            s.api('/auth/logout',{},admin=True)
            request=dict(request_id='loopback',action='diagnose',targets=[resource],config=dict(check='cpu'))
            task=call(w+'/plans',request,token=token)
        print('Web and key isolation, invite replay, dynamic scope, two-person approval, conflict and rollback OK')
        with s.run():
            assert call(w+'/resources',token=token)['items']
            login(reviewer)
            assert not s.api('/auth/status',admin=True)['vault_unlocked']
            decide(task)
            report=poll(task['id'],token)
            assert report['result']['steps'][0]['result']['exit_code']==0
            assert 'private fixture' not in json.dumps(report)
            assert call(w+'/plans',request,token=token)['id']==task['id']
            assert len(seen)==1,len(seen)
            call(w+'/services',dict(id=service,action='disable'))
            call(w,token=token,code=401)
        with sqlite3.connect(data/'aegis.db') as db:
            db.execute("UPDATE ws_plans SET status='running' WHERE id=?",(task['id'],))
            try:
                db.execute("UPDATE ws_audit SET result='tamper'")
            except sqlite3.IntegrityError:
                pass
            else:
                raise AssertionError('Audit was mutable')
        with s.run():
            login(owner)
            poll(task['id'],status='unknown')
            assert len(seen)==1
        print('Team SSH delegation after logout and restart, disabled key, unknown completion without replay OK')
        restore=home/'restore'
        restore.mkdir()
        copy=Service(restore)
        with copy.cfg.open('a') as f:
            f.write(config)
        args=[BINARY,'--config',copy.cfg,'--restore',snapshots[0],restore/'aegis.db']
        subprocess.run(args,check=True)
        assert subprocess.run(args,capture_output=True).returncode
        with copy.run():
            assert copy.api('/auth/login/start',owner,admin=True)['authenticated']
            assert copy.api('/workspaces'+w+'/resources',token=token)['items'][0]['id']==resource
            assert copy.api('/client/tools/server_diagnose',dict(host_id=host,check='cpu'),token=k['token'])['exit_code']==0
        assert token.encode() not in (data/'aegis.db').read_bytes()
        print('Encrypted restore to new data directory, original credentials, service grant and key OK')


if __name__=='__main__':
    test()
