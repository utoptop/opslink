"""Exercise API lifecycle and a real channel timeout. No remote commands executed."""
import asyncio
from pathlib import Path
import secrets
import sqlite3
import tempfile
from client_benchmark import fixture, Service

def main():
    seen = []
    background = 0
    async def handler(proc):
        nonlocal background
        if '===AEGIS_MEM===' in (proc.command or ''):
            background += 1
            proc.exit(69)
            return
        seen.append(proc.command)
        await asyncio.sleep(55)
        proc.exit(0)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        user = dict(username='owner', password=secrets.token_urlsafe(32))
        s = Service(root)
        with s.run():
            s.api('/auth/setup', user, admin=True)
            with fixture(s,handler) as (host,_):
                def issue(**kwargs):
                    return s.api('/clients',dict(name='limit',days=1,host_ids=[host],
                        password=user['password'],**kwargs),admin=True)
                minimal = issue()
                expired = issue()
                active = issue(direct=True,scopes=['shell'])
                review = issue(scopes=['shell'])
                tool = '/client/tools/'
                args = dict(request_id='approved-late', host_id=host, command='fixture')
                assert s.api(tool+'server_exec',args,token=review['token'])['state']=='pending_approval'
                with sqlite3.connect(root/'aegis.db') as db:
                    db.execute('update client_keys set expires=unixepoch()-1 where id=?',[expired['id']])
                    db.execute('update client_requests set created=unixepoch()-601 where key_id=?',[review['id']])
                assert s.api(tool+'request_status',{'request_id':'approved-late'},token=review['token'])['state']=='timeout'
                s.api('/client/whoami',token=expired['token'],status=401)
                for _ in range(120):
                    who=s.api('/client/whoami',token=minimal['token'])
                    assert who['scopes']==['monitor'] and not who['direct']
                assert s.api('/client/whoami',token=minimal['token'],status=429)['code']=='CLIENT_LIMIT'
                print('Expired key denied, approval timeout, minimum default, 121st request limited; other keys unaffected')
                post=dict(args,request_id='timeout-check',command='fixture-long')
                def submit():
                    return s.api(tool+'server_exec',post,token=active['token'])
                first=submit()
                for _ in range(4):
                    result=s.api(tool+'request_wait',{'request_id':post['request_id']},token=active['token'])
                    if result['state']!='running' and result['state']!='queued':
                        break
                assert result['id']==first['id'] and result['state']=='timeout' and result['status']=='unknown', result
                assert result['result']['outcome']=='unknown'
                same=submit()
                assert same['state']=='timeout' and same['id']==first['id'], same['state']
                assert seen==['fixture-long'], [(s or '')[:45] for s in seen]
                print('30 s SSH channel timeout, unknown outcome, same ID not executed twice')
                print('User commands:', len(seen), 'independent collection attempts:', background)

if __name__=='__main__':
    main()
