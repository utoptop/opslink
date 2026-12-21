"""Benchmark only the loopback service. A separate fixture database is populated offline."""
import json
import math
from pathlib import Path
import secrets
import sqlite3
import tempfile
import time
from client_protocol_smoke import Service

def run():
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        s=Service(root)
        path='/workspaces/personal'
        with s.run():
            s.api('/auth/setup',dict(username='owner',password=secrets.token_urlsafe(24)),admin=True)
            scope=dict(name='bench',permissions=['inventory.read'],group_ids=['default'])
            service=s.api(path+'/services',scope,admin=True)['id']
            key=s.api(path+'/keys',dict(scope,service_id=service),admin=True)['token']
        with sqlite3.connect(root/'aegis.db') as c:
            c.executemany("INSERT INTO ws_resources(ws,group_id,id,external_id,name,kind) VALUES('personal','default',?1,?1,?1,'application')",
                          [(f'fixture-{i:04}',) for i in range(1000)])
        with s.run():
            def page(cursor):
                return s.api(path+'/resources?limit=100&cursor='+str(cursor),token=key)
            timings={}
            for full in (True,False):
                values=[]
                for _ in range(10 if full else 60):
                    if full:
                        cursor=0
                    start=time.perf_counter()
                    found=set()
                    while True:
                        result=page(cursor)
                        cursor=result['cursor']
                        found.update(r['id'] for r in result['items'])
                        if not result['more']:
                            break
                    assert len(found)==(1000 if full else 0)
                    values.append(round((time.perf_counter()-start)*1000,3))
                timings['full' if full else 'no_change']={'n':len(values),**{'p'+str(p):sorted(values)[math.ceil(len(values)*p/100)-1] for p in (50,95,99)}}
            print(json.dumps({'entries':1000,'page_size':100,'ms':timings,'errors':0}))
if __name__=='__main__':
    run()
