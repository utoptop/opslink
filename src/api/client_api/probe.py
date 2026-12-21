"""Fixed low-volume path check. Destination comes from the authenticated inventory."""
import ipaddress, json, os, re, shutil, signal, socket, ssl, statistics, subprocess, sys, time
from contextlib import ExitStack

probe, host, port, family, count = sys.argv[1:]
port, count = int(port), int(count)
af = socket.AF_INET6 if family == '6' else socket.AF_INET
out = {'probe':probe,'port':port,'family':'ipv'+family,'ok':False}
def elapsed(t):
    return round((time.monotonic()-t)*1000,3)
def run(cmd):
    if not shutil.which(cmd[0]):
        raise FileNotFoundError(cmd[0])
    return subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=10, text=True, errors='replace',env=dict(os.environ, LC_ALL='C')).stdout[:16384]
def check():
    signal.signal(signal.SIGALRM,lambda *_:sys.exit(124))
    signal.alarm(14)
    t=time.monotonic()
    out['record_type']='AAAA' if af==socket.AF_INET6 else 'A'
    try:
        records=socket.getaddrinfo(host,port,af,socket.SOCK_STREAM)
    except socket.gaierror as e:
        out.update(dns_status='not_found' if e.errno==socket.EAI_NONAME else 'unavailable',dns_ms=elapsed(t))
        raise
    out.update(dns_status='resolved',dns_ms=elapsed(t),records=sorted(set(r[4][0] for r in records))[:8])
    if probe=='dns':
        out['ok']=True
        return
    addr=records[0][4]
    ip=ipaddress.ip_address(addr[0])
    ip=getattr(ip,'ipv4_mapped',None) or ip
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved or str(ip)=='255.255.255.255':
        raise PermissionError()
    if probe=='ping':
        cmd=['ping6'] if sys.platform=='darwin' and family=='6' else ['ping'] if sys.platform=='darwin' else ['ping','-'+family]
        data=run(cmd+['-n','-c',str(count),str(ip)])
        loss=re.search(r'([\d.]+)% packet loss',data)
        rtt=re.search(r'=\s*([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)',data)
        if not loss: raise RuntimeError()
        out.update(ok=bool(rtt),loss_pct=float(loss[1]))
        if rtt:
            out.update(zip(['min_ms','avg_ms','max_ms','deviation_ms'],map(float,rtt.groups())))
            out['deviation_kind']='mdev' if 'mdev' in data else 'stddev'
    elif probe in ('traceroute','mtr'):
        hops=[]
        if probe=='mtr':
            rows=json.loads(run(['mtr','-'+family,'-n','-j','-c',str(count),'-m','12',str(ip)]))['report']['hubs']
            for row in rows[:12]:
                hops.append(dict(hop=row['count'],address=row['host'],loss_pct=row['Loss%'],avg_ms=row['Avg']))
        else:
            cmd=['traceroute'+('6' if family=='6' else '')] if sys.platform=='darwin' else ['traceroute','-'+family]
            data=run(cmd+['-n','-m','8','-q','1','-w','1',str(ip)])
            for line in data.splitlines():
                m=re.match(r'^\s*(\d+)\s+([a-fA-F0-9:.]+|\*)\s*([\d.]*)',line)
                if m: hops.append(dict(hop=int(m[1]),address=m[2],avg_ms=float(m[3]) if m[3] else None,loss_pct=100 if m[2]=='*' else 0))
        reached=bool(hops and hops[-1]['address']==str(ip))
        out.update(ok=reached,hops=hops,responding_hops=sum(h['address'] not in ('*','???') for h in hops),
            destination_loss_pct=hops[-1]['loss_pct'] if reached else None,intermediate_loss_may_be_rate_limited=True)
    else:
        attempts=count if probe=='tcp' else 1
        times=[]
        for _ in range(attempts):
            with ExitStack() as stack:
                sock=stack.enter_context(socket.socket(af,socket.SOCK_STREAM))
                sock.settimeout(2)
                start=time.monotonic()
                try: sock.connect(addr)
                except OSError as e:
                    out['error']=type(e).__name__
                    continue
                times.append(elapsed(start))
                out['tcp_ms']=times[-1]
                if probe in ('tls','https'):
                    now=time.monotonic()
                    out['verified']=False
                    sock=stack.enter_context(ssl.create_default_context().wrap_socket(sock,server_hostname=host))
                    cert=sock.getpeercert()
                    out.update(tls_ms=elapsed(now),verified=True,not_before=cert['notBefore'],not_after=cert['notAfter'])
                if probe in ('http','https'):
                    domain='['+host+']' if ':' in host else host
                    sock.sendall(('HEAD / HTTP/1.1\r\nHost: '+domain+':'+str(port)+'\r\nConnection: close\r\n\r\n').encode('ascii'))
                    buf=sock.recv(1)
                    out['ttfb_ms']=elapsed(t)
                    while b'\n' not in buf and len(buf)<512:
                        more=sock.recv(128)
                        if not more: break
                        buf+=more
                    status=re.match(rb'^HTTP/1\.[01] ([1-5][0-9]{2})(?:[ \r\n]|$)',buf)
                    if not status: raise ValueError('Invalid HTTP status')
                    out['http_status']=int(status[1])
        out.update(ok=bool(times),connection_success_pct=100*len(times)/attempts,tcp_ms=round(statistics.mean(times),3) if times else None)

begin=time.monotonic()
try:
    check()
except FileNotFoundError as exc:
    out['error'] = 'dependency_missing'
    out['missing_command'] = str(exc.filename or exc)
except Exception as exc:
    out['error'] = type(exc).__name__
finally:
    signal.alarm(0)
out['total_ms']=elapsed(begin)
print(json.dumps(out))
