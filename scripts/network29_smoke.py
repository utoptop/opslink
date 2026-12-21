"""Network diagnostics regression on Docker Desktop only.

Requires the local python:3.13-alpine image and openssl. A throwaway,
internal network has two containers and no external route or exposed ports.
The DNS, TCP, TLS and HEAD requests are real. By default, ICMP/path
parsing uses fixtures and neither container can open raw sockets.

Optional real two-packet Ping and MTR checks to the other container only
(prepare the trusted local client image before running the offline test):

    docker --context desktop-linux build -t opslink-test:icmp - <<'EOF'
    FROM python:3.13-alpine
    RUN apk add --no-cache iputils-ping mtr
    EOF
    python3 scripts/network29_smoke.py --icmp-image opslink-test:icmp
"""

import argparse
import json
from pathlib import Path
import secrets
import subprocess
import tempfile


IMAGE = "python:3.13-alpine"
ENGINE = ["docker", "--context", "desktop-linux"]
SOURCE = (Path(__file__).resolve().parents[1] / "src/api/client_api/probe.py").read_text()
SERVER = r"""
import http.server, os, ssl, socket, threading, time
class Reply(http.server.BaseHTTPRequestHandler):
    def handle(self):
        # A TLS-only probe closes immediately after verifying the certificate.
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError):
            pass
    def do_HEAD(self):
        self.send_response(204 if self.path == '/' else 404)
        self.end_headers()
    def log_message(self, *_):
        pass
class IPv6(http.server.ThreadingHTTPServer):
    address_family=socket.AF_INET6
    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()
os.umask(0o077)
with open('/tmp/server.pem','w') as f:
    f.write(cert + key)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('/tmp/server.pem')
os.unlink('/tmp/server.pem')
for http,addr in [(http.server.ThreadingHTTPServer,'0.0.0.0'),(IPv6,'::')]:
    for port in [8080,8443]:
        s=http((addr,port),Reply)
        if port==8443:
            s.socket=ctx.wrap_socket(s.socket, server_side=True)
        threading.Thread(target=s.serve_forever,daemon=True).start()
print("ready",flush=True)
time.sleep(90)
"""
CLIENT = r"""
import contextlib, io, ipaddress, json, os, subprocess, sys
from unittest.mock import patch

def probe(action, port=8080, family=4, host='fixture', canned=None):
    argv=['probe.py',action,host,str(port),str(family),'2']
    if canned is None:
        raw=subprocess.run([sys.executable,'-I','-B','-S','-',*argv[1:]],input=source,
                           capture_output=True,text=True,timeout=18,check=True)
        result=json.loads(raw.stdout)
    else:
        buf=io.StringIO()
        with contextlib.redirect_stdout(buf),patch.object(sys,'argv',argv),patch.object(subprocess,'run') as runner:
            if isinstance(canned,Exception): runner.side_effect=canned
            else: runner.return_value.stdout=canned
            exec(compile(source,'probe.py','exec'),{'__name__':'__main__'})
            runner.assert_called_once()
        import signal
        signal.alarm(0)
        result=json.loads(buf.getvalue())
    assert result["total_ms"]>=0 and result["probe"]==action
    return result

bad=probe("tls",8443)
assert bad["ok"] is False and bad["verified"] is False and bad["error"]=="SSLCertVerificationError",bad
print("Untrusted self-signed certificate rejected")
with open("/tmp/ca.pem","w") as f:
    f.write(cert)
os.environ["SSL_CERT_FILE"]="/tmp/ca.pem"
bad=probe("https",8443,host="wrongname")
assert not bad["ok"] and not bad["verified"],bad
print("Wrong hostname rejected")
for family in [4,6]:
    dns=probe("dns",family=family)
    assert dns["record_type"]==("A" if family==4 else "AAAA")
    assert dns["ok"] and dns["dns_status"]=="resolved" and dns["dns_ms"]>=0
    ip=dns["records"][0]
    assert ipaddress.ip_address(ip).version==family
    tcp=probe("tcp",family=family)
    assert tcp["ok"] and tcp["connection_success_pct"]==100 and tcp["tcp_ms"]>=0
    for action,port in [("tls",8443),("http",8080),("https",8443)]:
        v=probe(action,port,family)
        assert v["ok"] and v["tcp_ms"]>=0,v
        if port==8443:
            assert v["verified"] and v["not_after"] and v["not_before"] and v["tls_ms"]>=0
        if action.startswith("http"):
            assert v["http_status"]==204 and v["total_ms"]>=v["ttfb_ms"]>=0
    print("IPv%d DNS, TCP, TLS certificate, HTTP and HTTPS HEAD/timing OK" % family)
    if live_icmp:
        p=probe("ping",family=family)
        assert p["ok"] and p["loss_pct"]==0 and p["records"]==[ip],p
        assert 0<=p["min_ms"]<=p["avg_ms"]<=p["max_ms"] and p["deviation_ms"]>=0,p
        m=probe("mtr",family=family)
        assert m["ok"] and m["responding_hops"]==1 and m["destination_loss_pct"]==0,m
        assert len(m["hops"])==1 and m["hops"][0]["address"]==ip and m["hops"][0]["avg_ms"]>=0,m
        print("IPv%d live Ping avg %.3f ms, MTR one hop avg %.3f ms, both 0%% loss" %
              (family,p["avg_ms"],m["hops"][0]["avg_ms"]))
blocked=probe('tcp',host='127.0.0.1')
assert not blocked['ok'] and blocked['error']=='PermissionError'
print("Loopback destination rejected")
assert probe("ping",canned=subprocess.TimeoutExpired('ping',10))["error"]=="TimeoutExpired"
assert probe("mtr",canned=FileNotFoundError())["error"]=="FileNotFoundError"
stalled=source.replace("signal.alarm(14)","signal.alarm(1); time.sleep(5)")
r=subprocess.run([sys.executable,'-I','-B','-S','-','dns','fixture','443','4','1'],
    input=stalled,text=True,timeout=4,capture_output=True)
assert r.returncode==124 and not r.stdout
print("Probe deadline, child timeout and missing runtime tool distinguished")
ip=probe("dns")["records"][0]
for fmt in ['mdev','stddev']:
    p=probe("ping",canned="2 packets transmitted, 2 received, 0% packet loss\nrtt min/avg/max/"+fmt+" = 0.2/0.4/0.6/0.1 ms\n")
    assert p["ok"] and p["avg_ms"]==0.4 and p["deviation_kind"]==fmt and p["deviation_ms"]==0.1,p
assert probe("ping",canned="100% packet loss")["loss_pct"]==100
t=probe("traceroute",canned="1 *\n2 "+ip+" 0.9 ms\n")
assert t["ok"] and t["responding_hops"]==1 and t["destination_loss_pct"]==0,t
t=probe("traceroute",canned="1 *\n2 *\n")
assert not t["ok"] and t["destination_loss_pct"] is None,t
m=probe("mtr",canned=json.dumps({"report":{"hubs":[{"count":1,"host":"???","Loss%":100,"Avg":0},
                                                     {"count":2,"host":ip,"Loss%":0,"Avg":0.6}]}}))
assert m["ok"] and m["responding_hops"]==1 and m["destination_loss_pct"]==0 and m["intermediate_loss_may_be_rate_limited"]
print("Ping, traceroute and MTR parser fixtures, including missing intermediate replies, OK")
"""


def docker(*args):
    return subprocess.check_output([*ENGINE, *args], timeout=15, text=True).strip()


def check(icmp_image=None):
    if icmp_image is not None and (not icmp_image or icmp_image.startswith("-")):
        raise ValueError("Expected a local client image name")
    label = "opslink-net29-" + secrets.token_hex(6)
    with tempfile.TemporaryDirectory() as temp:
        cert = Path(temp) / "cert.pem"
        key = Path(temp) / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=fixture", "-addext", "subjectAltName=DNS:fixture",
                        "-keyout", key, "-out", cert], check=True, capture_output=True)
        ca = "cert=" + repr(cert.read_text()) + "\n"
        setup = ca + "key=" + repr(key.read_text()) + "\n"
    network = docker("network", "create", "--internal", "--ipv6", label)
    command = [*ENGINE, "run", "--pull=never", "--rm", "-i", "--network", label, "--read-only",
               "--tmpfs", "/tmp:rw,mode=1777,size=4m", "--memory=80m", "--cap-drop=ALL",
               "--security-opt=no-new-privileges"]
    py = ["python3", "-I", "-B", "-u", "-"]
    # Keep NET_RAW confined to the opt-in test client on the internal network.
    client = ["--user=0:0", "--cap-add=NET_RAW", icmp_image] if icmp_image else ["--user=65532:65532", IMAGE]
    try:
        with subprocess.Popen([*command, "--name", label, "--network-alias=fixture",
                               "--network-alias=wrongname", "--user=65532:65532", IMAGE, *py],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as server:
            try:
                server.stdin.write(setup + SERVER)
                server.stdin.close()
                assert server.stdout.readline().strip() == "ready"
                flags = f"live_icmp={bool(icmp_image)}\n"
                subprocess.run([*command, *client, *py], input=ca+flags+"source="+json.dumps(SOURCE)+"\n"+CLIENT,
                               check=True, timeout=55, text=True)
            finally:
                if server.poll() is None:
                    docker("stop", "-t", "1", label)
    finally:
        docker("network", "rm", network)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--icmp-image", help="Local trusted Python image with iputils-ping and JSON-capable mtr")
    check(parser.parse_args().icmp_image)
