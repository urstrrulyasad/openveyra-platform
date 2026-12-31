"""Synthetic OIDC access tokens, real signature validation, TLS, and tenant isolation against PostgreSQL."""
import base64, http.server, json, os, pathlib, socket, ssl, subprocess, tempfile, threading, time, urllib.request, urllib.error, uuid
from e2e import expect, sample, stop
ROOT=pathlib.Path(__file__).resolve().parents[1]
def b64(data):return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
def packed(value):return b64(json.dumps(value,separators=(",",":")).encode())
def command(*args,data=None):return subprocess.run(args,input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True).stdout
def port():
    with socket.socket() as s:s.bind(("127.0.0.1",0));return s.getsockname()[1]
def main():
    child=None
    with tempfile.TemporaryDirectory() as tmp:
        key=str(pathlib.Path(tmp)/"jwt.pem");cert=str(pathlib.Path(tmp)/"tls.crt");tlskey=str(pathlib.Path(tmp)/"tls.key");store=str(pathlib.Path(tmp)/"tls.p12")
        command("openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",key)
        modulus=bytes.fromhex(command("openssl","rsa","-in",key,"-noout","-modulus").decode().strip().split("=")[1])
        jwks=json.dumps({"keys":[{"kty":"RSA","kid":"fixture","alg":"RS256","use":"sig","n":b64(modulus),"e":"AQAB"}]}).encode()
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path!="/jwks":self.send_error(404);return
                self.send_response(200);self.send_header("Content-Type","application/json");self.end_headers();self.wfile.write(jwks)
            def log_message(self,*args):pass
        server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler);threading.Thread(target=server.serve_forever,daemon=True).start()
        issuer=f"http://127.0.0.1:{server.server_port}"
        def token(tenant,scope,**override):
            claims=dict(iss=issuer,sub="synthetic",aud=["openveyra-test"],iat=int(time.time()),exp=int(time.time())+300,tenant=tenant,scope=scope);claims.update(override)
            unsigned=packed({"alg":"RS256","kid":"fixture","typ":"JWT"})+"."+packed(claims)
            return unsigned+"."+b64(command("openssl","dgst","-sha256","-sign",key,data=unsigned.encode()))
        try:
            command("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost","-keyout",tlskey,"-out",cert)
            command("openssl","pkcs12","-export","-in",cert,"-inkey",tlskey,"-out",store,"-passout","pass:synthetic-ci-only")
            p=port();origin=f"https://localhost:{p}"
            env=dict(os.environ,OPENVEYRA_PORT=str(p),OPENVEYRA_OIDC_ISSUER=issuer,OPENVEYRA_OIDC_JWKS_URI=issuer+"/jwks",OPENVEYRA_OIDC_AUDIENCE="openveyra-test",OPENVEYRA_OIDC_TENANTS="alpha,beta",OPENVEYRA_OIDC_ALLOW_LOOPBACK_HTTP="true",OPENVEYRA_PUBLIC_ORIGIN=origin,SERVER_SSL_ENABLED="true",SERVER_SSL_KEY_STORE="file:"+store,SERVER_SSL_KEY_STORE_PASSWORD="synthetic-ci-only",SERVER_SSL_KEY_STORE_TYPE="PKCS12")
            child=subprocess.Popen(["java","-jar",str(ROOT/"enterprise/target/openveyra-enterprise-0.1.0-SNAPSHOT.jar")],env=env)
            context=ssl.create_default_context(cafile=cert)
            opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))
            def request(path,t=None,body=None,extra=None):
                headers=dict(extra or {})
                if t:headers["Authorization"]="Bearer "+t
                if body:headers["Content-Type"]="application/json"
                req=urllib.request.Request(origin+path,headers=headers,data=json.dumps(body).encode() if body else None)
                try:
                    with opener.open(req,timeout=5) as r:return r.status,r.read(),r.headers
                except urllib.error.HTTPError as e:return e.code,e.read(),e.headers
            for _ in range(160):
                try:
                    if request("/health")[0]==200:break
                except OSError:pass
                if child.poll() is not None:raise RuntimeError("Collector exited")
                time.sleep(.25)
            else:raise RuntimeError("TLS server failed to start")
            a_read=token("alpha","openveyra.read");a_write=token("alpha","openveyra.ingest")
            b_read=token("beta","openveyra.read");b_write=token("beta","openveyra.ingest")
            expect(request("/health")[2].get("Strict-Transport-Security") is not None,"trusted TLS and HSTS")
            expect(request("/api/v1/instances")[0]==401,"JWT required")
            expect(request("/api/v1/instances",token("alpha","openveyra.read",aud=["wrong"]))[0]==401,"wrong audience rejected")
            expect(request("/api/v1/instances",token("alpha","openveyra.read",iss="https://untrusted.example"))[0]==401,"wrong issuer rejected")
            expect(request("/api/v1/instances",token("alpha","openveyra.read",exp=int(time.time())-120))[0]==401,"expired token rejected")
            expect(request("/api/v1/instances",token("unknown","openveyra.read"))[0]==401,"unknown tenant rejected")
            expect(request("/api/v1/instances",a_write)[0]==401,"ingest scope cannot read")
            expect(request("/api/v1/metrics",a_read,sample())[0]==401,"read scope cannot ingest")
            split=a_read.split(".");split[2]=("A" if split[2][0]!="A" else "B")+split[2][1:]
            expect(request("/api/v1/instances",".".join(split))[0]==401,"invalid signature rejected")
            identifier=str(uuid.uuid4());a=sample(identifier);b=sample(identifier);b["liveThreads"]=99
            expect(request("/api/v1/metrics",a_write,a)[0]==204,"alpha ingest")
            expect(request("/api/v1/metrics",b_write,b)[0]==204,"beta ingest with same UUID")
            alpha=json.loads(request("/api/v1/instances",a_read)[1])["instances"];beta=json.loads(request("/api/v1/instances",b_read)[1])["instances"]
            expect(len(alpha)==1 and alpha[0]["latest"]["liveThreads"]==5,"alpha isolated")
            expect(len(beta)==1 and beta[0]["latest"]["liveThreads"]==99,"beta isolated")
            expect(request("/api/v1/instances",a_read,extra={"Origin":"https://untrusted.example"})[0]==403,"cross origin rejected")
            diagnostic="/api/v1/platform/diagnostics/"+identifier+"/thread-analysis"
            expect(request(diagnostic)[0]==401,"diagnostics require JWT")
            expect(request(diagnostic,a_write)[0]==401,"ingest scope cannot run diagnostics")
            ar=json.loads(request(diagnostic,a_read)[1])
            br=json.loads(request(diagnostic,b_read)[1])
            expect(ar["succeeded"] and br["succeeded"]
                   and ar["reports"][0]["metrics"]["liveThreads"]==5
                   and br["reports"][0]["metrics"]["liveThreads"]==99,
                   "diagnostic results isolated by authenticated tenant")
            expect(request("/api/v1/platform/diagnostics/"+str(uuid.uuid4())+"/thread-analysis",a_read)[0]==404,
                   "unavailable instance refused")
            expect(request("/api/v1/platform/diagnostics/"+identifier+"/EXEC_SHELL",b_read)[0]==400,
                   "unregistered action refused")
            scrape_path="/api/v1/metrics/prometheus"
            expect(request(scrape_path,a_write)[0]==401,"OIDC ingest scope cannot scrape")
            a_status,a_metrics,_=request(scrape_path,a_read)
            b_status,b_metrics,_=request(scrape_path,b_read)
            expect(a_status==200 and b_status==200
                   and b"openveyra_fleet_live_threads 5\n" in a_metrics
                   and b"openveyra_fleet_live_threads 99\n" in b_metrics
                   and identifier.encode() not in a_metrics and identifier.encode() not in b_metrics,
                   "OIDC scrape remains tenant isolated with no identities")
            print("OIDC/TLS acceptance checks including tenant-scoped agent execution passed")
        finally:stop(child);server.shutdown();server.server_close()
if __name__=="__main__":main()
