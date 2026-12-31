"""Dependency-free live collector acceptance tests; never connects outside loopback."""
import json, os, pathlib, re, subprocess, tempfile, time, urllib.request, urllib.error, uuid
ROOT = pathlib.Path(__file__).resolve().parents[1]
JARS = ROOT / "target/local"
INGEST, READ = "synthetic-ingest-token-only", "synthetic-reader-token-only"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
checks = 0
def request(port, path, token=None, body=None, method=None, extra=None):
    headers = dict(extra or {})
    if token is not None: headers["Authorization"] = "Bearer " + token
    if body is not None: headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=body, headers=headers, method=method)
    try:
        with opener.open(req, timeout=5) as response: return response.status, response.read(), response.headers
    except urllib.error.HTTPError as exc: return exc.code, exc.read(), exc.headers
def expect(condition, description):
    global checks
    if not condition: raise AssertionError(description)
    checks += 1
    print("PASS:", description, flush=True)
def stop(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try: process.wait(timeout=5)
        except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=5)
def snapshot(port): return json.loads(request(port,"/api/v1/instances",READ)[1])["instances"]
def sample(identifier=None):
    return dict(schemaVersion=1, instanceId=identifier or str(uuid.uuid4()),
                timestampEpochMs=int(time.time()*1000), uptimeMs=10, heapUsedBytes=100,
                heapCommittedBytes=200, heapMaxBytes=1000, liveThreads=5, gcCollections=2,
                gcCollectionTimeMs=4, processCpuTimeNs=10000)
def post(port, m, token=INGEST): return request(port,"/api/v1/metrics",token,json.dumps(m).encode())[0]
def main():
    global checks
    collector = workload = None
    with tempfile.TemporaryFile() as log:
        try:
            env = dict(os.environ, OPENVEYRA_PORT="0", OPENVEYRA_INGEST_TOKEN=INGEST, OPENVEYRA_READ_TOKEN=READ)
            collector = subprocess.Popen(["java","-jar",str(JARS/"collector.jar")],env=env,stdout=log,stderr=log)
            port = None
            for _ in range(100):
                time.sleep(.1); log.seek(0); content=log.read().decode(errors="replace")
                match=re.search(r"listening on http://127\.0\.0\.1:(\d+)",content)
                if match: port=int(match.group(1)); break
                if collector.poll() is not None: raise AssertionError(content)
            expect(port is not None, "collector startup")
            expect(request(port,"/health")[0]==200,"health endpoint")
            status, html, headers = request(port,"/")
            expect(status==200 and b"JVM Console" in html and "Content-Security-Policy" in headers,"dashboard served with CSP")
            expect(request(port,"/app.js")[0]==200 and request(port,"/style.css")[0]==200,"dashboard assets served")
            expect(request(port,"/api/v1/instances")[0]==401,"read requires bearer token")
            expect(request(port,"/api/v1/instances",INGEST)[0]==401,"ingest token cannot read")
            expect(post(port,sample(),READ)==401,"read token cannot ingest")
            expect(snapshot(port)==[],"empty initial inventory")
            scrape_path="/api/v1/metrics/prometheus"
            expect(request(port,scrape_path)[0]==401,"scrape requires read token")
            expect(request(port,scrape_path,INGEST)[0]==401,"ingest credential cannot scrape")
            status, body, headers=request(port,scrape_path,READ)
            expect(status==200 and b"openveyra_fleet_instances 0\n" in body
                   and "version=0.0.4" in headers["Content-Type"],"empty authenticated metrics exposition")
            expect(request(port,"/api/v1/metrics",INGEST,b"{}")[0]==400,"reject malformed schema")
            expect(request(port,"/api/v1/metrics",INGEST,b"x"*4097)[0]==413,"reject oversized request")
            expect(request(port,"/api/v1/metrics",INGEST,b"{}",extra={"Content-Type":"text/plain"})[0]==415,"reject invalid media type")
            expect(request(port,"/api/v1/instances",READ,extra={"Origin":"https://untrusted.example"})[0]==403,"reject cross-origin access")
            expect(request(port,"/health",extra={"Host":"untrusted.example"})[0]==403,"reject invalid Host")
            expect(request(port,"/api/v1/metrics",INGEST)[0]==405,"method guard")
            expect(request(port,"/not-an-endpoint")[0]==404,"not found")
            duplicate=json.dumps(sample())[:-1]+',"schemaVersion":1}'
            expect(request(port,"/api/v1/metrics",INGEST,duplicate.encode())[0]==400,"reject duplicate keys")
            bad=sample(); bad["heapUsedBytes"]=-1
            expect(post(port,bad)==400,"reject negative metrics")
            bad=sample(); bad["heapUsedBytes"]=999
            expect(post(port,bad)==400,"reject inconsistent heap")
            bad=sample(); bad["schemaVersion"]=2
            expect(post(port,bad)==400,"reject unknown schema version")
            bad=sample(); bad["instanceId"]="00000000-0000-0000-0000-00000000000x"
            expect(post(port,bad)==400,"reject malformed UUID")
            agent_env=dict(os.environ, OPENVEYRA_ENDPOINT=f"http://127.0.0.1:{port}/api/v1/metrics", OPENVEYRA_TOKEN=INGEST, OPENVEYRA_INTERVAL_SECONDS="1")
            workload=subprocess.Popen(["java","-Xmx128m",f"-javaagent:{JARS/'agent.jar'}","-jar",str(JARS/"demo.jar")],env=agent_env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            actual=[]
            for _ in range(100):
                actual=snapshot(port)
                if actual and len(actual[0]["history"])>=2: break
                time.sleep(.1)
            expect(len(actual)==1 and len(actual[0]["history"])>=2,"real agent -> collector -> authenticated read API")
            expect(actual[0]["latest"]["heapMaxBytes"]>0 and actual[0]["latest"]["liveThreads"]>0,"real heap and thread telemetry")
            expect(actual[0]["history"][1]["receivedAtEpochMs"]>=actual[0]["history"][0]["receivedAtEpochMs"],"ordered history")
            expect(INGEST not in json.dumps(actual) and READ not in json.dumps(actual),"tokens not present in telemetry")
            stop(workload); workload=None
            item=sample()
            for _ in range(65): assert post(port,item)==204
            data=snapshot(port)
            expect(len([i for i in data if i["latest"]["instanceId"]==item["instanceId"]][0]["history"])==60,"bounded per-instance history")
            status, body, headers=request(port,scrape_path,READ)
            expected_threads=sum(i["latest"]["liveThreads"] for i in data)
            expect(status==200 and f"openveyra_fleet_live_threads {expected_threads}\n".encode() in body
                   and f"openveyra_fleet_instances {len(data)}\n".encode() in body
                   and all(i["latest"]["instanceId"].encode() not in body for i in data)
                   and INGEST.encode() not in body and READ.encode() not in body,
                   "scrape counts latest sample per instance with no identities or credentials")
            for _ in range(62): assert post(port,sample())==204
            expect(len(snapshot(port))==64,"bounded fleet inventory")
            expect(post(port,sample())==429,"reject new instance above capacity")
            print(f"{checks} end-to-end checks passed.",flush=True)
        finally:
            stop(workload); stop(collector)
if __name__=="__main__": main()
