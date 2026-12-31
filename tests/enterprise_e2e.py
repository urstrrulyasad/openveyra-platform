"""Run with a disposable PostgreSQL database and Maven-built enterprise JAR."""
import json, os, pathlib, socket, subprocess, tempfile, time, uuid
from e2e import request, expect, stop, sample, INGEST, READ
ROOT=pathlib.Path(__file__).resolve().parents[1]
jar=ROOT/"enterprise/target/openveyra-enterprise-0.1.0-SNAPSHOT.jar"
agent=ROOT/"target/local/agent.jar"
demo=ROOT/"target/local/demo.jar"
def port():
    with socket.socket() as s: s.bind(("127.0.0.1",0)); return s.getsockname()[1]
def launch(p,log):
    # Exercise database retention/capacity rather than the independent HTTP flood limiter.
    # Keep production defaults unchanged; the separate Shield tests cover rate enforcement.
    proc=subprocess.Popen(["java","-jar",str(jar)], env=dict(os.environ,OPENVEYRA_PORT=str(p),OPENVEYRA_INGEST_TOKEN=INGEST,OPENVEYRA_READ_TOKEN=READ,OPENVEYRA_SHIELD_MAX_RPS="1000",OPENVEYRA_TENANT_RATE_LIMIT_PER_SEC="1000",OPENVEYRA_GLOBAL_RATE_LIMIT_PER_SEC="1000"),stdout=log,stderr=log)
    for _ in range(160):
        try:
            if request(p,"/health")[0]==200: return proc
        except OSError: pass
        if proc.poll() is not None: break
        time.sleep(.25)
    stop(proc);log.seek(0);raise RuntimeError(log.read().decode(errors="replace"))
def main():
    p=port();server=child=None
    with tempfile.TemporaryFile() as log:
        try:
            server=launch(p,log)
            expect(request(p,"/")[0]==200,"Spring Boot dashboard")
            expect(request(p,"/api/v1/instances")[0]==401,"enterprise read auth")
            expect(request(p,"/api/v1/instances",INGEST)[0]==401,"enterprise role separation")
            expect(request(p,"/api/v1/metrics",READ,json.dumps(sample()).encode())[0]==401,"read token cannot ingest")
            expect(request(p,"/api/v1/metrics",INGEST,b"{}")[0]==400,"enterprise schema validation")
            expect(request(p,"/api/v1/metrics",INGEST,b"x"*4097)[0]==413,"enterprise request limit")
            expect(request(p,"/api/v1/instances",READ,extra={"Origin":"https://untrusted.example"})[0]==403,"enterprise origin restriction")
            identifier=str(uuid.uuid4());payload=sample(identifier)
            expect(request(p,"/api/v1/metrics",INGEST,json.dumps(payload).encode())[0]==204,"PostgreSQL ingest")
            scrape_path="/api/v1/metrics/prometheus"
            expect(request(p,scrape_path)[0]==401,"PostgreSQL scrape requires token")
            expect(request(p,scrape_path,INGEST)[0]==401,"PostgreSQL ingest token cannot scrape")
            status, exposition, headers=request(p,scrape_path,READ)
            expect(status==200 and b"openveyra_fleet_instances 1\n" in exposition
                   and b"openveyra_fleet_live_threads 5\n" in exposition
                   and identifier.encode() not in exposition and "version=0.0.4" in headers["Content-Type"],
                   "PostgreSQL latest aggregate read without identities")
            diagnostics="/api/v1/platform/diagnostics/"+identifier+"/jvm-diagnostic,thread-analysis"
            expect(request(p,diagnostics,INGEST)[0]==401,"ingest token cannot diagnose")
            status, body, _=request(p,diagnostics,READ)
            result=json.loads(body)
            expect(status==200 and result["succeeded"] and result["advisoryOnly"]
                   and [r["agentId"] for r in result["reports"]]==["jvm-diagnostic","thread-analysis"]
                   and result["reports"][1]["metrics"]["liveThreads"]==5,
                   "PostgreSQL real ordered diagnostic flow")
            child=subprocess.Popen(["java","-Xmx128m",f"-javaagent:{agent}","-jar",str(demo)],env=dict(os.environ,OPENVEYRA_ENDPOINT=f"http://127.0.0.1:{p}/api/v1/metrics",OPENVEYRA_TOKEN=INGEST,OPENVEYRA_INTERVAL_SECONDS="1"),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            for _ in range(100):
                result=json.loads(request(p,"/api/v1/instances",READ)[1])["instances"]
                if any(x["latest"]["instanceId"]!=identifier for x in result): break
                time.sleep(.1)
            expect(any(x["latest"]["instanceId"]!=identifier for x in result),"real agent to Spring Boot and PostgreSQL")
            stop(child);child=None;stop(server);server=None
            server=launch(p,log)
            result=json.loads(request(p,"/api/v1/instances",READ)[1])["instances"]
            expect(any(x["latest"]["instanceId"]==identifier for x in result),"telemetry persists across restart")
            # Persistence and capacity are verified with durable per-instance history.
            for _ in range(65):
                expect(request(p,"/api/v1/metrics",INGEST,json.dumps(payload).encode())[0]==204,"bounded history ingest")
            result=json.loads(request(p,"/api/v1/instances",READ)[1])["instances"]
            expect(len(next(x for x in result if x["latest"]["instanceId"]==identifier)["history"])==60,"PostgreSQL retention by instance")
            for _ in range(64-len(result)):
                status, body, _ = request(p,"/api/v1/metrics",INGEST,json.dumps(sample()).encode())
                expect(status==204, f"fleet fill ingest: HTTP {status}, {body!r}")
            expect(len(json.loads(request(p,"/api/v1/instances",READ)[1])["instances"])==64,"bounded PostgreSQL fleet")
            expect(request(p,"/api/v1/metrics",INGEST,json.dumps(sample()).encode())[0]==429,"reject new instance above capacity")
            print("Enterprise integration checks including bounded history and fleet passed",flush=True)
        finally: stop(child);stop(server)
if __name__=="__main__":main()
