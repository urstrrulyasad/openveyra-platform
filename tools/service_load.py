#!/usr/bin/env python3
"""Bounded repeated loopback service load test; report raw durations and Linux process resources."""
import argparse, collections, concurrent.futures, json, math, os, pathlib, socket, subprocess, sys, time
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tests"))
from e2e import request, sample, INGEST, READ, stop
def proc_stats(pid):
    try:
        data=pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()
        cpu=(int(data[11])+int(data[12]))/os.sysconf("SC_CLK_TCK")
        rss=int(data[21])*os.sysconf("SC_PAGE_SIZE")
        return {"cpuSeconds":cpu,"rssBytes":rss}
    except (OSError,ValueError,IndexError):return None
def load(port,count,workers):
    identifier=sample()["instanceId"]
    def run(i):
        payload=sample(identifier)
        start=time.perf_counter_ns()
        status=request(port,"/api/v1/metrics",INGEST,json.dumps(payload).encode())[0]
        return {"status":status,"latencyNs":time.perf_counter_ns()-start}
    start=time.perf_counter_ns()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool: rows=list(pool.map(run,range(count)))
    elapsed=(time.perf_counter_ns()-start)/1e9
    latencies=sorted(x["latencyNs"] for x in rows)
    return {"durationSeconds":elapsed,"requestsPerSecond":count/elapsed,"p99Ns":latencies[math.ceil(.99*len(rows))-1],"statuses":dict(collections.Counter(x["status"] for x in rows)),"samples":rows}
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--out",type=pathlib.Path,default=ROOT/"target/benchmarks/service.json");parser.add_argument("--repeats",type=int,default=3)
    args=parser.parse_args()
    if not 1<=args.repeats<=10:raise SystemExit("Repeats must be 1–10")
    with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
    env=dict(os.environ,OPENVEYRA_PORT=str(port),OPENVEYRA_INGEST_TOKEN=INGEST,OPENVEYRA_READ_TOKEN=READ)
    p=subprocess.Popen(["java","-Xms128m","-Xmx128m","-jar",str(ROOT/"target/local/collector.jar")],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                if request(port,"/health")[0]==200:break
            except OSError:pass
            time.sleep(.1)
        else:raise RuntimeError("Collector unavailable")
        load(port,20,2);time.sleep(1.1)
        result=[]
        for _ in range(args.repeats):
            before=proc_stats(p.pid);run=load(port,80,4);after=proc_stats(p.pid)
            run["resourcesBefore"]=before;run["resourcesAfter"]=after
            if run["statuses"]!={204:80}:raise RuntimeError("Unexpected ingest response: "+str(run["statuses"]))
            result.append(run);time.sleep(1.1)
        args.out.parent.mkdir(parents=True,exist_ok=True)
        args.out.write_text(json.dumps({"scope":"loopback local collector, not enterprise scale","runs":result},indent=2))
        print("Service test:",args.repeats,"runs x 80 successful requests")
    finally:stop(p)
if __name__=="__main__":main()
