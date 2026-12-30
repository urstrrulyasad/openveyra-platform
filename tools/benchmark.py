#!/usr/bin/env python3
"""Run stock HotSpot baseline vs same JVM with the telemetry agent, preserving raw JMH results."""
import argparse, json, os, pathlib, platform, socket, subprocess, sys, time
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tests"))
from e2e import request, INGEST, READ, stop
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--java",default="java")
    p.add_argument("--out",type=pathlib.Path,default=ROOT/"target/benchmarks")
    p.add_argument("--gc",choices=["G1","Z","Shenandoah"],default="G1")
    p.add_argument("--smoke",action="store_true",help="Short CI validation, not performance qualification")
    args=p.parse_args(); out=args.out.resolve();out.mkdir(parents=True,exist_ok=True)
    gc_flag="-XX:+Use"+args.gc+"GC"
    check=subprocess.run([args.java,gc_flag,"-version"],capture_output=True,text=True)
    if check.returncode:
        (out/"unsupported-gc.json").write_text(json.dumps({"gc":args.gc,"status":"unavailable","details":check.stderr[:1000]}))
        print("GC unavailable in this JDK:",args.gc)
        return

    jar=ROOT/"benchmark/target/openveyra-benchmark-0.1.0-SNAPSHOT.jar"
    agent=ROOT/"target/local/agent.jar"; collector=ROOT/"target/local/collector.jar"
    for f in (jar,agent,collector):
        if not f.is_file():raise SystemExit("Build Maven benchmark and local JARs first")
    with socket.socket() as s:s.bind(("127.0.0.1",0));port=s.getsockname()[1]
    env={k:v for k,v in os.environ.items() if not k.startswith("OPENVEYRA_")}
    env.update(OPENVEYRA_PORT=str(port),OPENVEYRA_INGEST_TOKEN=INGEST,OPENVEYRA_READ_TOKEN=READ)
    # Capture actual runtime and OS, not estimated hardware/performance claims.
    metadata={"java":subprocess.run([args.java,"-version"],capture_output=True,text=True,check=True).stderr,"platform":platform.platform(),"machine":platform.machine(),"cpuCount":os.cpu_count(),"smoke":args.smoke,"gc":args.gc}
    (out/"environment.json").write_text(json.dumps(metadata,indent=2))
    collector_env=dict(env)
    collector_process=subprocess.Popen([args.java,"-jar",str(collector)],env=collector_env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                if request(port,"/health")[0]==200:break
            except OSError:pass
            time.sleep(.1)
        else:raise RuntimeError("Collector unavailable")
        for condition in ("baseline","agent"):
            child_env=dict(env,OPENVEYRA_ENDPOINT=f"http://127.0.0.1:{port}/api/v1/metrics",OPENVEYRA_TOKEN=INGEST,OPENVEYRA_INTERVAL_SECONDS="1")
            for mode in ("thrpt","sample"):
                output=out/f"{condition}-{mode}.json"
                cmd=[args.java,"-jar",str(jar),"PaymentBenchmark.transfer","-bm",mode,"-prof","gc","-rf","json","-rff",str(output),"-jvmArgsAppend","-Xms128m -Xmx128m "+gc_flag+(f" -javaagent:{agent}" if condition=="agent" else "")]
                if args.smoke:cmd+=["-f","1","-wi","1","-i","1","-w","1s","-r","1s"]
                subprocess.run(cmd,env=child_env,check=True,timeout=300)
                results=json.loads(output.read_text())
                if not results or results[0]["primaryMetric"]["score"]<=0:raise RuntimeError("No positive benchmark result")
        fleet=json.loads(request(port,"/api/v1/instances",READ)[1])["instances"]
        if not fleet:raise RuntimeError("No real agent telemetry during JMH runs")
        (out/"agent-telemetry.json").write_text(json.dumps({"instances":fleet},indent=2))
        print("Benchmark evidence written to",out)
    finally:stop(collector_process)
if __name__=="__main__":main()
