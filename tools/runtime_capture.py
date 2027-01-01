#!/usr/bin/env python3
"""Local consent-based JVM capture. Output only redacted aggregates, not raw dumps."""
import argparse, json, os, pathlib, re, shutil, subprocess, sys, tempfile, threading, time, uuid
MAX_OUTPUT=8*1024*1024
ROOT=pathlib.Path(__file__).resolve().parent
STATES=("NEW","RUNNABLE","BLOCKED","WAITING","TIMED_WAITING","TERMINATED")

def run_bounded(command, timeout=30, limit=MAX_OUTPUT):
    # No shell, no output echo. Drain bounded stdout/stderr and terminate on overflow.
    p=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    output=bytearray(); overflow=False
    def drain():
        nonlocal overflow
        while chunk:=p.stdout.read(65536):
            if len(output)+len(chunk)>limit:
                overflow=True;p.kill();return
            output.extend(chunk)
    worker=threading.Thread(target=drain,daemon=True);worker.start()
    try: status=p.wait(timeout)
    except subprocess.TimeoutExpired:
        p.kill();p.wait();raise ValueError("Diagnostic command timed out") from None
    finally:
        worker.join(5)
        p.stdout.close()
    if overflow or status: raise ValueError("Diagnostic command failed or exceeded output limit")
    return bytes(output)

def jcmd():
    return [shutil.which("jcmd")] if shutil.which("jcmd") else ["java","-m","jdk.jcmd/sun.tools.jcmd.JCmd"]

def thread_summary(raw):
    # Accept fixed JVM state tokens only, never return arbitrary thread names/frames.
    text=raw.decode("utf-8",errors="replace")
    states={name:len(re.findall(r"(?m)^\s*java\.lang\.Thread\.State:\s+"+name+r"(?:\s|$)",text)) for name in STATES}
    deadlocks=[int(x) for x in re.findall(r"(?mi)^Found (\d+) deadlocks?\.?\s*$",text)]
    if "Found one Java-level deadlock:" in text: deadlocks.append(1)
    return {"states":states,"observedThreads":sum(states.values()),"deadlockCount":max(deadlocks,default=0)}

def alerts(thread,jfr,pool=None):
    findings=[]
    if thread["deadlockCount"]:findings.append({"signal":"deadlock","evidence":{"count":thread["deadlockCount"]}})
    if jfr["maxGcPauseNs"]>=100_000_000:findings.append({"signal":"long_gc_pause","evidence":{"maxPauseNs":jfr["maxGcPauseNs"]}})
    if pool is not None:
        active,maximum,queued=(pool.get(k) for k in ("active","maximum","queued"))
        if any(type(x) is not int or x<0 for x in (active,maximum,queued)) or not maximum or active>maximum:
            raise ValueError("Invalid pool metrics")
        if active==maximum and queued>0:findings.append({"signal":"pool_saturation","evidence":{"active":active,"maximum":maximum,"queued":queued}})
    return findings

def capture(pid,seconds,pool):
    if not 1<=pid<=2**31-1 or not 1<=seconds<=60:raise ValueError("PID or duration out of range")
    if os.environ.get("OPENVEYRA_BANKING_MODE", "").lower() != "false":
        raise ValueError("Local attach capture is unavailable in Banking Mode")
    prefix=jcmd()+[str(pid)]
    name="openveyra_"+uuid.uuid4().hex
    with tempfile.TemporaryDirectory(prefix="openveyra-capture-") as temp:
        # Private temporary directory; no raw diagnostic files retained or uploaded.
        os.chmod(temp,0o700)
        recording=pathlib.Path(temp)/"capture.jfr"
        started=False
        try:
            run_bounded(prefix+["JFR.start","name="+name,"settings=profile","maxsize=16m","maxage=60s"],limit=65536)
            started=True
            time.sleep(seconds)
            thread=thread_summary(run_bounded(prefix+["Thread.print","-l"]))
            run_bounded(prefix+["JFR.stop","name="+name,"filename="+str(recording)],limit=65536)
            started=False
            result=json.loads(run_bounded(["java",str(ROOT/"JfrSummary.java"),str(recording)],timeout=60,limit=65536))
            return {"threads":thread,"jfr":result,"alerts":alerts(thread,result,pool),
                    "limitations":"Observed platform threads only. Pool metrics supplied separately. No raw stacks, names, or JFR event fields retained."}
        finally:
            if started:
                try:run_bounded(prefix+["JFR.stop","name="+name],limit=65536)
                except (ValueError,OSError):print("Warning: failed to stop owned recording; inspect target JVM",file=sys.stderr)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pid",type=int,required=True);p.add_argument("--seconds",type=int,default=10)
    p.add_argument("--acknowledge-local-capture",action="store_true",required=True)
    p.add_argument("--pool-json",type=pathlib.Path)
    args=p.parse_args()
    try:
        pool=None
        if args.pool_json:
            with args.pool_json.open("rb") as f: raw=f.read(4097)
            if len(raw)>4096:raise ValueError("Pool metrics exceed limit")
            pool=json.loads(raw)
            if not isinstance(pool,dict):raise ValueError("Expected pool object")
            alerts({"deadlockCount":0},{"maxGcPauseNs":0},pool)
        print(json.dumps(capture(args.pid,args.seconds,pool),indent=2))
    except (ValueError,OSError) as e:print("OpenVeyra: "+str(e),file=sys.stderr);return 2
    return 0
if __name__=="__main__":sys.exit(main())
