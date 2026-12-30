#!/usr/bin/env python3
"""Repeat stock CDS and version-supported JDK 25 AOT cache experiments; never mutate deployed JVM."""
import argparse,json,pathlib,re,shutil,statistics,subprocess,tempfile,time
ROOT=pathlib.Path(__file__).resolve().parents[1]
def checked(cmd):return subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,check=True,timeout=120,text=True).stdout
def measure(java,jar,flags):
    start=time.perf_counter_ns()
    p=subprocess.Popen([java,*flags,"-cp",str(jar),"StartupFixture"],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    try:
        # Fixture prints READY exclusively before a bounded timed workload.
        line=p.stdout.readline();ready=(time.perf_counter_ns()-start)/1e6
        tail,_=p.communicate(timeout=30)
        if line.strip()!="READY" or p.returncode:raise RuntimeError("Startup fixture failed: "+line+tail[-500:])
        ops=int(tail.strip().splitlines()[-1])
        return {"processToReadyMs":ready,"operationsPerSecond":ops}
    finally:
        if p.poll() is None:p.kill();p.wait()
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--java",default="java");p.add_argument("--out",type=pathlib.Path,default=ROOT/"target/aot/evidence.json");p.add_argument("--repeats",type=int,default=5)
    args=p.parse_args()
    if not 3<=args.repeats<=20:raise SystemExit("Repeats must be 3–20")
    java=args.java;version=checked([java,"-version"]);major=int(re.search(r'version "(\d+)',version).group(1))
    with tempfile.TemporaryDirectory(prefix="ov-aot-") as storage:
        tmp=pathlib.Path(storage);jar=tmp/"startup.jar"
        java_path=pathlib.Path(shutil.which(java) or java).resolve();javac=java_path.with_name("javac");jarcmd=java_path.with_name("jar")
        compiler=[str(javac)] if javac.is_file() else [java,"-m","jdk.compiler/com.sun.tools.javac.Main"]
        pack=[str(jarcmd)] if jarcmd.is_file() else [java,"-m","jdk.jartool/sun.tools.jar.Main"]
        checked([*compiler,"-d",str(tmp),str(ROOT/"tests/StartupFixture.java")]);checked([*pack,"cf",str(jar),"-C",str(tmp),"StartupFixture.class"])
        archive=tmp/"app.jsa"
        checked([java,f"-XX:ArchiveClassesAtExit={archive}","-cp",str(jar),"StartupFixture"])
        if not archive.is_file():raise RuntimeError("CDS archive missing")
        conditions={"stock_default":[],"app_cds":["-Xshare:on",f"-XX:SharedArchiveFile={archive}"]}
        sizes={"appCdsBytes":archive.stat().st_size}
        if major>=25:
            cache=tmp/"app.aot";checked([java,f"-XX:AOTCacheOutput={cache}","-cp",str(jar),"StartupFixture"])
            if not cache.is_file():raise RuntimeError("AOT cache missing")
            conditions["leyden_aot"]=["-XX:AOTMode=on",f"-XX:AOTCache={cache}"];sizes["aotBytes"]=cache.stat().st_size
        results={name:[] for name in conditions}
        # Alternate condition order to reduce systematic warm-filesystem bias.
        for i in range(args.repeats):
            order=list(conditions)
            order=order[i%len(order):]+order[:i%len(order)]
            for name in order:results[name].append(measure(java,jar,conditions[name]))
        summary={k:{"medianProcessToReadyMs":statistics.median(x["processToReadyMs"] for x in v),"medianOperationsPerSecond":statistics.median(x["operationsPerSecond"] for x in v)}for k,v in results.items()}
        args.out.parent.mkdir(parents=True,exist_ok=True)
        args.out.write_text(json.dumps({"javaVersion":version,"runs":results,"summary":summary,"archiveSizes":sizes,"limitations":"Fresh Java processes, not cold OS cache. Synthetic bounded workload. Same JDK and classpath required; no performance superiority claim."},indent=2))
        print(json.dumps(summary,indent=2))
if __name__=="__main__":main()
