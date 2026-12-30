#!/usr/bin/env python3
"""Offline OpenVeyra diagnostics. No network calls, no automatic JVM mutation."""
import argparse, hashlib, json, pathlib, re, sys, urllib.parse, zipfile
MAX_FILE=128*1024*1024
MAX_JSON=16*1024*1024
MAX_ARCHIVES=1000
MAX_METADATA=16*1024
COORD=re.compile(r"^[A-Za-z0-9_.+-]{1,200}$")
def read_json(path):
    with open(path,"rb") as f:
        raw=f.read(MAX_JSON+1)
    if len(raw)>MAX_JSON: raise ValueError("JSON exceeds size limit")
    return json.loads(raw)
def purl(group,artifact,version):
    return "pkg:maven/"+"/".join(urllib.parse.quote(x,safe="") for x in (group,artifact))+"@"+urllib.parse.quote(version,safe="")
def inventory(paths):
    components={}
    warnings=[]
    for index, raw in enumerate(paths):
        if index>=MAX_ARCHIVES: raise ValueError("too many archives")
        path=pathlib.Path(raw)
        if not path.is_file() or path.stat().st_size>MAX_FILE: raise ValueError("missing or oversized archive")
        fingerprint=hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda:f.read(65536),b""):fingerprint.update(chunk)
        count=0
        with zipfile.ZipFile(path) as z:
            if len(z.infolist())>100000:raise ValueError("archive too many entries")
            for entry in z.infolist():
                if not entry.filename.startswith("META-INF/maven/") or not entry.filename.endswith("/pom.properties"): continue
                if entry.file_size>MAX_METADATA: warnings.append("Skipped oversized Maven metadata"); continue
                with z.open(entry) as f: content=f.read(MAX_METADATA+1)
                if len(content)>MAX_METADATA: continue
                values={}
                for line in content.decode("utf-8",errors="replace").splitlines():
                    if "=" in line and not line.lstrip().startswith(("#","!")):
                        k,v=line.split("=",1);values[k.strip()]=v.strip()
                coords=[values.get(k,"") for k in ("groupId","artifactId","version")]
                if not all(COORD.fullmatch(x) for x in coords): warnings.append("Unrecognized Maven metadata"); continue
                group,artifact,version=coords; key=purl(*coords); count+=1
                components[key]={"type":"library","bom-ref":key,"group":group,"name":artifact,"version":version,"purl":key}
        if not count:
            # Do not guess package versions from filenames.
            ref="urn:sha256:"+fingerprint.hexdigest()
            components[ref]={"type":"file","bom-ref":ref,"name":path.name,"hashes":[{"alg":"SHA-256","content":fingerprint.hexdigest()}]}
            warnings.append("Archive lacks recognized Maven coordinates; CVE matching unavailable.")
    return {"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
        "components":list(components.values()),"properties":[{"name":"openveyra:scope","value":"provided archives and embedded Maven metadata only; not runtime reachability"}]+[{"name":"openveyra:warning","value":w} for w in sorted(set(warnings))]}
def scan(sbom,advisories):
    if not isinstance(sbom,dict) or not isinstance(advisories,list):raise ValueError("expected SBOM object and offline advisory array")
    findings=[]; uncertain=[]; recognized=0
    for item in sbom.get("components",[]):
        if not item.get("group") or not item.get("version"):continue
        recognized+=1
        name=item["group"]+":"+item["name"]; version=item["version"]
        for advisory in advisories:
            if advisory.get("withdrawn"): continue
            for affected in advisory.get("affected",[]):
                package=affected.get("package",{})
                if package.get("ecosystem")!="Maven" or package.get("name")!=name:continue
                result={"advisory":advisory.get("id","unknown"),"component":name,"version":version}
                if version in affected.get("versions",[]):
                    findings.append({**result,"confidence":"exact affected version in supplied advisory"})
                elif affected.get("ranges"):
                    uncertain.append({**result,"reason":"range evaluation not implemented; manually verify version"})
    return {"matched":findings,"requiresReview":uncertain,"knownCoordinates":recognized,
        "advisoryCount":len(advisories),"limitations":"Offline supplied dataset; exact versions only; unmatched does not imply safe or exploitable. Inventory does not prove runtime loading."}
def diagnose(data):
    findings=[]
    for instance in data.get("instances",[]):
        history=instance.get("history",[])
        m=instance.get("latest",{})
        instance_id=m.get("instanceId","unknown")
        used,max_heap=m.get("heapUsedBytes"),m.get("heapMaxBytes")
        if isinstance(used,int) and isinstance(max_heap,int) and max_heap>0 and used>=.85*max_heap:
            findings.append({"instanceId":instance_id,"signal":"heap_pressure","evidence":{"heapUsedBytes":used,"heapMaxBytes":max_heap},"recommendation":"Inspect allocation and live-set trends; obtain JFR evidence before increasing heap."})
        if len(history)>=2:
            start,end=history[0],history[-1]
            duration=end.get("uptimeMs",0)-start.get("uptimeMs",0)
            gc=end.get("gcCollectionTimeMs",0)-start.get("gcCollectionTimeMs",0)
            if duration>=10000 and gc>=0 and gc/duration>=.1:
                findings.append({"instanceId":instance_id,"signal":"high_collection_time","evidence":{"elapsedMs":duration,"gcCollectionTimeDeltaMs":gc},"recommendation":"Inspect GC logs and JFR pauses; cumulative collection time is not a pause percentile. Benchmark collector alternatives against workload SLO."})
    return {"findings":findings,"mode":"rule-based","limitations":"Not an LLM, diagnosis or automatic tuning. Short samples and unknown metrics may hide problems."}
def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest="cmd",required=True)
    a=sub.add_parser("inventory");a.add_argument("jars",nargs="+")
    s=sub.add_parser("scan");s.add_argument("sbom");s.add_argument("advisories")
    d=sub.add_parser("diagnose");d.add_argument("telemetry")
    args=parser.parse_args()
    try:
        result=inventory(args.jars) if args.cmd=="inventory" else scan(read_json(args.sbom),read_json(args.advisories)) if args.cmd=="scan" else diagnose(read_json(args.telemetry))
        print(json.dumps(result,indent=2))
    except (ValueError,OSError,zipfile.BadZipFile) as e:
        print("OpenVeyra: "+str(e),file=sys.stderr);return 2
    return 0
if __name__=="__main__":sys.exit(main())
