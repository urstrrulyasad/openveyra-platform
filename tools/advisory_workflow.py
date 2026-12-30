#!/usr/bin/env python3
"""Operator-supplied offline advisory snapshots, auditable reviews and runtime evidence."""
import argparse,datetime,hashlib,json,os,pathlib,re,tempfile
from veyra import MAX_JSON,inventory,scan,read_json
def cache_update(source,target,expected_sha):
    with open(source,"rb") as handle:raw=handle.read(MAX_JSON+1)
    if len(raw)>MAX_JSON or not re.fullmatch(r"[0-9a-f]{64}",expected_sha) or hashlib.sha256(raw).hexdigest()!=expected_sha:raise ValueError("Advisory digest mismatch or size limit")
    parsed=json.loads(raw)
    if not isinstance(parsed,list) or not all(isinstance(x,dict) and isinstance(x.get("id"),str) and isinstance(x.get("affected",[]),list) for x in parsed):raise ValueError("Invalid advisory array")
    path=pathlib.Path(target);path.parent.mkdir(parents=True,exist_ok=True)
    fd,temp=tempfile.mkstemp(prefix=".openveyra-osv-",dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as out:out.write(raw);out.flush();os.fsync(out.fileno())
        os.replace(temp,path)
    finally:
        if os.path.exists(temp):os.unlink(temp)
    return {"sha256":expected_sha,"advisoryCount":len(parsed),"limitations":"Digest verifies supplied snapshot integrity, not authenticity or currency."}
def runtime_inventory(paths,runtime):
    if not isinstance(runtime,dict) or not isinstance(runtime.get("archives"),list) or len(runtime["archives"])>256:raise ValueError("Invalid runtime inventory")
    observed={}
    for item in runtime["archives"]:
        digest=item.get("sha256","");count=item.get("loadedClassCount")
        if not re.fullmatch(r"[a-f0-9]{64}",digest) or type(count) is not int or not 0<=count<=100000:raise ValueError("Invalid runtime archive")
        observed[digest]=observed.get(digest,0)+count
    bom=inventory(paths)
    for path in paths:
        with open(path,"rb") as f: digest=hashlib.file_digest(f,"sha256").hexdigest()
        bom["properties"].append({"name":"openveyra:archive:"+digest,"value":("observed loaded-class count from archive: "+str(observed[digest])) if digest in observed else "provided archive; runtime loading not established"})
    return bom
def reviewed_scan(sbom,advisories,reviews,today=None):
    today=today or datetime.date.today();decisions={}
    for item in reviews:
        if not isinstance(item,dict) or item.get("decision")!="false_positive" or not isinstance(item.get("reason"),str) or not item["reason"].strip():raise ValueError("Invalid review decision")
        if datetime.date.fromisoformat(item["expires"])>=today:decisions[(item["advisory"],item["component"],item["version"])]=item
    result=scan(sbom,advisories);result["reviewed"]=[]
    for key in ("matched","requiresReview"):
        remaining=[]
        for item in result[key]:
            item["exploitability"]="not established"
            review=decisions.get((item["advisory"],item["component"],item["version"]))
            if review:result["reviewed"].append({**item,"review":review})
            else:remaining.append(item)
        result[key]=remaining
    return result
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="cmd",required=True)
    c=sub.add_parser("cache-update");c.add_argument("source");c.add_argument("target");c.add_argument("expected_sha256")
    i=sub.add_parser("runtime-inventory");i.add_argument("runtime");i.add_argument("jars",nargs="+")
    s=sub.add_parser("reviewed-scan");s.add_argument("sbom");s.add_argument("advisories");s.add_argument("reviews")
    a=p.parse_args()
    if a.cmd=="cache-update":result=cache_update(a.source,a.target,a.expected_sha256)
    elif a.cmd=="runtime-inventory":result=runtime_inventory(a.jars,read_json(a.runtime))
    else:result=reviewed_scan(read_json(a.sbom),read_json(a.advisories),read_json(a.reviews))
    print(json.dumps(result,indent=2))
if __name__=="__main__":main()
