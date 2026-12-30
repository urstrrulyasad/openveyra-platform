"""Actual localhost model run on synthetic diagnostic observations; no production data."""
import json,pathlib,sys,urllib.request
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
from local_ai import triage
model="qwen2.5:0.5b"
fixtures=[
 {"instances":[{"latest":{"instanceId":"SYNTHETIC_SECRET","heapUsedBytes":90,"heapMaxBytes":100},"history":[]}]},
 {"instances":[{"latest":{"instanceId":"SYNTHETIC_SECRET","heapUsedBytes":90,"heapMaxBytes":100},"history":[{"uptimeMs":0,"gcCollectionTimeMs":0},{"uptimeMs":20000,"gcCollectionTimeMs":3000}]}]},
 {"instances":[]}
]
results=[triage(data,model) for data in fixtures]
for data,report in zip(fixtures,results):
 expected=triage(data)
 assert sorted(x["observationId"] for x in report["findings"])==sorted(x["observationId"] for x in expected["findings"])
 assert "SYNTHETIC_SECRET" not in json.dumps(report)
 assert not report["findings"] or report["mode"]=="local model suggested ordering"
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open("http://127.0.0.1:11434/api/tags",timeout=10) as r:manifest=json.loads(r.read(1048577))
match=next(m for m in manifest["models"] if m["name"]==model)
out=ROOT/"target/local-ai-evaluation";out.mkdir(parents=True,exist_ok=True)
(out/"results.json").write_text(json.dumps({"model":model,"digest":match.get("digest"),"fixtures":results,"limitations":"3 synthetic cases, not diagnosis accuracy or production validation."},indent=2))
print("3 actual local-model fixtures passed with grounded observation validation")
