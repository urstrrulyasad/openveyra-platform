#!/usr/bin/env python3
"""Optional local model-assisted triage of redacted, allowlisted diagnostic signals."""
import argparse,json,re,urllib.request
from veyra import read_json,diagnose
SIGNALS={
    "heap_pressure":"Review allocation rate and live set; collect representative JFR evidence before resizing heap.",
    "high_collection_time":"Inspect GC logs and recorded pauses. Cumulative collection time is not p99 latency."
}
def observations(telemetry):
    data=[]
    for finding in diagnose(telemetry)["findings"][:128]:
        signal=finding["signal"]
        allowed={"heap_pressure":{"heapUsedBytes","heapMaxBytes"},"high_collection_time":{"elapsedMs","gcCollectionTimeDeltaMs"}}[signal]
        evidence={k:v for k,v in finding["evidence"].items() if k in allowed and type(v) is int and 0<=v<=2**63-1}
        data.append({"id":len(data)+1,"signal":signal,"evidence":evidence})
    return data
def validate_order(reply,items):
    ids=[x["id"] for x in items]
    if not isinstance(reply,dict) or set(reply)!={"orderedObservationIds"} or not isinstance(reply["orderedObservationIds"],list):raise ValueError("Unsupported model response")
    order=reply["orderedObservationIds"]
    if any(type(x) is not int for x in order) or len(order)!=len(ids) or sorted(order)!=ids:raise ValueError("Model omitted, invented or repeated observation IDs")
    return order
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise ValueError("Redirect rejected")
def local_model(model,items):
    if not re.fullmatch(r"[a-zA-Z0-9_./:-]{1,100}",model):raise ValueError("Invalid local model name")
    # No arbitrary prompts, hostnames, identifiers, secrets, dumps or external endpoints.
    payload={"model":model,"stream":False,"format":{"type":"object","properties":{"orderedObservationIds":{"type":"array","items":{"type":"integer","enum":[x["id"] for x in items]},"minItems":len(items),"maxItems":len(items)}},"required":["orderedObservationIds"],"additionalProperties":False},"options":{"temperature":0,"num_predict":512},"messages":[{"role":"system","content":"Order all provided observation IDs by suggested triage priority. Return exactly JSON with orderedObservationIds, no claims or explanations. Do not invent IDs."},{"role":"user","content":json.dumps(items)}]}
    req=urllib.request.Request("http://127.0.0.1:11434/api/chat",data=json.dumps(payload).encode(),headers={"Content-Type":"application/json"})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    with opener.open(req,timeout=60) as response:
        raw=response.read(65537)
    if len(raw)>65536:raise ValueError("Oversized local model response")
    return json.loads(json.loads(raw)["message"]["content"])
def triage(telemetry,model=None,provider=local_model):
    items=observations(telemetry);order=[x["id"] for x in items];mode="deterministic"
    if model and items:
        try:order=validate_order(provider(model,items),items);mode="local model suggested ordering"
        except (ValueError,OSError,KeyError,TypeError):mode="deterministic fallback; model unavailable or unsupported output"
    findings=[{"observationId":i,"signal":items[i-1]["signal"],"evidence":items[i-1]["evidence"],"explanation":SIGNALS[items[i-1]["signal"]]} for i in order]
    return {"mode":mode,"findings":findings,"limitations":"Only allowlisted findings, numeric evidence and fixed explanations. No root-cause assertion, mutation, or remote model call."}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("telemetry");p.add_argument("--model",help="Optional installed local Ollama model name; no automatic downloads");a=p.parse_args()
    print(json.dumps(triage(read_json(a.telemetry),a.model),indent=2))
if __name__=="__main__":main()
