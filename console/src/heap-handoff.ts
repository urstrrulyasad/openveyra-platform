import type {Instance,Sample} from './metrics';

export const MAX_HEAP_SAMPLE_AGE_MS=15*60*1000;
type LocalEndpoint=Pick<Location,'protocol'|'hostname'|'port'>;
export interface HeapHandoff {
 instanceId:string;port:number;receivedAtEpochMs:number;
 used:number;committed:number;max:number;
}

function counter(value:number){return Number.isSafeInteger(value)&&value>=0;}
export function heapHandoff(fleet:Instance[],id:string,endpoint:LocalEndpoint,now:number,received?:number):HeapHandoff|null {
 if(endpoint.protocol!=='http:'||endpoint.hostname!=='127.0.0.1'||!/^\d{1,5}$/.test(endpoint.port)
    ||!(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(id)))return null;
 const port=Number(endpoint.port);
 if(port<1||port>65535||String(port)!==endpoint.port)return null;
 const matches=fleet.filter(vm=>vm.latest.instanceId===id);
 if(matches.length!==1)return null;
 const {latest,history}=matches[0];
 function sameHeap(a:Sample,b:Sample){return a.heapUsedBytes===b.heapUsedBytes&&a.heapCommittedBytes===b.heapCommittedBytes&&a.heapMaxBytes===b.heapMaxBytes;}
 const last=history.at(-1);
 if(!last||history.length>60||history.some(s=>s.instanceId!==id)||last.receivedAtEpochMs!==latest.receivedAtEpochMs||!sameHeap(last,latest))return null;
 const samples=history.filter(s=>s.receivedAtEpochMs===(received??latest.receivedAtEpochMs));
 if(samples.length!==1)return null;
 const sample=samples[0];
 const {receivedAtEpochMs,heapUsedBytes:used,heapCommittedBytes:committed,heapMaxBytes:max}=sample;
 if(![now,receivedAtEpochMs,used,committed,max].every(counter)||receivedAtEpochMs<=0
    ||receivedAtEpochMs>now||now-receivedAtEpochMs>MAX_HEAP_SAMPLE_AGE_MS
    ||max<=0||used>committed||committed>max)return null;

 return {instanceId:id,port,receivedAtEpochMs,used,committed,max};
}

export function sameHeapHandoff(a:HeapHandoff,b:HeapHandoff|null):boolean {
 return b!==null&&a.instanceId===b.instanceId&&a.port===b.port&&a.receivedAtEpochMs===b.receivedAtEpochMs
  &&a.used===b.used&&a.committed===b.committed&&a.max===b.max;
}

export function heapCommand(handoff:HeapHandoff):string {
 return 'openveyra diagnose --isolated-heap --instance '+handoff.instanceId+' --port '+handoff.port+' --received-at '+handoff.receivedAtEpochMs+' --json';
}
