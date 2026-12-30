export interface Sample {
  instanceId:string; receivedAtEpochMs:number; timestampEpochMs:number; uptimeMs:number;
  heapUsedBytes:number; heapCommittedBytes:number; heapMaxBytes:number; liveThreads:number;
  gcCollections:number; gcCollectionTimeMs:number; processCpuTimeNs:number; schemaVersion:number;
}
export interface Instance {latest:Sample; history:Sample[]}
export interface Alert {signal:string;detail:string}
export function heapPct(m:Sample):number|null {
  return m.heapMaxBytes>0?Math.min(100,100*m.heapUsedBytes/m.heapMaxBytes):null;
}
export function alerts(instance:Instance):Alert[] {
  const result:Alert[]=[];const ratio=heapPct(instance.latest);
  if(ratio!==null&&ratio>=85)result.push({signal:'Heap pressure',detail:ratio.toFixed(1)+'% of configured maximum'});
  const start=instance.history[0],end=instance.history.at(-1);
  if(start&&end){const elapsed=end.uptimeMs-start.uptimeMs,delta=end.gcCollectionTimeMs-start.gcCollectionTimeMs;
    if(elapsed>=10000&&delta>=0&&delta/elapsed>=.1)result.push({signal:'High GC collection time',detail:(delta/elapsed*100).toFixed(1)+'% cumulative GC time / elapsed time (not pause percentile)'});
  }
  return result;
}
export function mib(value:number):string {return value<0?'Unavailable':(value/1048576).toFixed(1)+' MiB'}
export function validateFleet(raw:unknown):Instance[] {
  if(!raw||typeof raw!=='object'||!('instances' in raw)||!Array.isArray(raw.instances)||raw.instances.length>64)throw Error('Invalid fleet response');
  const keys=['receivedAtEpochMs','timestampEpochMs','uptimeMs','heapUsedBytes','heapCommittedBytes','heapMaxBytes','liveThreads','gcCollections','gcCollectionTimeMs','processCpuTimeNs','schemaVersion'] as const;
  const valid=(v:unknown):v is Sample=>{
    if(!v||typeof v!=='object')return false;
    const m=v as Record<string,unknown>;
    return typeof m['instanceId']==='string'&&/^[0-9a-f-]{36}$/.test(m['instanceId'])&&m['schemaVersion']===1&&keys.every(k=>typeof m[k]==='number'&&Number.isFinite(m[k]))&&Number(m['heapUsedBytes'])>=0&&Number(m['heapCommittedBytes'])>=Number(m['heapUsedBytes']);
  };
  for(const v of raw.instances){if(!v||!valid(v.latest)||!Array.isArray(v.history)||v.history.length>60||!v.history.every((m:unknown)=>valid(m)&&m.instanceId===v.latest.instanceId))throw Error('Invalid telemetry response');}
  return raw.instances as Instance[];
}
