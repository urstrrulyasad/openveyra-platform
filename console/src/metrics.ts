export interface Sample {
  instanceId:string; receivedAtEpochMs:number; timestampEpochMs:number; uptimeMs:number;
  heapUsedBytes:number; heapCommittedBytes:number; heapMaxBytes:number; liveThreads:number;
  gcCollections:number; gcCollectionTimeMs:number; processCpuTimeNs:number; schemaVersion:number;
}
const operationPrefixes = ['http','jdbc','pool','kafkaPublish','kafkaConsume'] as const;
const operationLabels = ['HTTP','JDBC','Connection acquisition','Kafka publish','Kafka consume'] as const;
const operationSuffixes = ['Count','Errors','TotalMicros','MaxMicros','Le1ms','Le10ms','Le100ms','Le1000ms','Over1000ms'] as const;
export interface OperationRow {label:string; count:number; errors:number; meanMs:string; maxMs:string; p95:string}
function validOperations(m:Record<string,unknown>):boolean {
  return operationPrefixes.every(prefix=>{
    const values=operationSuffixes.map(s=>m[prefix+s]);
    if(!values.every(v=>typeof v==='number'&&Number.isSafeInteger(v)&&v>=0))return false;
    const [count,errors,total,max,...buckets]=values as number[];
    let remaining=count;
    for(const bucket of buckets){if(bucket>remaining)return false;remaining-=bucket;}
    return remaining===0&&errors<=count&&max<=total&&max<=86400000000&&(count!==0||total===0);
  });
}
export function operationRows(sample:Sample):OperationRow[] {
  if(sample.schemaVersion!==2)return [];
  const m=sample as unknown as Record<string,number>;
  if(!validOperations(m))return [];
  return operationPrefixes.map((prefix,i)=>{
    const count=m[prefix+'Count'],errors=m[prefix+'Errors'];
    const buckets=operationSuffixes.slice(4).map(s=>m[prefix+s]);
    let rank=Math.ceil(count*.95),p95='—';
    if(count>0){
      for(let j=0;j<buckets.length;j++){rank-=buckets[j];if(rank<=0){p95=['≤ 1 ms','1–10 ms','10–100 ms','100–1000 ms','> 1000 ms'][j];break;}}
    }
    return {label:operationLabels[i],count,errors,meanMs:count?(m[prefix+'TotalMicros']/count/1000).toFixed(2):'—',
      maxMs:count?(m[prefix+'MaxMicros']/1000).toFixed(2):'—',p95};
  });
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
    return typeof m['instanceId']==='string'&&/^[0-9a-f-]{36}$/.test(m['instanceId'])&&(m['schemaVersion']===1||(m['schemaVersion']===2&&validOperations(m)))&&keys.every(k=>typeof m[k]==='number'&&Number.isFinite(m[k]))&&Number(m['heapUsedBytes'])>=0&&Number(m['heapCommittedBytes'])>=Number(m['heapUsedBytes']);
  };
  for(const v of raw.instances){if(!v||!valid(v.latest)||!Array.isArray(v.history)||v.history.length>60||!v.history.every((m:unknown)=>valid(m)&&m.instanceId===v.latest.instanceId))throw Error('Invalid telemetry response');}
  return raw.instances as Instance[];
}

