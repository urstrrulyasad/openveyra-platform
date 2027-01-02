export interface Sample {
  instanceId:string; receivedAtEpochMs:number; timestampEpochMs:number; uptimeMs:number;
  heapUsedBytes:number; heapCommittedBytes:number; heapMaxBytes:number; liveThreads:number;
  gcCollections:number; gcCollectionTimeMs:number; processCpuTimeNs:number; schemaVersion:number;
  nonHeapUsedBytes?:number; nonHeapCommittedBytes?:number; nonHeapMaxBytes?:number;
  metaspaceUsedBytes?:number; metaspaceCommittedBytes?:number; metaspaceMaxBytes?:number;
  directBufferUsedBytes?:number; directBufferCapacityBytes?:number; directBufferCount?:number;
  hikariPools?:number; hikariActive?:number; hikariIdle?:number; hikariWaiting?:number;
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
export function hasOperationMetrics(sample:Sample):boolean {
  return [2,4,6,8].includes(sample.schemaVersion);
}
export function operationRows(sample:Sample):OperationRow[] {
  if(!hasOperationMetrics(sample))return [];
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
const memoryFields = ['nonHeapUsedBytes','nonHeapCommittedBytes','nonHeapMaxBytes',
  'metaspaceUsedBytes','metaspaceCommittedBytes','metaspaceMaxBytes',
  'directBufferUsedBytes','directBufferCapacityBytes','directBufferCount'] as const;
function validMemory(m:Record<string,unknown>):boolean {
  if(!memoryFields.every(k=>typeof m[k]==='number'&&Number.isSafeInteger(m[k])&&Number(m[k])>=-1))return false;
  return ['nonHeap','metaspace'].every(p=>{
    const used=Number(m[p+'UsedBytes']),committed=Number(m[p+'CommittedBytes']),max=Number(m[p+'MaxBytes']);
    return used===-1?committed===-1&&max===-1:committed>=used&&(max===-1||max>=committed);
  });
}
export interface MemoryRow {label:string; used:string; committed:string; maximum:string}
export function hasMemoryMetrics(sample:Sample):boolean {
  return [3,4,7,8].includes(sample.schemaVersion);
}
export function memoryRows(sample:Sample):MemoryRow[] {
  if(!hasMemoryMetrics(sample)||!validMemory(sample as unknown as Record<string,unknown>))return [];
  return [
    {label:'Non-heap',used:mib(sample.nonHeapUsedBytes??-1),committed:mib(sample.nonHeapCommittedBytes??-1),maximum:mib(sample.nonHeapMaxBytes??-1)},
    {label:'Metaspace',used:mib(sample.metaspaceUsedBytes??-1),committed:mib(sample.metaspaceCommittedBytes??-1),maximum:mib(sample.metaspaceMaxBytes??-1)},
  ];
}
const hikariFields=['hikariPools','hikariActive','hikariIdle','hikariWaiting'] as const;
function validHikari(m:Record<string,unknown>):boolean {
  return hikariFields.every(k=>typeof m[k]==='number'&&Number.isSafeInteger(m[k])&&
    Number(m[k])>=(k==='hikariPools'?1:0)&&Number(m[k])<=(k==='hikariPools'?64:1000000));
}
export interface HikariGauges {pools:number;active:number;idle:number;waiting:number}
/** Current observation across participating pools only, never aggregate history. */
export function hikariGauges(sample:Sample):HikariGauges|null {
  if(![5,6,7,8].includes(sample.schemaVersion)||!validHikari(sample as unknown as Record<string,unknown>))return null;
  return {pools:sample.hikariPools!,active:sample.hikariActive!,idle:sample.hikariIdle!,waiting:sample.hikariWaiting!};
}
function validSchema(m:Record<string,unknown>):boolean {
  const version=m['schemaVersion'];
  if(typeof version!=='number'||!Number.isInteger(version)||version<1||version>8)return false;
  if(version<=4?hikariFields.some(k=>k in m):!validHikari(m))return false;
  const base=version>4?version-4:version;
  return (base!==2&&base!==4||validOperations(m))&&(base!==3&&base!==4||validMemory(m));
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
    return typeof m['instanceId']==='string'&&/^[0-9a-f-]{36}$/.test(m['instanceId'])&&validSchema(m)&&keys.every(k=>typeof m[k]==='number'&&Number.isFinite(m[k]))&&Number(m['heapUsedBytes'])>=0&&Number(m['heapCommittedBytes'])>=Number(m['heapUsedBytes']);
  };
  for(const v of raw.instances){if(!v||!valid(v.latest)||!Array.isArray(v.history)||v.history.length>60||!v.history.every((m:unknown)=>valid(m)&&m.instanceId===v.latest.instanceId))throw Error('Invalid telemetry response');}
  return raw.instances as Instance[];
}

