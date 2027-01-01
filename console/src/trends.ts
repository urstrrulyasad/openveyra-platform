import type {Instance,Sample} from './metrics';

/** Interval observations only; elapsed time uses JVM uptime, not arrival time. */
export interface TrendRow {
 receivedAtEpochMs:number;
 elapsedMs:number;
 heapDeltaBytes:number;
 liveThreads:number;
 threadDelta:number;
 gcCollections:number|null;
 gcTimePercent:number|null;
 cpuCores:number|null;
}
function nonnegativeInteger(value:number):boolean {
 return Number.isSafeInteger(value)&&value>=0;
}
function delta(before:number,after:number):number|null {
 return nonnegativeInteger(before)&&nonnegativeInteger(after)&&after>=before?after-before:null;
}
function validPair(before:Sample,after:Sample):boolean {
 return before.instanceId===after.instanceId
  &&nonnegativeInteger(before.uptimeMs)&&nonnegativeInteger(after.uptimeMs)
  &&after.uptimeMs>before.uptimeMs
  &&nonnegativeInteger(before.receivedAtEpochMs)&&nonnegativeInteger(after.receivedAtEpochMs)
  &&after.receivedAtEpochMs>=before.receivedAtEpochMs
  &&nonnegativeInteger(before.heapUsedBytes)&&nonnegativeInteger(after.heapUsedBytes)
  &&nonnegativeInteger(before.liveThreads)&&nonnegativeInteger(after.liveThreads);
}
export function intervalTrends(instance:Instance):TrendRow[] {
 const rows:TrendRow[]=[];
 // History is already bounded by validateFleet; do not sort/recombine intervals
 // across process resets or delayed arrivals.
 const history=instance.history;
 for(let i=1;i<history.length;i++){
  const before=history[i-1],after=history[i];
  if(!validPair(before,after))continue;
  const elapsedMs=after.uptimeMs-before.uptimeMs;
  const gcTime=delta(before.gcCollectionTimeMs,after.gcCollectionTimeMs);
  const cpuTime=delta(before.processCpuTimeNs,after.processCpuTimeNs);
  rows.push({
   receivedAtEpochMs:after.receivedAtEpochMs,elapsedMs,
   heapDeltaBytes:after.heapUsedBytes-before.heapUsedBytes,
   liveThreads:after.liveThreads,threadDelta:after.liveThreads-before.liveThreads,
   gcCollections:delta(before.gcCollections,after.gcCollections),
   gcTimePercent:gcTime===null?null:100*gcTime/elapsedMs,
   cpuCores:cpuTime===null?null:cpuTime/elapsedMs/1_000_000,
  });
 }
 return rows;
}
export function signedMib(bytes:number):string {
 return (bytes>0?'+':'')+(bytes/1048576).toFixed(2)+' MiB';
}
export function signedCount(value:number):string {
 return (value>0?'+':'')+String(value);
}
export function observed(value:number|null,digits=2):string {
 return value===null?'Unavailable':value.toFixed(digits);
}
/** Fixed column names and numeric cells only, with empty cells for unavailable measurements. */
export function trendCsv(rows:TrendRow[]):string {
 const header='receivedAtEpochMs,elapsedMs,heapDeltaBytes,liveThreads,threadDelta,gcCollections,gcTimePercent,cpuCores';
 const csv=rows.map(r=>[
  r.receivedAtEpochMs,r.elapsedMs,r.heapDeltaBytes,r.liveThreads,r.threadDelta,
  r.gcCollections,r.gcTimePercent,r.cpuCores
 ].map(v=>v===null?'':String(v)).join(','));
 return [header,...csv].join('\r\n')+'\r\n';
}
