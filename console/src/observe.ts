import type {Instance, Sample} from './metrics';

export type Lens='gc'|'memory'|'threads';
export const lenses:Record<Lens,string>={gc:'Garbage collection',memory:'Memory',threads:'Threads'};

function counter(value:number):boolean {
 return Number.isSafeInteger(value)&&value>=0;
}

/** Use only the uninterrupted suffix of one process. Never span a restart. */
export function observation(vm:Instance) {
 const last=vm.latest;
 const points:Sample[]=[last];
 let index=vm.history.length-1;
 if(vm.history[index]?.receivedAtEpochMs===last.receivedAtEpochMs&&vm.history[index]?.uptimeMs===last.uptimeMs)index--;
 for(;index>=0;index--){
  const older=vm.history[index],newer=points[0];
  if(older.instanceId!==last.instanceId||![older.uptimeMs,newer.uptimeMs,older.receivedAtEpochMs,newer.receivedAtEpochMs].every(counter)
    ||older.uptimeMs>=newer.uptimeMs||older.receivedAtEpochMs>newer.receivedAtEpochMs)break;
  points.unshift(older);
 }
 const first=points[0];
 const elapsed=last.uptimeMs-first.uptimeMs;
 function difference(key:'gcCollections'|'gcCollectionTimeMs'){
  if(!elapsed||points.some((s,i)=>!counter(s[key])||(i>0&&s[key]<points[i-1][key])))return null;
  return last[key]-first[key];
 }
 const gcMs=difference('gcCollectionTimeMs');
 const threads=points.map(s=>s.liveThreads);
 const heap=points.map(s=>s.heapUsedBytes);
 return {
  id:last.instanceId,latest:last,samples:points.length,elapsed,
  collections:difference('gcCollections'),gcMs,gcPercent:gcMs===null?null:100*gcMs/elapsed,
  peakThreads:threads.every(counter)?Math.max(...threads):null,
  threadDelta:elapsed&&threads.every(counter)?last.liveThreads-first.liveThreads:null,
  peakHeap:heap.every(counter)?Math.max(...heap):null,
  heapDelta:elapsed&&heap.every(counter)?last.heapUsedBytes-first.heapUsedBytes:null,
  headroom:counter(last.heapMaxBytes)&&last.heapMaxBytes>0&&last.heapMaxBytes>=last.heapUsedBytes
   ?last.heapMaxBytes-last.heapUsedBytes:null
 };
}

export function compareFleet(instances:Instance[],lens:Lens,filter:string){
 const needle=filter.trim().toLowerCase();
 return instances.filter(v=>v.latest.instanceId.includes(needle)).map(observation).sort((a,b)=>{
  const rank=(r:typeof a)=>lens==='gc'?r.gcPercent:lens==='memory'?r.latest.heapUsedBytes:r.latest.liveThreads;
  return (rank(b)??-1)-(rank(a)??-1)||a.id.localeCompare(b.id);
 });
}
