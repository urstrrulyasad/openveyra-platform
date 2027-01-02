export const changes=['HEAP_LIMIT','COLLECTOR','UNIFIED_LOGGING'] as const;
export const jdks=[8,11,17,21,25] as const;
export const MIN_PAIRS=3,MAX_PAIRS=20;
export const bounds={
 throughput:{label:'Requests/sec',min:1,max:1000000000},
 p99Micros:{label:'p99 (µs)',min:1,max:1000000000},
 errorPpm:{label:'Errors (ppm)',min:0,max:1000000},
 rssMiB:{label:'RSS (MiB)',min:1,max:16777216}
} as const;
export const fields=Object.keys(bounds) as (keyof typeof bounds)[];
export type Measurement=Record<keyof typeof bounds,number>;
export type MeasurementDraft=Record<keyof typeof bounds,string>;
export type Pair={baseline:MeasurementDraft,candidate:MeasurementDraft};
export const sides=['baseline','candidate'] as const;
export type Side=typeof sides[number];
export interface ExperimentDraft{
 workload:string;change:string;jdk:number;memoryBudgetMiB:string;maxP99Micros:string;maxErrorPpm:string;pairs:Pair[];
}
export interface Experiment{
 format:'openveyra.tuning.v1';change:typeof changes[number];workload:string;jdk:typeof jdks[number];
 memoryBudgetMiB:number;maxP99Micros:number;maxErrorPpm:number;baseline:Measurement[];candidate:Measurement[];
}
export const blankPair=():Pair=>({baseline:{throughput:'',p99Micros:'',errorPpm:'',rssMiB:''},candidate:{throughput:'',p99Micros:'',errorPpm:'',rssMiB:''}});
export const blankExperiment=():ExperimentDraft=>({workload:'',change:'HEAP_LIMIT',jdk:21,memoryBudgetMiB:'',
 maxP99Micros:'',maxErrorPpm:'',pairs:Array.from({length:MIN_PAIRS},blankPair)});
export function integer(text:string,min:number,max:number):number|null{
 if(!/^(?:0|[1-9][0-9]{0,9})$/.test(text)||text.trim()!==text)return null;
 const n=Number(text);return Number.isSafeInteger(n)&&n>=min&&n<=max?n:null;
}
export function workloadValid(text:string):boolean{
 return /^[A-Za-z0-9][A-Za-z0-9_.-]{0,47}$/.test(text)&&text.trim()===text;
}
export function encodeExperiment(draft:ExperimentDraft):string{
 const {workload,change,jdk,pairs}=draft;
 const memoryBudgetMiB=integer(draft.memoryBudgetMiB,bounds.rssMiB.min,bounds.rssMiB.max);
 const maxP99Micros=integer(draft.maxP99Micros,bounds.p99Micros.min,bounds.p99Micros.max);
 const maxErrorPpm=integer(draft.maxErrorPpm,bounds.errorPpm.min,bounds.errorPpm.max);
 if(!workloadValid(workload))throw Error('Enter a valid workload label.');
 if(!changes.some(c=>c===change)||!jdks.some(j=>j===jdk)||(change==='UNIFIED_LOGGING'&&jdk<11))throw Error('Choose a supported JDK and change.');
 if(memoryBudgetMiB===null)throw Error('Enter a valid memory budget.');
 if(maxP99Micros===null)throw Error('Enter a valid maximum p99 latency.');
 if(maxErrorPpm===null)throw Error('Enter a valid maximum error rate.');
 if(pairs.length<MIN_PAIRS||pairs.length>MAX_PAIRS)throw Error('Include 3–20 paired runs.');
 const collect=(side:Side)=>pairs.map((pair,i)=>{
  const m={} as Measurement;
  for(const key of fields){
   const value=integer(pair[side][key],bounds[key].min,bounds[key].max);
   if(value===null)throw Error('Pair '+(i+1)+' '+side+': '+bounds[key].label+' must be an integer from '+bounds[key].min+' to '+bounds[key].max+'.');
   m[key]=value;
  }
  return m;
 });
 const experiment:Experiment={format:'openveyra.tuning.v1',change:change as Experiment['change'],workload,jdk:jdk as Experiment['jdk'],
  memoryBudgetMiB,maxP99Micros,maxErrorPpm,baseline:collect('baseline'),candidate:collect('candidate')};
 // A fixed projection. No draft metadata, identifiers, arbitrary code or commands are exported.
 return JSON.stringify(experiment,null,2)+'\n';
}

export const MAX_EXPERIMENT_BYTES=64*1024;
const experimentKeys=['format','change','workload','jdk','memoryBudgetMiB','maxP99Micros','maxErrorPpm','baseline','candidate'];
function exactKeys(value:unknown,keys:readonly string[]):value is Record<string,unknown>{
 return !!value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
}

/** Project a bounded exported experiment back to a fresh editable draft. */
export function decodeExperiment(text:string):ExperimentDraft {
 // No values in this schema can contain colons or escapes. Count fields before
 // JSON.parse merges duplicates; require the CLI's unsigned decimal tokens.
 if(new TextEncoder().encode(text).length>MAX_EXPERIMENT_BYTES||text.includes('\\'))throw Error('Invalid experiment');
 const data=JSON.parse(text);
 if(!exactKeys(data,experimentKeys)||data['format']!=='openveyra.tuning.v1'||typeof data['workload']!=='string'||
    typeof data['change']!=='string'||typeof data['jdk']!=='number'||
    !Array.isArray(data['baseline'])||!Array.isArray(data['candidate']))throw Error('Invalid experiment');
 const {baseline,candidate}=data;
 if(baseline.length!==candidate.length||baseline.length<MIN_PAIRS||baseline.length>MAX_PAIRS||
    text.split(':').length!==experimentKeys.length+2*fields.length*baseline.length+1||
    text.match(/:\s*(?:0|[1-9][0-9]{0,9})\s*(?=[,}])/g)?.length!==4+2*fields.length*baseline.length)throw Error('Invalid experiment');
 const numberText=(value:unknown)=>{
  if(typeof value!=='number'||!Number.isSafeInteger(value))throw Error('Invalid measurement');
  return String(value);
 };
 const read=(row:unknown):MeasurementDraft=>{
  if(!exactKeys(row,fields))throw Error('Invalid measurement');
  const measurement={} as MeasurementDraft;
  for(const field of fields)measurement[field]=numberText(row[field]);
  return measurement;
 };
 const draft:ExperimentDraft={workload:data['workload'],change:data['change'],jdk:data['jdk'],
  memoryBudgetMiB:numberText(data['memoryBudgetMiB']),maxP99Micros:numberText(data['maxP99Micros']),maxErrorPpm:numberText(data['maxErrorPpm']),
  pairs:baseline.map((row,i)=>({baseline:read(row),candidate:read(candidate[i])}))};
 encodeExperiment(draft); // Shared JDK, label, pair and measurement bounds.
 return draft;
}
