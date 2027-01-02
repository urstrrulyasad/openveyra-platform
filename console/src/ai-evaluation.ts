/** A bounded summary; never consumes model inputs, declarations or raw receipts. */
export const MAX_AI_EVALUATION_BYTES=4096;
const topKeys=['schemaVersion','kind','evidence','fallbackCause','sameDeclaredProvider','sameDeclaredRuntime','sameDeclaredSettings','left','right'] as const;
const counts=['modelOrders','exactOrders','providerFallbacks','unavailable','untested','identicalModelPairs','doubleFallbackPairs'] as const;
const outcomeCodes=['EXACT','OTHER_ORDER','FALLBACK','UNAVAILABLE','UNTESTED'] as const;
export type EvaluationOutcome=typeof outcomeCodes[number];
export const outcomeLabels:Record<EvaluationOutcome,string>={EXACT:'Expected order',OTHER_ORDER:'Different valid order',FALLBACK:'Provider fallback',UNAVAILABLE:'Unavailable receipt',UNTESTED:'Untested'};
type Score=Record<typeof counts[number],number>&{outcomes:EvaluationOutcome[][]};
export interface EvaluationComparison{
 sameDeclaredProvider:boolean;sameDeclaredRuntime:boolean;sameDeclaredSettings:boolean;left:Score;right:Score;
}
function require(condition:unknown):asserts condition{if(!condition)throw Error('Invalid evaluation comparison');}
function objectKeys(data:any,keys:readonly string[]){
 return data&&typeof data==='object'&&!Array.isArray(data)&&Object.keys(data).length===keys.length&&keys.every(k=>Object.hasOwn(data,k));
}
function score(data:any):Score{
 require(objectKeys(data,[...counts,'outcomes']));
 require(counts.every(k=>Number.isInteger(data[k])&&data[k]>=0&&data[k]<=6));
 require(Array.isArray(data.outcomes)&&data.outcomes.length===3&&
  data.outcomes.every((pair:unknown)=>Array.isArray(pair)&&pair.length===2&&pair.every(x=>outcomeCodes.includes(x))));
 const pairs:EvaluationOutcome[][]=data.outcomes;
 const flat=pairs.flat();
 const numberOf=(code:EvaluationOutcome)=>flat.filter(x=>x===code).length;
 const doubleExact=pairs.filter(p=>p.every(x=>x==='EXACT')).length;
 const doubleOther=pairs.filter(p=>p.every(x=>x==='OTHER_ORDER')).length;
 require(data.exactOrders===numberOf('EXACT')&&data.modelOrders===numberOf('EXACT')+numberOf('OTHER_ORDER')
   &&data.providerFallbacks===numberOf('FALLBACK')&&data.unavailable===numberOf('UNAVAILABLE')&&data.untested===numberOf('UNTESTED')
   &&data.doubleFallbackPairs===pairs.filter(p=>p.every(x=>x==='FALLBACK')).length
   &&data.identicalModelPairs>=doubleExact&&data.identicalModelPairs<=doubleExact+doubleOther);
 return {modelOrders:data.modelOrders,exactOrders:data.exactOrders,providerFallbacks:data.providerFallbacks,
  unavailable:data.unavailable,untested:data.untested,identicalModelPairs:data.identicalModelPairs,
  doubleFallbackPairs:data.doubleFallbackPairs,outcomes:pairs};
}
export function decodeEvaluationComparison(text:string):EvaluationComparison{
 // Allowed strings are plain ASCII, no colons or escapes. Count key separators
 // before JSON.parse normalizes duplicates; require canonical integer tokens.
 require(new TextEncoder().encode(text).length<=MAX_AI_EVALUATION_BYTES&&!text.includes('\\')&&
  text.split(':').length===topKeys.length+2*(counts.length+1)+1&&
  text.match(/:\s*[0-6]\s*(?=[,}])/g)?.length===1+2*counts.length);
 const data=JSON.parse(text);
 require(objectKeys(data,topKeys)&&data.schemaVersion===1&&data.kind==='openveyra-ai-evaluation-comparison'&&
  data.evidence==='DECLARED_ONLY'&&data.fallbackCause==='NOT_OBSERVED'&&
  ['sameDeclaredProvider','sameDeclaredRuntime','sameDeclaredSettings'].every(k=>typeof data[k]==='boolean'));
 return {sameDeclaredProvider:data.sameDeclaredProvider,sameDeclaredRuntime:data.sameDeclaredRuntime,
  sameDeclaredSettings:data.sameDeclaredSettings,left:score(data.left),right:score(data.right)};
}

/** Public synthetic v1 case order mirrors LocalAiEvaluation.evaluation-template. */
const scenarios=[
 ['high_gc','heap_pressure','deadlock','heap_pressure'],
 ['thread_pressure','latency_regression','pool_pressure'],
 ['allocation_pressure','cpu_saturation','vulnerability_review']
] as const;
export const evaluationProviders=['ollama','llama-cpp','lm-studio'] as const;
export function evaluationCommands(provider:unknown):string[]{
 if(!evaluationProviders.some(id=>id===provider))return [];
 return scenarios.map(input=>'openveyra manage ai triage '+provider+' '+input.join(',')+' --json');
}

/** One redacted stdout line, optionally with its terminal line ending. */
export function decodePastedEvaluationComparison(text:string):EvaluationComparison{
 if(text.endsWith('\r\n'))text=text.slice(0,-2);
 else if(text.endsWith('\n'))text=text.slice(0,-1);
 if(/[\r\n]/.test(text))throw Error('Invalid comparison line');
 return decodeEvaluationComparison(text);
}
