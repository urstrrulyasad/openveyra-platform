/** A bounded summary; never consumes model inputs, declarations or raw receipts. */
export const MAX_AI_EVALUATION_BYTES=4096;
const topKeys=['schemaVersion','kind','evidence','fallbackCause','sameDeclaredProvider','sameDeclaredRuntime','sameDeclaredSettings','left','right'] as const;
const counts=['modelOrders','exactOrders','providerFallbacks','unavailable','untested','identicalModelPairs','doubleFallbackPairs'] as const;
const outcomeCodes=['EXACT','OTHER_ORDER','FALLBACK','UNAVAILABLE','UNTESTED'] as const;
export type EvaluationOutcome=typeof outcomeCodes[number];
export const outcomeLabels:Record<EvaluationOutcome,string>={EXACT:'Expected order',OTHER_ORDER:'Different valid order',FALLBACK:'Provider fallback',UNAVAILABLE:'Unavailable receipt',UNTESTED:'Untested'};
type Score=Record<typeof counts[number],number>&{outcomes:EvaluationOutcome[][]};
const pairedCodes=['IDENTICAL_MODEL_ORDER','DIFFERENT_MODEL_ORDER','LEFT_MODEL_ONLY','RIGHT_MODEL_ONLY','BOTH_FALLBACK','NO_MODEL_ORDER'] as const;
export type PairedOutcome=typeof pairedCodes[number];
export const pairedLabels:Record<PairedOutcome,string>={
 IDENTICAL_MODEL_ORDER:'Identical reported model order',
 DIFFERENT_MODEL_ORDER:'Different reported model order',
 LEFT_MODEL_ONLY:'Only left reported a model order',
 RIGHT_MODEL_ONLY:'Only right reported a model order',
 BOTH_FALLBACK:'Both reported fallback',
 NO_MODEL_ORDER:'Neither reported a model order'
};
export interface EvaluationComparison{
 sameDeclaredProvider:boolean;sameDeclaredRuntime:boolean;sameDeclaredSettings:boolean;left:Score;right:Score;
 sameDeclaredModel?:true;pairedSlots?:PairedOutcome[][];
}
export function pairedSlotCounts(slots:PairedOutcome[][]){
 const flat=slots.flat();
 return pairedCodes.map(code=>({code,label:pairedLabels[code],count:flat.filter(value=>value===code).length}));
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
/**
 * A repeat summary reports cross-file equivalences and per-side totals but
 * hides ordered signals. Check only whether some equivalence assignment
 * exists, not what any actual OTHER_ORDER sequence was. In each scenario
 * there are at most four model receipts. EXACT fixes the same class (0),
 * OTHER_ORDER may belong to any one of four abstract non-exact classes
 * (at least five distinct non-exact permutations are possible in each
 * fixed scenario), and non-model outcomes have no class (-1).
 */
function feasiblePairTotals(slots:PairedOutcome[][],left:Score,right:Score):boolean{
 const classes=(outcome:EvaluationOutcome)=>outcome==='EXACT'?[0]:outcome==='OTHER_ORDER'?[1,2,3,4]:[-1];
 const equal=(a:number,b:number)=>a>=0&&a===b;
 const consistent=(code:PairedOutcome,a:number,b:number)=>
  code==='IDENTICAL_MODEL_ORDER'?equal(a,b):code==='DIFFERENT_MODEL_ORDER'?a>=0&&b>=0&&!equal(a,b):true;
 // Encode both totals in base 4; each is at most three scenarios.
 let totals=new Set<number>([0]);
 for(let i=0;i<3;i++){
  const [left0,left1]=left.outcomes[i].map(classes);
  const [right0,right1]=right.outcomes[i].map(classes);
  const possible=new Set<number>();
  for(const a of left0)for(const b of left1)for(const c of right0)for(const d of right1){
   if(consistent(slots[i][0],a,c)&&consistent(slots[i][1],b,d))
    possible.add((equal(a,b)?4:0)+(equal(c,d)?1:0));
  }
  const next=new Set<number>();
  for(const prior of totals)for(const pair of possible)next.add(prior+pair);
  totals=next;
 }
 return totals.has(left.identicalModelPairs*4+right.identicalModelPairs);
}
function validatePairedSlots(slots:any,left:Score,right:Score):PairedOutcome[][]{
 require(Array.isArray(slots)&&slots.length===3&&slots.every(pair=>Array.isArray(pair)&&pair.length===2&&
  pair.every(value=>pairedCodes.includes(value))));
 const model=(outcome:EvaluationOutcome)=>outcome==='EXACT'||outcome==='OTHER_ORDER';
 for(let i=0;i<3;i++)for(let j=0;j<2;j++){
  const a=left.outcomes[i][j],b=right.outcomes[i][j],code=slots[i][j];
  if(model(a)&&model(b)){
   if(a==='EXACT'&&b==='EXACT')require(code==='IDENTICAL_MODEL_ORDER');
   else if(a!==b)require(code==='DIFFERENT_MODEL_ORDER');
   else require(code==='IDENTICAL_MODEL_ORDER'||code==='DIFFERENT_MODEL_ORDER');
  }else if(model(a))require(code==='LEFT_MODEL_ONLY');
  else if(model(b))require(code==='RIGHT_MODEL_ONLY');
  else if(a==='FALLBACK'&&b==='FALLBACK')require(code==='BOTH_FALLBACK');
  else require(code==='NO_MODEL_ORDER');
 }
 require(feasiblePairTotals(slots,left,right));
 return slots;
}
export function decodeEvaluationComparison(text:string):EvaluationComparison{
 // Both formats are limited to plain ASCII enum values, no colons or escapes.
 // Count separators before accepting the parsed object (JSON.parse normalizes
 // duplicates); require canonical integer tokens in the original text.
 require(new TextEncoder().encode(text).length<=MAX_AI_EVALUATION_BYTES&&!text.includes('\\')&&
  text.match(/:\s*[0-6]\s*(?=[,}])/g)?.length===1+2*counts.length);
 const data=JSON.parse(text);
 const repeat=data?.kind==='openveyra-ai-evaluation-repeat-comparison';
 const expectedKeys=repeat?[...topKeys,'sameDeclaredModel','pairedSlots']:topKeys;
 require(text.split(':').length===expectedKeys.length+2*(counts.length+1)+1&&
  objectKeys(data,expectedKeys)&&data.schemaVersion===1&&(repeat||data.kind==='openveyra-ai-evaluation-comparison')&&
  data.evidence==='DECLARED_ONLY'&&data.fallbackCause==='NOT_OBSERVED'&&
  ['sameDeclaredProvider','sameDeclaredRuntime','sameDeclaredSettings'].every(k=>typeof data[k]==='boolean'));
 const left=score(data.left),right=score(data.right);
 const result:EvaluationComparison={sameDeclaredProvider:data.sameDeclaredProvider,sameDeclaredRuntime:data.sameDeclaredRuntime,
  sameDeclaredSettings:data.sameDeclaredSettings,left,right};
 if(repeat){
  require(data.sameDeclaredModel===true);
  result.sameDeclaredModel=true;
  result.pairedSlots=validatePairedSlots(data.pairedSlots,left,right);
 }
 return result;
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
