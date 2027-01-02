/** The offline result is untrusted, and it cannot identify or authenticate an experiment. */
export const MAX_TUNING_REVIEW_BYTES=2048;
const keys=['format','decision','change','activation','jdk','pairs','throughputWins','latencyWins','reasons','approved','autoMutation','rollback'];
export const rollbackText='Retain the prior configuration. If already applied, restore the prior image, flags and logging settings via your approved procedure and recheck health and service budgets.';
export const reviewDecisions={
 ROLLBACK_RECOMMENDED:'Rollback recommended',
 INCONCLUSIVE_BASELINE:'Inconclusive baseline',
 NO_CLEAR_GAIN:'No clear gain',
 REVIEW_REQUIRED:'Independent review required'
} as const;
export const reasonLabels={
 MEMORY_BUDGET:'Candidate exceeded memory budget',P99_BUDGET:'Candidate exceeded p99 latency budget',
 ERROR_BUDGET:'Candidate exceeded error budget',ERROR_INCREASE:'Candidate increased errors',
 THROUGHPUT_REGRESSION:'Throughput fell at least 5% in a pair',P99_REGRESSION:'p99 latency rose at least 5% in a pair',
 BASELINE_OUTSIDE_BUDGET:'Baseline was outside a budget',INSUFFICIENT_REPEATABLE_GAIN:'Insufficient repeatable gain',
 REPEATED_GAIN:'Repeatable gain without a veto'
} as const;
type Decision=keyof typeof reviewDecisions;
type Reason=keyof typeof reasonLabels;
const rollbackReasons:Reason[]=['MEMORY_BUDGET','P99_BUDGET','ERROR_BUDGET','ERROR_INCREASE','THROUGHPUT_REGRESSION','P99_REGRESSION'];
export interface TuningReview {
 decision:Decision;change:'HEAP_LIMIT'|'COLLECTOR'|'UNIFIED_LOGGING';activation:'RESTART_REQUIRED'|'DYNAMIC_IF_SUPPORTED';
 jdk:number;pairs:number;throughputWins:number;latencyWins:number;reasons:Reason[];
}
export function decodeTuningReview(text:string):TuningReview {
 // The exact CLI form has no escapes or colons inside strings.
 if(new TextEncoder().encode(text).length>MAX_TUNING_REVIEW_BYTES||text.includes('\\')||text.split(':').length!==keys.length+1||
    text.match(/:\s*(?:0|[1-9][0-9]?)\s*(?=[,}])/g)?.length!==4)throw Error('Invalid tuning review');
 const v=JSON.parse(text);
 if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).length!==keys.length||!keys.every(key=>Object.hasOwn(v,key))||
    v.format!=='openveyra.tuning-review.v1'||typeof v.decision!=='string'||!Object.hasOwn(reviewDecisions,v.decision)||
    !['HEAP_LIMIT','COLLECTOR','UNIFIED_LOGGING'].includes(v.change)||![8,11,17,21,25].includes(v.jdk)||
    v.change==='UNIFIED_LOGGING'&&v.jdk===8||v.activation!==(v.change==='UNIFIED_LOGGING'?'DYNAMIC_IF_SUPPORTED':'RESTART_REQUIRED')||
    !Number.isInteger(v.pairs)||v.pairs<3||v.pairs>20||
    ![v.throughputWins,v.latencyWins].every(n=>Number.isInteger(n)&&n>=0&&n<=v.pairs)||
    !Array.isArray(v.reasons)||v.reasons.length<1||v.reasons.length>6||new Set(v.reasons).size!==v.reasons.length||
    !v.reasons.every((r:unknown)=>typeof r==='string'&&Object.hasOwn(reasonLabels,r))||v.approved!==false||v.autoMutation!==false||v.rollback!==rollbackText)
  throw Error('Invalid tuning review');
 const repeated=3*Math.max(v.throughputWins,v.latencyWins)>=2*v.pairs;
 const only=(reason:Reason)=>v.reasons.length===1&&v.reasons[0]===reason;
 const coherent=v.decision==='ROLLBACK_RECOMMENDED'?v.reasons.every((r:Reason)=>rollbackReasons.includes(r))
   &&!(v.reasons.includes('THROUGHPUT_REGRESSION')&&v.throughputWins===v.pairs)
   &&!(v.reasons.includes('P99_REGRESSION')&&v.latencyWins===v.pairs):
  v.decision==='INCONCLUSIVE_BASELINE'?only('BASELINE_OUTSIDE_BUDGET'):
  v.decision==='NO_CLEAR_GAIN'?only('INSUFFICIENT_REPEATABLE_GAIN')&&!repeated:
  only('REPEATED_GAIN')&&repeated;
 if(!coherent)throw Error('Inconsistent tuning review');
 return {decision:v.decision,change:v.change,activation:v.activation,jdk:v.jdk,pairs:v.pairs,
  throughputWins:v.throughputWins,latencyWins:v.latencyWins,reasons:v.reasons};
}
