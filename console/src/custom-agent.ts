export const MAX_CUSTOM_AGENT_BYTES=4096;
export const diagnosticSteps=[
 ['jvm-diagnostic','JVM Diagnostic'],
 ['gc-analysis','GC Analysis'],
 ['memory-analysis','Memory Analysis'],
 ['thread-analysis','Thread Analysis'],
 ['spring-boot-diagnostic','Spring Boot Diagnostic'],
 ['database-diagnostic','Database Diagnostic']
] as const;
export type DiagnosticStep=typeof diagnosticSteps[number][0];
export interface CustomAgentPlan {
 format:'openveyra.custom-agent.v1';
 name:string;
 mode:'sequential'|'parallel';
 steps:DiagnosticStep[];
 maxSteps:number;
 maxSamples:2;
 capability:'telemetry.read';
}
const validIds=new Set<string>(diagnosticSteps.map(([id])=>id));
const expectedKeys='capability,format,maxSamples,maxSteps,mode,name,steps';

/** Only a portable declarative draft. Never an executable agent or an authorization grant. */
export function validateCustomAgent(value:unknown):CustomAgentPlan{
 if(typeof value!=='object'||value===null||Array.isArray(value))throw Error('Invalid agent plan');
 const v=value as Record<string,unknown>;
 if(Object.keys(v).sort().join(',')!==expectedKeys||
    v['format']!=='openveyra.custom-agent.v1'||
    typeof v['name']!=='string'||v['name'].trim()!==v['name']||!/^[A-Za-z0-9](?:[A-Za-z0-9 _-]{0,46}[A-Za-z0-9_-])?$/.test(v['name'])||
    (v['mode']!=='sequential'&&v['mode']!=='parallel')||
    v['maxSamples']!==2||v['capability']!=='telemetry.read'||
    typeof v['maxSteps']!=='number'||!Number.isSafeInteger(v['maxSteps'])||v['maxSteps']<1||v['maxSteps']>6||
    !Array.isArray(v['steps'])||v['steps'].length<1||v['steps'].length>v['maxSteps']||
    !v['steps'].every(s=>typeof s==='string'&&validIds.has(s))||new Set(v['steps']).size!==v['steps'].length)
    throw Error('Invalid agent plan');
 return {format:'openveyra.custom-agent.v1',name:v['name'],mode:v['mode'],steps:[...v['steps']] as DiagnosticStep[],
  maxSteps:v['maxSteps'],maxSamples:2,capability:'telemetry.read'};
}
export function encodeCustomAgent(name:string,mode:CustomAgentPlan['mode'],steps:DiagnosticStep[],maxSteps:number):string{
 return JSON.stringify(validateCustomAgent({format:'openveyra.custom-agent.v1',name,mode,steps,maxSteps,
  maxSamples:2,capability:'telemetry.read'}),null,2)+'\n';
}
export function decodeCustomAgent(text:string):CustomAgentPlan{
 if(new TextEncoder().encode(text).length>MAX_CUSTOM_AGENT_BYTES||
    // The exact flat contract has seven keys and no colons in allowed string values.
    // Escapes are unnecessary in its ASCII alphabet and are refused.
    text.includes('\\')||text.split(':').length!==8||
    !/"maxSamples"[ \t\r\n]*:[ \t\r\n]*2[ \t\r\n]*[,}]/.test(text)||
    !/"maxSteps"[ \t\r\n]*:[ \t\r\n]*[1-6][ \t\r\n]*[,}]/.test(text))
  throw Error('Invalid agent plan');
 return validateCustomAgent(JSON.parse(text));
}
