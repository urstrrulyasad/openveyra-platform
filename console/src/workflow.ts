export const MAX_WORKFLOW_BYTES=4096;
const ids=new Set(['jvm-diagnostic','gc-analysis','memory-analysis','thread-analysis','spring-boot-diagnostic','database-diagnostic']);
export interface WorkflowTemplate {schemaVersion:1;name:string;steps:string[]}

/** A workflow file is data only. No commands, URLs, credentials, runtime IDs or free text prompts. */
export function validateWorkflow(value:unknown):WorkflowTemplate{
 if(typeof value!=='object'||value===null||Array.isArray(value))throw Error('Invalid workflow');
 const v=value as Record<string,unknown>;
 if(Object.keys(v).sort().join(',')!=='name,schemaVersion,steps'||v['schemaVersion']!==1||
    typeof v['name']!=='string'||!/^[A-Za-z0-9][A-Za-z0-9 _-]{0,47}$/.test(v['name'])||
    !Array.isArray(v['steps'])||v['steps'].length<1||v['steps'].length>6||
    !v['steps'].every(s=>typeof s==='string'&&ids.has(s))||new Set(v['steps']).size!==v['steps'].length)
  throw Error('Invalid workflow');
 return {schemaVersion:1,name:v['name'],steps:[...v['steps']] as string[]};
}
export function encodeWorkflow(name:string,steps:string[]):string{
 return JSON.stringify(validateWorkflow({schemaVersion:1,name,steps}),null,2)+'\n';
}
export function decodeWorkflow(text:string):WorkflowTemplate{
 if(new TextEncoder().encode(text).length>MAX_WORKFLOW_BYTES)throw Error('Workflow too large');
 return validateWorkflow(JSON.parse(text));
}
