export const MAX_WORKFLOW_BYTES=4096;
const ids=new Set(['jvm-diagnostic','gc-analysis','memory-analysis','thread-analysis','spring-boot-diagnostic','database-diagnostic']);
export type WorkflowMode='sequential'|'parallel';
export type WorkflowTemplate=
 {schemaVersion:1;name:string;steps:string[]}|
 {schemaVersion:2;name:string;steps:string[];mode:WorkflowMode};

/** A workflow file is data only. No commands, URLs, credentials, runtime IDs or free text prompts. */
export function validateWorkflow(value:unknown):WorkflowTemplate{
 if(typeof value!=='object'||value===null||Array.isArray(value))throw Error('Invalid workflow');
 const v=value as Record<string,unknown>,keys=Object.keys(v).sort().join(',');
 const legacy=v['schemaVersion']===1&&keys==='name,schemaVersion,steps';
 const modern=v['schemaVersion']===2&&keys==='mode,name,schemaVersion,steps'&&(v['mode']==='parallel'||v['mode']==='sequential');
 if((!legacy&&!modern)||
    typeof v['name']!=='string'||!/^[A-Za-z0-9][A-Za-z0-9 _-]{0,47}$/.test(v['name'])||
    !Array.isArray(v['steps'])||v['steps'].length<1||v['steps'].length>6||
    !v['steps'].every(s=>typeof s==='string'&&ids.has(s))||new Set(v['steps']).size!==v['steps'].length)
  throw Error('Invalid workflow');
 const steps=[...v['steps']] as string[];
 return legacy?{schemaVersion:1,name:v['name'],steps}:{schemaVersion:2,name:v['name'],steps,mode:v['mode'] as WorkflowMode};
}
export function encodeWorkflow(name:string,steps:string[],mode:WorkflowMode='sequential'):string{
 // Keep sequential exports compatible with existing v1 templates.
 return JSON.stringify(validateWorkflow(mode==='sequential'?{schemaVersion:1,name,steps}:{schemaVersion:2,name,steps,mode}),null,2)+'\n';
}
export function decodeWorkflow(text:string):WorkflowTemplate{
 if(new TextEncoder().encode(text).length>MAX_WORKFLOW_BYTES)throw Error('Workflow too large');
 return validateWorkflow(JSON.parse(text));
}
