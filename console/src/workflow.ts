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

export const triggers=['NEVER','ATTENTION','INSUFFICIENT_DATA','ANY_FINDING','ALWAYS'] as const;
/** Separate from v1/v2 workflow exports. Nothing identifying the operator or JVM is serialized. */
export function encodeSchedule(intervalMinutes:number,mode:WorkflowMode,steps:string[],condition:string,followUp:string[]):string {
 if(!Number.isSafeInteger(intervalMinutes)||intervalMinutes<1||intervalMinutes>1440||
    !triggers.some(value=>value===condition)||!Array.isArray(followUp)||
    (condition==='NEVER')!==(followUp.length===0))throw Error('Invalid schedule');
 const check=(plan:string[])=>validateWorkflow({schemaVersion:2,name:'Schedule',mode,steps:plan}).steps;
 return JSON.stringify({format:'openveyra.schedule.v1',intervalMinutes,mode,steps:check(steps),
    condition,followUp:followUp.length?check(followUp):[]},null,2)+'\n';
}

interface ScheduleTemplate {
 format:'openveyra.schedule.v1';intervalMinutes:number;mode:WorkflowMode;
 steps:string[];condition:typeof triggers[number];followUp:string[];
}

/** Accept the same six fields from the local CLI or Studio, never a runnable job. */
export function decodeSchedule(text:string):ScheduleTemplate{
 if(new TextEncoder().encode(text).length>MAX_WORKFLOW_BYTES)throw Error('Schedule too large');
 const value=JSON.parse(text);
 // This flat format has six keys and no other colons, even in allowed string values.
 // Reject duplicate keys instead of relying on JSON.parse's last-key-wins behaviour.
 if(!value||typeof value!=='object'||Array.isArray(value)||text.split(':').length!==7||
    Object.keys(value).sort().join(',')!=='condition,followUp,format,intervalMinutes,mode,steps'||
    value.format!=='openveyra.schedule.v1')throw Error('Invalid schedule');
 // Project through the export validator so both directions enforce the same limits.
 return JSON.parse(encodeSchedule(value.intervalMinutes,value.mode,value.steps,value.condition,value.followUp));
}

export interface AgentRow {id:string;name:string;execution:'telemetry'|'archive-required'}

/** A broken catalog must not leave a previously runnable workflow enabled. */
export function diagnosticCatalog(raw:unknown):AgentRow[]{
 if(!Array.isArray(raw)||raw.length>128)throw Error('Invalid agent catalog');
 const seen=new Set<string>();
 return raw.map(row=>{
  if(!row||typeof row!=='object'||typeof row.id!=='string'||!/^[a-z0-9][a-z0-9-]{0,63}$/.test(row.id)||
     seen.has(row.id)||typeof row.name!=='string'||!row.name.trim()||row.name.length>128||
     !(row.execution==='archive-required'||(row.execution==='telemetry'&&ids.has(row.id))))
   throw Error('Unexpected diagnostic agent');
  seen.add(row.id);
  return {id:row.id,name:row.name,execution:row.execution};
 });
}
