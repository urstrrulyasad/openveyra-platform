import type {ShieldStatus,SentinelStatus,ExchangeStatus,LicenseStatus} from './platform-status';

export interface AuditRow {occurredMs:number;role:string;action:string;instanceId:string|null}

export function auditEvents(raw:unknown):AuditRow[]{
 if(!raw||typeof raw!=='object'||!('events' in raw)||!Array.isArray(raw.events)||raw.events.length>100)
  throw Error('Invalid audit window');
 return raw.events.map((event:unknown)=>{
  if(!event||typeof event!=='object'||Array.isArray(event))throw Error('Invalid event');
  const {occurredMs,role,action,instanceId}=event as Record<string,unknown>;
  if(typeof occurredMs!=='number'||!Number.isSafeInteger(occurredMs)||occurredMs<=0||occurredMs>8640000000000000||
     typeof role!=='string'||!/^[A-Za-z0-9_-]{1,16}$/.test(role)||
     typeof action!=='string'||!/^[A-Za-z0-9_-]{1,32}$/.test(action)||
     !(instanceId===null||typeof instanceId==='string'&&/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(instanceId)))
    throw Error('Invalid event fields');
  return {occurredMs,role,action,instanceId};
 });
}

export function filterEvents(events:AuditRow[],role:string,action:string,instance:string){
 const needle=instance.toLowerCase().trim();
 return events.filter(e=>(!role||role===e.role)&&(!action||action===e.action)&&
  (!needle||e.instanceId?.includes(needle)));
}

// Explicit projection, never serialize raw server objects or UUIDs.
export function exportAudit(events:AuditRow[]){
 return JSON.stringify({format:'openveyra.audit-window.v1',instanceIdsIncluded:false,
  events:events.map(({occurredMs,role,action})=>({occurredMs,role,action}))},null,2)+'\n';
}

export function review(shield:ShieldStatus|null,sentinel:SentinelStatus|null,
                      exchange:ExchangeStatus|null,license:LicenseStatus|null){
 const state=(rule:string,actual:boolean|undefined,expected:boolean)=>({
  rule,expected:expected?'Enabled':'Disabled',observed:actual===undefined?'Unavailable':actual?'Enabled':'Disabled',
  result:actual===undefined?'Unknown':actual===expected?'Matches':'Review'
 });
 return [
  state('Banking Mode',sentinel?.bankingMode,true),
  state('Dynamic attach',shield?.allowDynamicAttach,false),
  state('Heap dump permission',shield?.allowHeapDump,false),
  state('Synchronous AI on request path',shield?.syncLlmEnabled,false),
  state('Signed extensions required',exchange?.signedPackagesOnly,true),
  state('Extension policy enforcement',exchange?.sentinelEnforcementMandatory,true),
  state('Standard Java permitted',license?.standardJvmAllowed,true),
  state('Essential security permitted',license?.essentialSecurityAllowed,true),
  state('Audit access permitted',license?.auditReadAllowed,true)
 ];
}
