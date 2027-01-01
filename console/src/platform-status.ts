/** Read-only status DTOs; never render missing or malformed measurements as healthy. */
export interface ShieldStatus {
 mode:string;allowDynamicAttach:boolean;allowHeapDump:boolean;maxRequestsPerSecondPerKey:number;
 syncLlmEnabled:boolean;httpInspected:number;httpBlocked:number;jdbcBlockedEvents:number;
}
export interface SentinelStatus {
 killSwitchActive:boolean;bankingMode:boolean;auditEntries:number;auditHeadHash:string;auditIntegrityOk:boolean;
}
export interface LicenseStatus {
 edition:string;enterpriseActive:boolean;standardJvmAllowed:boolean;essentialSecurityAllowed:boolean;auditReadAllowed:boolean;reason:string;
}
interface ExtensionMetadata {
 id:string;version:string;publisher:string;catalog:'community';declaredPermissions:string[];keyId:string;artifactVerified?:boolean;
}
export interface ExchangeStatus {
 signedPackagesOnly:boolean;sentinelEnforcementMandatory:boolean;installedExtensions:ExtensionMetadata[];
 inventoryStatus:'UNCONFIGURED'|'INVALID'|'VERIFIED'|'UNAVAILABLE';revokedCount:number|null;
}
function record(raw:unknown):Record<string,unknown>{
 if(typeof raw!=='object'||raw===null||Array.isArray(raw))throw Error('Invalid platform status');
 return raw as Record<string,unknown>;
}
function bool(r:Record<string,unknown>,key:string):boolean{
 const value=r[key];if(typeof value!=='boolean')throw Error('Invalid platform status');return value;
}
function count(r:Record<string,unknown>,key:string):number{
 const value=r[key];if(typeof value!=='number'||!Number.isSafeInteger(value)||value<0)throw Error('Invalid platform status');return value;
}
function string(r:Record<string,unknown>,key:string,max=256):string{
 const value=r[key];if(typeof value!=='string'||!value.length||value.length>max||/[\x00-\x1f\x7f]/.test(value))throw Error('Invalid platform status');return value;
}
export function shieldStatus(raw:unknown):ShieldStatus{
 const r=record(raw),mode=string(r,'mode',32);
 return {mode,allowDynamicAttach:bool(r,'allowDynamicAttach'),allowHeapDump:bool(r,'allowHeapDump'),
  maxRequestsPerSecondPerKey:count(r,'maxRequestsPerSecondPerKey'),syncLlmEnabled:bool(r,'syncLlmEnabled'),
  httpInspected:count(r,'httpInspected'),httpBlocked:count(r,'httpBlocked'),jdbcBlockedEvents:count(r,'jdbcBlockedEvents')};
}
export function sentinelStatus(raw:unknown):SentinelStatus{
 const r=record(raw),auditHeadHash=string(r,'auditHeadHash',64);
 if(!/^[a-fA-F0-9]{64}$/.test(auditHeadHash))throw Error('Invalid audit head hash');
 return {killSwitchActive:bool(r,'killSwitchActive'),bankingMode:bool(r,'bankingMode'),auditEntries:count(r,'auditEntries'),
  auditHeadHash,auditIntegrityOk:bool(r,'auditIntegrityOk')};
}
export function licenseStatus(raw:unknown):LicenseStatus{
 const r=record(raw);
 return {edition:string(r,'edition',32),enterpriseActive:bool(r,'enterpriseActive'),standardJvmAllowed:bool(r,'standardJvmAllowed'),
  essentialSecurityAllowed:bool(r,'essentialSecurityAllowed'),auditReadAllowed:bool(r,'auditReadAllowed'),reason:string(r,'reason')};
}
export function exchangeStatus(raw:unknown):ExchangeStatus{
 const r=record(raw),entries=r['installedExtensions'];
 if(!Array.isArray(entries)||entries.length>1000)throw Error('Invalid extension list');
 const signedPackagesOnly=bool(r,'signedPackagesOnly'),sentinelEnforcementMandatory=bool(r,'sentinelEnforcementMandatory');
 // Legacy status has no proof of inventory verification: do not show its count as verified.
 if(!['configured','inventoryStatus','revokedCount','executionEnabled'].some(key=>key in r))
  return {signedPackagesOnly,sentinelEnforcementMandatory,installedExtensions:[],inventoryStatus:'UNAVAILABLE',revokedCount:null};
 const configured=bool(r,'configured'),executionEnabled=bool(r,'executionEnabled'),revokedCount=count(r,'revokedCount');
 const inventoryStatus=r['inventoryStatus'];
 if(executionEnabled||!signedPackagesOnly||!sentinelEnforcementMandatory||revokedCount>100||entries.length+revokedCount>100)
  throw Error('Invalid exchange policy');
 if(inventoryStatus!=='VERIFIED'){
  if(!((inventoryStatus==='UNCONFIGURED'&&!configured)||(inventoryStatus==='INVALID'&&configured))
   ||entries.length!==0||revokedCount!==0)throw Error('Invalid exchange inventory');
  return {signedPackagesOnly,sentinelEnforcementMandatory,installedExtensions:[],inventoryStatus,revokedCount:null};
 }
 if(!configured)throw Error('Invalid exchange configuration');
 const ids=new Set<string>();
 const installedExtensions:ExtensionMetadata[]=entries.map(raw=>{
  const entry=record(raw);
  const id=string(entry,'id',64),version=string(entry,'version',64),publisher=string(entry,'publisher',80),keyId=string(entry,'keyId',64);
  const declaredPermissions=entry['declaredPermissions'];
  if(!/^[a-z0-9.-]{2,64}$/.test(id)||ids.has(id)||entry['catalog']!=='community'
    ||!/^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/.test(version)||!/^[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}$/.test(publisher)
    ||!/^[A-Za-z0-9._-]{1,64}$/.test(keyId)||!Array.isArray(declaredPermissions)||declaredPermissions.length>3
    ||declaredPermissions.some(p=>typeof p!=='string'||!['READ_TELEMETRY','READ_SBOM','PROPOSE_TUNING'].includes(p))
    ||new Set(declaredPermissions).size!==declaredPermissions.length)throw Error('Invalid extension metadata');
  ids.add(id);
  const artifact='artifactVerified' in entry ? {artifactVerified:bool(entry,'artifactVerified')} : {};
  return {id,version,publisher,catalog:'community',declaredPermissions,keyId,...artifact};
 });
 return {signedPackagesOnly,sentinelEnforcementMandatory,installedExtensions,inventoryStatus,revokedCount};
}
