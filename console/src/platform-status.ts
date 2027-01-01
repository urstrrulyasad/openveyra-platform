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
export interface ExchangeStatus {
 signedPackagesOnly:boolean;sentinelEnforcementMandatory:boolean;installedExtensions:unknown[];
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
 const r=record(raw),installedExtensions=r['installedExtensions'];
 if(!Array.isArray(installedExtensions)||installedExtensions.length>1000)throw Error('Invalid extension list');
 return {signedPackagesOnly:bool(r,'signedPackagesOnly'),sentinelEnforcementMandatory:bool(r,'sentinelEnforcementMandatory'),installedExtensions};
}
