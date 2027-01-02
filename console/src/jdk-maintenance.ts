import type {JdkSelection} from './jdk-selection';
export const maintenanceActions=['PIN','SELECT','ROLLBACK'] as const;
export type MaintenanceAction=typeof maintenanceActions[number];
export interface MaintenancePlan {
 action:MaintenanceAction;
 target:string;
 command:string;
 expectedSource:JdkSelection['source'];
 previousDefault:string|null;
}
function exactSupported(value:string):boolean{
 if(!/^[0-9][0-9A-Za-z._+-]{0,31}$/.test(value)||/^[0-9]+$/.test(value))return false;
 const parts=value.split(/[._+-]/),major=parts[0]==='1'&&parts.length>1?parts[1]:parts[0];
 return ['8','11','17','21','25'].includes(major)&&parts.length>=2&&parts.slice(1).every(Boolean)&&
  /^\d+$/.test(parts[0]==='1'?parts[2]??'':parts[1]);
}
function supportedPreference(value:string):boolean{
 return ['8','11','17','21','25'].includes(value)||exactSupported(value);
}
export function prepareMaintenance(before:JdkSelection|null,action:unknown,target:unknown):MaintenancePlan|null{
 if(!before||!maintenanceActions.some(a=>a===action)||
  (before.source==='BUILT_IN'&&before.previousDefault!==null))return null;
 // The imported nearest pin hides the current user default and does not
 // distinguish an inherited pin from a pin local to this directory.
 // These conservative workflows intentionally do not operate in this case.
 if(before.source==='PROJECT_PIN')return null;
 if(action==='ROLLBACK'){
  if(before.source!=='USER_DEFAULT'||!before.previousDefault||before.previousDefault===before.version||
   !supportedPreference(before.previousDefault)||target!=='')return null;
  return {action,target:before.previousDefault,command:'openveyra jdk rollback-installed',
   expectedSource:'USER_DEFAULT',previousDefault:null};
 }
 if(typeof target!=='string'||!exactSupported(target))return null;
 if(action==='SELECT'){
  if(target===before.version)return null;
  return {action,target,command:'openveyra jdk select-installed '+target,
   expectedSource:'USER_DEFAULT',previousDefault:before.version};
 }
 if(action==='PIN')return {action,target,command:'openveyra jdk pin-installed '+target+' --project .',
  expectedSource:'PROJECT_PIN',previousDefault:before.previousDefault};
 return null;
}
export function compareMaintenance(plan:MaintenancePlan,after:JdkSelection):string[]{
 const issues:string[]=[];
 if(after.source!==plan.expectedSource)issues.push('Preference source differs.');
 if(after.version!==plan.target)issues.push('Requested version differs.');
 if(after.previousDefault!==plan.previousDefault)issues.push('Previous default differs.');
 if(after.resolution!=='UNIQUE'||after.matches!==1)issues.push('Exactly one local installation was not reported.');
 return issues;
}
