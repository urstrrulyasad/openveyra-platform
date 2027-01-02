/** Offline import of the local doctor summary; does not probe or validate an installation. */
export const MAX_DOCTOR_BYTES=2048;
export const healthReasons={
 OK:'Reported package layout checks passed.',
 INCOMPLETE_DEV_PACKAGE:'The bundled application Java launcher is missing. Restore the intended trusted package before rechecking.',
 APP_JDK_PROBE_FAILED:'The application Java version probe failed. Review the bundled runtime locally; do not substitute the management runtime.',
 APP_JDK_SELECTION_INVALID:'The declared application JDK major is invalid. Review the selected package identity and trusted metadata.',
 APP_JDK_VERSION_MISMATCH:'The application Java probe does not match the declared major. Review package identity before using it.',
 APP_JDK_NOT_BUNDLED:'The application launcher is present but not confirmed bundled. Repair the intended application runtime.',
 APP_COMPILER_NOT_BUNDLED:'The application compiler is not confirmed bundled. Repair the selected JDK, including javac.',
 MANAGEMENT_RUNTIME_NOT_BUNDLED:'The running management runtime is not confirmed bundled. Use the installed management launcher and recheck.',
 STUDIO_NOT_BUNDLED:'Studio entry assets are missing. Review the installed management package.',
 STUDIO_ASSETS_INCOMPLETE:'Studio startup assets are incomplete. Review the installed management package.'
} as const;
type HealthReason=keyof typeof healthReasons;
const probeFailures=['INCOMPLETE_DEV_PACKAGE','APP_JDK_PROBE_FAILED','APP_JDK_SELECTION_INVALID','APP_JDK_VERSION_MISMATCH'] as const;
const qualifications=['DEV-FIXTURE-NOT-FOR-RELEASE','QUALIFIED-CANDIDATE','QUALIFIED',...probeFailures] as const;
const booleanKeys=['healthy','appJdkPresent','studioBundled','studioAssetsReady','appJdkBundled','appCompilerBundled','managementRuntimeBundled','externalDepsRequired'] as const;
const keys=[...booleanKeys,'qualificationStatus','appJdkVersion','mgmtRuntimeVersion','healthReason','discoveredJdks'];
export type PackageDoctor=Record<typeof booleanKeys[number],boolean>&{
 qualificationStatus:typeof qualifications[number];appJdkVersion:string;mgmtRuntimeVersion:string;healthReason:HealthReason;discoveredJdks:number;
}
function require(condition:unknown):asserts condition{if(!condition)throw Error('Invalid doctor report');}
function version(value:unknown):value is string{
 return typeof value==='string'&&/^(?:[0-9][0-9A-Za-z._+-]{0,31}|UNKNOWN)$/.test(value);
}
export function decodePackageDoctor(text:string):PackageDoctor{
 // No allowed string contains escaped characters or colons. The count of
 // separators protects against JSON.parse collapsing repeated keys.
 require(new TextEncoder().encode(text).length<=MAX_DOCTOR_BYTES&&!text.includes('\\')&&
  text.split(':').length===keys.length+1&&text.match(/:\s*(?:0|[1-9][0-9]{0,4})\s*(?=[,}])/g)?.length===1);
 const d=JSON.parse(text);
 require(d&&typeof d==='object'&&!Array.isArray(d)&&Object.keys(d).length===keys.length&&keys.every(k=>Object.hasOwn(d,k))&&
  booleanKeys.every(k=>typeof d[k]==='boolean')&&
  typeof d.healthReason==='string'&&Object.hasOwn(healthReasons,d.healthReason)&&qualifications.includes(d.qualificationStatus)&&
  (d.appJdkVersion==='MISSING'||version(d.appJdkVersion))&&version(d.mgmtRuntimeVersion)&&
  Number.isInteger(d.discoveredJdks)&&d.discoveredJdks>=0&&d.discoveredJdks<=10000);
 require(d.healthy===(d.healthReason==='OK')&&d.externalDepsRequired===!d.managementRuntimeBundled&&
  (!d.studioAssetsReady||d.studioBundled)&&(!d.appJdkBundled||d.appCompilerBundled)&&
  (d.appJdkPresent||(!d.appJdkBundled&&!d.appCompilerBundled))&&
  (d.appJdkVersion==='MISSING')===!d.appJdkPresent);
 // Verify precedence of the CLI's package checks, without reconstructing
 // the selected-major metadata or claiming the actual launcher was checked.
 const probeFailure=probeFailures.includes(d.healthReason);
 if(probeFailure){
  require(d.qualificationStatus===d.healthReason&&
   (d.healthReason==='INCOMPLETE_DEV_PACKAGE')===!d.appJdkPresent&&
   (d.appJdkVersion!=='UNKNOWN'||d.healthReason==='APP_JDK_PROBE_FAILED'));
 }else{
  require(!probeFailures.includes(d.qualificationStatus)&&d.appJdkPresent&&d.appJdkVersion!=='UNKNOWN');
  const next=d.appJdkBundled?
   !d.managementRuntimeBundled?'MANAGEMENT_RUNTIME_NOT_BUNDLED':
   !d.studioBundled?'STUDIO_NOT_BUNDLED':!d.studioAssetsReady?'STUDIO_ASSETS_INCOMPLETE':'OK':
   null;
  if(next!==null)require(d.healthReason===next);
  else require(d.healthReason==='APP_JDK_NOT_BUNDLED'||(d.healthReason==='APP_COMPILER_NOT_BUNDLED'&&!d.appCompilerBundled));
 }
 return {healthy:d.healthy,qualificationStatus:d.qualificationStatus,appJdkPresent:d.appJdkPresent,
  appJdkVersion:d.appJdkVersion,mgmtRuntimeVersion:d.mgmtRuntimeVersion,studioBundled:d.studioBundled,
  studioAssetsReady:d.studioAssetsReady,appJdkBundled:d.appJdkBundled,appCompilerBundled:d.appCompilerBundled,
  managementRuntimeBundled:d.managementRuntimeBundled,healthReason:d.healthReason,discoveredJdks:d.discoveredJdks,
  externalDepsRequired:d.externalDepsRequired};
}
