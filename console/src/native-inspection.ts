/** Local report data is not authenticated; the operator selects the command/installation type. */
export const MAX_NATIVE_INSPECTION_BYTES=1024;
export type NativePackageKind='MSI'|'DEB';
export type NativeRecoveryAction='CONFIRM_PREVIOUS'|'REINSTALL_PREVIOUS'|'CONFIRM_COMMITTED';
export type NativeInspection={jdkMajor:8|11|17|21|25;nextAction:NativeRecoveryAction;activationPerformed:false};
const majors=[8,11,17,21,25] as const;
const actions:Record<NativePackageKind,readonly NativeRecoveryAction[]>={
 MSI:['CONFIRM_PREVIOUS','REINSTALL_PREVIOUS','CONFIRM_COMMITTED'],
 DEB:['REINSTALL_PREVIOUS','CONFIRM_COMMITTED']
};
export function decodeNativeInspection(text:string,kind:NativePackageKind):NativeInspection {
 // The CLI emits exactly three fields, ASCII enums and a canonical integer major.
 // Refuse duplicate keys before JSON.parse can collapse them. No strings with escapes.
 if(!Object.hasOwn(actions,kind)||new TextEncoder().encode(text).length>MAX_NATIVE_INSPECTION_BYTES||
    text.includes('\\')||text.split(':').length!==4||!/"jdkMajor"\s*:\s*(?:8|11|17|21|25)\s*[,}]/.test(text))throw Error('Invalid native inspection');
 const data=JSON.parse(text);
 if(!data||typeof data!=='object'||Array.isArray(data)||
    Object.keys(data).sort().join(',')!=='activationPerformed,jdkMajor,nextAction'||
    !majors.some(major=>major===data.jdkMajor)||data.activationPerformed!==false||
    !actions[kind].some(action=>action===data.nextAction))throw Error('Invalid native inspection');
 return {jdkMajor:data.jdkMajor,nextAction:data.nextAction,activationPerformed:false};
}
const committed={title:'Native committed candidate reported',description:'The selected inspection reports the candidate identity matches the committed sequence. Never downgrade or lower the protected floor. Recheck the exact candidate and protected state under the original exclusive maintenance conditions before any recovery.'};
export const nativeGuidance:Record<NativePackageKind,Partial<Record<NativeRecoveryAction,{title:string;description:string}>>>={
 MSI:{
  CONFIRM_PREVIOUS:{title:'Direct MSI previous identity reported',description:'The previous product identity was reported while the prior floor remains. Later explicit recovery may verify the previous installation and its journal again; no installer or confirmation has been performed.'},
  REINSTALL_PREVIOUS:{title:'Direct MSI absence reported',description:'Both related product identities and the installation directory were reported absent while the prior floor remains. Only the separate protected recovery procedure can assess whether reinstallation of the original previous package remains eligible. Do not force an uninstall or install a package from this report.'},
  CONFIRM_COMMITTED:committed
 },
 DEB:{
  REINSTALL_PREVIOUS:{title:'DEB previous installation reported',description:'The previous signed installation was reported verified present while the prior floor remains. A separate explicit recover-deb operation would reinstall the previous package even in this case; the inspection did not reinstall or confirm anything.'},
  CONFIRM_COMMITTED:committed
 }
};
