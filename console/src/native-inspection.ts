import type {UpdateRecoveryReport} from './update-recovery';
/** Local report data is not authenticated; the operator selects the command/installation type. */
export const MAX_NATIVE_INSPECTION_BYTES=1024;
export type NativePackageKind='MSI'|'DEB';
export type NativeRecoveryAction='CONFIRM_PREVIOUS'|'REINSTALL_PREVIOUS'|'CONFIRM_COMMITTED';
export type NativeInspection={jdkMajor:8|11|17|21|25;nextAction:NativeRecoveryAction;activationPerformed:false};
const majors=[8,11,17,21,25] as const;
const actions:Record<NativePackageKind,readonly NativeRecoveryAction[]>={
 MSI:['CONFIRM_PREVIOUS','REINSTALL_PREVIOUS','CONFIRM_COMMITTED'],
 // REINSTALL_PREVIOUS is a historical DEB observation, not current guidance.
 DEB:['CONFIRM_PREVIOUS','REINSTALL_PREVIOUS','CONFIRM_COMMITTED']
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
/** The two legacy reports have no shared transaction identifier, adaptor,
 * timestamp or sequence. Only reject contradictions in their reported enums. */
export type NativeComparison='NO_NATIVE'|'NEEDS_STATE'|'MIXED_ADAPTERS'|'LEGACY_DEB'|'CONFLICT'|'COMPATIBLE';
export function compareNativeRecovery(state:UpdateRecoveryReport|null,kind:NativePackageKind|'',
 inspection:NativeInspection|null,hasBundle:boolean):NativeComparison{
 if(!inspection||!kind)return 'NO_NATIVE';
 if(hasBundle)return 'MIXED_ADAPTERS';
 if(kind==='DEB'&&inspection.nextAction==='REINSTALL_PREVIOUS')return 'LEGACY_DEB';
 if(!state)return 'NEEDS_STATE';
 if(!Object.hasOwn(actions,kind)||!actions[kind].includes(inspection.nextAction))return 'CONFLICT';
 if(state.phase==='RESTORE_PREVIOUS'&&
    (inspection.nextAction==='REINSTALL_PREVIOUS'||inspection.nextAction==='CONFIRM_PREVIOUS'))return 'COMPATIBLE';
 if(state.phase==='CHECK_COMMITTED'&&inspection.nextAction==='CONFIRM_COMMITTED')return 'COMPATIBLE';
 return 'CONFLICT';
}
export const nativeComparisonCopy={
 NEEDS_STATE:'No state receipt is loaded. Import a recovery report from the same intended maintenance session before reviewing phase/action compatibility.',
 MIXED_ADAPTERS:'Direct MSI/DEB and EXE inspections are separate adapter observations. Clear an unrelated inspection or re-inspect the actual installation before reviewing either next step.',
 CONFLICT:'The reported recovery phase cannot accompany the reported direct native action for the same operation. Stop for manual review.',
 COMPATIBLE:'The phase and action are compatible only. The state receipt reports a sequence; the inspection reports a JDK major, but neither has the corresponding other field. Exact sequence, adapter identity, installed instance, authenticity and freshness cannot be matched.'
} as const;
const committed={title:'Native committed candidate reported',description:'The selected inspection reports the candidate identity matches the committed sequence. Never downgrade or lower the protected floor. Recheck the exact candidate and protected state under the original exclusive maintenance conditions before any recovery.'};
export const nativeGuidance:Record<NativePackageKind,Partial<Record<NativeRecoveryAction,{title:string;description:string}>>>={
 MSI:{
  CONFIRM_PREVIOUS:{title:'Direct MSI previous identity reported',description:'The previous product identity was reported while the prior floor remains. Later explicit recovery may verify the previous installation and its journal again; no installer or confirmation has been performed.'},
  REINSTALL_PREVIOUS:{title:'Direct MSI absence reported',description:'Both related product identities and the installation directory were reported absent while the prior floor remains. Only the separate protected recovery procedure can assess whether reinstallation of the original previous package remains eligible. Do not force an uninstall or install a package from this report.'},
  CONFIRM_COMMITTED:committed
 },
 DEB:{
  CONFIRM_PREVIOUS:{title:'DEB previous identity reported',description:'The inspection reports that the previous installation matches the retained package. A separate recover-deb operation rechecks the installation and can confirm a matching previous version without running dpkg to reinstall it. This report did not confirm or change anything.'},
  REINSTALL_PREVIOUS:{title:'Legacy DEB inspection reported',description:'Older DEB tools reported REINSTALL_PREVIOUS even when the prior package was present. Do not reinstall from this observation. Repeat inspect-deb with the current independent maintenance CLI.'},
  CONFIRM_COMMITTED:committed
 }
};
