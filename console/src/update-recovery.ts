/** A report is an untrusted local snapshot, never authorization or proof of installed package health. */
export const MAX_RECOVERY_REPORT_BYTES=1024;
export const recoveryPhases=['CLEAR','RESTORE_PREVIOUS','CHECK_COMMITTED','MANUAL_REVIEW'] as const;
export type RecoveryPhase=typeof recoveryPhases[number];
export interface UpdateRecoveryReport{
 installedSequence:string; // Java long is wider than JS's safe integer range; keep the exact decimal.
 phase:RecoveryPhase;
 activationPerformed:false;
}
const MAX_LONG=9223372036854775807n;

export function decodeUpdateRecovery(text:string):UpdateRecoveryReport{
 // CLI emits a flat three-key object with only unescaped ASCII values. Counting
 // colons before parsing rejects duplicate keys without losing precision in JSON.parse.
 if(new TextEncoder().encode(text).length>MAX_RECOVERY_REPORT_BYTES||
    text.includes('\\')||text.split(':').length!==4)throw Error('Invalid recovery report');
 const data=JSON.parse(text);
 if(!data||typeof data!=='object'||Array.isArray(data)||
    Object.keys(data).sort().join(',')!=='activationPerformed,installedSequence,phase'||
    data.activationPerformed!==false||!recoveryPhases.some(phase=>phase===data.phase))
  throw Error('Invalid recovery report');
 const token=/"installedSequence"[ \t\r\n]*:[ \t\r\n]*(0|[1-9][0-9]{0,18})[ \t\r\n]*[,}]/.exec(text)?.[1];
 if(token===undefined||BigInt(token)>MAX_LONG||
    (token==='0'&&(data.phase==='RESTORE_PREVIOUS'||data.phase==='CHECK_COMMITTED')))
  throw Error('Invalid installed sequence');
 return {installedSequence:token,phase:data.phase,activationPerformed:false};
}

export const recoveryGuidance:Record<RecoveryPhase,{title:string;description:string;steps:readonly string[]}>={
 CLEAR:{title:'No pending marker reported',description:'The snapshot reported no pending transaction marker. It does not verify installed package health, authenticity or a current absence of interrupted work.',
  steps:['Re-run the read-only inspection on the correct host before any maintenance.','Independently verify package identity, service health, backups and the signed update pair before planning an update.']},
 RESTORE_PREVIOUS:{title:'Previous sequence remains recorded',description:'The snapshot indicates an uncommitted transaction. The protected sequence still refers to the previous version; actual package state is unknown.',
  steps:['Preserve the protected state, lock and pending marker. Confirm no installer process remains active and resolve package-manager locks or pending OS restarts.','A qualified local administrator can assess the original signed package pair and independent trust material, then follow the platform-specific recovery procedure: recover-deb for the supported Debian adapter or recover-msi for direct MSI installations only. Recovery may restore the prior version without reducing the protected sequence.']},
 CHECK_COMMITTED:{title:'New sequence already recorded',description:'The snapshot indicates the new sequence is committed, but the installed package has not been verified by this report.',
  steps:['Preserve the state and marker; verify that package-manager activity has stopped.','Use the original signed pair with the appropriate local recovery procedure to check the committed version. Do not downgrade or manually lower the protected sequence.']},
 MANUAL_REVIEW:{title:'Manual review required',description:'The marker was reported as inconsistent, malformed, unsafe or revoked. The report does not distinguish which cause applies.',
  steps:['Preserve all state, lock, marker and original signed packages for qualified local administrator review.','Do not reset or reinitialize the state, discard the marker, bypass revocation or blindly retry an installer. Resolve the underlying evidence before any maintenance.']}
};
