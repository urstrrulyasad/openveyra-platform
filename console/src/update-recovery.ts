/** A report is an untrusted local snapshot, never authorization or proof of installed package health. */
export const MAX_RECOVERY_REPORT_BYTES=1024;
export const recoveryPhases=['CLEAR','RESTORE_PREVIOUS','CHECK_COMMITTED','BUNDLE_PENDING','BUNDLE_COMMITTED','LEGACY_NATIVE','MANUAL_REVIEW'] as const;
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
    (token==='0'&&data.phase!=='CLEAR'&&data.phase!=='MANUAL_REVIEW'))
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
 BUNDLE_PENDING:{title:'Windows EXE maintenance pending',description:'The protected sequence still identifies the previous version after an offline EXE maintenance preparation. It does not establish whether the previous version remains installed, the Windows installer rolled it back, or the new candidate is now installed.',
  steps:['Preserve the protected state, lock, pending marker and original signed EXE inventories. A qualified local administrator must verify that installer activity has stopped, pending OS restarts are resolved and the actual installed version is exactly one of the two expected versions.',
   'The prepare-bundle operation creates the protected intent before an operator performs offline EXE maintenance. Do not prepare again over an unresolved intent. If the exact candidate is now installed, confirm-bundle is the candidate verification operation. If the exact prior version is still installed (including native Windows rollback), confirm-bundle-rollback is the previous-version verification operation.',
   'Either confirmation checks the original signed inventories and actual installation; it does not run an installer, uninstall or downgrade. Use only the documented procedure and independently trusted material. If installation evidence is uncertain or different, stop for manual review. Direct MSI recovery (recover-msi) does not apply to EXE bundles.']},
 BUNDLE_COMMITTED:{title:'Windows EXE candidate sequence committed',description:'The snapshot reports that the new protected sequence has been published. This does not prove that the candidate is currently intact.',
  steps:['Preserve the state, lock, pending marker and signed inventories, and ensure that installer activity and pending OS restarts are resolved before assessment.',
   'A qualified local administrator may use the documented confirm-bundle operation to recheck only the exact installed candidate against the original signed inventories. This confirmation does not run an installer, uninstall or downgrade.',
   'Do not attempt to restore a prior version or lower the committed floor. Direct MSI recovery (recover-msi) does not apply to EXE bundles. Missing, mismatched or uncertain evidence requires manual review.']},
 LEGACY_NATIVE:{title:'Legacy native journal requires review',description:'The marker predates exact signed-statement and verification-key binding. This CLI version cannot inspect or recover the transaction.',
  steps:['Preserve the original signed packages, trusted key, protected state, lock and marker. A qualified administrator should independently verify the original evidence and use the trusted maintenance CLI version that recorded the transaction, if available.','Do not replace the journal, reset state, downgrade the installed package or retry an installer to bypass the refusal. If the original maintenance version or evidence is unavailable, stop for manual review.']},
 MANUAL_REVIEW:{title:'Manual review required',description:'The marker was reported as inconsistent, malformed, unsafe or revoked. The report does not distinguish which cause applies.',
  steps:['Preserve all state, lock, marker and original signed packages for qualified local administrator review.','Do not reset or reinitialize the state, discard the marker, bypass revocation or blindly retry an installer. Resolve the underlying evidence before any maintenance.']}
};
