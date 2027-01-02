import type {UpdateRecoveryReport} from './update-recovery';
/** An untrusted local EXE inspection snapshot, never confirmation authority. */
export const MAX_BUNDLE_INSPECTION_BYTES=1024;
export const bundleActions=['confirm-bundle','confirm-bundle-rollback','MANUAL_REVIEW'] as const;
export type BundleAction=typeof bundleActions[number];
export interface BundleInspection {nextAction:BundleAction;activated:false;journalChanged:false}

export function decodeBundleInspection(text:string):BundleInspection {
 // The CLI format is a flat object of three keys with unescaped ASCII values.
 // Check the count before parsing so duplicate properties cannot be collapsed.
 if(new TextEncoder().encode(text).length>MAX_BUNDLE_INSPECTION_BYTES||text.includes('\\')||text.split(':').length!==4)throw Error('Invalid bundle inspection');
 const data=JSON.parse(text);
 if(!data||typeof data!=='object'||Array.isArray(data)||
    Object.keys(data).sort().join(',')!=='activated,journalChanged,nextAction'||
    data.activated!==false||data.journalChanged!==false||!bundleActions.some(action=>action===data.nextAction))throw Error('Invalid bundle inspection');
 return {nextAction:data.nextAction,activated:false,journalChanged:false};
}

/** No shared identifier, sequence or JDK major exists across these reports. */
export type BundleComparison='NO_BUNDLE'|'NEEDS_STATE'|'MANUAL_REVIEW'|'CONFLICT'|'COMPATIBLE';
export function compareBundleRecovery(state:UpdateRecoveryReport|null,inspection:BundleInspection|null):BundleComparison{
 if(!inspection)return 'NO_BUNDLE';
 if(inspection.nextAction==='MANUAL_REVIEW')return 'MANUAL_REVIEW';
 if(!state)return 'NEEDS_STATE';
 if(state.phase==='BUNDLE_PENDING'&&(inspection.nextAction==='confirm-bundle'||inspection.nextAction==='confirm-bundle-rollback'))return 'COMPATIBLE';
 if(state.phase==='BUNDLE_COMMITTED'&&inspection.nextAction==='confirm-bundle')return 'COMPATIBLE';
 return 'CONFLICT';
}
export const bundleComparisonCopy={
 NEEDS_STATE:'No state receipt is loaded. Import the intended state observation before reviewing EXE phase/action compatibility.',
 MANUAL_REVIEW:'The EXE inspection identifies no eligible confirmation. Preserve the evidence and stop for manual review, irrespective of the reported state phase.',
 CONFLICT:'The reported state phase cannot accompany this EXE confirmation result for the same operation. Stop for manual review.',
 COMPATIBLE:'The phase and action are compatible only. The EXE inspection has no sequence or JDK major. Exact sequence, installed instance, identity, authenticity and freshness cannot be matched.'
} as const;

export const bundleGuidance:Record<BundleAction,{title:string;description:string}>={
 'confirm-bundle':{title:'Candidate identity reported',description:'The report identifies the new candidate as eligible for a separate candidate confirmation. It does not establish that the candidate is still installed, that confirmation was completed, or that it is safe to proceed.'},
 'confirm-bundle-rollback':{title:'Previous identity reported',description:'The report identifies the previous installation as eligible for a separate previous-version confirmation. This is not a rollback or authorization to restore files. Never use previous-version confirmation after the candidate sequence has committed.'},
 MANUAL_REVIEW:{title:'EXE inspection requires manual review',description:'No eligible confirmation was identified. Preserve the signed inventories and protected state. Stop for administrator review; do not force a downgrade, delete a marker, retry an installer or lower a protected sequence.'}
};
