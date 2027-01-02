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

export const bundleGuidance:Record<BundleAction,{title:string;description:string}>={
 'confirm-bundle':{title:'Candidate identity reported',description:'The report identifies the new candidate as eligible for a separate candidate confirmation. It does not establish that the candidate is still installed, that confirmation was completed, or that it is safe to proceed.'},
 'confirm-bundle-rollback':{title:'Previous identity reported',description:'The report identifies the previous installation as eligible for a separate previous-version confirmation. This is not a rollback or authorization to restore files. Never use previous-version confirmation after the candidate sequence has committed.'},
 MANUAL_REVIEW:{title:'EXE inspection requires manual review',description:'No eligible confirmation was identified. Preserve the signed inventories and protected state. Stop for administrator review; do not force a downgrade, delete a marker, retry an installer or lower a protected sequence.'}
};
