/** Bounded success receipts for the local recovery CLI. Never establish authenticity in Studio. */
export const MAX_RECOVERY_RECEIPT_BYTES=1024;
export const recoveryActions=[
 'H2_BACKUP','H2_VERIFY','H2_CHECK','H2_RESTORE','H2_UPGRADE_COPY',
 'CONFIG_BACKUP','CONFIG_VERIFY','CONFIG_RESTORE'
] as const;
export type RecoveryAction=typeof recoveryActions[number];
export type RecoveryFamily='H2'|'CONFIG';
export type ReceiptSelection='CREATED'|'PINNED'|'UNPINNED';
export interface RecoveryReceipt {action:RecoveryAction;family:RecoveryFamily;selection:ReceiptSelection;snapshotId:string|null}
export const actionDetails:Record<RecoveryAction,{label:string;description:string;family:RecoveryFamily;backup:boolean;dbUser:boolean}>={
 H2_BACKUP:{label:'H2 backup',description:'An authenticated database snapshot was reported created. Its contents are not encrypted; retain the protected key separately.',family:'H2',backup:true,dbUser:true},
 H2_VERIFY:{label:'H2 integrity verification',description:'Manifest and payload integrity were reported verified. This does not establish that the database opens or passes schema checks.',family:'H2',backup:false,dbUser:false},
 H2_CHECK:{label:'H2 read-only schema check',description:'The authenticated backup was reported opened and checked in private staging. No database was published; this does not certify health or all records.',family:'H2',backup:false,dbUser:true},
 H2_RESTORE:{label:'H2 offline restored copy',description:'A restored copy was reported published to a new offline directory. No live service cutover is implied or authorized.',family:'H2',backup:false,dbUser:true},
 H2_UPGRADE_COPY:{label:'H2 offline upgraded copy',description:'A migrated copy was reported published into a new offline directory. This does not authorize activation or use with an older release.',family:'H2',backup:false,dbUser:true},
 CONFIG_BACKUP:{label:'Configuration backup',description:'An authenticated configuration snapshot was reported created. Files are not encrypted; protect the snapshot and its separate key.',family:'CONFIG',backup:true,dbUser:false},
 CONFIG_VERIFY:{label:'Configuration integrity verification',description:'The selected configuration snapshot was reported verified. Freshness and policy approval were not checked.',family:'CONFIG',backup:false,dbUser:false},
 CONFIG_RESTORE:{label:'Configuration review copy',description:'Configuration files were reported restored into a new review directory. No live file or policy change was made or authorized.',family:'CONFIG',backup:false,dbUser:false}
};
export function decodeRecoveryReceipt(text:string,expected:'backup'|'result'):RecoveryReceipt{
 // CLI emits five flat fields and unescaped ASCII enum/hex values. Reject duplicate
 // keys and noncanonical version before JSON.parse can normalize them.
 if(typeof text!=='string'||(expected!=='backup'&&expected!=='result')||text.length>MAX_RECOVERY_RECEIPT_BYTES||new TextEncoder().encode(text).length>MAX_RECOVERY_RECEIPT_BYTES||text.includes('\\')||text.split(':').length!==6||
    !/"schemaVersion"\s*:\s*1\s*[,}]/.test(text))throw Error('Invalid recovery receipt');
 const data=JSON.parse(text);
 if(!data||typeof data!=='object'||Array.isArray(data)||Object.keys(data).sort().join(',')!=='action,kind,schemaVersion,selection,snapshotId'||
    data.kind!=='openveyra-recovery-receipt'||data.schemaVersion!==1||!recoveryActions.some(action=>action===data.action))throw Error('Invalid recovery receipt');
 const action:RecoveryAction=data.action,details=actionDetails[action];
 if(details.backup!==(expected==='backup'))throw Error('Wrong receipt slot');
 const identifier=typeof data.snapshotId==='string'&&/^[a-f0-9]{64}$/.test(data.snapshotId);
 if(details.backup ? data.selection!=='CREATED'||!identifier :
    !((data.selection==='PINNED'&&identifier)||(details.family==='H2'&&data.selection==='UNPINNED'&&data.snapshotId===null)))
  throw Error('Invalid snapshot selection');
 return {action,family:details.family,selection:data.selection,snapshotId:data.snapshotId};
}
// Terminal paste accepts exactly one redacted line, not a pretty-printed
// document or pasted terminal transcript. File import remains compatible.
export function decodePastedRecoveryReceipt(text:string,expected:'backup'|'result'):RecoveryReceipt{
 if(typeof text!=='string'||text.length>MAX_RECOVERY_RECEIPT_BYTES||/[\r\n]/.test(text))throw Error('Invalid recovery receipt');
 return decodeRecoveryReceipt(text,expected);
}
export type RecoveryComparison='INCOMPLETE'|'DIFFERENT_FAMILY'|'UNPINNED'|'DIFFERENT_ID'|'SAME_ID';
export function compareRecovery(backup:RecoveryReceipt|null,result:RecoveryReceipt|null):RecoveryComparison{
 if(!backup||!result)return 'INCOMPLETE';
 if(backup.family!==result.family)return 'DIFFERENT_FAMILY';
 if(result.selection!=='PINNED')return 'UNPINNED';
 return backup.snapshotId===result.snapshotId?'SAME_ID':'DIFFERENT_ID';
}
export const comparisonGuidance:Record<RecoveryComparison,{title:string;description:string}>={
 INCOMPLETE:{title:'Comparison unavailable',description:'Choose separate backup and recovery result receipts. No comparison is possible with one or neither receipt.'},
 DIFFERENT_FAMILY:{title:'Different recovery families',description:'The receipts describe different database/configuration families. Do not associate them.'},
 UNPINNED:{title:'No independently selected H2 ID reported',description:'The result reports integrity or copy success without a selected snapshot ID; these receipts cannot establish the same snapshot content. Recheck the independently retained ID locally.'},
 DIFFERENT_ID:{title:'Different reported snapshot IDs',description:'The imported receipts do not identify the same snapshot contents. Preserve evidence and recheck using the independently retained ID.'},
 SAME_ID:{title:'Same reported snapshot ID and family',description:'The two receipts report the same exact identifier. This compares data only; it does not authenticate either receipt, establish independent origin or freshness, verify the backup in this browser, or authorize cutover.'}
};
// Inert literal placeholders: H2 rejects semicolons, configuration rejects values
// beginning with --. Never derive a command from receipt fields, paths or secrets.
const placeholder=(name:string)=>'"--REPLACE;'+name+'"';
export function recoveryCommand(action:unknown,keyDir:unknown,customUser:unknown):string|null{
 if(typeof keyDir!=='boolean'||typeof customUser!=='boolean'||!recoveryActions.some(item=>item===action))return null;
 const a=action as RecoveryAction,details=actionDetails[a];
 if(customUser&&!details.dbUser)return null;
 const db=placeholder('DATABASE_BASE'),snap=placeholder('SNAPSHOT_DIR'),destination=placeholder('NEW_DIRECTORY');
 const scratch=placeholder('EXISTING_PRIVATE_SCRATCH'),config=placeholder('CONFIG_FILE');
 let args:string;
 switch(a){
  case 'H2_BACKUP':args=`h2-backup ${db} ${snap}`;break;
  case 'H2_VERIFY':args=`h2-verify ${snap} --snapshot-id SAVED_ID`;break;
  case 'H2_CHECK':args=`h2-check ${snap} ${scratch} --snapshot-id SAVED_ID`;break;
  case 'H2_RESTORE':args=`h2-restore ${snap} ${destination} openveyra --snapshot-id SAVED_ID`;break;
  case 'H2_UPGRADE_COPY':args=`h2-upgrade-copy ${snap} ${destination} openveyra --snapshot-id SAVED_ID`;break;
  case 'CONFIG_BACKUP':args=`config-backup ${snap} ${config}`;break;
  case 'CONFIG_VERIFY':args=`config-verify ${snap} SAVED_ID`;break;
  case 'CONFIG_RESTORE':args=`config-restore ${snap} SAVED_ID ${destination}`;break;
 }
 return 'openveyra manage recovery '+args+(customUser?' --db-user DB_USER':'')+(keyDir?' --key-dir '+placeholder('PRIVATE_KEY_DIR'):'')+' --json';
}
