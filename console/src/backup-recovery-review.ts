import {Component,computed,signal,OnDestroy} from '@angular/core';
import {actionDetails,recoveryActions,recoveryCommand,decodeRecoveryReceipt,decodePastedRecoveryReceipt,compareRecovery,comparisonGuidance,MAX_RECOVERY_RECEIPT_BYTES} from './backup-recovery';
import type {RecoveryAction,RecoveryReceipt} from './backup-recovery';

@Component({
 selector:'ov-backup-recovery-review',
 template:`
 <section class="detail backup-recovery">
 <div class="section-head"><h2>Local backup and recovery</h2><button type="button" class="secondary" (click)="clear()">Clear backup recovery review</button></div>
 <p>Prepare a local CLI command or compare two separately retained receipts. Studio does not access the database, snapshot, keys, configuration or maintenance host. It cannot execute a backup, verify data, restore files, change a service or apply a policy.</p>
 <p class="warning">Stop the collector and other writers before direct H2 maintenance; stop configuration writers before configuration maintenance. Use the trusted owning OS account in a separate private terminal. H2 and configuration snapshot contents are authenticated, not encrypted; protect them and retain the encrypted recovery keys separately.</p>
 <h3>Prepare an offline maintenance command</h3>
 <label for="backup-action">Recovery operation</label>
 <select id="backup-action" [value]="action()" (change)="choose($any($event.target).value)">
 <option value="">Choose an operation</option>
 @for(item of actions;track item){<option [value]="item">{{details[item].label}}</option>}
 </select>
 @if(action();as chosen){
 <fieldset><legend>Local terminal options</legend>
 @if(details[chosen].dbUser){<label><input type="checkbox" [checked]="customUser()" (change)="customUser.set($any($event.target).checked)">Use a non-default H2 database user</label>}
 <label><input type="checkbox" [checked]="keyDir()" (change)="keyDir.set($any($event.target).checked)">Use a separately provisioned private Linux key directory</label>
 </fieldset>
 @if(command();as text){<div class="command-preview" role="region" aria-label="Backup recovery command"><code>{{text}}</code></div>}
 <p>Replace every inert quoted <code>--REPLACE;...</code> placeholder with the actual trusted absolute local path, keeping quotes where needed. Replace DB_USER if present. Use the selected installed launcher (for example, openveyra-21 on Linux). The placeholders are deliberately invalid; never paste them unchanged. Passwords and passphrases are entered only at the CLI's hidden prompts. Do not enter any paths or secrets here.</p>
 @if(details[chosen].family==='H2'&&details[chosen].backup){<p>DATABASE_BASE is the existing database's configured base path without the .mv.db suffix. New snapshot destinations must not already exist.</p>}
 @if(!details[chosen].backup){<p>Replace SAVED_ID with the exact ID independently recorded at backup time, not an identifier from a directory or imported receipt. A check, restore or upgrade uses new private destinations or the required existing private scratch directory as documented.</p>}
 @if(details[chosen].family==='CONFIG'&&details[chosen].backup){<p>Include only the intended configuration files; append additional approved file paths before optional flags. The CLI accepts a bounded allowlist of file types. Do not include private keys, database files or unrelated files.</p>}
 <p>Run in a private interactive terminal with no stdout redirection so hidden prompts remain available. After a successful command, retain only the single JSON receipt line in a trusted private record. Paste the line into the corresponding protected input below, or import a private JSON file. A missing or refused receipt is not proof that an operation made no changes; inspect the intended destination before retrying. No command is run by Studio.</p>
 }
 <h3>Compare backup and recovery receipts</h3>
 <p>Use a separately retained backup creation receipt and a verify, check, restore or upgrade result. Paste or import only the redacted JSON output, never a snapshot archive, database, configuration, key or terminal log. Receipts are unauthenticated; identifiers are compared in memory but not displayed, copied into commands or saved by Studio.</p>
 <label for="backup-receipt">Backup creation JSON (up to 1 KiB)</label>
 <input id="backup-receipt" type="file" accept=".json,application/json" (change)="load($any($event.target),'backup')">
 <label for="backup-receipt-paste">Paste a single redacted backup creation JSON line</label>
 <textarea id="backup-receipt-paste" rows="1" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false"
  aria-describedby="receipt-paste-help" (beforeinput)="checkPaste($any($event),'backup')" (input)="pasteReceipt($any($event),'backup')"></textarea>
 @if(backupMessage()){<p role="status">{{backupMessage()}}</p>}
 @if(backup();as receipt){<p><strong>{{details[receipt.action].label}} reported</strong></p><p>{{details[receipt.action].description}}</p>}
 <label for="recovery-result">Recovery result JSON (up to 1 KiB)</label>
 <input id="recovery-result" type="file" accept=".json,application/json" (change)="load($any($event.target),'result')">
 <label for="recovery-result-paste">Paste a single redacted recovery result JSON line</label>
 <textarea id="recovery-result-paste" rows="1" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false"
  aria-describedby="receipt-paste-help" (beforeinput)="checkPaste($any($event),'result')" (input)="pasteReceipt($any($event),'result')"></textarea>
 <p class="muted" id="receipt-paste-help">Paste once into the appropriate protected input, without a line break (up to 1 KiB). It clears immediately after input; only validated receipt fields remain in memory. Retain each receipt separately in your own trusted record. Do not paste credentials, paths or a terminal transcript.</p>
 @if(resultMessage()){<p role="status">{{resultMessage()}}</p>}
 @if(result();as receipt){<p><strong>{{details[receipt.action].label}} reported</strong></p><p>{{details[receipt.action].description}}</p>}
 <h4>{{comparisonCopy[comparison()].title}}</h4>
 <p role="status" [class.warning]="comparison()!=='SAME_ID'&&comparison()!=='INCOMPLETE'">{{comparisonCopy[comparison()].description}}</p>
 <p class="muted">A successful report is point-in-time operator evidence only. Independently verify key, snapshot, identity, ownership, schema and intended destination before any recovery or service cutover. Replacing a receipt (including invalid pasted text or a file) clears that slot first. Both receipts and command selections clear on explicit clear, tab exit or disconnect.</p>
 </section>`
})
export class BackupRecoveryReview implements OnDestroy {
 readonly actions=recoveryActions;readonly details=actionDetails;readonly comparisonCopy=comparisonGuidance;
 readonly action=signal<RecoveryAction|''>('');readonly keyDir=signal(false);readonly customUser=signal(false);
 readonly command=computed(()=>recoveryCommand(this.action(),this.keyDir(),this.customUser()));
 readonly backup=signal<RecoveryReceipt|null>(null);readonly result=signal<RecoveryReceipt|null>(null);
 readonly backupMessage=signal('');readonly resultMessage=signal('');
 readonly comparison=computed(()=>compareRecovery(this.backup(),this.result()));
 private backupRequest=0;private resultRequest=0;
 private slotState(slot:'backup'|'result'){
  return slot==='backup'?{target:this.backup,message:this.backupMessage}:{target:this.result,message:this.resultMessage};
 }
 private begin(slot:'backup'|'result',messageText=''){
  const id=slot==='backup'?++this.backupRequest:++this.resultRequest;
  const {target,message}=this.slotState(slot);target.set(null);message.set(messageText);
  return id;
 }
 private loaded(slot:'backup'|'result'){return slot==='backup'?'Backup creation receipt loaded.':'Recovery result receipt loaded.';}
 private refusedPaste(slot:'backup'|'result'){return (slot==='backup'?'Backup creation':'Recovery result')+' receipt refused. Paste only the single redacted JSON line.';}
 private receivePaste(text:string,slot:'backup'|'result'){
  this.begin(slot);const {target,message}=this.slotState(slot);
  try{target.set(decodePastedRecoveryReceipt(text,slot));message.set(this.loaded(slot));}
  catch{message.set(this.refusedPaste(slot));}
 }
 checkPaste(event:InputEvent,slot:'backup'|'result'){
  // When data is available, consume it before it reaches the DOM or input
  // undo history. Do not read the clipboard. Some browsers omit data; their
  // textarea preserves the raw line breaks so the input fallback can refuse.
  if(event.cancelable&&typeof event.data==='string'){
   event.preventDefault();(event.target as HTMLTextAreaElement).value='';
   this.receivePaste(event.data,slot);
  }
 }
 pasteReceipt(event:InputEvent,slot:'backup'|'result'){
  const input=event.target as HTMLTextAreaElement,text=input.value;input.value='';
  if(typeof event.data==='string'&&(event.data.length>MAX_RECOVERY_RECEIPT_BYTES||/[\r\n]/.test(event.data))){
   this.begin(slot,this.refusedPaste(slot));return;
  }
  this.receivePaste(text,slot);
 }
 choose(raw:string){this.action.set(this.actions.find(action=>action===raw)??'');this.keyDir.set(false);this.customUser.set(false);}
 async load(input:HTMLInputElement,slot:'backup'|'result'){
  const file=input.files?.[0];input.value='';if(!file)return;
  const {target,message}=this.slotState(slot);
  const id=this.begin(slot,'Reading recovery receipt…');
  const current=()=>id===(slot==='backup'?this.backupRequest:this.resultRequest);
  try{
   if(file.size>MAX_RECOVERY_RECEIPT_BYTES)throw Error('Too large');
   const bytes=await file.arrayBuffer();if(!current())return;
   if(bytes.byteLength>MAX_RECOVERY_RECEIPT_BYTES)throw Error('Too large');
   target.set(decodeRecoveryReceipt(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes),slot));
   message.set(this.loaded(slot));
  }catch{if(current())message.set(slot==='backup'?'Backup creation receipt refused. Choose valid backup JSON.':'Recovery result receipt refused. Choose valid verify, check, restore or upgrade JSON.');}
 }
 clear(){this.backupRequest++;this.resultRequest++;this.backup.set(null);this.result.set(null);this.backupMessage.set('');this.resultMessage.set('');this.choose('');}
 ngOnDestroy(){this.clear();}
}
