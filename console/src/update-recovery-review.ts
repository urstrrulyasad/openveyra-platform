import {Component,signal,OnDestroy} from '@angular/core';
import {decodeUpdateRecovery,MAX_RECOVERY_REPORT_BYTES,recoveryGuidance} from './update-recovery';
import type {UpdateRecoveryReport} from './update-recovery';

@Component({
 selector:'ov-update-recovery-review',
 template:`
 <section class="detail update-recovery">
 <div class="section-head"><h2>Offline update recovery review</h2>
 @if(report()||message()){<button type="button" class="secondary" (click)="clear()">Clear recovery report</button>}</div>
 <p>After a possible interrupted signed package operation, run the read-only inspection on the maintenance host:
 <code>openveyra update state recovery --state STATE_FILE --json</code>.</p>
 <p>Replace STATE_FILE with the existing protected state file location in your own terminal, then save the JSON output as a local file. Exit 0 reports CLEAR; exit 2 can return a recovery phase or no report. Without a valid report, the phase is unknown.</p>
 <p class="muted">Import the report below, not the protected state file, key, marker, package or terminal log. Studio reads this bounded JSON only in your browser. It does not inspect packages, run installers, access operator state, perform recovery or contact a service. It cannot establish the report's origin or freshness.</p>
 <label for="recovery-file">Update recovery JSON (up to 1 KiB)</label>
 <input id="recovery-file" type="file" accept=".json,application/json" (change)="load($any($event.target))">
 @if(message()){<p role="status">{{message()}}</p>}
 @if(report();as current){
 <h3>{{guidance[current.phase].title}}</h3>
 <dl><div><dt>Reported installed sequence</dt><dd>{{current.installedSequence}}</dd></div>
 <div><dt>Reported recovery phase</dt><dd>{{current.phase}}</dd></div>
 <div><dt>Activation performed by inspection</dt><dd>No</dd></div></dl>
 <p [class.warning]="current.phase!=='CLEAR'">{{guidance[current.phase].description}}</p>
 <h3>Local operator review</h3>
 <ol>@for(step of guidance[current.phase].steps;track $index){<li>{{step}}</li>}</ol>
 <p class="warning">This imported snapshot is not permission to activate or recover a package. Recovery requires independent verification and the original signed packages, key material and protected state. Follow the procedure for your actual supported installation type.</p>
 } @else {<p class="muted">No valid report loaded. Recovery phase unknown; do not assume it is clear.</p>}
 <p class="muted">The report is cleared when you leave this tab, disconnect or replace it with an invalid file.</p>
 </section>`
})
export class UpdateRecoveryReview implements OnDestroy {
 readonly report=signal<UpdateRecoveryReport|null>(null);
 readonly message=signal('');
 readonly guidance=recoveryGuidance;
 private request=0;
 clear(){this.request++;this.report.set(null);this.message.set('');}
 ngOnDestroy(){this.clear();}
 async load(input:HTMLInputElement){
  const file=input.files?.[0];input.value='';if(!file)return;
  this.clear();const request=this.request;this.message.set('Reading recovery report…');
  try{
   if(file.size>MAX_RECOVERY_REPORT_BYTES)throw Error('Too large');
   const bytes=await file.arrayBuffer();
   if(request!==this.request)return;
   const result=decodeUpdateRecovery(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes));
   this.report.set(result);this.message.set('Local recovery report loaded.');
  }catch{
   if(request===this.request)this.message.set('Recovery report refused. Choose a valid UTF-8 update state recovery JSON file.');
  }
 }
}
