import {Component,signal,OnDestroy,computed,viewChild} from '@angular/core';
import {NativeInspectionReview} from './native-inspection-review';
import {decodeUpdateRecovery,MAX_RECOVERY_REPORT_BYTES,recoveryGuidance} from './update-recovery';
import type {UpdateRecoveryReport} from './update-recovery';
import {decodeBundleInspection,MAX_BUNDLE_INSPECTION_BYTES,bundleGuidance,compareBundleRecovery,bundleComparisonCopy} from './bundle-inspection';
import type {BundleInspection} from './bundle-inspection';

@Component({
 selector:'ov-update-recovery-review',
 imports:[NativeInspectionReview],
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
 @if(stateBlocked()){
 <p class="warning">The imported inspection reports do not support paired next-step guidance. Stop: do not follow either snapshot’s suggested next step. Preserve the original signed evidence and protected state; recheck locally in the same exclusive maintenance session.</p>
 } @else{
 <h3>Local operator review</h3>
 <ol>@for(step of guidance[current.phase].steps;track $index){<li>{{step}}</li>}</ol>
 }
 <p class="warning">This imported snapshot is not permission to activate or recover a package. Recovery requires independent verification and the original signed packages, key material and protected state. Follow the procedure for your actual supported installation type.</p>
 } @else {<p class="muted">No valid report loaded. Recovery phase unknown; do not assume it is clear.</p>}
 <p class="muted">The report is cleared when you leave this tab, disconnect or replace it with an invalid file.</p>
 <section aria-labelledby="bundle-inspection-heading">
 <div class="section-head"><h3 id="bundle-inspection-heading">Separate Windows EXE inspection</h3>
 @if(bundle()||bundleMessage()){<button type="button" class="secondary" (click)="clearBundle()">Clear EXE inspection</button>}</div>
 <p>For an interrupted EXE maintenance operation, separately run the read-only local inspection using the trusted external Windows maintenance CLI: <code>openveyra update inspect-bundle MAJOR KEY_ID --json</code>. Substitute the installed JDK major and trusted key ID in your own terminal. Exit 0 reports eligibility, not confirmation. Exit 2 means manual review or no report.</p>
 <p class="muted">The two report types have no matching identifiers or timestamps. Studio cannot link them to each other or to the same host, time or installed package. Neither report is authenticated or permission to confirm a package.</p>
 <label for="bundle-inspection-file">Windows EXE inspection JSON (up to 1 KiB)</label>
 <input id="bundle-inspection-file" type="file" accept=".json,application/json" (change)="loadBundle($any($event.target))">
 @if(bundleMessage()){<p role="status">{{bundleMessage()}}</p>}
 @if(bundle();as inspection){
 <h4>{{bundleGuidance[inspection.nextAction].title}}</h4>
 <dl><div><dt>Reported EXE next action</dt><dd>{{inspection.nextAction}}</dd></div><div><dt>Activation performed</dt><dd>No</dd></div><div><dt>Journal changed</dt><dd>No</dd></div></dl>
 @if(report();as current){<p>Intended state observation: <strong>{{current.phase}} · reported sequence {{current.installedSequence}}</strong></p>}
 @if(mixedAdapters()){
 <h4>EXE reports cannot be paired</h4>
 <p role="status" class="warning">A direct native inspection is also loaded. Keep EXE and direct MSI/DEB evidence separate; no paired next-step guidance is available.</p>
 } @else{
 @switch(bundleComparison()){
 @case('COMPATIBLE'){
 <h4>EXE phase/action compatible only</h4>
 <p role="status">{{bundleComparisonCopy.COMPATIBLE}}</p>
 <p>{{bundleGuidance[inspection.nextAction].description}}</p>
 <p>Use the documented Windows EXE recovery procedure and independently verify current installation, original signed inventories, trusted key and protected state on the maintenance host. Confirmation repeats the checks. No confirmation or installer operation is available in Studio.</p>
 }
 @case('NEEDS_STATE'){<p role="status">{{bundleComparisonCopy.NEEDS_STATE}}</p>}
 @case('CONFLICT'){
 <h4>EXE reports cannot be paired</h4>
 <p role="status" class="warning">{{bundleComparisonCopy.CONFLICT}}</p>
 }
 @case('MANUAL_REVIEW'){
 <p role="status" class="warning">{{bundleComparisonCopy.MANUAL_REVIEW}}</p>
 }
 }
 }
 @if(mixedAdapters()||bundleComparison()!=='COMPATIBLE'){<p class="warning">No EXE next-step guidance is available from these reports. Preserve original evidence; obtain fresh independent observations in the intended exclusive maintenance session.</p>}
 } @else {<p class="muted">No valid EXE inspection loaded. Installed identity and eligibility are unknown.</p>}
 </section>
 <ov-native-inspection-review [state]="report()" [bundlePresent]="!!bundle()"></ov-native-inspection-review>
 </section>`
})
export class UpdateRecoveryReview implements OnDestroy {
 readonly report=signal<UpdateRecoveryReport|null>(null);
 readonly message=signal('');
 readonly guidance=recoveryGuidance;
 readonly bundle=signal<BundleInspection|null>(null);readonly bundleMessage=signal('');
 readonly bundleGuidance=bundleGuidance;
 private readonly native=viewChild(NativeInspectionReview);
 readonly mixedAdapters=computed(()=>this.native()?.comparison()==='MIXED_ADAPTERS');
 readonly nativeBlocked=computed(()=>this.mixedAdapters()||this.native()?.comparison()==='CONFLICT'||this.native()?.comparison()==='LEGACY_REINSTALL');
 readonly bundleComparison=computed(()=>compareBundleRecovery(this.report(),this.bundle()));
 readonly bundleComparisonCopy=bundleComparisonCopy;
 readonly stateBlocked=computed(()=>this.nativeBlocked()||this.bundleComparison()==='CONFLICT'||this.bundleComparison()==='MANUAL_REVIEW');
 private bundleRequest=0;
 clearBundle(){this.bundleRequest++;this.bundle.set(null);this.bundleMessage.set('');}
 async loadBundle(input:HTMLInputElement){
  const file=input.files?.[0];input.value='';if(!file)return;
  this.clearBundle();const request=this.bundleRequest;this.bundleMessage.set('Reading EXE inspection…');
  try{
   if(file.size>MAX_BUNDLE_INSPECTION_BYTES)throw Error('Too large');
   const bytes=await file.arrayBuffer();
   if(request!==this.bundleRequest)return;
   if(bytes.byteLength>MAX_BUNDLE_INSPECTION_BYTES)throw Error('Too large');
   const result=decodeBundleInspection(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes));
   this.bundle.set(result);this.bundleMessage.set('Local EXE inspection loaded.');
  }catch{if(request===this.bundleRequest)this.bundleMessage.set('EXE inspection refused. Choose a valid UTF-8 inspect-bundle JSON file.');}
 }
 private request=0;
 clear(){this.request++;this.report.set(null);this.message.set('');}
 ngOnDestroy(){this.clear();this.clearBundle();}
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
