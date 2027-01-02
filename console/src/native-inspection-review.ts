import {Component,OnDestroy,signal,input,computed} from '@angular/core';
import {decodeNativeInspection,MAX_NATIVE_INSPECTION_BYTES,nativeGuidance,compareNativeRecovery,nativeComparisonCopy} from './native-inspection';
import type {NativeInspection,NativePackageKind} from './native-inspection';
import type {UpdateRecoveryReport} from './update-recovery';

@Component({
 selector:'ov-native-inspection-review',
 template:`
 <section aria-labelledby="native-inspection-heading">
 <div class="section-head"><h3 id="native-inspection-heading">Separate direct MSI or DEB inspection</h3>
 @if(report()||message()){<button type="button" class="secondary" (click)="clear()">Clear native inspection</button>}</div>
 <p>Choose the installation type and run the corresponding read-only inspection on the maintenance host using the original signed pair, trusted key and protected state. Exit 0 reports a point-in-time observation; exit 2 is refusal or uncertainty. Preserve all evidence and review manually if no valid report is available.</p>
 <label for="native-inspection-kind">Inspection installation type</label>
 <select id="native-inspection-kind" [value]="kind()" (change)="choose($any($event.target).value)">
 <option value="">Choose installation type</option><option value="MSI">Windows direct MSI (not EXE)</option><option value="DEB">Linux DEB</option>
 </select>
 @switch(kind()){
 @case('MSI'){
 <p>Use the same trusted external elevated maintenance CLI and independently confirm installation downtime, no pending reboot or installer process, and exclusive access.</p>
 <p class="warning">An absent MSI installation does not prove that user data is absent. If neither version is installed after interruption, stop for independent review. Keep the journal and per-user backups.</p>
 <p><code>openveyra update inspect-msi MAJOR KEY_ID --json</code></p>
 }
 @case('DEB'){
 <p>After confirming no package manager or maintainer scripts are running, use the original root maintenance inputs and a trusted independent maintenance JVM and CLI outside the installation being updated. Never run maintenance from the target installation.</p>
 <p class="warning">Before upgrading, retain the previous collector JAR and a verified offline database backup outside the installation. Never upload either file to Studio.</p>
 <p>For an interrupted upgrade with the candidate still installed, different collector bytes require the signed prior collector digest and a matching protected JAR. The separate recovery CLI checks that the H2 engine and every migration match. This does not verify database contents. If the candidate ever ran, stop for independent data compatibility review.</p>
 <p><code>openveyra update inspect-deb MAJOR CANDIDATE_STAGE PREVIOUS_STAGE PUBLIC_KEY KEY_ID STATE_FILE --json</code></p>
 }
 }
 <p class="muted">Replace placeholders locally. Import only the UTF-8 JSON report, never packages, protected state, key files or logs. MSI and DEB reports share the same field names; the selected type is your own assertion, not a verified report origin. Compare its phase/action compatibility with the intended state receipt, but Studio cannot identify the same sequence, installation, host, time or journal.</p>
 <label for="native-inspection-file">Native inspection JSON (up to 1 KiB)</label>
 <input id="native-inspection-file" type="file" accept=".json,application/json" [disabled]="!kind()" (change)="load($any($event.target))">
 @if(message()){<p role="status">{{message()}}</p>}
 @if(report();as result){
 @if(kind();as selected){
 @if(guidance[selected][result.nextAction];as content){
 <h4>{{content.title}}</h4>
 <dl><div><dt>Operator-selected installation type</dt><dd>{{selected}}</dd></div><div><dt>Reported JDK major</dt><dd>{{result.jdkMajor}}</dd></div><div><dt>Reported next action</dt><dd>{{result.nextAction}}</dd></div><div><dt>Activation performed by inspection</dt><dd>No</dd></div></dl>
 @if(state();as current){<p>Intended state observation: <strong>{{current.phase}} · reported sequence {{current.installedSequence}}</strong></p>}
 @switch(comparison()){
 @case('COMPATIBLE'){
 <h4>Phase/action compatible only</h4>
 <p role="status">{{comparisonCopy.COMPATIBLE}}</p>
 <p class="warning">{{content.description}}</p>
 }
 @case('LEGACY_REINSTALL'){
 <p role="status" class="warning">{{content.description}}</p>
 }
 @case('NEEDS_STATE'){
 <p role="status">{{comparisonCopy.NEEDS_STATE}}</p>
 }
 @case('CONFLICT'){
 <h4>Reports cannot be paired</h4>
 <p role="status" class="warning">{{comparisonCopy.CONFLICT}}</p>
 }
 @case('MIXED_ADAPTERS'){
 <h4>Reports cannot be paired</h4>
 <p role="status" class="warning">{{comparisonCopy.MIXED_ADAPTERS}}</p>
 }
 }
 @if(comparison()!=='COMPATIBLE'){
 <p class="warning">No native next-step guidance is available from this pair. Preserve the original evidence; obtain fresh, independent reports for the intended maintenance operation.</p>
 }
 }
 }
 } @else {<p class="muted">No valid native inspection loaded. Installed identity and recovery eligibility are unknown.</p>}
 <p class="warning">This report is not permission to activate, confirm, reinstall or recover anything. Studio cannot verify report authenticity, freshness, maintenance exclusivity or package integrity and does not run native maintenance operations. Use independent local verification and the documented procedure for the selected installation type.</p>
 <p class="muted">Report data stays in memory and clears on invalid replacement, type change, tab exit or disconnect.</p>
 </section>`
})
export class NativeInspectionReview implements OnDestroy {
 readonly kind=signal<NativePackageKind|''>('');readonly report=signal<NativeInspection|null>(null);readonly message=signal('');
 readonly guidance=nativeGuidance;
 readonly state=input<UpdateRecoveryReport|null>(null);readonly bundlePresent=input(false);
 readonly comparison=computed(()=>compareNativeRecovery(this.state(),this.kind(),this.report(),this.bundlePresent()));
 readonly comparisonCopy=nativeComparisonCopy;
 private request=0;
 clear(){this.request++;this.report.set(null);this.message.set('');}
 choose(value:string){this.clear();this.kind.set(value==='MSI'||value==='DEB'?value:'');}
 async load(input:HTMLInputElement){
  const file=input.files?.[0],kind=this.kind();input.value='';if(!file||!kind)return;
  this.clear();const request=this.request;this.message.set('Reading native inspection…');
  try{
   if(file.size>MAX_NATIVE_INSPECTION_BYTES)throw Error('Too large');
   const bytes=await file.arrayBuffer();
   if(request!==this.request)return;
   if(bytes.byteLength>MAX_NATIVE_INSPECTION_BYTES)throw Error('Too large');
   const result=decodeNativeInspection(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes),kind);
   this.report.set(result);this.message.set('Local native inspection loaded.');
  }catch{if(request===this.request)this.message.set('Native inspection refused. Choose a valid UTF-8 report for the selected inspection command.');}
 }
 ngOnDestroy(){this.clear();this.kind.set('');}
}
