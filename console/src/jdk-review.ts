import {Component,computed,input,signal,OnDestroy} from '@angular/core';
import {countMatches,decodeJdkSelection,MAX_JDK_REPORT_BYTES} from './jdk-selection';
import type {JdkRow,JdkSelection} from './jdk-selection';
import {decodeJdkIntegrity,MAX_JDK_INTEGRITY_BYTES} from './jdk-integrity';
import type {JdkIntegrity} from './jdk-integrity';
import {decodePackageDoctor,healthReasons,MAX_DOCTOR_BYTES} from './package-doctor';
import type {PackageDoctor} from './package-doctor';

@Component({
 selector:'ov-jdk-review',
 template:`
 <section class="detail jdk-review">
 <div class="section-head"><h2>Project JDK selection</h2>
 @if(report()||message()){<button class="secondary" type="button" (click)="clear()">Clear selection report</button>}</div>
 <p>In the project directory, save the UTF-8 output of <code>openveyra jdk explain --project . --json</code>.
 A missing or ambiguous selection returns exit code 2 and can still produce a report.</p>
 <p class="muted">The file may contain private paths. Studio reads it in this browser only, discards paths and clears the review when you leave this tab. It cannot install or switch Java.</p>
 <label for="jdk-report">JDK selection JSON (up to 64 KiB)</label>
 <input id="jdk-report" type="file" accept=".json,application/json" (change)="load($any($event.target))">
 @if(message()){<p role="status">{{message()}}</p>}
 @if(report();as r){
 <dl>
 <div><dt>Requested version</dt><dd>{{r.version}}</dd></div>
 <div><dt>Preference source</dt><dd>{{sources[r.source]}}</dd></div>
 <div><dt>CLI matches</dt><dd>{{r.matches}}</dd></div>
 <div><dt>Collector matches</dt><dd>{{currentMatches() ?? 'Unavailable'}}</dd></div>
 </dl>
 @if(r.source==='PROJECT_PIN'){
 <p>The nearest <code>.openveyra-java-version</code> pin overrides user defaults. Changing or rolling back a default will not change this project’s selection.</p>}
 @switch(r.resolution){
 @case('MISSING'){<p class="warning">No matching JDK in the report. Check <code>openveyra jdk list</code> on the project host. Verify the installation or install a trusted application JDK, then repeat the check.</p>}
 @case('AMBIGUOUS'){<p class="warning">Multiple JDKs match. Choose an exact version or repeat the check with <code>--root</code> and a trusted installation directory. The root applies to that invocation only.</p>}
 @case('UNIQUE'){<p>One matching installation was reported. Confirm the resolved directory locally with <code>openveyra jdk home --project .</code> using the same search root. This report does not verify the publisher or run Java.</p>}
 }
 @if(currentMatches()!==null&&currentMatches()!==r.matches){
 <p class="warning">The counts differ. Check the machine, user account and search roots before changing preferences.</p>}
 <h3>User default and rollback</h3>
 <p>To change the user default locally, <code>openveyra jdk select-installed VERSION</code> requires a single installed match. Replace VERSION with a version you verified on the project host.</p>
 @if(r.previousDefault){
 <p>Previous default: <strong>{{r.previousDefault}}</strong>. Collector matches for that preference: {{previousMatches() ?? 'Unavailable'}}.</p>
 <p><code>openveyra jdk rollback-installed</code> restores the previous preference only if it resolves uniquely on the project host. It does not downgrade an installed package.</p>
 } @else {<p>No previous user default was recorded.</p>}
 <p class="muted">This comparison uses an imported snapshot and the collector’s last inventory. Equal counts do not prove the same installation. Neither preference affects the private management runtime.</p>
 }
 <h3>Check the selected Java launcher's bytes</h3>
 <div class="command-preview" role="region" aria-label="JDK launcher integrity command"><code>openveyra jdk verify-selection --project . --sha256 EXPECTED_JAVA_SHA256 --json</code></div>
 <p>Run in the project terminal using the same trusted search root as explain. Substitute an independently obtained SHA-256 digest for the exact application <code>bin/java</code> (or <code>bin/java.exe</code>) in your terminal only. Add <code>--root</code> with your trusted local search directory if needed. This only hashes the uniquely selected launcher; the selected launcher is not executed and no preference changes. It is not publisher authentication, whole-JDK verification or runtime compatibility.</p>
 <label for="jdk-integrity-report">JDK launcher integrity JSON (up to 1 KiB)</label>
 <input id="jdk-integrity-report" type="file" accept=".json,application/json" (change)="loadIntegrity($any($event.target))">
 @if(integrityMessage()){<p role="status">{{integrityMessage()}}</p>}
 @if(integrity();as i){
 <button type="button" class="secondary" (click)="clearIntegrity()">Clear integrity report</button>
 <dl><div><dt>Requested JDK</dt><dd>{{i.requestedVersion}}</dd></div>
 <div><dt>Preference source</dt><dd>{{sources[i.source]}}</dd></div>
 <div><dt>Selected version</dt><dd>{{i.selectedVersion??'Unresolved'}}</dd></div>
 <div><dt>Matching installations</dt><dd>{{i.matches}}</dd></div></dl>
 @switch(i.result){
 @case('MATCH'){<p>Launcher digest match reported. This is not whole-JDK approval.</p>}
 @case('MISMATCH'){<p class="warning">Launcher digest mismatch reported. Do not run this installation until checked locally.</p>}
 @case('MISSING'){<p class="warning">No matching installation; nothing was hashed.</p>}
 @case('AMBIGUOUS'){<p class="warning">Multiple matching installations; nothing was hashed.</p>}
 }
 @if(report();as selection){
 @if(selection.source!==i.source||selection.version!==i.requestedVersion||selection.resolution!==i.resolution||selection.matches!==i.matches){
 <p class="warning">The selection and integrity reports disagree. Recheck the project and trusted search roots locally.</p>
 } @else {<p>Selection metadata agrees, but this cannot establish the same host or installation.</p>}
 }
 <p class="muted">Imported result is unauthenticated and may be outdated or fabricated. Studio does not hash a host file. Paths, digests and launcher output are not included.</p>
 }
 <div class="section-head"><h3>Local package health</h3>
 @if(doctor()||doctorMessage()){<button class="secondary" type="button" (click)="clearDoctor()">Clear package health report</button>}</div>
 <p>Run <code>openveyra doctor --json</code> in the trusted installed launcher on the intended machine. Doctor probes the application Java executable; do not run unknown or untrusted installations. Exit code 2 can still produce a diagnostic JSON report. Choose only that report below.</p>
 <label for="package-doctor">Package doctor JSON (up to 2 KiB)</label>
 <input id="package-doctor" type="file" accept=".json,application/json" (change)="loadDoctor($any($event.target))">
 @if(doctorMessage()){<p role="status">{{doctorMessage()}}</p>}
 @if(doctor();as d){
 <h4>{{d.healthy?'Reported layout checks passed':'Reported package issue'}}</h4>
 <p [class.warning]="!d.healthy">{{doctorReasons[d.healthReason]}}</p>
 <dl>
 <div><dt>Application Java version</dt><dd>{{d.appJdkVersion}}</dd></div>
 <div><dt>Application launcher present</dt><dd>{{d.appJdkPresent?'Reported yes':'Reported no'}}</dd></div>
 <div><dt>Application JDK bundled</dt><dd>{{d.appJdkBundled?'Reported yes':'Not confirmed'}}</dd></div>
 <div><dt>Application compiler bundled</dt><dd>{{d.appCompilerBundled?'Reported yes':'Not confirmed'}}</dd></div>
 <div><dt>Management runtime version</dt><dd>{{d.mgmtRuntimeVersion}}</dd></div>
 <div><dt>Management runtime bundled</dt><dd>{{d.managementRuntimeBundled?'Reported yes':'Not confirmed'}}</dd></div>
 <div><dt>Studio entry assets present</dt><dd>{{d.studioBundled?'Reported yes':'Reported missing'}}</dd></div>
 <div><dt>Studio startup assets ready</dt><dd>{{d.studioAssetsReady?'Reported yes':'Not confirmed'}}</dd></div>
 <div><dt>Local discovered JDK count</dt><dd>{{d.discoveredJdks}}</dd></div>
 <div><dt>External Java runtime required</dt><dd>{{d.externalDepsRequired?'Reported yes':'Reported no'}}</dd></div>
 <div><dt>Declared qualification status</dt><dd>{{d.qualificationStatus}}</dd></div>
 </dl>
 @if(d.qualificationStatus==='DEV-FIXTURE-NOT-FOR-RELEASE'){<p class="warning">Development fixture, not for release, regardless of layout health.</p>}
 @if(d.qualificationStatus==='QUALIFIED-CANDIDATE'||d.qualificationStatus==='QUALIFIED'){<p class="warning">The reported qualification label is not evidence of release qualification.</p>}
 <p class="muted">Unauthenticated, point-in-time report. This browser does not probe Java, verify package authenticity, establish production readiness or trigger repairs. Review all component checks: the reported reason is only the first detected issue. The layout check is not a compiler execution, security or stability test.</p>
 } @else {<p class="muted">No valid package health report loaded.</p>}
 </section>`
})
export class JdkReview implements OnDestroy {
 readonly inventory=input.required<JdkRow[]|null>();
 readonly report=signal<JdkSelection|null>(null);
 readonly message=signal('');
 readonly sources={PROJECT_PIN:'Project pin',USER_DEFAULT:'User default',BUILT_IN:'Built-in fallback'};
 readonly currentMatches=computed(()=>{
  const version=this.report()?.version;
  return version?countMatches(this.inventory(),version):null;
 });
 readonly previousMatches=computed(()=>{
  const version=this.report()?.previousDefault;
  return version?countMatches(this.inventory(),version):null;
 });
 readonly integrity=signal<JdkIntegrity|null>(null);
 readonly integrityMessage=signal('');
 private integrityRequest=0;
 clearIntegrity(){this.integrityRequest++;this.integrity.set(null);this.integrityMessage.set('');}
 async loadIntegrity(input:HTMLInputElement){
  const file=input.files?.[0];input.value='';
  if(!file)return;
  this.clearIntegrity();
  const request=this.integrityRequest;
  this.integrityMessage.set('Reading integrity report…');
  try{
   if(file.size>MAX_JDK_INTEGRITY_BYTES)throw Error('Too large');
   const bytes=await file.arrayBuffer();
   if(request!==this.integrityRequest)return;
   this.integrity.set(decodeJdkIntegrity(new TextDecoder('utf-8',{fatal:true}).decode(bytes)));
   this.integrityMessage.set('Launcher integrity report loaded locally.');
  }catch{
   if(request===this.integrityRequest)this.integrityMessage.set('Integrity report refused. Choose the redacted CLI verify-selection JSON.');
  }
 }
 readonly doctor=signal<PackageDoctor|null>(null);
 readonly doctorMessage=signal('');
 readonly doctorReasons=healthReasons;
 private doctorRequest=0;
 clearDoctor(){this.doctorRequest++;this.doctor.set(null);this.doctorMessage.set('');}
 async loadDoctor(input:HTMLInputElement){
  const file=input.files?.[0];input.value='';if(!file)return;
  this.clearDoctor();const id=this.doctorRequest;this.doctorMessage.set('Reading package health report…');
  try{
   if(file.size>MAX_DOCTOR_BYTES)throw Error('Too large');
   const bytes=await file.arrayBuffer();
   if(id!==this.doctorRequest)return;
   if(bytes.byteLength>MAX_DOCTOR_BYTES)throw Error('Too large');
   this.doctor.set(decodePackageDoctor(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes)));
   this.doctorMessage.set('Local package health report loaded.');
  }catch{
   if(id===this.doctorRequest)this.doctorMessage.set('Package health report refused. Choose only the CLI doctor JSON output.');
  }
 }
 private request=0;
 clear(){this.request++;this.report.set(null);this.message.set('');this.clearIntegrity();}
 ngOnDestroy(){this.clear();this.clearDoctor();}
 async load(input:HTMLInputElement){
  const file=input.files?.[0];
  input.value='';
  if(!file)return;
  this.clear();
  const request=this.request;
  this.message.set('Reading selection report…');
  try{
   if(file.size>MAX_JDK_REPORT_BYTES)throw Error('Too large');
   const bytes=await file.arrayBuffer();
   if(request!==this.request)return;
   const result=decodeJdkSelection(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
   this.report.set(result);
   this.message.set('Selection report loaded locally.');
  }catch{
   if(request===this.request)this.message.set('Selection report refused. Choose a valid UTF-8 JDK explain JSON file.');
  }
 }
}
