import {Component,OnDestroy,signal} from '@angular/core';
import {decodeArchiveReport,MAX_SCAN_REPORT_BYTES} from './archive-report';
import type {ArchiveReport} from './archive-report';
import {decodeRuntimeCorrelation,MAX_CORRELATION_BYTES} from './runtime-inventory';
import type {RuntimeArchiveCorrelation} from './runtime-inventory';

@Component({
 selector:'ov-archive-review',
 template:`
 <section class="detail"><div class="section-head"><h2>Offline archive reports</h2>
 @if(archiveReport()){<button class="secondary" type="button" (click)="clearArchiveReport()">Clear report</button>}</div>
 <p>Import JSON produced locally by <code>openveyra scan --file application.jar --json</code>. For vulnerability matching add an offline advisory file with <code>--osv-db</code>; for class-header screening add <code>--target-jdk</code>.</p>
 <p class="muted">The selected report stays in memory until you clear it, leave this tab, or disconnect; it is not uploaded, executed, or authenticated. Findings are limited to the supplied advisory data.</p>
 <label for="archive-report">Scan report JSON (up to 8 MiB)</label>
 <input id="archive-report" type="file" accept=".json,application/json" (change)="importArchiveReport($any($event.target))">
 @if(archiveMessage()){<p role="status">{{archiveMessage()}}</p>}
 @if(archiveReport();as ar){
 <dl><div><dt>Inventoried components</dt><dd>{{ar.componentCount}}</dd></div><div><dt>Unidentified components</dt><dd>{{ar.unidentified}}</dd></div>
 <div><dt>Known coordinates</dt><dd>{{ar.known}}</dd></div><div><dt>Inventory warnings</dt><dd>{{ar.warnings}}</dd></div></dl>
 <h3>Vulnerability matching</h3>
 @if(ar.evaluated){
 <dl><div><dt>Advisories in supplied dataset</dt><dd>{{ar.advisoryCount}}</dd></div><div><dt>Matched findings</dt><dd>{{ar.findingsCount}}</dd></div>
 <div><dt>Requires review</dt><dd>{{ar.reviewCount}}</dd></div><div><dt>Coverage of supplied data</dt><dd>{{ar.coverageComplete?'Reported complete':'Incomplete'}}</dd></div></dl>
 <p>No matches in a supplied dataset do not establish that an application is safe.</p>
 @for(f of ar.findings;track $index){<p class="instance-id">{{f}}</p>}
 @if(ar.findingsCount>ar.findings.length){<p>Showing {{ar.findings.length}} of {{ar.findingsCount}} findings. See the original report for the rest.</p>}
 @for(r of ar.reviews;track $index){<p class="warning">{{r}}</p>}
 @if(ar.reviewCount>ar.reviews.length){<p>Showing {{ar.reviews.length}} of {{ar.reviewCount}} review items.</p>}
 } @else {<p class="warning">Inventory only. No advisory dataset was evaluated; vulnerability status is unknown.</p>}
 <h3>Dependency version review</h3><p>{{ar.conflicts}} coordinates with version conflicts.</p>
 @for(c of ar.conflictCoordinates;track $index){<p class="instance-id">{{c}}</p>}
 @if(ar.conflicts>ar.conflictCoordinates.length){<p>Only {{ar.conflictCoordinates.length}} conflict coordinates are present in this view.</p>}
 <h3>Migration screening</h3>
 @if(ar.migration;as m){
 <dl><div><dt>Target JDK</dt><dd>{{m.target}}</dd></div><div><dt>Base headers</dt><dd>{{m.base}}</dd></div>
 <div><dt>Newer base headers</dt><dd>{{m.newer}}</dd></div><div><dt>Preview headers</dt><dd>{{m.preview}}</dd></div>
 <div><dt>Versioned or module headers</dt><dd>{{m.versioned}}</dd></div><div><dt>Invalid headers</dt><dd>{{m.invalid}}</dd></div></dl>
 <p>{{m.outcome}}. Class headers do not establish API, linkage or execution compatibility.</p>
 } @else {<p>Migration analysis was not requested.</p>}
 <h3>Component inventory</h3>
 <div class="scroll"><table><caption>Showing {{ar.components.length}} of {{ar.componentCount}} components; static inventory is not runtime reachability.</caption><thead>
 <tr><th scope="col">Group</th><th scope="col">Name</th><th scope="col">Version</th></tr></thead>
 <tbody>@for(c of ar.components;track $index){<tr><td>{{c.group||'Unknown'}}</td><td>{{c.name}}</td><td>{{c.version||'Unknown'}}</td></tr>}</tbody></table></div>
 }
 <div class="section-head"><h3>Runtime archive correlation</h3>
 @if(correlation()){<button type="button" class="secondary" (click)="clearCorrelation()">Clear runtime correlation</button>}</div>
 <p>Run <code class="instance-id">openveyra inventory correlate --snapshot SNAPSHOT_PATH --archive ARCHIVE_PATH --json</code> locally, using your retained runtime inventory and archive. Add up to 16 archive arguments in your terminal. Select only the redacted result JSON, not a JAR, raw snapshot or advisory database.</p>
 <p class="muted">The local CLI compares archive digests with the supplied snapshot. Associations are unauthenticated; this is neither a current JVM inventory nor vulnerability reachability. This browser does not open archives, hash files or upload them.</p>
 <label for="runtime-correlation">Runtime correlation JSON (up to 8 KiB)</label>
 <input id="runtime-correlation" type="file" accept=".json,application/json" (change)="importCorrelation($any($event.target))">
 @if(correlationMessage()){<p role="status">{{correlationMessage()}}</p>}
 @if(correlation();as result){
 <dl>
 <div><dt>Reported observed classes</dt><dd>{{result.observedClasses}}</dd></div>
 <div><dt>Reported unknown-origin classes</dt><dd>{{result.unknownOriginClasses}}</dd></div>
 <div><dt>Snapshot coverage</dt><dd>{{result.truncated?'Reported truncated':'Not reported truncated'}}</dd></div>
 </dl>
 @if(result.truncated){<p class="warning">Reported truncation limits observation coverage.</p>}
 <div class="scroll" tabindex="0" role="region" aria-label="Runtime archive association table"><table><caption>Archive digest associations in supplied input order. Repeated rows can refer to the same archive; counts are not additive across repeated digests.</caption>
 <thead><tr><th scope="col">Archive</th><th scope="col">SHA-256</th><th scope="col">Reported association</th><th scope="col">Reported loaded classes</th></tr></thead>
 <tbody>@for(row of result.archives;track row.archiveIndex){
 <tr><th scope="row">#{{row.archiveIndex}}</th><td class="instance-id">{{row.sha256}}</td>
 <td>{{row.snapshotArchiveMatch?'Digest observed':'Runtime loading not established'}}</td>
 <td>{{row.reportedLoadedClassCount===null?'Unknown':row.reportedLoadedClassCount}}</td></tr>
 }</tbody></table></div>
 <p class="warning">A matching digest does not establish that any vulnerable code was used. A missing match is not proof that the archive was never loaded or is safe.</p>
 } @else {<p class="muted">No valid runtime correlation loaded.</p>}
 </section>`
})
export class ArchiveReview implements OnDestroy {
 readonly archiveReport=signal<ArchiveReport|null>(null);
 readonly archiveMessage=signal('');
 private archiveRequest=0;
 clearArchiveReport(){
  this.archiveRequest++;this.archiveReport.set(null);this.archiveMessage.set('');
 }
 async importArchiveReport(input:HTMLInputElement){
  const file=input.files?.[0];input.value='';
  if(!file)return;
  this.clearArchiveReport();
  const request=this.archiveRequest;
  try{
   if(file.size>MAX_SCAN_REPORT_BYTES)throw Error('Report too large');
   const bytes=await file.arrayBuffer();
   // A detached view or a later file selection must discard old bytes
   // before decoding a potentially large untrusted report.
   if(request!==this.archiveRequest)return;
   const report=decodeArchiveReport(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
   this.archiveReport.set(report);this.archiveMessage.set('Local report imported.');
  }catch{
   if(request===this.archiveRequest)this.archiveMessage.set('Report refused. Select a valid OpenVeyra scan JSON file.');
  }
 }
 readonly correlation=signal<RuntimeArchiveCorrelation|null>(null);
 readonly correlationMessage=signal('');
 private correlationRequest=0;
 clearCorrelation(){this.correlationRequest++;this.correlation.set(null);this.correlationMessage.set('');}
 async importCorrelation(input:HTMLInputElement){
  const file=input.files?.[0];input.value='';if(!file)return;
  this.clearCorrelation();const request=this.correlationRequest;
  this.correlationMessage.set('Reading runtime correlation…');
  try{
   if(file.size>MAX_CORRELATION_BYTES)throw Error('Too large');
   const bytes=await file.arrayBuffer();
   if(request!==this.correlationRequest)return;
   if(bytes.byteLength>MAX_CORRELATION_BYTES)throw Error('Too large');
   const report=decodeRuntimeCorrelation(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes));
   this.correlation.set(report);this.correlationMessage.set('Local runtime correlation imported.');
  }catch{
   if(request===this.correlationRequest)this.correlationMessage.set('Runtime correlation refused. Choose the redacted inventory correlate JSON result.');
  }
 }
 ngOnDestroy(){this.clearArchiveReport();this.clearCorrelation();}

}
