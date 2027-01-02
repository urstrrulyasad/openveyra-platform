import {Component,OnDestroy,signal} from '@angular/core';
import {decodeArchiveReport,MAX_SCAN_REPORT_BYTES} from './archive-report';
import type {ArchiveReport} from './archive-report';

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
 ngOnDestroy(){this.clearArchiveReport();}
}
