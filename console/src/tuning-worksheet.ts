import {Component,computed,signal,OnDestroy} from '@angular/core';
import {blankExperiment,blankPair,bounds,changes,encodeExperiment,decodeExperiment,fields,integer,jdks,MAX_EXPERIMENT_BYTES,MAX_PAIRS,MIN_PAIRS,sides,workloadValid} from './tuning';
import type {ExperimentDraft,MeasurementDraft,Side} from './tuning';
import {decodeTuningReview,MAX_TUNING_REVIEW_BYTES,reasonLabels,reviewDecisions,rollbackText} from './tuning-review';
import type {TuningReview} from './tuning-review';

@Component({
 selector:'ov-tuning-worksheet',
 template:`
 <section class="detail tuning-worksheet">
 <div class="section-head"><h2>Local tuning experiment worksheet</h2><button type="button" class="secondary" (click)="clear()">Clear tuning worksheet</button></div>
 <p>Enter repeated baseline and candidate measurements for a single change. Use the same workload, JDK, environment and measurement window within each paired run. Three to twenty ordered pairs are required.</p>
 <p class="muted">This worksheet does not benchmark, change JVM settings, recommend approval or upload data. Enter measured results or clearly identified synthetic examples; the CLI cannot establish the provenance of entered values.</p>
 <h3>Reopen a saved experiment</h3>
 <label for="tune-import">Experiment JSON (up to 64 KiB)</label>
 <input id="tune-import" type="file" accept=".json,application/json" (change)="importExperiment($any($event.target))">
 <p>Opening a file does not replace your current measurements. Review the import first, then explicitly replace the worksheet or cancel.</p>
 @if(importMessage()){<p role="status">{{importMessage()}}</p>}
 @if(pending();as next){
 <div class="warning"><p>Ready to reopen {{next.workload}} · JDK {{next.jdk}} · {{next.pairs.length}} pairs. Replacing discards the current worksheet, including unsaved changes.</p>
 <div class="tuning-actions"><button type="button" (click)="replaceExperiment()">Replace worksheet with imported experiment</button>
 <button type="button" class="secondary" (click)="cancelExperiment()">Cancel experiment import</button></div></div>
 }
 <div class="tuning-settings">
 <div><label for="tune-workload">Workload label</label><input id="tune-workload" type="text" maxlength="48" autocomplete="off" [value]="draft().workload" [attr.aria-invalid]="draft().workload!==''&&!workloadValid(draft().workload)" (input)="set('workload',$any($event.target).value)" aria-describedby="tune-name-help">
 <small id="tune-name-help">1–48 ASCII letters, digits, underscores, dots or hyphens; starts with a letter or digit. No secrets.</small></div>
 <div><label for="tune-jdk">JDK major</label><select id="tune-jdk" [value]="draft().jdk" (change)="set('jdk',+$any($event.target).value)">
 @for(j of jdks;track j){<option [value]="j">{{j}}</option>}</select></div>
 <div><label for="tune-change">Change under evaluation</label><select id="tune-change" [value]="draft().change" (change)="set('change',$any($event.target).value)">
 @for(change of changes;track change){<option [value]="change" [disabled]="change==='UNIFIED_LOGGING'&&draft().jdk<11">{{changeLabels[change]}}</option>}</select></div>
 @for(field of settings;track field.key){
 <div><label [for]="'tune-'+field.key">{{field.label}}</label><input [id]="'tune-'+field.key" type="text" inputmode="numeric" maxlength="10" autocomplete="off" [value]="draft()[field.key]" [attr.aria-invalid]="draft()[field.key]!==''&&integer(draft()[field.key],field.min,field.max)===null" (input)="set(field.key,$any($event.target).value)" [attr.aria-describedby]="'tune-help-'+field.key"><small [id]="'tune-help-'+field.key">{{field.min}}–{{field.max}}, whole numbers</small></div>}
 </div>
 @if(draft().change==='UNIFIED_LOGGING'&&draft().jdk<11){<p class="warning">Unified logging requires JDK 11 or higher. Choose a supported JDK or a different change.</p>}
 <h3>Paired benchmark measurements</h3>
 <p class="muted">Throughput: 1–1000000000 requests/sec; p99 latency: 1–1000000000 microseconds; errors: 0–1000000 parts per million; RSS: 1–16777216 MiB. Whole numbers only; a blank value is missing, not zero.</p>
 <div class="scroll" tabindex="0" role="region" aria-label="Paired benchmark measurements">
 <table class="tuning-table"><caption>{{draft().pairs.length}} ordered run pairs. Scroll to enter all measurements.</caption>
 <colgroup span="1"></colgroup><colgroup span="4"></colgroup><colgroup span="4"></colgroup>
 <thead><tr><th scope="col" rowspan="2">Pair</th><th colspan="4" scope="colgroup">Baseline</th><th colspan="4" scope="colgroup">Candidate</th></tr>
 <tr>@for(side of sides;track side){@for(key of fields;track key){<th scope="col">{{bounds[key].label}}</th>}}</tr></thead>
 <tbody>@for(pair of draft().pairs;track $index;let i=$index){
 <tr><th scope="row">{{i+1}}</th>
 @for(side of sides;track side){@for(key of fields;track key){
 <td><input type="text" inputmode="numeric" maxlength="10" autocomplete="off" [attr.aria-label]="'Pair '+(i+1)+' '+side+' '+bounds[key].label" [value]="pair[side][key]" [attr.aria-invalid]="pair[side][key]!==''&&integer(pair[side][key],bounds[key].min,bounds[key].max)===null" (input)="measure(i,side,key,$any($event.target).value)"></td>
 }}</tr>}</tbody>
 </table></div>
 <div class="tuning-actions">
 <button type="button" class="secondary" [disabled]="draft().pairs.length>=MAX_PAIRS" (click)="addPair()">Add pair</button>
 <button type="button" class="secondary" [disabled]="draft().pairs.length<=MIN_PAIRS" (click)="removePair()">Remove last pair</button>
 <button type="button" class="secondary" [disabled]="!validation().text" (click)="download()">Export tuning experiment JSON</button>
 </div>
 <p>{{validation().error||'All worksheet fields satisfy the export format. Measurement quality and safety still require independent review.'}}</p>
 @if(message()){<p role="status">{{message()}}</p>}
 <p>Compare the downloaded file locally using <code>openveyra optimize --compare experiment.json --json</code>. This worksheet produces data only, not a deployment decision.</p>
 <section aria-labelledby="tuning-review-heading">
 <h3 id="tuning-review-heading">Offline CLI tuning review</h3>
 <p>Save the comparison command's JSON output to a private local file and open it here. This independent report cannot identify which worksheet produced it; it is not authenticated, verified or authorization to deploy.</p>
 <label for="tune-review">Tuning review JSON (up to 2 KiB)</label>
 <input id="tune-review" type="file" accept=".json,application/json" (change)="importReview($any($event.target))">
 @if(reviewMessage()){<p role="status">{{reviewMessage()}}</p>}
 @if(review();as report){
 <h4>{{reviewDecisions[report.decision]}}</h4>
 <p>Advisory only. No approval or automatic mutation.</p>
 <dl><div><dt>JDK</dt><dd>{{report.jdk}}</dd></div>
 <div><dt>Change</dt><dd>{{changeLabels[report.change]}}</dd></div>
 <div><dt>Paired runs</dt><dd>{{report.pairs}}</dd></div>
 <div><dt>Throughput wins</dt><dd>{{report.throughputWins}}</dd></div>
 <div><dt>p99 latency wins</dt><dd>{{report.latencyWins}}</dd></div></dl>
 <p>{{report.activation==='RESTART_REQUIRED'?'Restart required':'Dynamic only if the actual JVM and policy support it'}}</p>
 <ul>@for(reason of report.reasons;track reason){<li>{{reasonLabels[reason]}}</li>}</ul>
 <p>{{rollbackText}}</p><button type="button" class="secondary" (click)="clearReview()">Clear tuning review</button>
 }
 </section>
 <p class="muted">The draft and imported files are cleared when you leave Performance or disconnect. An explicitly downloaded file stays on your device.</p>
 </section>`
})
export class TuningWorksheet implements OnDestroy{
 readonly draft=signal(blankExperiment());readonly message=signal('');
 readonly pending=signal<ExperimentDraft|null>(null);readonly importMessage=signal('');
 readonly review=signal<TuningReview|null>(null);readonly reviewMessage=signal('');
 readonly reviewDecisions=reviewDecisions;readonly reasonLabels=reasonLabels;readonly rollbackText=rollbackText;
 private importGeneration=0;private reviewGeneration=0;
 private async readFile(file:File,max:number):Promise<string>{
  if(file.size>max)throw Error('File too large');
  const bytes=await file.arrayBuffer();
  if(bytes.byteLength>max)throw Error('File too large');
  return new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
 }
 async importExperiment(input:HTMLInputElement){
  const file=input.files?.[0];input.value='';if(!file)return;
  const generation=++this.importGeneration;this.pending.set(null);this.importMessage.set('Reading local experiment...');
  try{
   const draft=decodeExperiment(await this.readFile(file,MAX_EXPERIMENT_BYTES));
   if(generation!==this.importGeneration)return;
   this.pending.set(draft);this.importMessage.set('Experiment validated. Your worksheet is unchanged.');
  }catch{if(generation===this.importGeneration)this.importMessage.set('Experiment refused. Your worksheet is unchanged.');}
 }
 cancelExperiment(){this.importGeneration++;this.pending.set(null);this.importMessage.set('');}
 replaceExperiment(){
  const next=this.pending();if(!next)return;
  this.cancelExperiment();this.draft.set(next);this.message.set('');this.importMessage.set('Imported experiment reopened for editing.');
 }
 clearReview(){this.reviewGeneration++;this.review.set(null);this.reviewMessage.set('');}
 async importReview(input:HTMLInputElement){
  const file=input.files?.[0];input.value='';if(!file)return;
  this.clearReview();const generation=this.reviewGeneration;
  this.reviewMessage.set('Reading local tuning review...');
  try{
   const report=decodeTuningReview(await this.readFile(file,MAX_TUNING_REVIEW_BYTES));
   if(generation!==this.reviewGeneration)return;
   this.review.set(report);this.reviewMessage.set('Local review opened. The worksheet is unchanged.');
  }catch{if(generation===this.reviewGeneration)this.reviewMessage.set('Review refused. Select a valid CLI tuning review JSON file.');}
 }

 readonly changeLabels={HEAP_LIMIT:'Heap limit',COLLECTOR:'Garbage collector',UNIFIED_LOGGING:'Unified logging'};
 readonly changes=changes;readonly jdks=jdks;readonly bounds=bounds;readonly fields=fields;readonly sides=sides;
 readonly integer=integer;readonly workloadValid=workloadValid;
 readonly MAX_PAIRS=MAX_PAIRS;readonly MIN_PAIRS=MIN_PAIRS;
 readonly settings=[
  {key:'memoryBudgetMiB',label:'Memory budget (MiB)',min:bounds.rssMiB.min,max:bounds.rssMiB.max},
  {key:'maxP99Micros',label:'Maximum p99 latency (µs)',min:bounds.p99Micros.min,max:bounds.p99Micros.max},
  {key:'maxErrorPpm',label:'Maximum error rate (ppm)',min:bounds.errorPpm.min,max:bounds.errorPpm.max}
 ] as const;
 readonly validation=computed(()=>{try{return {text:encodeExperiment(this.draft()),error:''};}
  catch(e){return {text:null,error:e instanceof Error?e.message:'Invalid worksheet'};}});
 clear(){this.cancelExperiment();this.draft.set(blankExperiment());this.message.set('');}
 ngOnDestroy(){this.clear();this.clearReview();}
 set<K extends Exclude<keyof ExperimentDraft,'pairs'>>(key:K,value:ExperimentDraft[K]){
  this.message.set('');this.draft.update(d=>({...d,[key]:value}));
 }
 measure(i:number,side:Side,key:keyof MeasurementDraft,value:string){
  if(i<0||i>=this.draft().pairs.length)return;
  this.message.set('');this.draft.update(d=>({...d,pairs:d.pairs.map((pair,index)=>index===i?{...pair,[side]:{...pair[side],[key]:value}}:pair)}));
 }
 addPair(){if(this.draft().pairs.length<MAX_PAIRS){this.message.set('');this.draft.update(d=>({...d,pairs:[...d.pairs,blankPair()]}));}}
 removePair(){if(this.draft().pairs.length>MIN_PAIRS){this.message.set('');this.draft.update(d=>({...d,pairs:d.pairs.slice(0,-1)}));}}
 download(){
  const text=this.validation().text;if(!text)return;
  const url=URL.createObjectURL(new Blob([text],{type:'application/json'}));
  try{const link=document.createElement('a');link.href=url;link.download='experiment.json';link.click();}
  finally{setTimeout(()=>URL.revokeObjectURL(url),1000);}
  this.message.set('Experiment exported locally. No JVM settings were changed.');
 }
}
