import {Component,computed,signal,OnDestroy,provideZonelessChangeDetection} from '@angular/core';
import {bootstrapApplication} from '@angular/platform-browser';
import {DatePipe} from '@angular/common';
import {alerts,heapPct,mib,validateFleet,operationRows,memoryRows} from './metrics';
import type {Instance} from './metrics';

type StudioTab = 'fleet'|'jdks'|'agents'|'ai'|'security'|'audit';
interface JdkRow {version:string;major:number;default:boolean}
interface AgentRow {id:string;name:string;version:string;edition:string;capabilities:string[]}
interface ProviderRow {id:string;localOnly:boolean;authScheme:string;format:string;blockedByBankingMode:boolean;supportsFixedEndpoint:boolean;configured:boolean;liveQualified:boolean}
interface AuditRow {occurredMs:number;role:string;action:string;instanceId:string|null}
interface Overview {product:string;storageEngine:string;bankingMode:boolean;discoveredJdks:number;registeredAgents:number;approvedAiProviders:number;sentinelKillSwitchActive:boolean;sentinelAuditIntegrityOk:boolean;shieldMode:string}

@Component({
 selector:'ov-console',
 imports:[DatePipe],
 template:`
 <header class="top"><a class="brand" href="/console/index.html">OpenVeyra <span>Studio</span></a><span class="connection" role="status">{{status()}}</span></header>
 <main>
 <section class="intro"><div><p class="eyebrow">Enterprise Java Platform</p><h1>OpenVeyra Studio</h1><p>Live local measurements and security status from your collector.</p></div>
 @if(connected()){<button class="secondary" (click)="logout()">Disconnect</button>}</section>
 @if(!connected()){
 <section class="login"><h2>Connect to collector</h2><p>Enter the read-only token for this collector. It is retained in memory, not stored in your browser.</p><p>Using a local Windows installation? The read-token file is in your LocalAppData OpenVeyraStudio folder, under the installed JDK major.</p>
 <form (submit)="connect($event,token.value); token.value=''"><label for="token">Read token</label><input #token id="token" type="password" required autocomplete="off" minlength="16"><button type="submit" [disabled]="busy()">Connect</button></form>
 @if(error()){<p role="alert" class="error">{{error()}}</p>}
 </section>
 } @else {
 @if(error()){<div role="alert" class="error">{{error()}}</div>}
 <nav role="tablist" aria-label="Studio sections" style="display:flex;flex-wrap:wrap;gap:8px;margin:16px 0">
  <button type="button" role="tab" [attr.aria-selected]="tab()==='fleet'" (click)="selectTab('fleet')">Fleet</button>
  <button type="button" role="tab" [attr.aria-selected]="tab()==='jdks'" (click)="selectTab('jdks')">JDKs ({{jdks().length}})</button>
  <button type="button" role="tab" [attr.aria-selected]="tab()==='agents'" (click)="selectTab('agents')">Agents ({{agents().length}})</button>
  <button type="button" role="tab" [attr.aria-selected]="tab()==='ai'" (click)="selectTab('ai')">AI Providers ({{providers().length}})</button>
  <button type="button" role="tab" [attr.aria-selected]="tab()==='security'" (click)="selectTab('security')">Shield &amp; Sentinel</button>
  <button type="button" role="tab" [attr.aria-selected]="tab()==='audit'" (click)="selectTab('audit')">Audit ({{auditRows().length}})</button>
 </nav>

 @if(tab()==='fleet'){
 <section class="stats" aria-label="Fleet summary">
 <article><span>Active JVMs</span><strong>{{fleet().length}}</strong></article>
 <article><span>Heap used</span><strong>{{totalHeap()}}</strong></article>
 <article><span>Live threads</span><strong>{{threadCount()}}</strong></article>
 <article><span>Advisory alerts</span><strong>{{alertCount()}}</strong></article>
 </section>
 <section class="workspace">
 <div class="inventory"><div class="section-head"><h2>Instances</h2><button class="secondary" (click)="refresh()" [disabled]="busy()">Refresh</button></div>
 <label for="search">Filter by instance ID</label><input id="search" type="search" [value]="filter()" (input)="filter.set($any($event.target).value)">
 @if(filtered().length===0){<p class="muted">No matching telemetry instances.</p>}
 @for(vm of filtered();track vm.latest.instanceId){<button class="instance" [class.active]="selectedId()===vm.latest.instanceId" (click)="selection.set(vm.latest.instanceId)" [attr.aria-pressed]="selectedId()===vm.latest.instanceId">
 <span class="instance-id">{{vm.latest.instanceId}}</span><span>{{mib(vm.latest.heapUsedBytes)}} · {{vm.latest.liveThreads}} threads</span><span>{{vm.latest.receivedAtEpochMs | date:'mediumTime'}}</span></button>}
 </div>
 <div class="detail">
 @if(selected();as vm){
 <h2>Instance details</h2><p class="instance-id">{{vm.latest.instanceId}}</p>
 <div class="section-head"><h3>Heap utilization</h3><strong>{{heapLabel(vm)}}</strong></div>
 @if(heapPct(vm.latest)!==null){<progress max="100" [value]="heapPct(vm.latest) ?? 0" aria-label="Heap utilization"></progress>}
 <dl><div><dt>Heap used</dt><dd>{{mib(vm.latest.heapUsedBytes)}}</dd></div><div><dt>Heap maximum</dt><dd>{{mib(vm.latest.heapMaxBytes)}}</dd></div><div><dt>GC collections</dt><dd>{{vm.latest.gcCollections}}</dd></div><div><dt>GC time (ms)</dt><dd>{{vm.latest.gcCollectionTimeMs}}</dd></div></dl>
 <h3>Memory pools</h3>
 @if(vm.latest.schemaVersion===3||vm.latest.schemaVersion===4){
 <div class="scroll"><table><caption>Current JVM memory usage; unavailable values are not treated as zero</caption>
 <thead><tr><th>Pool</th><th>Used</th><th>Committed</th><th>Maximum</th></tr></thead>
 <tbody>@for(row of memoryRows(vm.latest);track row.label){<tr><td>{{row.label}}</td><td>{{row.used}}</td><td>{{row.committed}}</td><td>{{row.maximum}}</td></tr>}</tbody></table></div>
 <dl><div><dt>Direct buffer memory</dt><dd>{{mib(vm.latest.directBufferUsedBytes ?? -1)}}</dd></div>
 <div><dt>Direct buffer capacity</dt><dd>{{mib(vm.latest.directBufferCapacityBytes ?? -1)}}</dd></div>
 <div><dt>Direct buffer count</dt><dd>{{(vm.latest.directBufferCount ?? -1) >= 0 ? vm.latest.directBufferCount : 'Unavailable'}}</dd></div></dl>
 } @else {<p class="muted">No optional memory-pool metrics received from this JVM.</p>}
 <h3>Application operation metrics</h3>
 @if(vm.latest.schemaVersion===2||vm.latest.schemaVersion===4){
 <div class="scroll"><table><caption>Process-lifetime aggregate metrics; latency percentiles are histogram ranges</caption>
 <thead><tr><th>Operation</th><th>Count</th><th>Errors</th><th>Mean (ms)</th><th>Max (ms)</th><th>p95 range</th></tr></thead>
 <tbody>@for(row of operationRows(vm.latest);track row.label){<tr><td>{{row.label}}</td><td>{{row.count}}</td><td>{{row.errors}}</td><td>{{row.meanMs}}</td><td>{{row.maxMs}}</td><td>{{row.p95}}</td></tr>}</tbody></table></div>
 } @else {<p class="muted">No opt-in application operation metrics received from this JVM.</p>}
 <h3>Advisory alerts</h3>
 @for(item of alerts(vm);track item.signal){<div class="warning"><strong>{{item.signal}}</strong><p>{{item.detail}}</p></div>} @empty {<p class="muted">No advisory thresholds triggered in available samples.</p>}
 <h3>Recent samples</h3><div class="scroll"><table><caption>Received time and recorded JVM measurements</caption><thead><tr><th scope="col">Time</th><th scope="col">Heap</th><th scope="col">Threads</th><th scope="col">GC time (ms)</th></tr></thead><tbody>
 @for(row of vm.history;track $index){<tr><td>{{row.receivedAtEpochMs | date:'mediumTime'}}</td><td>{{mib(row.heapUsedBytes)}}</td><td>{{row.liveThreads}}</td><td>{{row.gcCollectionTimeMs}}</td></tr>}
 </tbody></table></div>
 } @else {<h2>Instance details</h2><p class="muted">Waiting for JVM samples.</p>}
 </div>
 </section>
 }

 @if(tab()==='jdks'){
 <section class="detail"><h2>Discovered Local JDKs</h2>
 <div class="scroll"><table><thead><tr><th>Version</th><th>Major</th><th>Default</th></tr></thead><tbody>
 @for(j of jdks();track j.version){<tr><td>{{j.version}}</td><td>{{j.major}}</td><td>{{j.default?'Yes':'No'}}</td></tr>}
 @empty {<tr><td colspan="3">No local JDKs reported.</td></tr>}
 </tbody></table></div></section>
 }

 @if(tab()==='agents'){
 <section class="detail"><h2>Registered Agents (Community &amp; Enterprise)</h2>
 <div class="scroll"><table><thead><tr><th>Name</th><th>Edition</th><th>Version</th><th>Capabilities</th></tr></thead><tbody>
 @for(a of agents();track a.id){<tr><td>{{a.name}}</td><td>{{a.edition}}</td><td>{{a.version}}</td><td>{{a.capabilities.join(', ')}}</td></tr>}
 @empty {<tr><td colspan="4">No agents loaded.</td></tr>}
 </tbody></table></div></section>
 }

 @if(tab()==='ai'){
 <section class="detail"><h2>AI Provider Catalog</h2>
 <div class="scroll"><table><thead><tr><th>Provider</th><th>Scope</th><th>Auth Scheme</th><th>Banking Mode</th></tr></thead><tbody>
 @for(p of providers();track p.id){<tr><td>{{p.id}}</td><td>{{p.localOnly?'Local / Offline':'External'}}</td><td>{{p.authScheme}}</td><td>{{p.blockedByBankingMode?'Blocked by Banking Mode':!p.supportsFixedEndpoint?'Adapter pending':p.configured?'Configured':'Not configured'}}</td></tr>}
 @empty {<tr><td colspan="4">No providers loaded.</td></tr>}
 </tbody></table></div></section>
 }

 @if(tab()==='security'){
 <section class="detail"><h2>Shield &amp; Sentinel Status</h2>
 @if(overview();as ov){
 <dl>
  <div><dt>Storage Engine</dt><dd>{{ov.storageEngine}}</dd></div>
  <div><dt>Shield Mode</dt><dd>{{ov.shieldMode}}</dd></div>
  <div><dt>Banking Mode</dt><dd>{{ov.bankingMode?'Enabled':'Disabled'}}</dd></div>
  <div><dt>Sentinel Kill Switch</dt><dd>{{ov.sentinelKillSwitchActive?'ACTIVE':'Inactive'}}</dd></div>
  <div><dt>Audit Chain Integrity</dt><dd>{{ov.sentinelAuditIntegrityOk?'Verified':'FAILED'}}</dd></div>
  <div><dt>Sync LLM in Request Path</dt><dd>Disabled</dd></div>
 </dl>
 } @else {<p class="muted">Loading platform security status…</p>}
 </section>
 }

 @if(tab()==='audit'){
 <section class="detail"><h2>Recent Tenant Audit Events</h2>
 <div class="scroll"><table><thead><tr><th>Time</th><th>Role</th><th>Action</th><th>Instance</th></tr></thead><tbody>
 @for(row of auditRows();track $index){<tr><td>{{row.occurredMs | date:'mediumTime'}}</td><td>{{row.role}}</td><td>{{row.action}}</td><td>{{row.instanceId ?? '—'}}</td></tr>}
 @empty {<tr><td colspan="4">No audit events recorded.</td></tr>}
 </tbody></table></div></section>
 }
 }
 </main><footer>OpenVeyra · Local-first monitoring · Advisory thresholds are not automated tuning.</footer>`
})
class ConsoleApp implements OnDestroy {
 readonly tab=signal<StudioTab>('fleet');
 readonly fleet=signal<Instance[]>([]);readonly filter=signal('');readonly selection=signal('');
 readonly jdks=signal<JdkRow[]>([]);readonly agents=signal<AgentRow[]>([]);
 readonly providers=signal<ProviderRow[]>([]);readonly auditRows=signal<AuditRow[]>([]);
 readonly overview=signal<Overview|null>(null);
 readonly connected=signal(false);readonly busy=signal(false);readonly error=signal('');readonly status=signal('Disconnected');
 readonly filtered=computed(()=>this.fleet().filter(x=>x.latest.instanceId.includes(this.filter().toLowerCase().trim())));
 readonly selected=computed(()=>this.filtered().find(x=>x.latest.instanceId===this.selection())??this.filtered()[0]??null);
 readonly selectedId=computed(()=>this.selected()?.latest.instanceId??'');
 readonly totalHeap=computed(()=>mib(this.fleet().reduce((sum,x)=>sum+x.latest.heapUsedBytes,0)));
 readonly threadCount=computed(()=>this.fleet().reduce((sum,x)=>sum+x.latest.liveThreads,0));
 readonly alertCount=computed(()=>this.fleet().reduce((sum,x)=>sum+alerts(x).length,0));
 readonly mib=mib;readonly heapPct=heapPct;readonly alerts=alerts;readonly operationRows=operationRows;readonly memoryRows=memoryRows;
 private token='';private generation=0;private timer:ReturnType<typeof setInterval>|undefined;private controller:AbortController|undefined;

 heapLabel(vm:Instance){const pct=heapPct(vm.latest);return pct===null?'Unavailable':pct.toFixed(1)+'%'}
 connect(event:Event,token:string){event.preventDefault();if(this.busy())return;this.token=token;void this.refresh();}
 selectTab(next:StudioTab){this.tab.set(next);if(this.connected())void this.loadPlatformData();}

 private async fetchJson<T>(path:string,signal:AbortSignal):Promise<T>{
  const r=await fetch(path,{headers:{Authorization:'Bearer '+this.token},cache:'no-store',credentials:'omit',redirect:'error',signal});
  if(!r.ok)throw Error(r.status===401?'Invalid read token':'Collector request failed ('+path+')');
  return r.json() as Promise<T>;
 }

 async loadPlatformData(){
  if(!this.token)return;
  const gen=this.generation;const controller=new AbortController();
  const timeout=setTimeout(()=>controller.abort(),8000);
  try{
   const [ov,jdkList,agentList,provList,aud]=await Promise.all([
    this.fetchJson<Overview>('/api/v1/platform/overview',controller.signal),
    this.fetchJson<JdkRow[]>('/api/v1/platform/jdks',controller.signal),
    this.fetchJson<AgentRow[]>('/api/v1/platform/agents',controller.signal),
    this.fetchJson<ProviderRow[]>('/api/v1/platform/ai/providers',controller.signal),
    this.fetchJson<{events:AuditRow[]}>('/api/v1/audit',controller.signal),
   ]);
   if(gen!==this.generation)return;
   this.overview.set(ov);this.jdks.set(jdkList);this.agents.set(agentList);
   this.providers.set(provList);this.auditRows.set(aud.events??[]);
  }catch{
   // Keep fleet telemetry alive if optional platform endpoints are unavailable (e.g. MVP Collector).
  }finally{clearTimeout(timeout);}
 }

 async refresh(){
  if(this.busy()||!this.token)return;
  const gen=this.generation;this.busy.set(true);this.error.set('');this.status.set('Connecting…');
  this.controller=new AbortController();const controller=this.controller;
  const timeout=setTimeout(()=>controller.abort(),8000);
  try{
   const raw=await this.fetchJson<unknown>('/api/v1/instances',controller.signal);
   const result=validateFleet(raw);if(gen!==this.generation)return;
   this.fleet.set(result);this.connected.set(true);this.status.set('Connected');
   void this.loadPlatformData();
   if(!this.timer)this.timer=setInterval(()=>void this.refresh(),5000);
  }catch(e){
   if(gen!==this.generation)return;this.error.set(e instanceof Error?e.message:'Request failed');this.status.set('Connection error');
   if(!this.connected())this.token='';
  }finally{clearTimeout(timeout);if(gen===this.generation)this.busy.set(false);}
 }

 logout(){
  this.generation++;this.controller?.abort();if(this.timer)clearInterval(this.timer);
  this.timer=undefined;this.token='';this.fleet.set([]);this.jdks.set([]);this.agents.set([]);
  this.providers.set([]);this.auditRows.set([]);this.overview.set(null);
  this.selection.set('');this.filter.set('');this.tab.set('fleet');
  this.connected.set(false);this.busy.set(false);this.error.set('');this.status.set('Disconnected');
 }
 ngOnDestroy(){this.logout()}
}
bootstrapApplication(ConsoleApp,{providers:[provideZonelessChangeDetection()]}).catch(()=>console.error('Console initialization failed'));

