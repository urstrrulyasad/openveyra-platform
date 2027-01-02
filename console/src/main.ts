import {Component,computed,signal,OnDestroy,provideZonelessChangeDetection} from '@angular/core';
import {bootstrapApplication} from '@angular/platform-browser';
import {JdkReview} from './jdk-review';
import {CustomAgentStudio} from './custom-agent-studio';
import {LocalAiReview} from './local-ai-review';
import {UpdateRecoveryReview} from './update-recovery-review';
import {TuningWorksheet} from './tuning-worksheet';
import {jdkInventory} from './jdk-selection';
import type {JdkRow} from './jdk-selection';
import {DatePipe} from '@angular/common';
import {alerts,heapPct,mib,validateFleet,operationRows,memoryRows,hasMemoryMetrics,hasOperationMetrics,hikariGauges} from './metrics';
import type {Instance} from './metrics';
import {diagnosticCatalog,decodeSchedule,encodeSchedule,triggers,decodeWorkflow,encodeWorkflow,MAX_WORKFLOW_BYTES} from './workflow';
import type {AgentRow,WorkflowMode} from './workflow';
import {diagnosticInstances,diagnosticAgentAvailable,diagnosticReadiness} from './diagnostic-readiness';
import {shieldStatus,sentinelStatus,licenseStatus,exchangeStatus} from './platform-status';
import type {ShieldStatus,SentinelStatus,LicenseStatus,ExchangeStatus} from './platform-status';
import {intervalTrends,signedMib,signedCount,observed,trendCsv} from './trends';
import {decodeArchiveReport,MAX_SCAN_REPORT_BYTES} from './archive-report';
import type {ArchiveReport} from './archive-report';

import {compareFleet,lenses} from './observe';
import {HeapHandoffPanel} from './heap-handoff-panel';
import {ScheduleMaintenancePanel} from './schedule-maintenance-panel';
import type {Lens} from './observe';

import {auditEvents,filterEvents,exportAudit,review} from './policy-review';
import type {AuditRow} from './policy-review';
type StudioTab = 'recovery'|'policy'|'observe'|'settings'|'fleet'|'jdks'|'agents'|'ai'|'security'|'audit'|'incidents'|'license'|'exchange'|'performance'|'archive';
interface AgentReport {agentId:string;status:'OBSERVED'|'ATTENTION'|'INSUFFICIENT_DATA';metrics:Record<string,number>;recommendations:string[]}
interface DiagnosticResult {instanceId:string;source:string;mode:WorkflowMode;advisoryOnly:boolean;succeeded:boolean;auditIntegrityOk:boolean;reports:AgentReport[]}
interface ProviderRow {id:string;localOnly:boolean;authScheme:string;format:string;blockedByBankingMode:boolean;supportsFixedEndpoint:boolean;configured:boolean;liveQualified:boolean}
function array<T>(raw:unknown):T[]{if(!Array.isArray(raw))throw Error('Invalid platform response');return raw as T[]}
interface Overview {product:string;storageEngine:string;bankingMode:boolean;discoveredJdks:number;registeredAgents:number;approvedAiProviders:number;sentinelKillSwitchActive:boolean;sentinelAuditIntegrityOk:boolean;shieldMode:string}

@Component({
 selector:'ov-console',
 imports:[DatePipe,JdkReview,CustomAgentStudio,TuningWorksheet,LocalAiReview,UpdateRecoveryReview,HeapHandoffPanel,ScheduleMaintenancePanel],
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
  <button type="button" role="tab" [attr.aria-selected]="tab()==='performance'" (click)="selectTab('performance')">Performance</button>
  <button type="button" role="tab" [attr.aria-selected]="tab()==='jdks'" (click)="selectTab('jdks')">JDKs ({{jdks().length}})</button>
  <button type="button" role="tab" [attr.aria-selected]="tab()==='agents'" (click)="selectTab('agents')">Agents ({{agents().length}})</button>
  <button type="button" role="tab" [attr.aria-selected]="tab()==='ai'" (click)="selectTab('ai')">AI Providers ({{providers().length}})</button>
  <button type="button" role="tab" [attr.aria-selected]="tab()==='security'" (click)="selectTab('security')">Shield &amp; Sentinel</button>
  <button type="button" role="tab" [attr.aria-selected]="tab()==='incidents'" (click)="selectTab('incidents')">Advisories ({{alertCount()}})</button>
  <button type="button" role="tab" [attr.aria-selected]="tab()==='archive'" (click)="selectTab('archive')">Archive reports</button>
  <button type="button" role="tab" [attr.aria-selected]="tab()==='license'" (click)="selectTab('license')">Licensing</button>
  <button type="button" role="tab" [attr.aria-selected]="tab()==='exchange'" (click)="selectTab('exchange')">Exchange</button>
  <button type="button" role="tab" [attr.aria-selected]="tab()==='audit'" (click)="selectTab('audit')">Audit ({{auditRows().length}})</button>
  <button type="button" role="tab" [attr.aria-selected]="tab()==='observe'" (click)="selectTab('observe')">Observe</button>
  <button type="button" role="tab" [attr.aria-selected]="tab()==='settings'" (click)="selectTab('settings')">Settings</button>
  <button type="button" role="tab" [attr.aria-selected]="tab()==='recovery'" (click)="selectTab('recovery')">Update recovery</button>
  <button type="button" role="tab" [attr.aria-selected]="tab()==='policy'" (click)="selectTab('policy')">Policy review</button>
 </nav>

 @if(platformErrors().length){<p class="warning" role="status">Unavailable platform data: {{platformErrors().join(', ')}}. Fleet telemetry is independent.</p>}
 @if(connected() && !pollSeconds()){<p class="warning">Automatic refresh paused. Showing the last snapshot.</p>}
 @if(tab()==='settings'){
 <section class="detail"><h2>Session settings</h2>
 <label for="interval">Automatic refresh</label>
 <select id="interval" [value]="pollSeconds()" (change)="changePolling(+$any($event.target).value)">
 <option value="0">Paused</option><option value="5">Every 5 seconds</option>
 <option value="15">Every 15 seconds</option><option value="60">Every minute</option></select>
 <p>Controls this browser session only. Pausing lets an in-flight request finish. Disconnecting restores the default.</p>
 <button type="button" class="secondary" [disabled]="busy()||platformBusy()" (click)="refresh()">Refresh now</button>
 <p role="status">Last successful fleet refresh: {{lastRefresh() ? (lastRefresh() | date:'medium') : 'Unavailable'}}</p>
 </section>}
 @if(tab()==='observe'){
 <section class="detail"><h2>Compare running JVMs</h2>
 <div class="lens-picker" role="group" aria-label="Measurement">
 @for(key of lensKeys;track key){
 <button type="button" [class.secondary]="lens()!==key" [attr.aria-pressed]="lens()===key" (click)="lens.set(key)">{{lenses[key]}}</button>}
 </div>
 <label for="observe-search">Find a JVM</label>
 <input id="observe-search" type="search" [value]="observeFilter()" (input)="observeFilter.set($any($event.target).value)">
 <p class="muted">Each window ends at the latest received sample and stops at a restart or gap in ordering.
 @switch(lens()){
 @case('gc'){Sorted by aggregate GC time / elapsed uptime. This is not a pause percentile and may exceed 100%.}
 @case('memory'){Sorted by current heap use. Headroom is relative to the reported heap maximum.}
 @case('threads'){Sorted by current live thread count. Peaks are observed samples, not lifetime maxima.}}</p>
 <div class="scroll" tabindex="0" role="region" aria-label="JVM comparison">
 <table><caption>{{lenses[lens()]}} · {{comparisons().length}} {{comparisons().length===1?'JVM':'JVMs'}}</caption>
 <thead><tr><th scope="col">Instance</th><th scope="col">Received</th><th scope="col">Samples</th><th scope="col">Window</th>
 @switch(lens()){
 @case('gc'){<th scope="col">Collections</th><th scope="col">GC time</th><th scope="col">Time ratio</th>}
 @case('memory'){<th scope="col">Used</th><th scope="col">Peak</th><th scope="col">Change</th><th scope="col">Headroom</th>}
 @case('threads'){<th scope="col">Live</th><th scope="col">Peak</th><th scope="col">Change</th>}}</tr></thead>
 <tbody>@for(row of comparisons();track row.id){
 <tr><td><button type="button" class="secondary" (click)="inspectInstance(row.id)">{{row.id}}</button></td>
 <td>{{row.latest.receivedAtEpochMs | date:'medium'}}</td><td>{{row.samples}}</td>
 <td>{{row.elapsed ? row.elapsed/1000+' s' : 'Unavailable'}}</td>
 @switch(lens()){
 @case('gc'){<td>{{row.collections??'Unavailable'}}</td><td>{{row.gcMs===null?'Unavailable':row.gcMs+' ms'}}</td>
 <td>{{row.gcPercent===null?'Unavailable':observed(row.gcPercent)+'%'}}</td>}
 @case('memory'){<td>{{mib(row.latest.heapUsedBytes)}}</td><td>{{mib(row.peakHeap??-1)}}</td>
 <td>{{row.heapDelta===null?'Unavailable':signedMib(row.heapDelta)}}</td><td>{{mib(row.headroom??-1)}}</td>}
 @case('threads'){<td>{{row.latest.liveThreads}}</td><td>{{row.peakThreads??'Unavailable'}}</td>
 <td>{{row.threadDelta===null?'Unavailable':signedCount(row.threadDelta)}}</td>}}
 </tr>} @empty {<tr><td [attr.colspan]="lens()==='memory'?8:7">No matching JVMs.</td></tr>}
 </tbody></table></div></section>}
 @if(tab()==='fleet'){
 <section class="stats" aria-label="Fleet summary">
 <article><span>Active JVMs</span><strong>{{fleet().length}}</strong></article>
 <article><span>Heap used</span><strong>{{totalHeap()}}</strong></article>
 <article><span>Live threads</span><strong>{{threadCount()}}</strong></article>
 <article><span>Advisory alerts</span><strong>{{alertCount()}}</strong></article>
 </section>
 <section class="workspace">
 <div class="inventory"><div class="section-head"><h2>Instances</h2><button class="secondary" (click)="refresh()" [disabled]="busy()||platformBusy()">Refresh</button></div>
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
 <ov-heap-handoff [fleet]="fleet()" [selectedId]="selectedId()" [unavailable]="!!error()"/>
 <ov-schedule-maintenance [fleet]="fleet()" [selectedId]="selectedId()" [unavailable]="!diagnosticFleetReady()"/>
 <h3>Memory pools</h3>
 @if(hasMemoryMetrics(vm.latest)){
 <div class="scroll" tabindex="0" role="region" aria-label="Memory pool metrics"><table><caption>Current JVM memory usage; unavailable values are not treated as zero</caption>
 <thead><tr><th>Pool</th><th>Used</th><th>Committed</th><th>Maximum</th></tr></thead>
 <tbody>@for(row of memoryRows(vm.latest);track row.label){<tr><td>{{row.label}}</td><td>{{row.used}}</td><td>{{row.committed}}</td><td>{{row.maximum}}</td></tr>}</tbody></table></div>
 <dl><div><dt>Direct buffer memory</dt><dd>{{mib(vm.latest.directBufferUsedBytes ?? -1)}}</dd></div>
 <div><dt>Direct buffer capacity</dt><dd>{{mib(vm.latest.directBufferCapacityBytes ?? -1)}}</dd></div>
 <div><dt>Direct buffer count</dt><dd>{{(vm.latest.directBufferCount ?? -1) >= 0 ? vm.latest.directBufferCount : 'Unavailable'}}</dd></div></dl>
 } @else {<p class="muted">No optional memory-pool metrics received from this JVM.</p>}
 <h3>Application operation metrics</h3>
 @if(hasOperationMetrics(vm.latest)){
 <div class="scroll" tabindex="0" role="region" aria-label="Operation timings"><table><caption>Process-lifetime aggregate metrics; latency percentiles are histogram ranges</caption>
 <thead><tr><th>Operation</th><th>Count</th><th>Errors</th><th>Mean (ms)</th><th>Max (ms)</th><th>p95 range</th></tr></thead>
 <tbody>@for(row of operationRows(vm.latest);track row.label){<tr><td>{{row.label}}</td><td>{{row.count}}</td><td>{{row.errors}}</td><td>{{row.meanMs}}</td><td>{{row.maxMs}}</td><td>{{row.p95}}</td></tr>}</tbody></table></div>
 } @else {<p class="muted">No opt-in application operation metrics received from this JVM.</p>}
 <section aria-labelledby="hikari-heading"><h3 id="hikari-heading">HikariCP connection pool gauges</h3>
 @if(hikariGauges(vm.latest);as gauges){
 <p class="muted">Current observed counts across participating pools in the latest sample, not historical totals or all configured pools. These gauges do not establish saturation or diagnose a bottleneck.</p>
 <dl><div><dt>Participating pools</dt><dd>{{gauges.pools}}</dd></div>
 <div><dt>Active connections</dt><dd>{{gauges.active}}</dd></div>
 <div><dt>Idle connections</dt><dd>{{gauges.idle}}</dd></div>
 <div><dt>Waiting threads</dt><dd>{{gauges.waiting}}</dd></div></dl>
 } @else {<p class="muted">No HikariCP gauges received in the latest sample. Pool pressure is unknown.</p>}
 </section>
 <h3>Advisory alerts</h3>
 @for(item of alerts(vm);track item.signal){<div class="warning"><strong>{{item.signal}}</strong><p>{{item.detail}}</p></div>} @empty {<p class="muted">No advisory thresholds triggered in available samples.</p>}
 <h3>Recent samples</h3><div class="scroll" tabindex="0" role="region" aria-label="Recent JVM samples"><table><caption>Received time and recorded JVM measurements</caption><thead><tr><th scope="col">Time</th><th scope="col">Heap</th><th scope="col">Threads</th><th scope="col">GC time (ms)</th></tr></thead><tbody>
 @for(row of vm.history;track $index){<tr><td>{{row.receivedAtEpochMs | date:'mediumTime'}}</td><td>{{mib(row.heapUsedBytes)}}</td><td>{{row.liveThreads}}</td><td>{{row.gcCollectionTimeMs}}</td></tr>}
 </tbody></table></div>
 } @else {<h2>Instance details</h2><p class="muted">Waiting for JVM samples.</p>}
 </div>
 </section>
 }

 @if(tab()==='performance'){
 <section class="detail"><div class="section-head"><h2>JVM interval trends</h2>
 <button type="button" class="secondary" (click)="exportTrends()" [disabled]="!trends().length">Export CSV</button></div>
 <label for="performance-instance">JVM instance</label>
 <select id="performance-instance" [value]="performanceInstance()" (change)="performanceSelection.set($any($event.target).value)">
 @for(vm of fleet();track vm.latest.instanceId){<option [value]="vm.latest.instanceId">{{vm.latest.instanceId}}</option>}
 </select>
 @if(trends().length){
 <div class="scroll"><table>
 <caption>Adjacent retained samples. CPU is average logical cores consumed; GC time is aggregate collection time divided by JVM elapsed time, not pause latency. Missing/reset counters remain unavailable.</caption>
 <thead><tr><th scope="col">Received</th><th scope="col">Interval (s)</th><th scope="col">Heap change</th><th scope="col">Live threads</th><th scope="col">Thread change</th><th scope="col">GC collections</th><th scope="col">GC time (%)</th><th scope="col">CPU (cores)</th></tr></thead>
 <tbody>@for(row of trends();track $index){
 <tr><td>{{row.receivedAtEpochMs | date:'mediumTime'}}</td><td>{{observed(row.elapsedMs/1000)}}</td><td>{{signedMib(row.heapDeltaBytes)}}</td>
 <td>{{row.liveThreads}}</td><td>{{signedCount(row.threadDelta)}}</td><td>{{row.gcCollections ?? 'Unavailable'}}</td>
 <td>{{observed(row.gcTimePercent)}}</td><td>{{observed(row.cpuCores)}}</td></tr>
 }</tbody></table></div>
 } @else {<p class="muted">No valid adjacent telemetry samples yet. Two samples in the same JVM uptime sequence are required.</p>}
 </section>
 @defer (on immediate){<ov-tuning-worksheet/>}
 @error {<p role="alert">Tuning worksheet could not load. Refresh Studio to try again.</p>}
 }

 @if(tab()==='jdks'){
 <section class="detail"><h2>Collector JDK inventory</h2>
 <p>Application JDKs discovered on the collector host. The default column reflects that account’s preference, not a project pin.</p>
 @if(jdkSnapshot()===null){<p role="status">Collector inventory unavailable.</p>} @else {
 <div class="scroll"><table><thead><tr><th>Version</th><th>Major</th><th>Default</th></tr></thead><tbody>
 @for(j of jdks();track $index){<tr><td>{{j.version}}</td><td>{{j.major}}</td><td>{{j.default?'Yes':'No'}}</td></tr>}
 @empty {<tr><td colspan="3">No local JDKs reported.</td></tr>}
 </tbody></table></div>}</section>
 @defer (on immediate) {
 <ov-jdk-review [inventory]="jdkSnapshot()"/>
 } @error {<p role="alert">JDK selection review could not load. Refresh Studio to try again.</p>}
 }

 @if(tab()==='agents'){
 <section class="detail"><h2>Community diagnostic agents</h2>
 <p>Build a sequential or parallel read-only diagnostic workflow from the built-in agents. It uses only retained telemetry from the chosen instance; no model, shell, attachment or automatic configuration change is invoked.</p>
 <label for="diagnostic-instance">Diagnostic instance</label>
 <select id="diagnostic-instance" [value]="diagnosticInstance()" (change)="chooseDiagnosticInstance($any($event.target).value)" [disabled]="diagnosticBusy()">
 <option value="" [selected]="!diagnosticInstance()">Select a JVM</option>
 @for(vm of diagnosticChoices();track vm.latest.instanceId){<option [value]="vm.latest.instanceId" [selected]="diagnosticInstance()===vm.latest.instanceId">{{vm.latest.instanceId}}</option>}
 </select>
 <div class="scroll"><table><thead><tr><th>Name</th><th>Execution</th><th>Workflow order</th></tr></thead><tbody>
 @for(a of agents();track a.id){<tr><td>{{a.name}}</td><td>{{a.execution==='telemetry'?'Ready (telemetry)':'Archive evidence needed'}}</td>
 <td>@if(a.execution==='telemetry'){
 <button type="button" class="secondary" [attr.aria-pressed]="diagnosticPlan().includes(a.id)" [disabled]="diagnosticBusy()" (click)="toggleDiagnosticAgent(a.id)">
 {{diagnosticPlan().includes(a.id)?'Remove '+a.name+' (step '+(diagnosticPlan().indexOf(a.id)+1)+')':'Add '+a.name}}
 </button>} @else {Use the local scan command for archive inventory.}</td></tr>}
 @empty {<tr><td colspan="3">No agents loaded.</td></tr>}
 </tbody></table></div>
 <label for="workflow-mode">Execution mode</label>
 <select id="workflow-mode" [value]="diagnosticMode()" (change)="setDiagnosticMode($any($event.target).value)" [disabled]="diagnosticBusy()">
 <option value="sequential">Sequential</option><option value="parallel">Parallel (read-only)</option></select>
 <p>Workflow: {{diagnosticPlan().join(diagnosticMode()==='parallel'?' · ':' → ') || 'No agents selected'}}</p>
 @if(diagnosticPlan().length){
 <ol aria-label="Workflow order" class="flow-order">
 @for(step of diagnosticPlan();track step;let i=$index){
 <li><span>{{i+1}}. {{step}}</span>
 <button type="button" class="secondary" [attr.aria-label]="'Move '+step+' earlier'" [disabled]="diagnosticBusy()||i===0" (click)="moveStep(i,-1)">Earlier</button>
 <button type="button" class="secondary" [attr.aria-label]="'Move '+step+' later'" [disabled]="diagnosticBusy()||i===diagnosticPlan().length-1" (click)="moveStep(i,1)">Later</button>
 @if(!diagnosticAgentAvailable(step)){<button type="button" class="secondary" [disabled]="diagnosticBusy()" (click)="toggleDiagnosticAgent(step)">Remove unavailable step</button>}
 </li>}</ol>}
 <div class="workflow-controls">
 <label for="workflow-name">Workflow name</label>
 <input id="workflow-name" type="text" maxlength="48" [value]="workflowName()" (input)="workflowName.set($any($event.target).value)" [disabled]="diagnosticBusy()" autocomplete="off">
 <button type="button" class="secondary" (click)="exportWorkflow()" [disabled]="diagnosticBusy()||!diagnosticPlan().length">Export workflow</button>
 <label for="workflow-file">Import workflow file</label>
 <input id="workflow-file" type="file" accept=".json,application/json" (change)="importWorkflow($any($event.target))" [disabled]="diagnosticBusy()">
 @if(workflowMessage()){<p role="status">{{workflowMessage()}}</p>}
 </div>
 <details class="schedule">
 <summary>Schedule locally</summary>
 <label for="schedule-file">Import schedule template</label>
 <input id="schedule-file" type="file" accept=".json,application/json" (change)="importSchedule($any($event.target))" [disabled]="diagnosticBusy()">
 <p>Import replaces the editor contents only. It clears the selected JVM and does not schedule or execute anything.</p>
 <p>Use the current workflow as the first stage. Exporting does not save or run a job on the collector.</p>
 <label for="schedule-minutes">Interval in minutes (1–1440)</label>
 <input id="schedule-minutes" type="number" min="1" max="1440" step="1" [value]="minutes()" (input)="minutes.set($any($event.target).valueAsNumber)">
 <label for="schedule-when">Run follow-up when</label>
 <select id="schedule-when" [value]="condition()" (change)="changeCondition($any($event.target).value)">
 <option value="NEVER">No follow-up</option><option value="ATTENTION">Attention is needed</option>
 <option value="INSUFFICIENT_DATA">Data is insufficient</option><option value="ANY_FINDING">Any finding</option>
 <option value="ALWAYS">Primary stage completes successfully</option>
 </select>
 @if(condition()!=='NEVER'){
 <fieldset><legend>Follow-up agents</legend>
 @for(a of agents();track a.id){@if(a.execution==='telemetry'){
 <label><input type="checkbox" [checked]="followUp().includes(a.id)" (change)="toggleFollowUp(a.id)">{{a.name}}</label>}}
 </fieldset>
 <p>Follow-up: {{followUp().join(' → ') || 'Choose at least one agent'}}</p>}
 <button type="button" class="secondary" (click)="exportSchedule()" [disabled]="!scheduleText() || diagnosticBusy()">Export schedule</button>
 <p class="muted">No token or JVM ID is included. To install a paused schedule locally, replace INSTANCE_UUID with a monitored JVM ID:</p>
 <code>openveyra manage flow import my-watch INSTANCE_UUID openveyra-schedule.json</code>
 <p>Check the plan with <code>openveyra manage flow list</code> before running <code>openveyra manage flow resume my-watch</code>. A local watcher or tick is required.</p>
 </details>
 <button type="button" (click)="runDiagnostics()" [disabled]="diagnosticBusy()||!!diagnosticBlocker()">Run diagnostic workflow</button>
 @if(diagnosticBlocker();as blocker){<p class="muted" role="status">{{blocker}}</p>}
 @if(diagnosticBusy()){<p role="status">Analyzing retained samples…</p>}
 @if(diagnosticError()){<p role="alert" class="error">{{diagnosticError()}}</p>}
 @if(diagnosticResult();as result){
 <h3>Diagnostic report</h3><p>{{result.instanceId}} · {{result.succeeded?'Completed':'Incomplete'}} · {{result.mode==='parallel'?'Parallel':'Sequential'}} · Advisory only</p>
 @for(report of result.reports;track report.agentId){
 <article class="detail"><h4>{{report.agentId}}</h4><p>{{report.status==='INSUFFICIENT_DATA'?'Insufficient data':report.status==='ATTENTION'?'Attention recommended':'Observed'}}</p>
 <dl>@for(metric of reportMetrics(report);track metric[0]){<div><dt>{{metric[0]}}</dt><dd>{{metric[1]}}</dd></div>}</dl>
 @for(note of report.recommendations;track $index){<p>{{note}}</p>}
 </article>}
 }</section>
 @defer (on immediate) {<ov-custom-agent-studio/>}
 @error {<p role="alert">Custom Agent Studio could not load. Refresh Studio to try again.</p>}
 }

 @if(tab()==='ai'){
 <section class="detail"><h2>AI Provider Catalog</h2>
 <p>The collector catalog describes adapter availability and collector policy, not encrypted profiles owned by your local CLI account. Studio cannot determine local profile configuration, credentials or live model availability.</p>
 <div class="scroll"><table><thead><tr><th>Provider</th><th>Scope</th><th>Auth Scheme</th><th>Collector status</th><th>Live qualification</th></tr></thead><tbody>
 @for(p of providers();track p.id){<tr><td>{{p.id}}</td><td>{{p.localOnly?'Local / Offline':'External'}}</td><td>{{p.authScheme}}</td><td>{{p.blockedByBankingMode?'Blocked by Banking Mode':!p.supportsFixedEndpoint?'Requires local CLI host selection':p.configured?'Collector configured':'Catalog adapter available'}}</td><td>{{p.liveQualified?'Qualified':'Not verified'}}</td></tr>}
 @empty {<tr><td colspan="5">No providers loaded.</td></tr>}
 </tbody></table></div></section>
 @defer (on immediate) {<ov-local-ai-review/>}
 @error {<p role="alert">Local AI review could not load. Refresh Studio to try again.</p>}
 }

 @if(tab()==='security'){
 <section class="detail"><h2>Shield &amp; Sentinel Status</h2>
 @if(overview();as ov){<p>Storage engine: {{ov.storageEngine}}</p>}
 <h3>Shield enforcement</h3>
 @if(shield();as sh){
 <dl>
  <div><dt>Policy mode</dt><dd>{{sh.mode}}</dd></div>
  <div><dt>Dynamic attach</dt><dd>{{sh.allowDynamicAttach?'Allowed':'Restricted'}}</dd></div>
  <div><dt>Heap dumps</dt><dd>{{sh.allowHeapDump?'Allowed':'Restricted'}}</dd></div>
  <div><dt>Request limit per key / second</dt><dd>{{sh.maxRequestsPerSecondPerKey}}</dd></div>
  <div><dt>HTTP requests inspected</dt><dd>{{sh.httpInspected}}</dd></div>
  <div><dt>HTTP requests blocked</dt><dd>{{sh.httpBlocked}}</dd></div>
  <div><dt>Recent blocked JDBC events</dt><dd>{{sh.jdbcBlockedEvents}}</dd></div>
  <div><dt>Sync LLM in request path</dt><dd>{{sh.syncLlmEnabled?'Enabled':'Disabled'}}</dd></div>
 </dl>
 } @else {<p class="muted">Shield status unavailable.</p>}
 <h3>Sentinel</h3>
 @if(sentinel();as se){
 <dl>
  <div><dt>Banking mode</dt><dd>{{se.bankingMode?'Enabled':'Disabled'}}</dd></div>
  <div><dt>Kill switch</dt><dd>{{se.killSwitchActive?'ACTIVE':'Inactive'}}</dd></div>
  <div><dt>Process-local audit entries</dt><dd>{{se.auditEntries}}</dd></div>
  <div><dt>Audit chain integrity</dt><dd>{{se.auditIntegrityOk?'Verified':'FAILED'}}</dd></div>
 </dl><p class="muted">Audit head hash</p><p class="instance-id">{{se.auditHeadHash}}</p>
 } @else {<p class="muted">Sentinel status unavailable.</p>}
 </section>
 }

 @if(tab()==='incidents'){
 <section class="detail"><h2>Fleet advisory alerts</h2>
 <p>Current advisory thresholds over retained samples; these are not confirmed security incidents.</p>
 @for(item of advisoryRows();track item.instanceId+'|'+item.signal){
 <article class="warning"><strong>{{item.signal}}</strong><p>{{item.detail}}</p>
 <button type="button" class="secondary" (click)="inspectInstance(item.instanceId)">Inspect {{item.instanceId}}</button></article>
 } @empty {<p class="muted">No advisory thresholds triggered in available samples.</p>}
 </section>
 }

 @if(tab()==='archive'){
 <section class="detail"><div class="section-head"><h2>Offline archive reports</h2>
 @if(archiveReport()){<button class="secondary" type="button" (click)="clearArchiveReport()">Clear report</button>}</div>
 <p>Import JSON produced locally by <code>openveyra scan --file application.jar --json</code>. For vulnerability matching add an offline advisory file with <code>--osv-db</code>; for class-header screening add <code>--target-jdk</code>.</p>
 <p class="muted">The selected report stays in this browser session; it is not uploaded, executed, or authenticated. Findings are limited to the supplied advisory data.</p>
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
 </section>
 }

 @if(tab()==='license'){
 <section class="detail"><h2>Licensing and entitlements</h2>
 @if(license();as li){
 <dl>
  <div><dt>Edition</dt><dd>{{li.edition}}</dd></div>
  <div><dt>Enterprise entitlement</dt><dd>{{li.enterpriseActive?'Active':'Inactive'}}</dd></div>
  <div><dt>Standard JVM</dt><dd>{{li.standardJvmAllowed?'Allowed':'Restricted'}}</dd></div>
  <div><dt>Essential security</dt><dd>{{li.essentialSecurityAllowed?'Allowed':'Restricted'}}</dd></div>
  <div><dt>Audit read access</dt><dd>{{li.auditReadAllowed?'Allowed':'Restricted'}}</dd></div>
 </dl><p>{{li.reason}}</p>
 } @else {<p class="muted">License status unavailable.</p>}
 </section>
 }

 @if(tab()==='exchange'){
 <section class="detail"><h2>Extension exchange</h2>
 @if(exchange();as ex){
 <dl>
  <div><dt>Signed packages only</dt><dd>{{ex.signedPackagesOnly?'Required':'Not required'}}</dd></div>
  <div><dt>Sentinel enforcement</dt><dd>{{ex.sentinelEnforcementMandatory?'Mandatory':'Not mandatory'}}</dd></div>
  <div><dt>Offline inventory</dt><dd>{{ex.inventoryStatus==='VERIFIED'?'Verified at collector startup':ex.inventoryStatus==='UNCONFIGURED'?'Not configured':ex.inventoryStatus==='INVALID'?'Verification failed':'Unavailable on this collector'}}</dd></div>
  <div><dt>Verified extension records</dt><dd>{{ex.inventoryStatus==='VERIFIED'?ex.installedExtensions.length:'Unavailable'}}</dd></div>
 </dl>
 @if(ex.inventoryStatus==='VERIFIED'){
 <p>Revoked records excluded: {{ex.revokedCount}}.</p>
 @for(ext of ex.installedExtensions;track ext.id){
 <div><strong>{{ext.id}} {{ext.version}}</strong> · {{ext.publisher}}<p>{{ext.artifactVerified===true?'File matched signed digest at startup':'Metadata only; no file verified'}}</p><p>Declared permissions: {{ext.declaredPermissions.join(', ')||'None'}}</p></div>
 }
 }
 <p class="muted">Read-only inventory. A matching file does not establish safety. Extensions cannot execute through Studio. Inventory or revocation changes require a collector restart.</p>
 } @else {<p class="muted">Exchange status unavailable.</p>}
 </section>
 }

 @if(tab()==='recovery'){
 @defer (on immediate) {<ov-update-recovery-review/>}
 @error {<p role="alert">Recovery review could not load. Refresh Studio to try again.</p>}
 }
 @if(tab()==='policy'){
 <section class="detail"><h2>Banking Mode baseline</h2>
 <p>Compare the collector’s reported settings with the local security baseline. This read-only view is not a compliance certification.</p>
 @if(reviewTime() && !error()){
 <p class="muted">Snapshot: {{reviewTime() | date:'medium'}} · {{reviewCounts().matches}} matching · {{reviewCounts().issues}} to review · {{reviewCounts().unknown}} unknown</p>
 <div class="scroll" tabindex="0" role="region" aria-label="Baseline comparison">
 <table><thead><tr><th scope="col">Control</th><th scope="col">Expected</th><th scope="col">Reported</th><th scope="col">Result</th></tr></thead>
 <tbody>@for(row of policyRows();track row.rule){
 <tr><td>{{row.rule}}</td><td>{{row.expected}}</td><td>{{row.observed}}</td><td>{{row.result}}</td></tr>}
 </tbody></table></div>
 } @else {<p role="status">Current policy data unavailable.</p>}
 </section>}
 @if(tab()==='audit'){
 <section class="detail"><h2>Recent Tenant Audit Events</h2>
 @if(!reviewTime()||error()||platformErrors().includes('audit')){
 <p role="status">Current audit data unavailable.</p>
 } @else {
 <p class="muted">Latest 100 events at most. Exports include only event time, role and action. Instance IDs are omitted.</p>
 <div class="audit-filters"><div><label for="audit-role">Filter by role</label>
 <select id="audit-role" [value]="auditRole()" (change)="auditRole.set($any($event.target).value)">
 <option value="">All roles</option>@for(role of roles();track role){<option [value]="role">{{role}}</option>}</select></div>
 <div><label for="audit-action">Filter by action</label>
 <select id="audit-action" [value]="auditAction()" (change)="auditAction.set($any($event.target).value)">
 <option value="">All actions</option>@for(action of actions();track action){<option [value]="action">{{action}}</option>}</select></div>
 <div><label for="audit-id">Audit instance ID</label>
 <input type="search" id="audit-id" maxlength="36" [value]="auditId()" (input)="auditId.set($any($event.target).value)"></div></div>
 <div class="workflow-controls"><button type="button" class="secondary" (click)="resetAudit()">Clear audit filters</button>
 <button type="button" (click)="downloadAudit()" [disabled]="!visibleAudit().length">Export filtered JSON</button></div>
 <div class="scroll" tabindex="0" role="region" aria-label="Filtered events"><table>
 <caption>{{visibleAudit().length}} of {{auditRows().length}} events · {{reviewTime() | date:'medium'}}</caption>
 <thead><tr><th scope="col">Time</th><th scope="col">Role</th><th scope="col">Action</th><th scope="col">Instance</th></tr></thead><tbody>
 @for(row of visibleAudit();track $index){<tr><td>{{row.occurredMs | date:'medium'}}</td><td>{{row.role}}</td><td>{{row.action}}</td><td>{{row.instanceId ?? '—'}}</td></tr>}
 @empty {<tr><td colspan="4">{{auditRows().length?'No events match your filters.':'No audit events recorded.'}}</td></tr>}
 </tbody></table></div>}
 </section>
 }
 }
 </main><footer>OpenVeyra · Local-first monitoring · Advisory thresholds are not automated tuning.</footer>`
})
class ConsoleApp implements OnDestroy {
 readonly lensKeys:Lens[]=['gc','memory','threads'];readonly lenses=lenses;
 readonly lens=signal<Lens>('gc');readonly observeFilter=signal('');
 readonly pollSeconds=signal(5);readonly lastRefresh=signal<number|null>(null);
 readonly comparisons=computed(()=>compareFleet(this.fleet(),this.lens(),this.observeFilter()));
 readonly tab=signal<StudioTab>('fleet');
 readonly fleet=signal<Instance[]>([]);readonly filter=signal('');readonly selection=signal('');
 readonly jdks=signal<JdkRow[]>([]);readonly agents=signal<AgentRow[]>([]);
 readonly providers=signal<ProviderRow[]>([]);readonly auditRows=signal<AuditRow[]>([]);
 readonly diagnosticInstance=signal('');readonly diagnosticPlan=signal<string[]>([]);readonly diagnosticMode=signal<WorkflowMode>('sequential');
 readonly diagnosticFleetReady=signal(false);readonly diagnosticCatalogReady=signal(false);
 readonly diagnosticChoices=computed(()=>diagnosticInstances(this.fleet()));
 readonly diagnosticAgentAvailable=(id:string)=>diagnosticAgentAvailable(this.agents(),id);
 readonly diagnosticBlocker=computed(()=>diagnosticReadiness(this.diagnosticFleetReady(),this.diagnosticCatalogReady(),this.fleet(),this.agents(),this.diagnosticInstance(),this.diagnosticPlan()));
 readonly condition=signal('NEVER');readonly minutes=signal(15);readonly followUp=signal<string[]>([]);
 readonly scheduleText=computed(()=>{
  const ready=new Set(this.agents().filter(a=>a.execution==='telemetry').map(a=>a.id));
  if(![...this.diagnosticPlan(),...this.followUp()].every(id=>ready.has(id)))return '';
  try{return encodeSchedule(this.minutes(),this.diagnosticMode(),this.diagnosticPlan(),this.condition(),this.followUp());}
  catch{return '';}
 });
 changeCondition(value:string){
  if(!triggers.some(trigger=>trigger===value))return;
  this.condition.set(value);if(value==='NEVER')this.followUp.set([]);
 }
 toggleFollowUp(id:string){
  if(this.condition()==='NEVER'||!this.agents().some(a=>a.execution==='telemetry'&&a.id===id))return;
  this.followUp.update(items=>items.includes(id)?items.filter(key=>key!==id):[...items,id]);
 }
 exportSchedule(){
  const content=this.scheduleText();if(!content||!this.connected()||this.diagnosticBusy())return;
  const url=URL.createObjectURL(new Blob([content],{type:'application/json'}));
  try{
   const link=document.createElement('a');link.href=url;link.download='openveyra-schedule.json';link.click();
  }finally{setTimeout(()=>URL.revokeObjectURL(url),1000);}
 }
 readonly workflowName=signal('My diagnostics');readonly workflowMessage=signal('');
 readonly diagnosticResult=signal<DiagnosticResult|null>(null);readonly diagnosticBusy=signal(false);readonly diagnosticError=signal('');
 private diagnosticController:AbortController|undefined;
 readonly archiveReport=signal<ArchiveReport|null>(null);readonly archiveMessage=signal('');
 private archiveRequest=0;
 readonly performanceSelection=signal('');
 readonly performanceVm=computed(()=>this.fleet().find(x=>x.latest.instanceId===this.performanceSelection())??this.fleet()[0]??null);
 readonly performanceInstance=computed(()=>this.performanceVm()?.latest.instanceId??'');
 readonly trends=computed(()=>{const vm=this.performanceVm();return vm?intervalTrends(vm):[]});
 readonly signedMib=signedMib;readonly signedCount=signedCount;readonly observed=observed;
 readonly reportMetrics=(report:AgentReport)=>Object.entries(report.metrics);
 readonly overview=signal<Overview|null>(null);
 readonly shield=signal<ShieldStatus|null>(null);readonly sentinel=signal<SentinelStatus|null>(null);
 readonly license=signal<LicenseStatus|null>(null);readonly exchange=signal<ExchangeStatus|null>(null);
 readonly auditRole=signal('');readonly auditAction=signal('');readonly auditId=signal('');
 readonly reviewTime=signal<number|null>(null);
 readonly policyRows=signal<ReturnType<typeof review>>([]);
 readonly reviewCounts=computed(()=>{
  const rows=this.policyRows(),count=(result:string)=>rows.filter(row=>row.result===result).length;
  return {matches:count('Matches'),issues:count('Review'),unknown:count('Unknown')};
 });
 readonly roles=computed(()=>[...new Set([...this.auditRows().map(e=>e.role),this.auditRole()].filter(Boolean))].sort());
 readonly actions=computed(()=>[...new Set([...this.auditRows().map(e=>e.action),this.auditAction()].filter(Boolean))].sort());
 readonly visibleAudit=computed(()=>filterEvents(this.auditRows(),this.auditRole(),this.auditAction(),this.auditId()));
 resetAudit(){this.auditRole.set('');this.auditAction.set('');this.auditId.set('');}
 downloadAudit(){
  if(!this.connected()||!this.reviewTime()||this.error()||this.platformErrors().includes('audit')||!this.visibleAudit().length)return;
  const url=URL.createObjectURL(new Blob([exportAudit(this.visibleAudit())],{type:'application/json'}));
  try{
   const link=document.createElement('a');link.href=url;link.download='openveyra-audit-window.json';link.click();
  }finally{setTimeout(()=>URL.revokeObjectURL(url),1000);}
 }
 readonly platformErrors=signal<string[]>([]);
 readonly jdkSnapshot=computed(()=>this.error()||!this.reviewTime()||this.platformErrors().includes('JDKs')?null:this.jdks());
 readonly platformBusy=signal(false);
 private platformController:AbortController|undefined;
 readonly advisoryRows=computed(()=>this.fleet().flatMap(vm=>alerts(vm).map(a=>({...a,instanceId:vm.latest.instanceId}))));
 readonly connected=signal(false);readonly busy=signal(false);readonly error=signal('');readonly status=signal('Disconnected');
 readonly filtered=computed(()=>this.fleet().filter(x=>x.latest.instanceId.includes(this.filter().toLowerCase().trim())));
 readonly selected=computed(()=>this.filtered().find(x=>x.latest.instanceId===this.selection())??this.filtered()[0]??null);
 readonly selectedId=computed(()=>this.selected()?.latest.instanceId??'');
 readonly totalHeap=computed(()=>mib(this.fleet().reduce((sum,x)=>sum+x.latest.heapUsedBytes,0)));
 readonly threadCount=computed(()=>this.fleet().reduce((sum,x)=>sum+x.latest.liveThreads,0));
 readonly alertCount=computed(()=>this.fleet().reduce((sum,x)=>sum+alerts(x).length,0));
 readonly mib=mib;readonly heapPct=heapPct;readonly alerts=alerts;readonly operationRows=operationRows;readonly memoryRows=memoryRows;readonly hasMemoryMetrics=hasMemoryMetrics;readonly hasOperationMetrics=hasOperationMetrics;readonly hikariGauges=hikariGauges;
 private token='';private generation=0;private timer:ReturnType<typeof setInterval>|undefined;private controller:AbortController|undefined;

 heapLabel(vm:Instance){const pct=heapPct(vm.latest);return pct===null?'Unavailable':pct.toFixed(1)+'%'}
 connect(event:Event,token:string){event.preventDefault();if(this.busy())return;this.token=token;void this.refresh();}
 selectTab(next:StudioTab){if(next==='performance'&&this.selectedId())this.performanceSelection.set(this.selectedId());this.tab.set(next);}
 inspectInstance(id:string){this.filter.set('');this.selection.set(id);this.tab.set('fleet');}

 private async fetchJson<T>(path:string,signal:AbortSignal):Promise<T>{
  const r=await fetch(path,{headers:{Authorization:'Bearer '+this.token},cache:'no-store',credentials:'omit',redirect:'error',signal});
  if(!r.ok)throw Error(r.status===401?'Invalid read token':'Collector request failed ('+path+')');
  return r.json() as Promise<T>;
 }

 async loadPlatformData(){
  // One bounded poll at a time. Independent endpoint failures cannot keep stale security data visible.
  if(!this.token||this.platformController)return;
  const gen=this.generation,controller=new AbortController();this.platformController=controller;this.platformBusy.set(true);
  const timeout=setTimeout(()=>controller.abort(),8000);
  const failures:string[]=[];let audit:AuditRow[]=[];
  const current=()=>gen===this.generation&&this.platformController===controller;
  const load=async<T>(label:string,path:string,decode:(raw:unknown)=>T,apply:(v:T|null)=>void)=>{
   try{
    const data=decode(await this.fetchJson<unknown>(path,controller.signal));
    if(current())apply(data);
   }catch{
    if(current()){apply(null);failures.push(label);}
   }
  };
  try{
   await Promise.all([
    load('overview','/api/v1/platform/overview',v=>v as Overview,v=>this.overview.set(v)),
    load('JDKs','/api/v1/platform/jdks',jdkInventory,v=>this.jdks.set(v??[])),
    load('agents','/api/v1/platform/agents',diagnosticCatalog,v=>{
     this.agents.set(v??[]);this.diagnosticCatalogReady.set(v!==null);this.reconcileDiagnostics();
    }),
    load('AI providers','/api/v1/platform/ai/providers',v=>array<ProviderRow>(v),v=>this.providers.set(v??[])),
    load('audit','/api/v1/audit',auditEvents,v=>{audit=v??[];}),
    load('Shield','/api/v1/platform/shield',shieldStatus,v=>this.shield.set(v)),
    load('Sentinel','/api/v1/platform/sentinel',sentinelStatus,v=>this.sentinel.set(v)),
    load('licensing','/api/v1/platform/license',licenseStatus,v=>this.license.set(v)),
    load('exchange','/api/v1/platform/exchange',exchangeStatus,v=>this.exchange.set(v)),
   ]);
   if(current()){
    this.platformErrors.set(failures.sort());this.auditRows.set(audit);
    this.policyRows.set(review(this.shield(),this.sentinel(),this.exchange(),this.license()));
    this.reviewTime.set(Date.now());
   }
  }finally{
   clearTimeout(timeout);
   if(current()){this.platformController=undefined;this.platformBusy.set(false);}
  }
 }

 clearArchiveReport(){
  this.archiveRequest++;this.archiveReport.set(null);this.archiveMessage.set('');
 }
 async importArchiveReport(input:HTMLInputElement){
  const file=input.files?.[0];input.value='';
  if(!file||!this.connected())return;
  this.clearArchiveReport();
  const request=this.archiveRequest,gen=this.generation;
  try{
   if(file.size>MAX_SCAN_REPORT_BYTES)throw Error('Report too large');
   const report=decodeArchiveReport(await file.text());
   if(gen!==this.generation||request!==this.archiveRequest||!this.connected())return;
   this.archiveReport.set(report);this.archiveMessage.set('Local report imported.');
  }catch{
   if(gen===this.generation&&request===this.archiveRequest)this.archiveMessage.set('Report refused. Select a valid OpenVeyra scan JSON file.');
  }
 }
 exportTrends(){
  if(!this.connected()||!this.trends().length)return;
  const url=URL.createObjectURL(new Blob([trendCsv(this.trends())],{type:'text/csv;charset=utf-8'}));
  try{
   const link=document.createElement('a');link.href=url;link.download='openveyra-jvm-trends.csv';link.click();
  }finally{setTimeout(()=>URL.revokeObjectURL(url),1000);}
 }
 private cancelDiagnostics(){
  const old=this.diagnosticController;this.diagnosticController=undefined;old?.abort();
  this.diagnosticBusy.set(false);this.diagnosticResult.set(null);this.diagnosticError.set('');
 }
 private reconcileDiagnostics(){
  // A successful inventory update can invalidate a chosen JVM; a transport failure
  // does not establish its disappearance. Never substitute a different JVM.
  if(this.diagnosticFleetReady()&&this.diagnosticInstance()&&!this.diagnosticChoices().some(vm=>vm.latest.instanceId===this.diagnosticInstance()))this.diagnosticInstance.set('');
  if(this.diagnosticBlocker())this.cancelDiagnostics();
 }
 chooseDiagnosticInstance(id:string){
  if(this.diagnosticBusy())return;
  this.diagnosticInstance.set(this.diagnosticChoices().some(vm=>vm.latest.instanceId===id)?id:'');
  this.diagnosticResult.set(null);this.diagnosticError.set('');
 }
 toggleDiagnosticAgent(id:string){
  if(this.diagnosticBusy()||(!this.diagnosticPlan().includes(id)&&!diagnosticAgentAvailable(this.agents(),id)))return;
  this.diagnosticPlan.update(plan=>plan.includes(id)?plan.filter(x=>x!==id):[...plan,id]);
  this.diagnosticResult.set(null);
 }
 setDiagnosticMode(value:string){
  if(this.diagnosticBusy()||(value!=='sequential'&&value!=='parallel'))return;
  this.diagnosticMode.set(value);this.diagnosticResult.set(null);this.diagnosticError.set('');
 }
 exportWorkflow(){
  if(this.diagnosticBusy()||!this.connected())return;
  try{
   const data=encodeWorkflow(this.workflowName(),this.diagnosticPlan(),this.diagnosticMode());
   const url=URL.createObjectURL(new Blob([data],{type:'application/json'}));
   try{
    const link=document.createElement('a');link.href=url;link.download='openveyra-workflow.json';link.click();
    this.workflowMessage.set('Workflow export requested. No instance or credential is included.');
   }finally{setTimeout(()=>URL.revokeObjectURL(url),1000);}
  }catch{this.workflowMessage.set('Choose a valid workflow name and at least one built-in agent.');}
 }
 private templateRequest=0;
 async importSchedule(input:HTMLInputElement){
  const file=input.files?.[0],gen=this.generation;
  input.value='';
  if(!file||this.diagnosticBusy()||!this.connected())return;
  const request=++this.templateRequest;
  try{
   if(file.size>MAX_WORKFLOW_BYTES)throw Error('Too large');
   const schedule=decodeSchedule(await file.text());
   if(gen!==this.generation||request!==this.templateRequest||!this.connected()||this.diagnosticBusy())return;
   const ready=new Set(this.agents().filter(a=>a.execution==='telemetry').map(a=>a.id));
   if(![...schedule.steps,...schedule.followUp].every(id=>ready.has(id)))throw Error('Agent unavailable');
   this.diagnosticInstance.set('');this.workflowName.set('Imported schedule');
   this.diagnosticPlan.set(schedule.steps);this.diagnosticMode.set(schedule.mode);
   this.minutes.set(schedule.intervalMinutes);this.condition.set(schedule.condition);this.followUp.set(schedule.followUp);
   this.diagnosticResult.set(null);this.diagnosticError.set('');
   this.workflowMessage.set('Schedule loaded for editing. No job was installed or run.');
  }catch{
   if(gen===this.generation&&request===this.templateRequest)this.workflowMessage.set('Schedule refused. Your editor contents were not changed.');
  }
 }
 async importWorkflow(input:HTMLInputElement){
  const file=input.files?.[0],gen=this.generation;
  input.value='';
  if(!file||this.diagnosticBusy()||!this.connected())return;
  const request=++this.templateRequest;
  try{
   if(file.size>MAX_WORKFLOW_BYTES)throw Error('Too large');
   const workflow=decodeWorkflow(await file.text());
   if(gen!==this.generation||request!==this.templateRequest||!this.connected()||this.diagnosticBusy())return;
   if(!workflow.steps.every(id=>this.agents().some(a=>a.execution==='telemetry'&&a.id===id)))throw Error('Agent unavailable');
   this.changeCondition('NEVER');this.minutes.set(15);
   this.workflowName.set(workflow.name);this.diagnosticPlan.set(workflow.steps);
   this.diagnosticMode.set(workflow.schemaVersion===2?workflow.mode:'sequential');
   this.diagnosticResult.set(null);this.diagnosticError.set('');
   this.workflowMessage.set('Workflow imported. Select a JVM and run when ready.');
  }catch{if(gen===this.generation&&request===this.templateRequest)this.workflowMessage.set('Workflow refused. Use an OpenVeyra JSON template with supported built-in agents.');}
 }
 async runDiagnostics(){
  const instance=this.diagnosticInstance(),plan=this.diagnosticPlan(),mode=this.diagnosticMode();
  if(this.diagnosticBusy()||!this.token||this.diagnosticBlocker())return;
  const gen=this.generation,controller=new AbortController();this.diagnosticController=controller;
  const current=()=>gen===this.generation&&this.diagnosticController===controller;
  this.diagnosticBusy.set(true);this.diagnosticError.set('');this.diagnosticResult.set(null);
  const timeout=setTimeout(()=>controller.abort(),8000);
  try{
   const result=await this.fetchJson<DiagnosticResult>('/api/v1/platform/diagnostics/'+encodeURIComponent(instance)+'/'+plan.map(encodeURIComponent).join(',')+'/'+mode,controller.signal);
   if(!current()||this.diagnosticBlocker()||this.diagnosticInstance()!==instance)return;
   if(result.instanceId!==instance||result.source!=='tenant-telemetry'||result.mode!==mode||result.advisoryOnly!==true||!Array.isArray(result.reports))throw Error('Invalid diagnostic result');
   this.diagnosticResult.set(result);
  }catch{if(current())this.diagnosticError.set('Diagnostic workflow unavailable or no retained telemetry. Try again after refreshing.');}
  finally{clearTimeout(timeout);if(current()){this.diagnosticController=undefined;this.diagnosticBusy.set(false);}}
 }

 moveStep(index:number,direction:-1|1){
  const next=index+direction,plan=[...this.diagnosticPlan()];
  if(this.diagnosticBusy()||!plan[index]||!plan[next])return;
  [plan[index],plan[next]]=[plan[next],plan[index]];
  this.diagnosticPlan.set(plan);this.diagnosticResult.set(null);this.diagnosticError.set('');this.workflowMessage.set('');
 }
 changePolling(seconds:number){
  if(!this.connected()||![0,5,15,60].includes(seconds))return;
  if(this.timer)clearInterval(this.timer);
  this.pollSeconds.set(seconds);
  this.timer=seconds?setInterval(()=>void this.refresh(),seconds*1000):undefined;
 }
 async refresh(){
  if(this.busy()||!this.token)return;
  const gen=this.generation;this.busy.set(true);this.error.set('');this.status.set('Connecting…');
  this.controller=new AbortController();const controller=this.controller;
  const timeout=setTimeout(()=>controller.abort(),8000);
  try{
   const raw=await this.fetchJson<unknown>('/api/v1/instances',controller.signal);
   const result=validateFleet(raw);if(gen!==this.generation)return;
   this.fleet.set(result);this.diagnosticFleetReady.set(true);this.reconcileDiagnostics();this.connected.set(true);this.status.set('Connected');
   void this.loadPlatformData();
   this.lastRefresh.set(Date.now());
   if(!this.timer&&this.pollSeconds())this.changePolling(this.pollSeconds());
  }catch(e){
   if(gen!==this.generation)return;this.error.set(e instanceof Error?e.message:'Request failed');this.status.set('Connection error');this.diagnosticFleetReady.set(false);this.reconcileDiagnostics();
   if(!this.connected())this.token='';
  }finally{clearTimeout(timeout);if(gen===this.generation)this.busy.set(false);}
 }

 logout(){
  this.generation++;this.clearArchiveReport();this.controller?.abort();this.cancelDiagnostics();this.diagnosticFleetReady.set(false);this.diagnosticCatalogReady.set(false);this.platformController?.abort();this.platformController=undefined;this.platformBusy.set(false);if(this.timer)clearInterval(this.timer);
  this.pollSeconds.set(5);this.lastRefresh.set(null);this.lens.set('gc');this.observeFilter.set('');
  this.timer=undefined;this.token='';this.fleet.set([]);this.jdks.set([]);this.agents.set([]);
  this.resetAudit();this.reviewTime.set(null);this.policyRows.set([]);this.providers.set([]);this.auditRows.set([]);this.overview.set(null);
  this.shield.set(null);this.sentinel.set(null);this.license.set(null);this.exchange.set(null);this.platformErrors.set([]);
  this.selection.set('');this.filter.set('');this.performanceSelection.set('');this.tab.set('fleet');
  this.diagnosticInstance.set('');this.diagnosticPlan.set([]);this.diagnosticMode.set('sequential');this.diagnosticResult.set(null);this.diagnosticBusy.set(false);this.diagnosticError.set('');
  this.changeCondition('NEVER');this.minutes.set(15);
  this.workflowName.set('My diagnostics');this.workflowMessage.set('');
  this.connected.set(false);this.busy.set(false);this.error.set('');this.status.set('Disconnected');
 }
 ngOnDestroy(){this.logout()}
}
bootstrapApplication(ConsoleApp,{providers:[provideZonelessChangeDetection()]}).catch(()=>console.error('Console initialization failed'));

