import {Component,computed,input,signal} from '@angular/core';
import {DatePipe} from '@angular/common';
import type {Instance} from './metrics';
import {intervalTrends,signedMib,signedCount,observed,trendCsv} from './trends';

@Component({
 selector:'ov-performance-trends',
 imports:[DatePipe],
 template:`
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
 </section>`
})
export class PerformanceTrends {
 readonly fleet=input.required<Instance[]>();
 readonly initialInstance=input.required<string>();
 // A fresh view uses the current Fleet selection. No draft or result persists
 // after this tab is removed.
 readonly performanceSelection=signal('');
 readonly performanceVm=computed(()=>this.fleet().find(x=>x.latest.instanceId===(this.performanceSelection()||this.initialInstance()))??this.fleet()[0]??null);
 readonly performanceInstance=computed(()=>this.performanceVm()?.latest.instanceId??'');
 readonly trends=computed(()=>{const vm=this.performanceVm();return vm?intervalTrends(vm):[]});
 readonly signedMib=signedMib;readonly signedCount=signedCount;readonly observed=observed;
 exportTrends(){
  if(!this.trends().length)return;
  const url=URL.createObjectURL(new Blob([trendCsv(this.trends())],{type:'text/csv;charset=utf-8'}));
  try{
   const link=document.createElement('a');link.href=url;link.download='openveyra-jvm-trends.csv';link.click();
  }finally{setTimeout(()=>URL.revokeObjectURL(url),1000);}
 }
}
