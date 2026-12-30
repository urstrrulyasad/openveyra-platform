import {Component,computed,signal,OnDestroy,provideZonelessChangeDetection} from '@angular/core';
import {bootstrapApplication} from '@angular/platform-browser';
import {DatePipe} from '@angular/common';
import {alerts,heapPct,mib,validateFleet} from './metrics';
import type {Instance} from './metrics';
@Component({
 selector:'ov-console',
 imports:[DatePipe],
 template:`
 <header class="top"><a class="brand" href="/console/index.html">OpenVeyra <span>Fleet</span></a><span class="connection" role="status">{{status()}}</span></header>
 <main>
 <section class="intro"><div><p class="eyebrow">Runtime monitoring</p><h1>JVM fleet</h1><p>Live measurements from your OpenVeyra collector.</p></div>
 @if(connected()){<button class="secondary" (click)="logout()">Disconnect</button>}</section>
 @if(!connected()){
 <section class="login"><h2>Connect to collector</h2><p>Enter the read-only token for this collector. It is retained in memory, not stored in your browser.</p>
 <form (submit)="connect($event,token.value); token.value=''"><label for="token">Read token</label><input #token id="token" type="password" required autocomplete="off" minlength="16"><button type="submit" [disabled]="busy()">Connect</button></form>
 @if(error()){<p role="alert" class="error">{{error()}}</p>}
 </section>
 } @else {
 @if(error()){<div role="alert" class="error">{{error()}}</div>}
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
 @for(vm of filtered();track vm.latest.instanceId){<button class="instance" [class.active]="selected()?.latest?.instanceId===vm.latest.instanceId" (click)="selection.set(vm.latest.instanceId)" [attr.aria-pressed]="selected()?.latest?.instanceId===vm.latest.instanceId">
 <span class="instance-id">{{vm.latest.instanceId}}</span><span>{{mib(vm.latest.heapUsedBytes)}} · {{vm.latest.liveThreads}} threads</span><span>{{vm.latest.receivedAtEpochMs | date:'mediumTime'}}</span></button>}
 </div>
 <div class="detail">
 @if(selected();as vm){
 <h2>Instance details</h2><p class="instance-id">{{vm.latest.instanceId}}</p>
 <div class="section-head"><h3>Heap utilization</h3><strong>{{heapLabel(vm)}}</strong></div>
 @if(heapPct(vm.latest)!==null){<progress max="100" [value]="heapPct(vm.latest) ?? 0" aria-label="Heap utilization"></progress>}
 <dl><div><dt>Heap used</dt><dd>{{mib(vm.latest.heapUsedBytes)}}</dd></div><div><dt>Heap maximum</dt><dd>{{mib(vm.latest.heapMaxBytes)}}</dd></div><div><dt>GC collections</dt><dd>{{vm.latest.gcCollections}}</dd></div><div><dt>GC time (ms)</dt><dd>{{vm.latest.gcCollectionTimeMs}}</dd></div></dl>
 <h3>Advisory alerts</h3>
 @for(item of alerts(vm);track item.signal){<div class="warning"><strong>{{item.signal}}</strong><p>{{item.detail}}</p></div>} @empty {<p class="muted">No advisory thresholds triggered in available samples.</p>}
 <h3>Recent samples</h3><div class="scroll"><table><caption>Received time and recorded JVM measurements</caption><thead><tr><th scope="col">Time</th><th scope="col">Heap</th><th scope="col">Threads</th><th scope="col">GC time (ms)</th></tr></thead><tbody>
 @for(row of vm.history;track $index){<tr><td>{{row.receivedAtEpochMs | date:'mediumTime'}}</td><td>{{mib(row.heapUsedBytes)}}</td><td>{{row.liveThreads}}</td><td>{{row.gcCollectionTimeMs}}</td></tr>}
 </tbody></table></div>
 } @else {<h2>Instance details</h2><p class="muted">Waiting for JVM samples.</p>}
 </div>
 </section>
 }
 </main><footer>OpenVeyra · Local monitoring · Advisory thresholds are not automated tuning.</footer>`
})
class ConsoleApp implements OnDestroy {
 readonly fleet=signal<Instance[]>([]);readonly filter=signal('');readonly selection=signal('');
 readonly connected=signal(false);readonly busy=signal(false);readonly error=signal('');readonly status=signal('Disconnected');
 readonly filtered=computed(()=>this.fleet().filter(x=>x.latest.instanceId.includes(this.filter().toLowerCase().trim())));
 readonly selected=computed(()=>this.filtered().find(x=>x.latest.instanceId===this.selection())??this.filtered()[0]??null);
 readonly totalHeap=computed(()=>mib(this.fleet().reduce((sum,x)=>sum+x.latest.heapUsedBytes,0)));
 readonly threadCount=computed(()=>this.fleet().reduce((sum,x)=>sum+x.latest.liveThreads,0));
 readonly alertCount=computed(()=>this.fleet().reduce((sum,x)=>sum+alerts(x).length,0));
 readonly mib=mib; readonly heapPct=heapPct;readonly alerts=alerts;
 private token='';private generation=0;private timer:ReturnType<typeof setInterval>|undefined;private controller:AbortController|undefined;
 heapLabel(vm:Instance){const pct=heapPct(vm.latest);return pct===null?'Unavailable':pct.toFixed(1)+'%'}
 connect(event:Event,token:string){event.preventDefault();if(this.busy())return;this.token=token;void this.refresh();}
 async refresh(){
  if(this.busy()||!this.token)return;
  const gen=this.generation;this.busy.set(true);this.error.set('');this.status.set('Connecting…');
  this.controller=new AbortController();const controller=this.controller;
  const timeout=setTimeout(()=>controller.abort(),8000);
  try{
   const response=await fetch('/api/v1/instances',{headers:{Authorization:'Bearer '+this.token},cache:'no-store',credentials:'omit',redirect:'error',signal:controller.signal});
   if(!response.ok)throw Error(response.status===401?'Invalid read token':'Collector request failed');
   const result=validateFleet(await response.json());if(gen!==this.generation)return;
   this.fleet.set(result);this.connected.set(true);this.status.set('Connected');
   if(!this.timer)this.timer=setInterval(()=>void this.refresh(),5000);
  }catch(e){
   if(gen!==this.generation)return;this.error.set(e instanceof Error?e.message:'Request failed');this.status.set('Connection error');
   if(!this.connected())this.token='';
  }finally{clearTimeout(timeout);if(gen===this.generation)this.busy.set(false);}
 }
 logout(){this.generation++;this.controller?.abort();if(this.timer)clearInterval(this.timer);this.timer=undefined;this.token='';this.fleet.set([]);this.selection.set('');this.filter.set('');this.connected.set(false);this.busy.set(false);this.error.set('');this.status.set('Disconnected');}
 ngOnDestroy(){this.logout()}
}
bootstrapApplication(ConsoleApp,{providers:[provideZonelessChangeDetection()]}).catch(()=>console.error('Console initialization failed'));
