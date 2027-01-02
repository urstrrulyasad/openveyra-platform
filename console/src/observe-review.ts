import {Component,computed,input,output,signal} from '@angular/core';
import {DatePipe} from '@angular/common';
import type {Instance} from './metrics';
import {mib} from './metrics';
import {compareFleet,lenses} from './observe';
import type {Lens} from './observe';
import {signedMib,signedCount,observed} from './trends';

@Component({
 selector:'ov-observe-review',
 imports:[DatePipe],
 template:`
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
 <tr><td><button type="button" class="secondary" (click)="inspect.emit(row.id)">{{row.id}}</button></td>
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
 </tbody></table></div></section>`
})
export class ObserveReview {
 readonly fleet=input.required<Instance[]>();
 readonly inspect=output<string>();
 readonly lensKeys:Lens[]=['gc','memory','threads'];readonly lenses=lenses;
 readonly lens=signal<Lens>('gc');readonly observeFilter=signal('');
 readonly comparisons=computed(()=>compareFleet(this.fleet(),this.lens(),this.observeFilter()));
 readonly signedMib=signedMib;readonly signedCount=signedCount;readonly observed=observed;readonly mib=mib;
}
