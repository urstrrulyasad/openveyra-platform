import {Component,computed,effect,input,signal} from '@angular/core';
import type {Instance} from './metrics';
import {heapHandoff,heapCommand,sameHeapHandoff,MAX_HEAP_SAMPLE_AGE_MS} from './heap-handoff';
import type {HeapHandoff} from './heap-handoff';

@Component({
 selector:'ov-heap-handoff',
 template:`
 <section aria-labelledby="heap-handoff-heading">
 <h3 id="heap-handoff-heading">Isolated heap diagnosis handoff</h3>
 <p>Prepare a CLI command for the latest uniquely retained heap sample (at most 15 minutes old). Studio does not execute commands.</p>
 <button type="button" class="secondary" (click)="prepare()" [disabled]="!available()">Prepare heap command</button>
 @if(!available()){<p class="muted">A fresh, unambiguous heap measurement and a local HTTP collector with an explicit port are required.</p>}
 @if(command();as commandText){
 <div role="status" class="heap-command">
 <p><code>{{commandText}}</code></p>
 <p>Verify the local collector service and port first. In a separate private CLI prompt, use your installed launcher. For example, replace <code>openveyra</code> with <code>openveyra-21</code> for a version-specific Debian install.</p>
 <p>The command contains the instance ID, not your read token. The retained sample may expire before execution. No command or credentials are sent by Studio.</p>
 </div>
 }
 </section>`
})
export class HeapHandoffPanel {
 readonly fleet=input.required<Instance[]>();
 readonly selectedId=input.required<string>();
 readonly unavailable=input.required<boolean>();
 private readonly now=signal(Date.now());
 private readonly prepared=signal<HeapHandoff|null>(null);
 private candidate(received?:number){
  return this.unavailable()?null:heapHandoff(this.fleet(),this.selectedId(),location,this.now(),received);
 }
 readonly available=computed(()=>this.candidate()!==null);
 readonly command=computed(()=>{
  const prev=this.prepared();
  return prev&&sameHeapHandoff(prev,this.candidate(prev.receivedAtEpochMs))?heapCommand(prev):'';
 });
 constructor(){
  // Expire locally even when automatic fleet refresh is paused.
  effect(()=>{this.fleet();this.selectedId();this.unavailable();this.now.set(Date.now());});
  effect(cleanup=>{
   const prev=this.prepared(),candidate=this.candidate();
   if(prev&&!sameHeapHandoff(prev,this.candidate(prev.receivedAtEpochMs)))this.prepared.set(null);
   const expiry=Math.min(...[candidate,prev].filter(v=>v!==null).map(v=>v.receivedAtEpochMs+MAX_HEAP_SAMPLE_AGE_MS+1).filter(v=>v>this.now()));
   if(Number.isFinite(expiry)){
    const timer=setTimeout(()=>this.now.set(Date.now()),Math.max(1,expiry-Date.now()));
    cleanup(()=>clearTimeout(timer));
   }
  });
 }
 prepare(){
  this.now.set(Date.now());
  this.prepared.set(this.candidate());
 }
}
