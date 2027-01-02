import {Component,computed,effect,input,signal} from '@angular/core';
import type {Instance} from './metrics';
import {MAX_SCHEDULE_TARGET_AGE_MS,scheduleTarget,scheduleCommands} from './schedule-maintenance';
import type {ScheduleTarget} from './schedule-maintenance';

@Component({
 selector:'ov-schedule-maintenance',
 template:`
 <section aria-labelledby="schedule-maintenance-heading">
 <h3 id="schedule-maintenance-heading">Local schedule maintenance</h3>
 <p>After a JVM restart, an existing local schedule may still point to its old instance ID. Prepare separate CLI instructions to move it to the selected JVM. Studio does not read or change local scheduler state.</p>
 <p>Use a private CLI prompt on the same machine and OS account that owns the schedule. Verify the local collector service first. Use your installed launcher (e.g. <code>openveyra-21</code> on Debian).</p>
 <p>First run <code>openveyra manage flow list</code> to identify the exact schedule name and previous instance ID.</p>
 <label for="schedule-maintenance-name">Existing schedule name</label>
 <input id="schedule-maintenance-name" type="text" autocomplete="off" maxlength="40" [value]="name()" (input)="edit('name',$any($event.target).value)">
 <label for="schedule-maintenance-old">Expected previous instance UUID</label>
 <input id="schedule-maintenance-old" type="text" autocomplete="off" maxlength="36" [value]="oldId()" (input)="edit('old',$any($event.target).value)">
 <p class="muted">Name: 1–40 letters, digits, underscores or hyphens. Enter the exact lowercase UUID from the local schedule list, different from the selected JVM.</p>
 <p>Replacement JVM: <span class="instance-id">{{selectedId()}}</span></p>
 @if(!target()){<p class="muted">Select a JVM with unique retained telemetry received within 15 minutes on a local HTTP collector with an explicit port.</p>}
 <button type="button" class="secondary" [disabled]="!canPrepare()" (click)="prepare()">Prepare schedule handoff</button>
 @if(commands();as rows){
 <div class="heap-command" role="status">
 <p>Review and run these commands individually. No credentials are included. Stop if any command fails.</p>
 <ol>
 <li>Pause the named schedule. <p><code>{{rows[0]}}</code></p></li>
 <li>Check the schedule is paused and still points to the expected old UUID. <p><code>{{rows[1]}}</code></p></li>
 <li>Only after confirming the intended replacement JVM, rebind. The CLI checks the paused state and expected old UUID atomically. <p><code>{{rows[2]}}</code></p></li>
 <li>Inspect the new binding, preserved configuration and paused status. <p><code>{{rows[3]}}</code></p></li>
 <li>Only if you intend to activate it, resume explicitly. This makes the schedule due; a running watcher may pick it up. <p><code>{{rows[4]}}</code></p></li>
 </ol>
 <p>Rebind itself makes no collector request and does not prove the replacement JVM is the intended application. Review fresh Fleet telemetry before acting.</p>
 <button type="button" class="secondary" (click)="clear()">Clear schedule handoff</button>
 </div>
 }
 </section>`
})
export class ScheduleMaintenancePanel{
 readonly fleet=input.required<Instance[]>();
 readonly selectedId=input.required<string>();
 readonly unavailable=input.required<boolean>();
 readonly name=signal('');readonly oldId=signal('');
 private readonly now=signal(Date.now());
 private readonly prepared=signal<ScheduleTarget|null>(null);
 readonly target=computed(()=>this.unavailable()?null:scheduleTarget(this.fleet(),this.selectedId(),location,this.now()));
 readonly canPrepare=computed(()=>scheduleCommands(this.name(),this.oldId(),this.target())!==null);
 readonly commands=computed(()=>{
  const prepared=this.prepared(),current=this.target();
  return prepared&&current&&prepared.id===current.id&&prepared.port===current.port?scheduleCommands(this.name(),this.oldId(),current):null;
 });
 constructor(){
  effect(()=>{this.fleet();this.selectedId();this.unavailable();this.now.set(Date.now());});
  effect(cleanup=>{
   const current=this.target(),prepared=this.prepared();
   if(prepared&&(!current||current.id!==prepared.id||current.port!==prepared.port))this.prepared.set(null);
   if(current){
    const timer=setTimeout(()=>this.now.set(Date.now()),Math.max(1,current.received+MAX_SCHEDULE_TARGET_AGE_MS+1-Date.now()));
    cleanup(()=>clearTimeout(timer));
   }
  });
 }
 edit(field:'name'|'old',value:string){this.prepared.set(null);(field==='name'?this.name:this.oldId).set(value);}
 prepare(){this.now.set(Date.now());this.prepared.set(this.canPrepare()?this.target():null);}
 clear(){this.prepared.set(null);this.name.set('');this.oldId.set('');}
}
