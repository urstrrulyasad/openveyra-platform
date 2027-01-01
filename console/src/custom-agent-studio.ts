import {Component,computed,signal,OnDestroy} from '@angular/core';
import {decodeCustomAgent,encodeCustomAgent,diagnosticSteps,MAX_CUSTOM_AGENT_BYTES} from './custom-agent';
import type {DiagnosticStep,CustomAgentPlan} from './custom-agent';

@Component({
 selector:'ov-custom-agent-studio',
 template:`
 <section class="detail custom-agent">
 <div class="section-head"><h2>Custom Agent Studio</h2><button type="button" class="secondary" (click)="clear()">Reset custom agent draft</button></div>
 <p>Compose a reusable local diagnostic-agent definition from six fixed, read-only analyzers. This editor validates and exports a draft; it cannot install, execute or schedule an agent.</p>
 <label for="custom-agent-file">Import custom agent JSON (up to 4 KiB)</label>
 <input id="custom-agent-file" type="file" accept=".json,application/json" (change)="load($any($event.target))">
 <p class="muted">A successful import replaces this draft only. Do not enter sensitive information in names.</p>
 <label for="custom-name">Custom agent name</label>
 <input id="custom-name" type="text" maxlength="48" autocomplete="off" [value]="name()" (input)="editName($any($event.target).value)">
 <label for="custom-mode">Custom execution mode</label>
 <select id="custom-mode" [value]="mode()" (change)="editMode($any($event.target).value)">
 <option value="sequential">Sequential</option><option value="parallel">Parallel (read-only)</option>
 </select>
 <label for="custom-max">Maximum diagnostic steps (1–6)</label>
 <select id="custom-max" [value]="maxSteps()" (change)="editMax(+$any($event.target).value)">
 @for(limit of limits;track limit){<option [value]="limit">{{limit}}</option>}
 </select>
 <dl><div><dt>Declared capability</dt><dd>telemetry.read only</dd></div>
 <div><dt>Maximum sample count</dt><dd>2 retained samples</dd></div></dl>
 <p class="muted">The step count is a validation budget, not a CPU, memory or wall-clock limit. The analyzers are the same six fixed diagnostic types used by the collector. The definition cannot grant new capabilities.</p>
 <fieldset><legend>Custom agent diagnostic steps</legend>
 @for(item of choices;track item[0]){
 <label><input type="checkbox" [checked]="steps().includes(item[0])" [disabled]="!steps().includes(item[0])&&steps().length>=maxSteps()" (change)="toggle(item[0])">{{item[1]}}</label>
 }
 </fieldset>
 <p>Selected {{steps().length}} of {{maxSteps()}} permitted steps. Order:</p>
 <ol class="flow-order" aria-label="Custom agent order">
 @for(step of steps();track step;let i=$index){
 <li><span>{{i+1}}. {{step}}</span>
 <button type="button" class="secondary" [attr.aria-label]="'Move custom '+step+' earlier'" [disabled]="i===0" (click)="move(i,-1)">Earlier</button>
 <button type="button" class="secondary" [attr.aria-label]="'Move custom '+step+' later'" [disabled]="i===steps().length-1" (click)="move(i,1)">Later</button>
 </li>} @empty {<li>No steps selected.</li>}
 </ol>
 @if(!serialized()){<p>Enter a name (1–48 ASCII letters, digits, spaces, underscores or hyphens; no leading punctuation or trailing space) and select at least one step within the budget.</p>}
 @if(steps().length>maxSteps()){<p class="warning">The plan exceeds the step budget. Remove steps or raise the budget before exporting.</p>}
 <button type="button" class="secondary" [disabled]="!serialized()" (click)="download()">Export custom agent</button>
 @if(message()){<p role="status">{{message()}}</p>}
 <p>Review the exported file locally: <code>openveyra manage flow validate-agent openveyra-custom-agent.json</code>. This verifies the definition only; it does not grant permission to execute.</p>
 <p>To run it explicitly, use <code>openveyra manage flow run-agent openveyra-custom-agent.json INSTANCE_UUID PORT</code> with your trusted local collector’s JVM ID and port. The CLI prompts for its read credential.</p>
 <p>For a paused local schedule use <code>openveyra manage flow import-agent NAME INSTANCE_UUID MINUTES openveyra-custom-agent.json</code>. Confirm the schedule separately before resuming it.</p>
 <p class="muted">No prompts, tools, shell, network endpoints, JVM IDs or tokens are accepted. The draft is held in memory and cleared when leaving Agents or disconnecting. Nothing is sent to the collector.</p>
 </section>`
})
export class CustomAgentStudio implements OnDestroy{
 readonly choices=diagnosticSteps;
 readonly limits=[1,2,3,4,5,6];
 readonly name=signal('Custom diagnostics');
 readonly mode=signal<CustomAgentPlan['mode']>('sequential');
 readonly maxSteps=signal(6);
 readonly steps=signal<DiagnosticStep[]>([]);
 readonly message=signal('');
 readonly serialized=computed(()=>{
  try{return encodeCustomAgent(this.name(),this.mode(),this.steps(),this.maxSteps());}catch{return null;}
 });
 private request=0;
 private edited(){this.request++;this.message.set('');}
 clear(){this.edited();this.name.set('Custom diagnostics');this.mode.set('sequential');this.maxSteps.set(6);this.steps.set([]);}
 ngOnDestroy(){this.clear();}
 editName(name:string){this.edited();this.name.set(name);}
 editMode(mode:string){if(mode==='parallel'||mode==='sequential'){this.edited();this.mode.set(mode);}}
 editMax(max:number){if(this.limits.includes(max)){this.edited();this.maxSteps.set(max);}}
 toggle(step:DiagnosticStep){
  this.edited();const steps=this.steps();
  if(steps.includes(step))this.steps.set(steps.filter(s=>s!==step));
  else if(steps.length<this.maxSteps()&&this.choices.some(([id])=>id===step))this.steps.set([...steps,step]);
 }
 move(index:number,offset:number){
  const steps=[...this.steps()],target=index+offset;
  if(index>=0&&index<steps.length&&target>=0&&target<steps.length){
   this.edited();[steps[index],steps[target]]=[steps[target],steps[index]];this.steps.set(steps);
  }
 }
 async load(input:HTMLInputElement){
  const file=input.files?.[0];input.value='';if(!file)return;
  const request=++this.request;this.message.set('Validating custom agent definition…');
  try{
   if(file.size>MAX_CUSTOM_AGENT_BYTES)throw Error('Too large');
   const bytes=await file.arrayBuffer();
   if(request!==this.request)return;
   const plan=decodeCustomAgent(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes));
   this.name.set(plan.name);this.mode.set(plan.mode);this.maxSteps.set(plan.maxSteps);this.steps.set(plan.steps);
   this.message.set('Definition loaded for local editing. No agent was executed.');
  }catch{
   if(request===this.request)this.message.set('Custom agent definition refused. The previous draft is unchanged.');
  }
 }
 download(){
  const text=this.serialized();if(!text)return;
  const url=URL.createObjectURL(new Blob([text],{type:'application/json'}));
  try{const link=document.createElement('a');link.href=url;link.download='openveyra-custom-agent.json';link.click();}
  finally{setTimeout(()=>URL.revokeObjectURL(url),1000);}
  this.message.set('Custom agent definition exported. No agent was executed.');
 }
}
