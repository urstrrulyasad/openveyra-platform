import {Component,computed,signal,OnDestroy} from '@angular/core';
import {offlineSignals,localAiProviders,offlineCommand,profileCommand,providerChoice} from './local-ai';
import type {OfflineSignal} from './local-ai';

@Component({
 selector:'ov-local-ai-review',
 template:`
 <section class="detail local-ai-review">
 <div class="section-head"><h2>Local AI review</h2><button type="button" class="secondary" (click)="clear()">Clear local AI selection</button></div>
 <p>Use the installed management CLI on the machine and OS user that owns the AI profile. This panel displays command instructions only; it cannot launch a terminal, read profiles or contact a model.</p>
 <p class="muted">CLI policy is local to its process and may differ from the collector. The AI kill switch blocks both commands. Banking Mode permits deterministic offline review but blocks external-provider profile checks.</p>
 <h3>Deterministic offline signal review</h3>
 <p>Select one to nine known signals. This is an operator-selected checklist, not live fleet evidence, a measured risk score or a model response. No signal values or application identifiers are included.</p>
 <fieldset><legend>Offline diagnostic signals</legend>
 @for(item of signals;track item[0]){
 <label><input type="checkbox" [checked]="selection().includes(item[0])" (change)="toggle(item[0])">{{item[1]}}</label>
 }
 </fieldset>
 <p>{{selection().length}} of 9 signals selected.</p>
 @if(offline();as command){
 <div class="command-preview" role="region" aria-label="Offline review command"><code>{{command}}</code></div>
 <p>Run this command yourself in the local CLI to get a deterministic advisory order. It requires no provider profile or model server and makes no model call.</p>
 } @else {<p class="muted">Select at least one signal to see the offline review command.</p>}
 <h3>Check an encrypted local provider profile</h3>
 <label for="local-ai-provider">Local CLI profile provider</label>
 <select id="local-ai-provider" [value]="providerId()" (change)="choose($any($event.target).value)">
 <option value="">Choose a provider</option>
 @for(p of providers;track p.id){<option [value]="p.id">{{p.label}} ({{p.local?'loopback':'external'}})</option>}
 </select>
 @if(provider();as p){
 @if(profile();as command){
 <div class="command-preview" role="region" aria-label="Profile check command"><code>{{command}}</code></div>
 }
 @if(p.host){<p>Replace CONFIGURED_DNS_HOST in your own terminal with the public DNS hostname already enrolled in your encrypted profile, not a URL. Do not enter it here.</p>}
 @if(!p.local){<p class="warning">This external-provider profile check is refused when local CLI Banking Mode is on (the default). Do not change a restricted installation's policy to run it.</p>}
 <p>The CLI prompts for your profile passphrase with terminal echo disabled. It checks local encrypted state and endpoint binding only; no request is made to the configured provider. A successful check does not establish model availability, API key validity or live qualification.</p>
 } @else {<p class="muted">Choose a supported catalog provider to see its local check command.</p>}
 <p class="muted">This browser never accepts passphrases, API keys, prompts, profile files or hostnames. Selections stay in memory and clear upon leaving AI Providers or disconnecting.</p>
 </section>`
})
export class LocalAiReview implements OnDestroy{
 readonly signals=offlineSignals;readonly providers=localAiProviders;
 readonly selection=signal<OfflineSignal[]>([]);
 readonly providerId=signal('');
 readonly offline=computed(()=>offlineCommand(this.selection()));
 readonly provider=computed(()=>providerChoice(this.providerId()));
 readonly profile=computed(()=>profileCommand(this.providerId()));
 toggle(id:OfflineSignal){
  if(!this.signals.some(([known])=>known===id))return;
  this.selection.update(items=>items.includes(id)?items.filter(x=>x!==id):[...items,id]);
 }
 choose(id:string){this.providerId.set(providerChoice(id)?.id??'');}
 clear(){this.selection.set([]);this.providerId.set('');}
 ngOnDestroy(){this.clear();}
}
