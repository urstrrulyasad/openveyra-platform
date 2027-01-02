import {Component,computed,signal,OnDestroy} from '@angular/core';
import {offlineSignals,localAiProviders,offlineCommand,profileCommand,providerChoice,decodeProfileStatus,MAX_AI_STATUS_BYTES,profileReportCommand,decodeProfileCheck,MAX_AI_CHECK_BYTES,profileBackupCommand,profileRestoreCommand} from './local-ai';
import {decodeAiUsage,MAX_AI_USAGE_BYTES} from './ai-usage';
import type {AiUsageSnapshot} from './ai-usage';
import {decodeEvaluationComparison,decodePastedEvaluationComparison,evaluationCommands,evaluationProviders,MAX_AI_EVALUATION_BYTES,outcomeLabels,pairedLabels,pairedSlotCounts} from './ai-evaluation';
import type {EvaluationComparison} from './ai-evaluation';
import type {OfflineSignal,CheckSource} from './local-ai';
import {decodePastedTriageReport,decodeTriageReport,MAX_TRIAGE_REPORT_BYTES,triageGuidance,signalLabel,selectedReview,fallbackOfflineSelection} from './local-ai';
import type {AiTriageReport} from './local-ai';
import {recoveryHandoff,reviewRecovery,recoveryReviewLabels,profilePassphrasePlan,passphraseReviewReady,profileEnrollmentPlan,enrollmentReady,enrollmentVerified} from './local-ai';

@Component({
 selector:'ov-local-ai-review',
 template:`
 <section class="detail local-ai-review">
 <div class="section-head"><h2>Local AI review</h2><button type="button" class="secondary" (click)="clear()">Clear local AI selection</button></div>
 <p>Use the installed management CLI on the machine and OS user that owns the AI profile. This panel shows instructions and reads optional local usage, triage, evaluation comparison, profile status and check reports; it cannot launch a terminal, read profiles or contact a model.</p>
 <p class="muted">CLI policy is local to its process and may differ from the collector. The AI kill switch blocks offline signal review and profile checks. Banking Mode permits deterministic offline review but blocks external-provider profile checks.</p>
 <h3>Local usage snapshot</h3>
 <p>Run <code>openveyra manage ai usage --json</code> in your terminal. Choose only its redacted UTF-8 JSON output, not a profile or ledger. The file stays in this tab and is cleared on disconnect.</p>
 <label for="ai-usage-file">AI usage JSON (up to 1 KiB)</label>
 <input id="ai-usage-file" type="file" accept=".json,application/json" (change)="loadUsage($any($event.target))">
 @if(usageMessage()){<p role="status">{{usageMessage()}}</p>}
 @if(usage();as u){
 <h4>Daily attempts · {{u.utcDate}} UTC</h4>
 <p class="muted">This unauthenticated snapshot may be outdated. Attempts are not billing data or permission to call a provider.</p>
 <dl>
 <div><dt>External attempts</dt><dd>{{u.externalAttempts}}</dd></div>
 <div><dt>External daily limit</dt><dd>{{u.externalLimit}}</dd></div>
 <div><dt>External attempts remaining</dt><dd>{{u.remaining}}</dd></div>
 <div><dt>Local attempts</dt><dd>{{u.localAttempts}}</dd></div>
 </dl>
 <h4>Recent activity</h4>
 <p>Up to 64 events across days, not daily totals. Reserved means the outcome is unknown.</p>
 <dl>
 <div><dt>Completed</dt><dd>{{u.recentCompleted}}</dd></div>
 <div><dt>Fallback</dt><dd>{{u.recentFallback}}</dd></div>
 <div><dt>Reserved</dt><dd>{{u.recentReserved}}</dd></div>
 <div><dt>Denied</dt><dd>{{u.recentDenied}}</dd></div>
 <div><dt>Limit changes</dt><dd>{{u.recentLimitChanges}}</dd></div>
 </dl>
 }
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
 <h4>Review a redacted triage report</h4>
 @if(offline();as command){
 <div class="command-preview" role="region" aria-label="Offline JSON report command"><code>{{command}} --json</code></div>
 }
 <p>For offline review, save the JSON stdout from the command above or copy its single JSON line. Protected provider-backed triage needs an interactive terminal for the secret prompt: run an authorized triage with <code>--json</code> as its last option and copy only the resulting JSON line (not the prompt or other terminal output). Redirecting output may prevent the protected prompt from working. Exit 0 reports a result; exit 2 may report fallback or budget denial, or no report. Keep terminal errors separate. Do not retry a provider from a report.</p>
 <p class="muted">Import only the redacted CLI JSON, never a profile, key, model response, terminal log or telemetry. This report has no provider, host, model, timestamp or profile identity. It is unauthenticated and may be stale or fabricated; Studio does not verify current CLI policy, authorization or availability. Nothing runs automatically.</p>
 <label for="ai-triage-file">AI triage JSON (up to 4 KiB)</label>
 <input id="ai-triage-file" type="file" accept=".json,application/json" (change)="loadTriage($any($event.target))">
 <label for="ai-triage-paste">Paste a single redacted triage JSON line</label>
 <textarea id="ai-triage-paste" rows="1" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false"
        aria-describedby="ai-triage-paste-help" (paste)="pasteTriageClipboard($any($event))"
        (beforeinput)="beforeTriageInput($any($event))" (input)="pasteTriage($any($event))"></textarea>
 <p class="muted" id="ai-triage-paste-help">Paste once, without the line break. Supported paste events consume the clipboard without inserting raw text; the fallback input clears immediately. Only validated signal codes and mode remain for review. Do not paste credentials or a terminal transcript.</p>
 @if(triageMessage()){<p role="status">{{triageMessage()}}</p>}
 @if(triageReport();as report){
 <div class="section-head"><h5>{{triageCopy[report.mode].title}}</h5><button type="button" class="secondary" (click)="clearTriage()">Clear triage report</button></div>
 <p>{{triageCopy[report.mode].explanation}}</p>
 <p>{{report.orderedSignals.length}} reported observations; repeated signal codes are shown as separate entries.</p>
 @if(selection().length){
 <p role="status">{{triageMatchesSelection()?'Distinct signal codes match your current selection.':'Distinct signal codes differ from your current selection.'}} This compares codes only, not individual measurements, authorization or report origin.</p>
 } @else {<p class="muted">No current signal selection to compare. The imported report remains separate.</p>}
 <h5>{{triageCopy[report.mode].orderLabel}}</h5>
 <ol aria-label="Reported signal order">@for(id of report.orderedSignals;track $index){<li>{{signalName(id)}} ({{id}})</li>}</ol>
 @if(report.mode!=='MODEL_ORDERED'){
 <h5>Fixed offline review checklist</h5>
 <ol aria-label="Fixed offline review checklist">@for(step of reviewChecklist(report.orderedSignals);track step.id){<li><strong>{{signalName(step.id)}}:</strong> {{step.guidance}}</li>}</ol>
 <p class="muted">Each distinct signal appears once in this fixed local priority list. Guidance is built into Studio, not taken from the report. Check the observations on the maintenance host; do not treat this as a diagnosis.</p>
 }
 @if(fallbackSelection();as selected){
 <h5>Continue with deterministic offline rules</h5>
 <p>Prepare a new local CLI command with the {{selected.length}} distinct signal codes from this unsuccessful provider report. Repeated observations remain visible above. This replaces your current checkbox selection, not the imported report. The CLI kill switch still applies.</p>
 <button type="button" class="secondary" [disabled]="triageMatchesSelection()" (click)="useFallbackSignals()">Use reported signals for offline command</button>
 @if(triageMatchesSelection()){
 <p role="status">Your offline command now uses the distinct reported signals. Run it independently in your local terminal only if authorized; do not retry the provider.</p>
 <div class="command-preview" role="region" aria-label="Fallback offline command"><code>{{offline()}} --json</code></div>
 }
 }
 <p class="warning">No runtime action, provider call or retry is authorized by this report.</p>
 } @else {<p class="muted">No valid triage report loaded.</p>}
 <h3>Compare declared local AI evaluations</h3>
 <p>Use the terminal to generate a template and compare two independently retained evaluation files. Review only the resulting comparison JSON here, not the template, individual receipts, model files or private settings.</p>
 <div class="command-preview" role="region" aria-label="Evaluation comparison commands"><code>openveyra manage ai evaluation-template --json</code><br><code>openveyra manage ai compare-evaluations LEFT_ABSOLUTE_PATH RIGHT_ABSOLUTE_PATH --json</code><br><code>openveyra manage ai compare-evaluations LEFT_ABSOLUTE_PATH RIGHT_ABSOLUTE_PATH --same-model --json</code></div>
 <p>Use the original comparison when two distinct model digests are declared. Use the opt-in same-model repeat comparison for two separately retained suites of a single declared model, including when runtime or settings declarations have changed. Do not reuse the same file or copy runs to manufacture repeatability. Neither command verifies the actual model or performs any model call.</p>
 <label for="evaluation-provider">Local evaluation CLI provider</label>
 <select id="evaluation-provider" [value]="evaluationProvider()" (change)="chooseEvaluationProvider($any($event.target).value)">
 <option value="">Choose a loopback provider</option>
 @for(id of evaluationProviders;track id){<option [value]="id">{{id}}</option>}
 </select>
 @if(evaluationHandoff().length){
 <h4>Fixed synthetic evaluation runs</h4>
 <p>Run each command twice, separately, in your authorized local terminal. Preserve each observation order (including repeated signals) and the original redacted JSON line in the corresponding template run slot. The local CLI may prompt for credentials; enter those only in the terminal. If a run cannot return a receipt, record it as unavailable, not fallback. Keep an unexecuted run untested. No model or provider is contacted by Studio.</p>
 <ol aria-label="Local evaluation commands">
 @for(command of evaluationHandoff();track $index){<li><code>{{command}}</code></li>}
 </ol>
 }
 <label for="ai-evaluation-file">Evaluation comparison JSON (up to 4 KiB)</label>
 <input id="ai-evaluation-file" type="file" accept=".json,application/json" (change)="loadEvaluation($any($event.target))">
 <label for="ai-evaluation-paste">Paste a redacted evaluation comparison JSON line</label>
 <textarea id="ai-evaluation-paste" rows="1" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false"
  aria-describedby="ai-evaluation-paste-help" (paste)="pasteEvaluationClipboard($any($event))"
  (beforeinput)="beforeEvaluationInput($any($event))" (input)="evaluationInput($any($event))"></textarea>
 <p class="muted" id="ai-evaluation-paste-help">Paste only the single comparison JSON line. This input clears immediately; no raw file, profile, model configuration or terminal log should be pasted.</p>
 @if(evaluationMessage()){<p role="status">{{evaluationMessage()}}</p>}
 @if(evaluation();as evaluation){
 <div class="section-head"><h4>Declared evaluation comparison</h4><button type="button" class="secondary" (click)="clearEvaluation()">Clear evaluation comparison</button></div>
 <p class="warning">Unauthenticated declaration only. This does not establish real model identities, independent runs, ranking accuracy, policy compliance or model safety.</p>
 @if(evaluation.sameDeclaredModel){<h5>Same declared model · repeat comparison</h5>}
 @else{<h5>Distinct model digests declared</h5>}
 <dl>
 <div><dt>Declared provider</dt><dd>{{evaluation.sameDeclaredProvider?'Same':'Different'}}</dd></div>
 <div><dt>Declared runtime</dt><dd>{{evaluation.sameDeclaredRuntime?'Same':'Different'}}</dd></div>
 <div><dt>Declared settings</dt><dd>{{evaluation.sameDeclaredSettings?'Same':'Different'}}</dd></div>
 </dl>
 @if(!evaluation.sameDeclaredProvider||!evaluation.sameDeclaredRuntime||!evaluation.sameDeclaredSettings){
 <p class="warning">Declared conditions differ. {{evaluation.sameDeclaredModel?'Do not infer that a provider, runtime or settings change caused outcome differences.':'Do not attribute outcome differences to the models alone.'}}</p>
 }
 @for(side of evaluationSides;track side){
 <h5>{{side==='left'?'Left':'Right'}} · six declared run slots</h5>
 <dl>
 <div><dt>Valid model orders</dt><dd>{{evaluation[side].modelOrders}} / 6</dd></div>
 <div><dt>Expected order matches</dt><dd>{{evaluation[side].exactOrders}} / 6</dd></div>
 <div><dt>Provider fallbacks</dt><dd>{{evaluation[side].providerFallbacks}}</dd></div>
 <div><dt>Unavailable receipts</dt><dd>{{evaluation[side].unavailable}}</dd></div>
 <div><dt>Untested runs</dt><dd>{{evaluation[side].untested}}</dd></div>
 <div><dt>Identical model pairs</dt><dd>{{evaluation[side].identicalModelPairs}} / 3</dd></div>
 <div><dt>Double fallback pairs</dt><dd>{{evaluation[side].doubleFallbackPairs}} / 3</dd></div>
 </dl>
 <ol [attr.aria-label]="side+' scenario outcomes'">
 @for(pair of evaluation[side].outcomes;track $index){<li>Scenario {{$index+1}}: Run 1 · {{evaluationLabels[pair[0]]}}; Run 2 · {{evaluationLabels[pair[1]]}}</li>}
 </ol>
 }
 @if(evaluation.pairedSlots;as paired){
 <h5>Corresponding scenario/run slots across both files</h5>
 <dl>@for(item of evaluationPairCounts(paired);track item.code){<div><dt>{{item.label}}</dt><dd>{{item.count}} / 6</dd></div>}</dl>
 <ol aria-label="Paired scenario outcomes">
 @for(pair of paired;track $index){<li>Scenario {{$index+1}}: Run 1 · {{evaluationPairedLabels[pair[0]]}}; Run 2 · {{evaluationPairedLabels[pair[1]]}}</li>}
 </ol>
 <p class="muted">Corresponding run positions compare only redacted ordered signal codes. Identical orders may be incorrect; even repeated codes cannot identify individual observations. A slot with only one or no model order is not an order match or mismatch. The browser cannot verify independent files, actual model identity, timing, causal effects, reproducibility or qualification.</p>
 }
 <p class="muted">Expected order matches compare fixed synthetic priorities, not ground truth. Identical model pairs can repeat an incorrect order. Fallbacks are not correct rankings and their causes are unknown: unsupported output, timeout and policy denial cannot be distinguished by this summary. Unavailable means no usable receipt; untested means no observation. Nothing runs automatically.</p>
 } @else {<p class="muted">No valid evaluation comparison loaded.</p>}
 <h3>Check an encrypted local provider profile</h3>
 <label for="local-ai-provider">Local CLI profile provider</label>
 <select id="local-ai-provider" [value]="providerId()" (change)="choose($any($event.target).value)">
 <option value="">Choose a provider</option>
 @for(p of providers;track p.id){<option [value]="p.id">{{p.label}} ({{p.local?'loopback':'external'}})</option>}
 </select>
 @if(provider();as p){
 <h4>Review setup status</h4>
 <p>Run <code>openveyra manage ai status {{p.id}} --directory-state --json</code> locally. Choose only its redacted UTF-8 output for {{p.label}}, never a profile or key file. Local policy applies.</p>
 <label for="ai-status-file">Profile status JSON (up to 1 KiB)</label>
 <input id="ai-status-file" type="file" accept=".json,application/json" (change)="loadStatus($any($event.target))">
 @if(statusMessage()){<p role="status">{{statusMessage()}}</p>}
 @if(snapshot();as report){
 <p><strong>{{p.label}} · {{report.state}}</strong></p>
 <p>{{report.advice}}</p>
 @if(report.state==='BUSY_OR_INTERRUPTED'){<p class="warning">Active profile checks and maintenance refuse an observed configuration, key creation or publication interruption. Preserve the original protected files and markers; a separate backup can still be reviewed independently. A status observation is not a writer lock.</p>}
 <p>Directory observation: <strong>{{report.directoryState==='UNKNOWN'?'Inconclusive (older report)':report.directoryState}}</strong></p>
 <p class="muted">Unauthenticated metadata only. This snapshot may be outdated and cannot confirm credentials or availability.</p>
 }
 <h4>Verify profile contents</h4>
 @if(profile();as command){
 <div class="command-preview" role="region" aria-label="Profile check command"><code>{{command}}</code></div>
 }
 @if(p.host){<p>Replace CONFIGURED_DNS_HOST in your own terminal with the public DNS hostname already enrolled in your encrypted profile, not a URL. Do not enter it here.</p>}
 @if(!p.local){<p class="warning">This external-provider profile check is refused when local CLI Banking Mode is on (the default). Do not change a restricted installation's policy to run it.</p>}
 <p>The CLI prompts for your profile passphrase with terminal echo disabled. It checks local encrypted state and endpoint binding only; no request is made to the configured provider. A successful check does not establish model availability, API key validity or live qualification.</p>
 <h4>Create a verified encrypted backup</h4>
 @if(backupCommand();as command){
 <div class="command-preview" role="region" aria-label="Profile backup command"><code>{{command}}</code></div>
 <p>Run only in your local terminal after profile changes have stopped. Replace NEW_BACKUP_ROOT_ABSOLUTE_PATH with a new absolute directory outside the active profile tree, under an existing private parent. Quote paths with spaces. It saves a verified encrypted pair without overwriting or activating a profile. Never enter paths or passphrases here. Select Backup below to review its success JSON.</p>
 }
 @if(!backupCommand()){<p class="muted">Backup command withheld for a missing, incomplete, interrupted or unfinished new-profile review; preserve evidence and recheck a complete idle profile locally.</p>}
 <h4>Restore a wholly missing profile</h4>
 @if(restoreCommand();as command){
 <div class="command-preview" role="region" aria-label="Profile restore command"><code>{{command}}</code></div>
 <p>Use only if the active provider directory is entirely missing, after excluding other profile writers. Recheck an ABSENT and MISSING directory-status report before proceeding. Substitute the absolute private backup root in your local terminal; never enter paths or passphrases here. The CLI refuses existing directories, even empty or interrupted ones, and authenticates the copied encrypted pair. No provider is contacted. Select Active below to review its success JSON.</p>
 }
 @if(!restoreCommand()){<p class="muted">A restore command is shown only with a new ABSENT and MISSING directory-status observation outside another guided profile review.</p>}
 <h4>Review a local verification report</h4>
 <label for="ai-check-source">Profile check source</label>
 <select id="ai-check-source" [value]="checkSource()" (change)="chooseSource($any($event.target).value)">
 <option value="ACTIVE">Active profile</option><option value="BACKUP">Separate backup</option>
 </select>
 @if(reportCommand();as command){
 <div class="command-preview" role="region" aria-label="Profile report command"><code>{{command}}</code></div>
 }
 @if(checkSource()==='BACKUP'){
 <p>Replace BACKUP_ROOT_ABSOLUTE_PATH in your own terminal with an absolute private backup root outside the active profile tree, containing the selected provider subdirectory. Quote paths with spaces. Do not enter paths here. Checking a backup never restores or activates it.</p>
 }
 <p>Only after a successful exit, save the redacted JSON output from the terminal to a file. This report identifies a provider and active or backup scope, not an exact backup, path or resource host.</p>
 <label for="ai-check-file">Profile check JSON (up to 1 KiB)</label>
 <input id="ai-check-file" type="file" accept=".json,application/json" (change)="loadCheck($any($event.target))">
 @if(checkMessage()){<p role="status">{{checkMessage()}}</p>}
 @if(checkReport();as report){
 <p><strong>{{p.label}} · {{report.source==='BACKUP'?'Backup':'Active'}} local verification reported</strong></p>
 <p class="muted">This unauthenticated report may be stale or fabricated. It does not prove this is the intended backup, current profile, accepted API key or available model. Nothing was verified by this browser, restored or activated.</p>
 }
 @if(p.local){
 <h4>Guided first-time local profile enrollment</h4>
 <p>Create an encrypted profile for an explicitly chosen loopback model without contacting its server. If you intend to recover an existing profile, use a separate verified backup and the recovery guide instead. New enrollment does not restore prior settings or prove model availability.</p>
 @switch(enrollmentPhase()){
 @case('NONE'){
 <p class="muted">A detailed ABSENT and MISSING status is required, outside another guided profile operation. Older, present, incomplete or interrupted observations are not enrollment candidates.</p>
 <button type="button" class="secondary" [disabled]="!enrollmentCandidate()" (click)="prepareEnrollment()">Prepare new local profile</button>
 }
 @case('PREPARED'){
 @if(enrollmentPlan();as plan){
 <div class="command-preview" role="region" aria-label="New local profile handoff">
 <p>In the intended original OS account, first recheck <code>{{plan[0]}}</code>. Confirm no prior profile or intended backup needs recovery, and exclude other writers. The untrusted observation cannot prove the directory is still missing or that this is the same account or installation.</p>
 @if(enrollmentCandidate()){
 <p><code>{{plan[1]}}</code></p>
 <p>Replace LOCAL_MODEL_NAME in the terminal with the exact model identifier you independently selected for the fixed loopback provider. The reserved placeholder is refused by the CLI. Do not enter model IDs, passphrases, paths, or endpoints in Studio. The terminal prompts for a new 12–4096 character profile passphrase twice with echo disabled, never an API key for a loopback profile.</p>
 <p class="warning">The create-only command refuses an observed existing provider directory, including an empty one, or an unresolved writer marker. It authenticates the staged encrypted pair before publication. Use a private profile directory and exclusive maintenance; non-cooperating same-account filesystem races are outside this protection. Never use the older configure command or delete evidence to bypass a refusal. Local policy and the AI kill switch still apply.</p>
 } @else{
 <p role="status">Enrollment command withheld: a detailed ABSENT and MISSING report is required. Preserve existing or interrupted evidence; stop and recheck locally.</p>
 }
 <button type="button" class="secondary" (click)="beginEnrollmentReview()">Review fresh setup reports</button>
 <p>This clears previous observations and changes the review scope; it does not run, confirm or authorize setup.</p>
 </div>
 }
 }
 @case('AFTER'){
 @if(enrollmentPlan();as plan){
 <div class="command-preview" role="region" aria-label="Post-enrollment checks">
 <p>After an independent terminal operation, obtain fresh observations in the intended local account:</p>
 <ol><li><code>{{plan[0]}}</code></li><li><code>{{plan[2]}}</code></li></ol>
 <p>Import a detailed status and ACTIVE verification report above.</p>
 @if(enrollmentOutcome()){
 <h5>Reported present and locally verified after setup review</h5>
 <p>These unauthenticated observations do not prove a new profile was created or identify its model, account, credentials, provenance or availability. After independent verification, keep a separate encrypted backup with its passphrase retained privately: <code>{{plan[3]}}</code>.</p>
 } @else{
 <p role="status">Fresh detailed present status and ACTIVE verification are required. Preserve any interrupted or incomplete evidence; do not assume setup succeeded.</p>
 }
 </div>
 }
 }
 }
 @if(enrollmentPhase()!=='NONE'){<button type="button" class="secondary" (click)="clearEnrollment()">Clear new profile review</button>}
 <h4>Guided offline profile recovery</h4>
 <p>Review a missing-profile status and a separately authenticated backup before preparing a local recovery handoff. The reports identify only a provider and scope, not the same machine, backup or authenticated bytes. This guide does not authorize a restore.</p>
 @if(recoveryPhase()==='NONE'){
 <p class="muted">Prepare only after importing a directory-status report with ABSENT and MISSING and a BACKUP verification above, outside another guided profile review. Interrupted, incomplete or present status is not a restore candidate.</p>
 <button type="button" class="secondary" [disabled]="!recoveryCandidate()" (click)="prepareRecovery()">Prepare offline recovery handoff</button>
 } @else if(recoveryPhase()==='PREPARED'){
 @if(recoveryPlan();as plan){
 <div class="command-preview" role="region" aria-label="Offline profile recovery handoff">
 <ol>
 <li>Recheck the selected profile locally: <code>{{plan[0]}}</code></li>
 <li>Authenticate the intended separate encrypted backup with <code>{{plan[1]}}</code></li>
 <li>Only if the whole active provider directory is missing and no other profile writer or unresolved publication marker exists, manually run <code>{{plan[2]}}</code></li>
 </ol>
 <p class="warning">An ABSENT and MISSING report is a point-in-time observation, not a lock or permission to restore. Preserve every existing directory or interrupted marker. Verify the original OS account, intended backup and private parent directory, stop other writers, and stop on any CLI refusal. Substitute the same absolute backup root in your own terminal only.</p>
 <button type="button" class="secondary" (click)="beginRecoveryReview()">Review fresh post-recovery reports</button>
 <p>This button clears the previous reports and changes the review scope, not profile state. A restore is never executed here.</p>
 </div>
 }
 } @else if(recoveryPhase()==='AFTER'){
 @if(recoveryPlan();as plan){
 <div class="command-preview" role="region" aria-label="Post-recovery checks">
 <p>After your independent terminal operation, obtain new observations from the same local account.</p>
 <ol><li><code>{{plan[3]}}</code></li><li><code>{{plan[4]}}</code></li></ol>
 <p>Import the fresh status and ACTIVE verification output above.</p>
 @if(recoveryOutcome()==='REPORTED'){<h5>{{recoveryLabels.REPORTED}}</h5>}
 @else {<p role="status">{{recoveryLabels[recoveryOutcome()]}}</p>}
 <p class="muted">Even matching fresh-looking reports are unauthenticated. An ACTIVE check is not proof of a restore, that the intended backup was used, credential validity, or model availability. No provider is invoked or retry authorized.</p>
 </div>
 }
 }
 @if(recoveryPhase()!=='NONE'){<button type="button" class="secondary" (click)="clearRecovery()">Clear offline recovery review</button>}
 <h4>Guided local profile passphrase change</h4>
 <p>This changes only the passphrase protecting the existing master key, not the provider credential or underlying key. The terminal prompts for the current passphrase and a different new passphrase twice (12–4096 characters); Studio never asks for any passphrase or accepts terminal output containing secrets. Local policy, including the AI kill switch, still applies.</p>
 @switch(rotationPhase()){
 @case('NONE'){
 <p class="muted">Start only with a detailed status reporting both files and an existing directory, plus an ACTIVE verification of the intended local profile. Resolve incomplete, missing or interrupted state first.</p>
 <button type="button" class="secondary" [disabled]="!rotationCandidate()" (click)="prepareRotation()">Prepare local passphrase change</button>
 }
 @case('BACKUP'){
 @if(rotationPlan();as plan){
 <div class="command-preview" role="region" aria-label="Passphrase change backup review">
 <p>Keep the existing profile and its passphrase recoverable. In the original OS account, exclude other profile writers before running any command. Use a new separate private backup root, replacing placeholders locally:</p>
 <ol><li>Recheck setup status: <code>{{plan[0]}}</code></li>
 @if(snapshot()?.state==='PRESENT_UNVERIFIED'&&snapshot()?.directoryState==='PRESENT'){
 <li>Create a verified encrypted backup: <code>{{plan[1]}}</code></li>
 } @else {
 <li>Backup command withheld until a fresh detailed present-directory status is reviewed.</li>
 }
 <li>Independently check the retained backup: <code>{{plan[2]}}</code></li></ol>
 <p>Use the same intended backup root for its verification, with the current passphrase. Import a fresh status and BACKUP check report above. Its provider and scope are reported values only: the browser cannot establish that this is the same provider profile, machine, path, backup or current observation.</p>
 @if(rotationBackupReady()){
 <div role="region" aria-label="Passphrase change terminal command">
 <p class="warning">Before proceeding, recheck the detailed status and active profile locally, confirm the intended backup is recoverable and keep its passphrase separately. Stop if any writer or interrupted marker exists or any command refuses. Never change policy to proceed.</p>
 <code>{{plan[3]}}</code>
 <p>Run this command independently in the profile owner's local terminal only. The CLI rewraps the existing key; it does not verify the whole vault or return a JSON change receipt. The retained backup and old protected key copies may still be unlocked with the old passphrase. Do not delete them to resolve a refusal, or treat this as provider-key rotation.</p>
 <button type="button" class="secondary" (click)="beginRotationReview()">Review fresh post-change reports</button>
 <p>This button clears all prior observations and changes the review scope; it does not run or attest a command.</p>
 </div>
 } @else{
 <p role="status">Passphrase change command withheld. A detailed present-directory status and BACKUP verification are required; preserve and investigate conflicts locally.</p>
 }
 </div>
 }
 }
 @case('AFTER'){
 @if(rotationPlan();as plan){
 <div class="command-preview" role="region" aria-label="Post-passphrase change checks">
 <p>After your independent terminal operation, collect fresh status and ACTIVE verification using the new passphrase in the original OS account:</p>
 <ol><li><code>{{plan[0]}}</code></li><li><code>{{plan[4]}}</code></li></ol>
 <p>Import the fresh status and ACTIVE check JSON above.</p>
 @if(rotationCandidate()){
 <h5>Reported present and locally verified after change review</h5>
 <p>These reports do not prove passphrase change occurred, which passphrase was used, matching profile identity, or provider availability. After verifying independently, create a new protected backup for the new passphrase; manage old key copies under your own secure retention policy.</p>
 <code>{{plan[1]}}</code>
 } @else{
 <p role="status">Fresh detailed present status and ACTIVE verification are required. Preserve any incomplete or interrupted evidence. Do not assume a change occurred.</p>
 }
 </div>
 }
 }
 }
 @if(rotationPhase()!=='NONE'){<button type="button" class="secondary" (click)="clearRotation()">Clear passphrase change review</button>}
 }
 } @else {<p class="muted">Choose a supported catalog provider to see its local check command.</p>}
 <p class="muted">This browser never accepts passphrases, API keys, prompts, profile files, paths or hostnames. Selections stay in memory and clear upon leaving AI Providers or disconnecting.</p>
 </section>`
})
export class LocalAiReview implements OnDestroy{
 readonly signals=offlineSignals;readonly providers=localAiProviders;
 readonly selection=signal<OfflineSignal[]>([]);
 readonly providerId=signal('');
 readonly offline=computed(()=>offlineCommand(this.selection()));
 readonly provider=computed(()=>providerChoice(this.providerId()));
 readonly profile=computed(()=>profileCommand(this.providerId()));
 readonly backupCommand=computed(()=>((this.enrollmentPhase()!=='NONE'&&!this.enrollmentOutcome())||(this.snapshot()&&this.snapshot()?.state!=='PRESENT_UNVERIFIED'))?null:profileBackupCommand(this.providerId()));
 readonly restoreCommand=computed(()=>this.enrollmentPhase()==='NONE'&&this.rotationPhase()==='NONE'&&this.snapshot()?.state==='ABSENT'&&this.snapshot()?.directoryState==='MISSING'?profileRestoreCommand(this.providerId()):null);
 toggle(id:OfflineSignal){
  if(!this.signals.some(([known])=>known===id))return;
  this.selection.update(items=>items.includes(id)?items.filter(x=>x!==id):[...items,id]);
 }
 readonly triageReport=signal<AiTriageReport|null>(null);readonly triageMessage=signal('');
 readonly triageCopy=triageGuidance;readonly signalName=signalLabel;readonly reviewChecklist=selectedReview;
 readonly fallbackSelection=computed(()=>fallbackOfflineSelection(this.triageReport()));
 useFallbackSignals(){const selected=this.fallbackSelection();if(selected)this.selection.set(selected);}
 readonly triageMatchesSelection=computed(()=>{
  const report=this.triageReport(),selected=this.selection();
  if(!report||!selected.length)return false;
  const distinct=new Set(report.orderedSignals);
  return distinct.size===selected.length&&selected.every(id=>distinct.has(id));
 });
 private triageRequest=0;
 clearTriage(){this.triageRequest++;this.triageReport.set(null);this.triageMessage.set('');}
 private reviewTriageLine(text:string){
  this.clearTriage();
  try{
   this.triageReport.set(decodePastedTriageReport(text));
   this.triageMessage.set('Local triage report loaded.');
  }catch{
   this.triageMessage.set('Triage report refused. Paste only the single redacted JSON line.');
  }
 }
 pasteTriageClipboard(event:ClipboardEvent){
  // Consume supported clipboard events without ever inserting raw text.
  if(event.clipboardData){event.preventDefault();this.reviewTriageLine(event.clipboardData.getData('text/plain'));}
 }
 beforeTriageInput(event:InputEvent){
  if(event.data!==null&&event.cancelable){event.preventDefault();this.reviewTriageLine(event.data);}
 }
 pasteTriage(event:InputEvent){
  const input=event.target as HTMLTextAreaElement,text=input.value;input.value='';
  this.reviewTriageLine(event.data!==null&&/[\r\n]/.test(event.data)?event.data:text);
 }
 async loadTriage(input:HTMLInputElement){
  const file=input.files?.[0];input.value='';if(!file)return;
  this.clearTriage();const id=this.triageRequest;this.triageMessage.set('Reading triage report…');
  try{
   if(file.size>MAX_TRIAGE_REPORT_BYTES)throw Error('Too large');
   const bytes=await file.arrayBuffer();
   if(id!==this.triageRequest)return;
   if(bytes.byteLength>MAX_TRIAGE_REPORT_BYTES)throw Error('Too large');
   this.triageReport.set(decodeTriageReport(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes)));
   this.triageMessage.set('Local triage report loaded.');
  }catch{
   if(id===this.triageRequest)this.triageMessage.set('Triage report refused. Choose the redacted UTF-8 JSON from the local offline or triage command.');
  }
 }
 readonly recoveryPhase=signal<'NONE'|'PREPARED'|'AFTER'>('NONE');
 readonly recoveryPlan=signal<readonly string[]|null>(null);
 readonly recoveryCandidate=computed(()=>this.enrollmentPhase()==='NONE'&&this.rotationPhase()==='NONE'?recoveryHandoff(this.providerId(),this.snapshot(),this.checkReport()):null);
 readonly recoveryOutcome=computed(()=>reviewRecovery(this.snapshot(),this.checkReport()));
 readonly recoveryLabels=recoveryReviewLabels;
 private invalidateRecovery(){this.recoveryPhase.set('NONE');this.recoveryPlan.set(null);}
 private clearProfileObservations(){
  this.statusRequest++;this.snapshot.set(null);this.statusMessage.set('');
  this.checkRequest++;this.checkReport.set(null);this.checkMessage.set('');this.checkSource.set('ACTIVE');
 }
 clearRecovery(){this.invalidateRecovery();this.invalidateRotation();this.invalidateEnrollment();this.clearProfileObservations();}
 prepareRecovery(){const plan=this.recoveryCandidate();this.invalidateRecovery();if(plan){this.invalidateRotation();this.recoveryPlan.set(plan);this.recoveryPhase.set('PREPARED');}}
 beginRecoveryReview(){
  if(this.recoveryPhase()!=='PREPARED'||!this.recoveryCandidate()||!this.recoveryPlan())return;
  this.clearProfileObservations();this.recoveryPhase.set('AFTER');
 }
 readonly rotationPhase=signal<'NONE'|'BACKUP'|'AFTER'>('NONE');
 readonly rotationPlan=computed(()=>profilePassphrasePlan(this.providerId()));
 readonly rotationCandidate=computed(()=>this.enrollmentPhase()==='NONE'&&passphraseReviewReady(this.providerId(),this.snapshot(),this.checkReport(),'ACTIVE'));
 readonly rotationBackupReady=computed(()=>passphraseReviewReady(this.providerId(),this.snapshot(),this.checkReport(),'BACKUP'));
 private invalidateRotation(){this.rotationPhase.set('NONE');}
 clearRotation(){this.invalidateRotation();this.invalidateRecovery();this.invalidateEnrollment();this.clearProfileObservations();}
 prepareRotation(){
  if(!this.rotationCandidate())return;
  this.invalidateRecovery();this.clearProfileObservations();this.checkSource.set('BACKUP');
  this.rotationPhase.set('BACKUP');
 }
 beginRotationReview(){
  if(this.rotationPhase()!=='BACKUP'||!this.rotationBackupReady())return;
  this.clearProfileObservations();this.rotationPhase.set('AFTER');
 }
 readonly enrollmentPhase=signal<'NONE'|'PREPARED'|'AFTER'>('NONE');
 readonly enrollmentPlan=computed(()=>profileEnrollmentPlan(this.providerId()));
 readonly enrollmentCandidate=computed(()=>this.rotationPhase()==='NONE'&&this.recoveryPhase()==='NONE'&&enrollmentReady(this.providerId(),this.snapshot()));
 readonly enrollmentOutcome=computed(()=>this.enrollmentPhase()==='AFTER'&&enrollmentVerified(this.providerId(),this.snapshot(),this.checkReport()));
 private invalidateEnrollment(){this.enrollmentPhase.set('NONE');}
 clearEnrollment(){this.invalidateEnrollment();this.invalidateRecovery();this.invalidateRotation();this.clearProfileObservations();}
 prepareEnrollment(){
  if(!this.enrollmentCandidate()||this.enrollmentPhase()!=='NONE')return;
  this.invalidateRecovery();this.invalidateRotation();
  this.checkRequest++;this.checkReport.set(null);this.checkMessage.set('');this.checkSource.set('ACTIVE');
  this.enrollmentPhase.set('PREPARED');
 }
 beginEnrollmentReview(){
  if(this.enrollmentPhase()!=='PREPARED')return;
  this.clearProfileObservations();this.enrollmentPhase.set('AFTER');
 }
 readonly snapshot=signal<ReturnType<typeof decodeProfileStatus>|null>(null);
 readonly statusMessage=signal('');
 private statusRequest=0;
 async loadStatus(input:HTMLInputElement){
  const file=input.files?.[0];input.value='';if(!file)return;
  if(this.recoveryPhase()==='PREPARED')this.invalidateRecovery();
  const id=++this.statusRequest;
  this.snapshot.set(null);this.statusMessage.set('Reading profile status…');
  try{
   if(file.size>MAX_AI_STATUS_BYTES)throw Error('Too large');
   const bytes=await file.arrayBuffer();
   if(id!==this.statusRequest)return;
   if(bytes.byteLength>MAX_AI_STATUS_BYTES)throw Error('Too large');
   this.snapshot.set(decodeProfileStatus(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes),this.providerId()));
   this.statusMessage.set('Profile status loaded.');
  }catch{
   if(id===this.statusRequest)this.statusMessage.set('Profile status refused. Choose the CLI status JSON for the selected provider.');
  }
 }
 readonly checkSource=signal<CheckSource>('ACTIVE');
 readonly reportCommand=computed(()=>profileReportCommand(this.providerId(),this.checkSource()));
 readonly checkReport=signal<ReturnType<typeof decodeProfileCheck>|null>(null);
 readonly checkMessage=signal('');
 private checkRequest=0;
 chooseSource(source:string){
  this.invalidateRecovery();this.invalidateRotation();this.invalidateEnrollment();this.checkRequest++;this.checkReport.set(null);this.checkMessage.set('');
  this.checkSource.set(source==='BACKUP'?'BACKUP':'ACTIVE');
 }
 async loadCheck(input:HTMLInputElement){
  const file=input.files?.[0];input.value='';if(!file)return;
  if(this.recoveryPhase()==='PREPARED')this.invalidateRecovery();
  const id=++this.checkRequest;
  this.checkReport.set(null);this.checkMessage.set('Reading profile check…');
  try{
   if(file.size>MAX_AI_CHECK_BYTES)throw Error('Too large');
   const bytes=await file.arrayBuffer();
   if(id!==this.checkRequest)return;
   if(bytes.byteLength>MAX_AI_CHECK_BYTES)throw Error('Too large');
   this.checkReport.set(decodeProfileCheck(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes),this.providerId(),this.checkSource()));
   this.checkMessage.set('Profile check report loaded.');
  }catch{
   if(id===this.checkRequest)this.checkMessage.set('Profile check refused. Choose CLI check JSON for the selected provider and source.');
  }
 }
 choose(id:string){
  this.chooseSource('ACTIVE');
  this.statusRequest++;this.snapshot.set(null);this.statusMessage.set('');
  this.providerId.set(providerChoice(id)?.id??'');}
 readonly usage=signal<AiUsageSnapshot|null>(null);
 readonly usageMessage=signal('');
 private request=0;
 async loadUsage(input:HTMLInputElement){
  const file=input.files?.[0];input.value='';if(!file)return;
  const id=++this.request;
  this.usage.set(null);this.usageMessage.set('Reading usage report…');
  try{
   if(file.size>MAX_AI_USAGE_BYTES)throw Error('Too large');
   const bytes=await file.arrayBuffer();
   if(id!==this.request)return;
   this.usage.set(decodeAiUsage(new TextDecoder('utf-8',{fatal:true}).decode(bytes)));
   this.usageMessage.set('Local usage snapshot loaded.');
  }catch{
   if(id===this.request)this.usageMessage.set('Usage report refused. Choose the redacted JSON from the CLI usage command.');
  }
 }
 readonly evaluationProviders=evaluationProviders;
 readonly evaluationProvider=signal('');
 readonly evaluationHandoff=computed(()=>evaluationCommands(this.evaluationProvider()));
 chooseEvaluationProvider(id:string){this.evaluationProvider.set(evaluationCommands(id).length?id:'');}
 readonly evaluation=signal<EvaluationComparison|null>(null);
 readonly evaluationMessage=signal('');
 readonly evaluationSides=['left','right'] as const;
 readonly evaluationLabels=outcomeLabels;
 readonly evaluationPairedLabels=pairedLabels;readonly evaluationPairCounts=pairedSlotCounts;
 private evaluationRequest=0;
 clearEvaluation(){this.evaluationRequest++;this.evaluation.set(null);this.evaluationMessage.set('');}
 private reviewEvaluationLine(text:string){
  this.clearEvaluation();
  try{
   this.evaluation.set(decodePastedEvaluationComparison(text));
   this.evaluationMessage.set('Local evaluation comparison loaded.');
  }catch{this.evaluationMessage.set('Evaluation comparison refused. Paste only the redacted compare-evaluations JSON line.');}
 }
 pasteEvaluationClipboard(event:ClipboardEvent){
  // Consume the clipboard before inserting any text when supported.
  if(event.clipboardData){event.preventDefault();this.reviewEvaluationLine(event.clipboardData.getData('text/plain'));}
 }
 beforeEvaluationInput(event:InputEvent){
  if(event.data!==null && event.cancelable){event.preventDefault();this.reviewEvaluationLine(event.data);}
 }
 evaluationInput(event:InputEvent){
  const input=event.target as HTMLTextAreaElement,text=input.value;input.value='';
  this.reviewEvaluationLine(event.data!==null&&/[\r\n]/.test(event.data)?event.data:text);
 }
 async loadEvaluation(input:HTMLInputElement){
  const file=input.files?.[0];input.value='';if(!file)return;
  this.clearEvaluation();const id=this.evaluationRequest;this.evaluationMessage.set('Reading evaluation comparison…');
  try{
   if(file.size>MAX_AI_EVALUATION_BYTES)throw Error('Too large');
   const bytes=await file.arrayBuffer();
   if(id!==this.evaluationRequest)return;
   if(bytes.byteLength>MAX_AI_EVALUATION_BYTES)throw Error('Too large');
   this.evaluation.set(decodeEvaluationComparison(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes)));
   this.evaluationMessage.set('Local evaluation comparison loaded.');
  }catch{
   if(id===this.evaluationRequest)this.evaluationMessage.set('Evaluation comparison refused. Choose only the redacted compare-evaluations JSON.');
  }
 }
 clear(){this.clearEvaluation();this.evaluationProvider.set('');this.request++;this.usage.set(null);this.usageMessage.set('');this.clearTriage();this.selection.set([]);this.choose('');}
 ngOnDestroy(){this.clear();}
}
