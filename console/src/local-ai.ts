// Static allowlists mirror LocalAiCommand.SIGNALS and ProviderCatalog / ResourceEndpoint.
// Never construct a terminal command from collector responses, model output or arbitrary text.
export const offlineSignals=[
 ['heap_pressure','Heap pressure'],
 ['deadlock','Deadlock'],
 ['thread_pressure','Thread pressure'],
 ['cpu_saturation','CPU saturation'],
 ['high_gc','High GC activity'],
 ['allocation_pressure','Allocation pressure'],
 ['latency_regression','Latency regression'],
 ['pool_pressure','Pool pressure'],
 ['vulnerability_review','Vulnerability review']
] as const;
export type OfflineSignal=typeof offlineSignals[number][0];
export const localAiProviders=[
 {id:'ollama',label:'Ollama',local:true,host:false},
 {id:'lm-studio',label:'LM Studio',local:true,host:false},
 {id:'llama-cpp',label:'llama.cpp',local:true,host:false},
 {id:'openai',label:'OpenAI',local:false,host:false},
 {id:'anthropic',label:'Anthropic',local:false,host:false},
 {id:'gemini',label:'Gemini',local:false,host:false},
 {id:'deepseek',label:'DeepSeek',local:false,host:false},
 {id:'xai',label:'xAI',local:false,host:false},
 {id:'mistral',label:'Mistral',local:false,host:false},
 {id:'groq',label:'Groq',local:false,host:false},
 {id:'openrouter',label:'OpenRouter',local:false,host:false},
 {id:'azure-openai',label:'Azure OpenAI',local:false,host:true},
 {id:'aws-bedrock',label:'AWS Bedrock Mantle',local:false,host:true},
 {id:'custom-openai-compatible',label:'Compatible HTTPS profile',local:false,host:true}
] as const;
export type LocalAiProvider=typeof localAiProviders[number];
export function providerChoice(id:unknown):LocalAiProvider|undefined{
 return localAiProviders.find(p=>p.id===id);
}
export function offlineCommand(selected:readonly unknown[]):string|null{
 if(!Array.isArray(selected)||selected.length<1||selected.length>offlineSignals.length||new Set(selected).size!==selected.length||
    !selected.every(item=>offlineSignals.some(([id])=>id===item)))return null;
 // Use the fixed catalog order, not workflow priority. CLI decides priority.
 return 'openveyra manage ai offline '+offlineSignals.filter(([id])=>selected.includes(id)).map(([id])=>id).join(',');
}
export function profileCommand(id:unknown):string|null{
 const p=providerChoice(id);
 if(!p)return null;
 // Placeholder is intentionally not a valid DNS hostname. The operator substitutes
 // their already-configured DNS host locally; this UI never sees it or credentials.
 return 'openveyra manage ai check '+p.id+(p.host?' --host CONFIGURED_DNS_HOST':'');
}

export const MAX_AI_STATUS_BYTES=1024;
const profileAdvice={
 ABSENT:'No profile files found. Confirm the OS account before configuring a new profile.',
 INCOMPLETE:'Only one file was found. Preserve the directory and review a matching key and vault backup.',
 BUSY_OR_INTERRUPTED:'Wait for any configuration, key creation, passphrase change or publication writer to finish, then retry status. If the marker remains, preserve the directory for local recovery. Do not delete the marker.',
 PRESENT_UNVERIFIED:'Both files were found. Run the profile check locally to verify their contents.'
} as const;
type ProfileState=keyof typeof profileAdvice;

export function decodeProfileStatus(text:string,selected:unknown){
 // Both version 1 reports emit flat objects without escapes or colons in values.
 // Reject duplicate keys and noncanonical version tokens before JSON.parse normalizes them.
 const provider=providerChoice(selected);
 if(!provider||new TextEncoder().encode(text).length>MAX_AI_STATUS_BYTES||
    text.includes('\\')||!/"schemaVersion"\s*:\s*1\s*[,}]/.test(text))
  throw Error('Invalid profile status');
 const data=JSON.parse(text);
 const detailed=data?.kind==='openveyra-ai-directory-status';
 if(!data||text.split(':').length!==(detailed?7:6)||
    Object.keys(data).sort().join(',')!==(detailed?'directoryState,guidance,kind,provider,schemaVersion,state':'guidance,kind,provider,schemaVersion,state')||
    (!detailed&&data.kind!=='openveyra-ai-status')||data.schemaVersion!==1||
    data.provider!==provider.id||typeof data.guidance!=='string'||typeof data.state!=='string'||
    !Object.hasOwn(profileAdvice,data.state))throw Error('Invalid profile status');
 const state=data.state as ProfileState;
 const directoryState:'MISSING'|'PRESENT'|'UNKNOWN'=detailed?data.directoryState:'UNKNOWN';
 if(detailed&&directoryState!=='MISSING'&&directoryState!=='PRESENT')throw Error('Invalid profile status');
 if(directoryState==='MISSING'&&state!=='ABSENT'&&state!=='BUSY_OR_INTERRUPTED')throw Error('Invalid profile status');
 const advice=state!=='ABSENT'?profileAdvice[state]:directoryState==='PRESENT'?
  'The provider directory exists but neither profile file was found. Preserve the directory and investigate locally. Restore is refused.':
  directoryState==='UNKNOWN'?'No profile files found. Confirm the OS account; this older status is inconclusive about the directory. Run the displayed directory-status command.':
  'The provider directory was reported missing. Confirm the OS account and recheck locally before considering recovery.';
 return {state,directoryState,advice};
}

export const MAX_AI_CHECK_BYTES=1024;
export type CheckSource='ACTIVE'|'BACKUP';
export function profileReportCommand(id:unknown,source:unknown):string|null{
 const p=providerChoice(id);
 if(!p||(source!=='ACTIVE'&&source!=='BACKUP'))return null;
 // Intentionally invalid relative placeholder; substitute a real absolute path in the local terminal only.
 return 'openveyra manage ai check '+p.id+(source==='BACKUP'?' --backup-root BACKUP_ROOT_ABSOLUTE_PATH':'')+
  (p.host?' --host CONFIGURED_DNS_HOST':'')+' --json';
}
export function decodeProfileCheck(text:string,selected:unknown,source:unknown){
 const provider=providerChoice(selected);
 if(!provider||(source!=='ACTIVE'&&source!=='BACKUP')||
    new TextEncoder().encode(text).length>MAX_AI_CHECK_BYTES||text.includes('\\')||
    text.split(':').length!==6||!/"schemaVersion"\s*:\s*1\s*[,}]/.test(text))throw Error('Invalid profile check');
 const data=JSON.parse(text);
 if(!data||Object.keys(data).length!==5||data.schemaVersion!==1||data.kind!=='openveyra-ai-check'||
    data.provider!==provider.id||data.source!==source||data.state!=='LOCAL_VERIFIED')
  throw Error('Invalid profile check');
 return {source,state:'LOCAL_VERIFIED'} as const;
}

export function profileBackupCommand(id:unknown):string|null{
 const p=providerChoice(id);
 if(!p)return null;
 return 'openveyra manage ai backup '+p.id+' --to NEW_BACKUP_ROOT_ABSOLUTE_PATH'+
  (p.host?' --host CONFIGURED_DNS_HOST':'')+' --json';
}

export function profileRestoreCommand(id:unknown):string|null{
 const p=providerChoice(id);
 if(!p)return null;
 return 'openveyra manage ai restore '+p.id+' --backup-root BACKUP_ROOT_ABSOLUTE_PATH --confirm-offline'+
  (p.host?' --host CONFIGURED_DNS_HOST':'')+' --json';
}

// Fixed local review text mirrors the CLI playbook, not report-provided guidance.
export const reviewSteps=[
 {id:'deadlock',guidance:'Inspect blocked thread cycles and lock acquisition order first.'},
 {id:'vulnerability_review',guidance:'Match exact dependency versions against a trusted offline advisory feed.'},
 {id:'latency_regression',guidance:'Compare p99 and error rates with a matched known-good run.'},
 {id:'pool_pressure',guidance:'Compare active connections, queue time and acquisition timeouts.'},
 {id:'cpu_saturation',guidance:'Compare process CPU against its quota and the busiest thread groups.'},
 {id:'thread_pressure',guidance:'Check thread counts, executor queues and blocked versus runnable states.'},
 {id:'heap_pressure',guidance:'Compare post-collection live set with the heap limit and native memory budget.'},
 {id:'high_gc',guidance:'Compare collection time deltas and pause logs, not just lifetime totals.'},
 {id:'allocation_pressure',guidance:'Compare allocation rates by workload and object lifetime.'}
] as const satisfies readonly {id:OfflineSignal;guidance:string}[];
export const MAX_TRIAGE_REPORT_BYTES=4096;
export const MAX_TRIAGE_SIGNALS=128;
export const triageModes=['OFFLINE_RULES','MODEL_ORDERED','PROVIDER_FALLBACK','BUDGET_DENIED'] as const;
export type TriageMode=typeof triageModes[number];
export interface AiTriageReport {mode:TriageMode;orderedSignals:OfflineSignal[]}
export const triageGuidance:Record<TriageMode,{title:string;explanation:string;orderLabel:string}>={
 OFFLINE_RULES:{title:'Reported offline rules review',explanation:'The report describes a deterministic local checklist, not a model response or live diagnosis.',orderLabel:'Reported fixed-priority order'},
 MODEL_ORDERED:{title:'Reported model ordering',explanation:'The report describes a model-ranked ordering, not an independent diagnosis or permission to act.',orderLabel:'Reported model order'},
 PROVIDER_FALLBACK:{title:'Reported provider fallback',explanation:'The report indicates that no usable model result was returned. The input order is preserved; the fixed checklist below is separate from the reported order.',orderLabel:'Reported input order (fallback)'},
 BUDGET_DENIED:{title:'Reported external budget denial',explanation:'The report indicates the local attempt limit prevented a provider call. The selected input order is shown; the fixed checklist below does not authorize a retry.',orderLabel:'Reported input order (budget denial)'}
};
export function signalLabel(value:OfflineSignal):string{
 return offlineSignals.find(([id])=>id===value)?.[1]??'';
}
export function selectedReview(signals:readonly OfflineSignal[]){
 return reviewSteps.filter(step=>signals.includes(step.id));
}
/** Only explicit offline recovery of an unsuccessful provider attempt may
 * replace the current draft. Deduplicate fixed codes, not observations. */
export function fallbackOfflineSelection(report:AiTriageReport|null):OfflineSignal[]|null{
 if(!report||(report.mode!=='PROVIDER_FALLBACK'&&report.mode!=='BUDGET_DENIED')||
    !Array.isArray(report.orderedSignals)||!report.orderedSignals.length||
    report.orderedSignals.length>MAX_TRIAGE_SIGNALS||
    !report.orderedSignals.every(id=>offlineSignals.some(([known])=>known===id)))return null;
 return offlineSignals.filter(([id])=>report.orderedSignals.includes(id)).map(([id])=>id);
}
/** The terminal handoff is one complete, redacted report line, not a transcript. */
export function decodePastedTriageReport(text:string):AiTriageReport{
 if(text.length>MAX_TRIAGE_REPORT_BYTES||!/^[ -~]+$/.test(text))throw Error('Invalid triage report');
 return decodeTriageReport(text);
}
export function decodeTriageReport(text:string):AiTriageReport{
 // Exact four fields, unescaped ASCII enums, canonical integer version. Check raw
 // key count before parsing because JSON.parse silently collapses duplicate keys.
 if(new TextEncoder().encode(text).length>MAX_TRIAGE_REPORT_BYTES||text.includes('\\')||text.split(':').length!==5||
    !/"schemaVersion"\s*:\s*1\s*[,}]/.test(text))throw Error('Invalid triage report');
 const data=JSON.parse(text);
 if(!data||typeof data!=='object'||Array.isArray(data)||
    Object.keys(data).sort().join(',')!=='kind,mode,orderedSignals,schemaVersion'||
    data.kind!=='openveyra-ai-triage'||data.schemaVersion!==1||!triageModes.some(mode=>mode===data.mode)||
    !Array.isArray(data.orderedSignals)||data.orderedSignals.length<1||data.orderedSignals.length>MAX_TRIAGE_SIGNALS||
    !data.orderedSignals.every((item:unknown)=>offlineSignals.some(([id])=>id===item)))throw Error('Invalid triage report');
 const orderedSignals:OfflineSignal[]=data.orderedSignals;
 // An actual offline command cannot contain duplicates or reorder fixed priorities.
 if(data.mode==='OFFLINE_RULES'){
  const fixed=selectedReview(orderedSignals).map(step=>step.id);
  if(fixed.length!==orderedSignals.length||fixed.some((id,i)=>id!==orderedSignals[i]))throw Error('Invalid offline order');
 }
 return {mode:data.mode,orderedSignals:[...orderedSignals]};
}

type Status=ReturnType<typeof decodeProfileStatus>|null;
type Check=ReturnType<typeof decodeProfileCheck>|null;
export function recoveryHandoff(provider:unknown,status:Status,check:Check):readonly string[]|null{
 const choice=providerChoice(provider);
 // Guided workflow is restricted to loopback profiles.
 if(!choice?.local||status?.state!=='ABSENT'||status.directoryState!=='MISSING'||check?.source!=='BACKUP'||check.state!=='LOCAL_VERIFIED')return null;
 return [
  'openveyra manage ai status '+choice.id+' --directory-state --json',
  profileReportCommand(choice.id,'BACKUP')!,
  profileRestoreCommand(choice.id)!,
  'openveyra manage ai status '+choice.id+' --directory-state --json',
  profileReportCommand(choice.id,'ACTIVE')!
 ];
}
export const recoveryReviewLabels={
 MISSING:'Fresh status and active verification reports are required.',
 PRESERVE:'Interrupted or incomplete profile reported. Preserve the existing files and investigate locally.',
 STILL_ABSENT:'The active profile is still reported absent. Do not assume a restore occurred.',
 CONFLICT:'The active verification and absence status disagree. Recheck both locally.',
 REPORTED:'Reported present and locally verified'
} as const;
export function reviewRecovery(status:Status,check:Check):keyof typeof recoveryReviewLabels{
 const active=check?.source==='ACTIVE'&&check.state==='LOCAL_VERIFIED';
 if(status?.state==='BUSY_OR_INTERRUPTED'||status?.state==='INCOMPLETE')return 'PRESERVE';
 if(status?.state==='ABSENT')return active?'CONFLICT':status.directoryState==='PRESENT'?'PRESERVE':'STILL_ABSENT';
 if(status?.state==='PRESENT_UNVERIFIED'&&active)return 'REPORTED';
 return 'MISSING';
}

/** A passphrase change rewraps a key, not the provider credential. These are
 * unauthenticated observation gates for a manual local handoff only. */
export function profilePassphrasePlan(provider:unknown):readonly string[]|null{
 const choice=providerChoice(provider);
 if(!choice?.local)return null;
 return [
  'openveyra manage ai status '+choice.id+' --directory-state --json',
  profileBackupCommand(choice.id)!,
  profileReportCommand(choice.id,'BACKUP')!,
  'openveyra manage ai change-passphrase '+choice.id,
  profileReportCommand(choice.id,'ACTIVE')!
 ];
}
export function passphraseReviewReady(provider:unknown,status:Status,check:Check,source:CheckSource):boolean{
 return !!profilePassphrasePlan(provider)&&status?.state==='PRESENT_UNVERIFIED'&&status.directoryState==='PRESENT'&&
  (source==='ACTIVE'||source==='BACKUP')&&check?.source===source&&check.state==='LOCAL_VERIFIED';
}

/** Create-only loopback enrollment. The placeholder is rejected by the CLI
 * until replaced by the operator in the terminal, never parsed by Studio. */
export function profileEnrollmentPlan(provider:unknown):readonly string[]|null{
 const choice=providerChoice(provider);
 if(!choice?.local)return null;
 return [
  'openveyra manage ai status '+choice.id+' --directory-state --json',
  'openveyra manage ai configure-new '+choice.id+' LOCAL_MODEL_NAME',
  profileReportCommand(choice.id,'ACTIVE')!,
  profileBackupCommand(choice.id)!
 ];
}
export function enrollmentReady(provider:unknown,status:Status):boolean{
 return !!profileEnrollmentPlan(provider)&&status?.state==='ABSENT'&&status.directoryState==='MISSING';
}
export function enrollmentVerified(provider:unknown,status:Status,check:Check):boolean{
 return !!profileEnrollmentPlan(provider)&&status?.state==='PRESENT_UNVERIFIED'&&status.directoryState==='PRESENT'&&
  check?.source==='ACTIVE'&&check.state==='LOCAL_VERIFIED';
}
