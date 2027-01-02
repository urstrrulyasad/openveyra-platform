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
 BUSY_OR_INTERRUPTED:'Wait for any configuration process to finish, then retry status. If the marker remains, preserve the directory for local recovery. Do not delete the marker.',
 PRESENT_UNVERIFIED:'Both files were found. Run the profile check locally to verify their contents.'
} as const;
type ProfileState=keyof typeof profileAdvice;

export function decodeProfileStatus(text:string,selected:unknown){
 // Version 1 emits a flat object without escapes or colons in values.
 // Reject duplicate keys and noncanonical version tokens before JSON.parse normalizes them.
 const provider=providerChoice(selected);
 if(!provider||new TextEncoder().encode(text).length>MAX_AI_STATUS_BYTES||
    text.includes('\\')||text.split(':').length!==6||!/"schemaVersion"\s*:\s*1\s*[,}]/.test(text))
  throw Error('Invalid profile status');
 const data=JSON.parse(text);
 if(!data||Object.keys(data).length!==5||data.kind!=='openveyra-ai-status'||data.schemaVersion!==1||
    data.provider!==provider.id||typeof data.guidance!=='string'||typeof data.state!=='string'||
    !Object.hasOwn(profileAdvice,data.state))throw Error('Invalid profile status');
 const state=data.state as ProfileState;
 return {state,advice:profileAdvice[state]};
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
