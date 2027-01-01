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
