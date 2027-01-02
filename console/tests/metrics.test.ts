import test from 'node:test';
import assert from 'node:assert/strict';
import {alerts,heapPct,validateFleet,operationRows,memoryRows} from '../src/metrics.ts';
const sample={instanceId:'00000000-0000-0000-0000-000000000001',schemaVersion:1,receivedAtEpochMs:1,timestampEpochMs:1,uptimeMs:0,heapUsedBytes:90,heapCommittedBytes:95,heapMaxBytes:100,liveThreads:5,gcCollections:1,gcCollectionTimeMs:0,processCpuTimeNs:1};
test('heap and GC advisory thresholds use observed metrics',()=>{const end={...sample,uptimeMs:10000,gcCollectionTimeMs:1000};assert.equal(heapPct(end),90);assert.equal(alerts({latest:end,history:[sample,end]}).length,2)});
test('unknown heap max and empty history stay unknown',()=>{assert.equal(heapPct({...sample,heapMaxBytes:-1}),null);assert.equal(alerts({latest:{...sample,heapMaxBytes:-1},history:[]}).length,0)});
test('reject malformed fleet and mixed instance history',()=>{assert.throws(()=>validateFleet({instances:[{latest:sample,history:[{...sample,instanceId:'00000000-0000-0000-0000-000000000002'}]}]}));assert.throws(()=>validateFleet({instances:[{latest:{...sample,heapUsedBytes:100},history:[]}]}));assert.deepEqual(validateFleet({instances:[]}),[])});


test('v2 operation aggregates are validated and displayed without labels from the wire',()=>{
  const v2={...sample,schemaVersion:2} as typeof sample & Record<string,number|string>;
  for(const p of ['http','jdbc','pool','kafkaPublish','kafkaConsume'])
    for(const s of ['Count','Errors','TotalMicros','MaxMicros','Le1ms','Le10ms','Le100ms','Le1000ms','Over1000ms'])v2[p+s]=0;
  Object.assign(v2,{jdbcCount:2,jdbcErrors:1,jdbcTotalMicros:6000,jdbcMaxMicros:5000,jdbcLe1ms:1,jdbcLe10ms:1});
  assert.equal(validateFleet({instances:[{latest:v2,history:[v2]}]}).length,1);
  assert.deepEqual(operationRows(v2)[1],{label:'JDBC',count:2,errors:1,meanMs:'3.00',maxMs:'5.00',p95:'1–10 ms'});
  assert.deepEqual(operationRows(sample),[]);
  assert.throws(()=>validateFleet({instances:[{latest:{...v2,jdbcLe10ms:2},history:[]}]}));
});

test('v3 memory data remains numeric and missing memory is unavailable',()=>{
  const v3={...sample,schemaVersion:3,nonHeapUsedBytes:1048576,nonHeapCommittedBytes:2097152,nonHeapMaxBytes:-1,
    metaspaceUsedBytes:-1,metaspaceCommittedBytes:-1,metaspaceMaxBytes:-1,
    directBufferUsedBytes:1024,directBufferCapacityBytes:1024,directBufferCount:2};
  assert.equal(validateFleet({instances:[{latest:v3,history:[sample,v3]}]}).length,1);
  assert.deepEqual(memoryRows(v3)[0],{label:'Non-heap',used:'1.0 MiB',committed:'2.0 MiB',maximum:'Unavailable'});
  assert.equal(memoryRows(v3)[1].used,'Unavailable');
  assert.deepEqual(memoryRows(sample),[]);
  assert.throws(()=>validateFleet({instances:[{latest:{...v3,nonHeapCommittedBytes:0},history:[]}]}));
  assert.throws(()=>validateFleet({instances:[{latest:{...v3,directBufferCount:-2},history:[]}]}));
  assert.throws(()=>validateFleet({instances:[{latest:{...v3,schemaVersion:4},history:[]}]}));
});

import {encodeWorkflow,decodeWorkflow} from '../src/workflow.ts';
test('workflow file is ordered, bounded, declarative and rejects unknown fields',()=>{
 const steps=['memory-analysis','gc-analysis'];
 assert.deepEqual(decodeWorkflow(encodeWorkflow('GC review',steps)),{schemaVersion:1,name:'GC review',steps});
 for(const value of [
  {schemaVersion:1,name:'test',steps:['exec-shell']},
  {schemaVersion:1,name:'test',steps:['gc-analysis','gc-analysis']},
  {schemaVersion:1,name:'test',steps,token:'secret'},
  {schemaVersion:2,name:'test',steps},
  {schemaVersion:1,name:'<script>',steps},
  {schemaVersion:1,name:'test',steps:[]}
 ]) assert.throws(()=>decodeWorkflow(JSON.stringify(value)));
 assert.throws(()=>decodeWorkflow(' '.repeat(4097)));
});

import {shieldStatus,sentinelStatus,licenseStatus,exchangeStatus} from '../src/platform-status.ts';
test('Shield status distinguishes zero counts and policy restrictions from missing data',()=>{
 const status={mode:'PROTECT',allowDynamicAttach:false,allowHeapDump:false,maxRequestsPerSecondPerKey:50,syncLlmEnabled:false,httpInspected:10,httpBlocked:0,jdbcBlockedEvents:0};
 assert.deepEqual(shieldStatus(status),status);
 for(const invalid of [{...status,httpBlocked:-1},{...status,httpInspected:'10'},{...status,allowHeapDump:undefined},null])
  assert.throws(()=>shieldStatus(invalid));
});
test('Sentinel status requires real booleans, counts and a valid audit head',()=>{
 const status={killSwitchActive:false,bankingMode:true,auditEntries:0,auditHeadHash:'0'.repeat(64),auditIntegrityOk:true};
 assert.deepEqual(sentinelStatus(status),status);
 assert.throws(()=>sentinelStatus({...status,auditHeadHash:'missing'}));
 assert.throws(()=>sentinelStatus({...status,auditIntegrityOk:'true'}));
});
test('licensing and exchange status reject incomplete data',()=>{
 const license={edition:'Community',enterpriseActive:false,standardJvmAllowed:true,essentialSecurityAllowed:true,auditReadAllowed:true,reason:'no entitlement'};
 const exchange={signedPackagesOnly:true,sentinelEnforcementMandatory:true,installedExtensions:[]};
 assert.deepEqual(licenseStatus(license),license);
 assert.deepEqual(exchangeStatus(exchange),{...exchange,inventoryStatus:"UNAVAILABLE",revokedCount:null});
 assert.throws(()=>licenseStatus({...license,standardJvmAllowed:undefined}));
 assert.throws(()=>exchangeStatus({...exchange,installedExtensions:null}));
});

test('Exchange verified inventory has bounded metadata and rejects ambiguous status',()=>{
 const base={signedPackagesOnly:true,sentinelEnforcementMandatory:true,configured:true,executionEnabled:false,inventoryStatus:'VERIFIED',revokedCount:1};
 const extension={id:'org.example.gc',version:'1.0.0',publisher:'Example',catalog:'community',declaredPermissions:['READ_TELEMETRY'],keyId:'k1'};
 const verified={...base,installedExtensions:[extension]};
 assert.deepEqual(exchangeStatus(verified).installedExtensions,[extension]);
 assert.equal(exchangeStatus(verified).revokedCount,1);
 for(const artifactVerified of [true,false]){
  const item={...extension,artifactVerified};
  assert.deepEqual(exchangeStatus({...base,installedExtensions:[item]}).installedExtensions,[item]);
 }
 assert.throws(()=>exchangeStatus({...base,installedExtensions:[{...extension,artifactVerified:'true'}]}));
 assert.equal(exchangeStatus({...base,inventoryStatus:'INVALID',installedExtensions:[],revokedCount:0}).revokedCount,null);
 assert.equal(exchangeStatus({...base,inventoryStatus:'UNCONFIGURED',configured:false,installedExtensions:[],revokedCount:0}).inventoryStatus,'UNCONFIGURED');
 for(const invalid of [
  {...verified,executionEnabled:true}, {...verified,configured:false}, {...verified,inventoryStatus:'INVALID'},
  {...verified,revokedCount:100}, {...verified,installedExtensions:[extension,extension]},
  {...verified,installedExtensions:[{...extension,declaredPermissions:['EXEC_SHELL']}]},
  {...verified,installedExtensions:[{...extension,catalog:'enterprise-private'}]}
 ])assert.throws(()=>exchangeStatus(invalid));
});

import {intervalTrends,trendCsv} from '../src/trends.ts';
test('interval trends report observed deltas and CPU cores, not percentages of unknown host capacity',()=>{
 const before={...sample,heapUsedBytes:1048576,heapCommittedBytes:2097152,liveThreads:5,gcCollections:1,gcCollectionTimeMs:100,processCpuTimeNs:1000000000};
 const after={...before,receivedAtEpochMs:1001,uptimeMs:1000,heapUsedBytes:2097152,liveThreads:8,gcCollections:3,gcCollectionTimeMs:250,processCpuTimeNs:3000000000};
 const rows=intervalTrends({latest:after,history:[before,after]});
 assert.deepEqual(rows,[{receivedAtEpochMs:1001,elapsedMs:1000,heapDeltaBytes:1048576,liveThreads:8,threadDelta:3,gcCollections:2,gcTimePercent:15,cpuCores:2}]);
 assert.match(trendCsv(rows),/1001,1000,1048576,8,3,2,15,2\r\n$/);
});
test('counter resets, unavailable values and out-of-order intervals are not converted to zero',()=>{
 const before={...sample,uptimeMs:100,processCpuTimeNs:1000,gcCollections:3,gcCollectionTimeMs:50};
 const after={...before,receivedAtEpochMs:2,uptimeMs:200,processCpuTimeNs:-1,gcCollections:1,gcCollectionTimeMs:0};
 const rows=intervalTrends({latest:after,history:[before,after]});
 assert.equal(rows[0].cpuCores,null);
 assert.equal(rows[0].gcCollections,null);
 assert.equal(rows[0].gcTimePercent,null);
 assert.match(trendCsv(rows),/2,100,0,5,0,,,\r\n$/);
 assert.deepEqual(intervalTrends({latest:after,history:[after,before]}),[]);
 assert.deepEqual(intervalTrends({latest:after,history:[before,{...after,instanceId:'different'}]}),[]);
});

import {decodeArchiveReport} from '../src/archive-report.ts';
const inventoryReport={
 sbomInventory:{bomFormat:'CycloneDX',specVersion:'1.5',version:1,components:[{type:'library',name:'demo',group:'example',version:'1.0'}]},
 vulnerabilityScan:{osvDatabaseLoaded:false,vulnerabilitiesEvaluated:false,advisoryCount:0,coverageCompleteForSuppliedData:false,
  findingsCount:0,findings:[],requiresReviewCount:0,requiresReview:[],inventoryWarningCount:0},
 dependencyAnalysis:{agent:'dependency-analysis',knownCoordinates:1,unidentifiedComponents:0,versionConflictCount:0,conflictCoordinates:[],truncated:false},
 migrationAnalysis:{evaluated:false}
};
test('archive viewer distinguishes inventory only from evaluated vulnerabilities',()=>{
 const result=decodeArchiveReport(JSON.stringify(inventoryReport));
 assert.equal(result.componentCount,1);assert.equal(result.evaluated,false);assert.equal(result.coverageComplete,false);
 const evaluated={...inventoryReport,vulnerabilityScan:{...inventoryReport.vulnerabilityScan,
   osvDatabaseLoaded:true,vulnerabilitiesEvaluated:true,advisoryCount:1,findingsCount:1,findings:['TEST-VULN: example:demo']}};
 assert.deepEqual(decodeArchiveReport(JSON.stringify(evaluated)).findings,['TEST-VULN: example:demo']);
});
test('archive viewer rejects inconsistent counts and claims of certified migration',()=>{
 const scan=inventoryReport.vulnerabilityScan;
 for(const v of [
  {...inventoryReport,vulnerabilityScan:{...scan,coverageCompleteForSuppliedData:true}},
  {...inventoryReport,vulnerabilityScan:{...scan,findingsCount:1}},
  {...inventoryReport,dependencyAnalysis:{...inventoryReport.dependencyAnalysis,knownCoordinates:2}},
  {...inventoryReport,migrationAnalysis:{evaluated:true,agent:'java-migration',compatibilityCertified:true}},
 ])assert.throws(()=>decodeArchiveReport(JSON.stringify(v)));
});


test('parallel workflow templates are versioned and reject arbitrary execution modes',()=>{
 const steps=['memory-analysis','gc-analysis'];
 assert.deepEqual(decodeWorkflow(encodeWorkflow('Parallel review',steps,'parallel')),{schemaVersion:2,name:'Parallel review',steps,mode:'parallel'});
 for(const mode of ['exec-shell','branch',null])
  assert.throws(()=>decodeWorkflow(JSON.stringify({schemaVersion:2,name:'Invalid',steps,mode})));
});

import {observation,compareFleet} from '../src/observe.ts';
test('Observe windows isolate resets and never average unavailable counters',()=>{
 const older={...sample,uptimeMs:9000,liveThreads:999};
 const first={...sample,uptimeMs:200,liveThreads:8};
 const last={...sample,uptimeMs:2200,gcCollections:4,gcCollectionTimeMs:300,heapUsedBytes:80};
 const vm={latest:last,history:[older,first,last]};
 const row=observation(vm);
 assert.equal(row.samples,2);assert.equal(row.elapsed,2000);assert.equal(row.collections,3);
 assert.equal(row.gcPercent,15);assert.equal(row.threadDelta,-3);assert.equal(row.peakThreads,8);
 assert.equal(row.peakHeap,90);assert.equal(row.heapDelta,-10);assert.equal(row.headroom,20);
 assert.equal(observation({latest:last,history:[first]}).gcPercent,15);
 assert.equal(observation({latest:last,history:[{...first,gcCollectionTimeMs:-1},last]}).gcPercent,null);
 assert.equal(observation({latest:last,history:[{...first,gcCollections:5},last]}).collections,null);
 assert.equal(observation({latest:{...last,heapMaxBytes:-1},history:[]}).headroom,null);
 assert.equal(observation({latest:last,history:[last]}).threadDelta,null);
 const next={latest:{...sample,instanceId:'bbbbbbbb-0000-0000-0000-000000000001',liveThreads:10},history:[]};
 assert.equal(compareFleet([next,vm],'gc','')[0].id,last.instanceId);
 assert.equal(compareFleet([vm,next],'threads','')[0].id,next.latest.instanceId);
 assert.equal(compareFleet([vm,next],'memory',' BB ').length,1);
 assert.equal(compareFleet([vm,next],'threads','zz').length,0);
});

import {encodeSchedule} from '../src/workflow.ts';
test('schedule export contains only bounded declarative fields and built-in agent IDs',()=>{
 const content=encodeSchedule(15,'parallel',['gc-analysis'],'ATTENTION',['memory-analysis']);
 assert.deepEqual(JSON.parse(content),{format:'openveyra.schedule.v1',intervalMinutes:15,
  mode:'parallel',steps:['gc-analysis'],condition:'ATTENTION',followUp:['memory-analysis']});
 for(const interval of [0,-1,1441,1.5,NaN,Infinity])
  assert.throws(()=>encodeSchedule(interval,'sequential',['gc-analysis'],'NEVER',[]));
 assert.throws(()=>encodeSchedule(15,'parallel',['memory-analysis'],'ALWAYS',[]));
 assert.throws(()=>encodeSchedule(15,'parallel',['gc-analysis'],'NEVER',['memory-analysis']));
 assert.throws(()=>encodeSchedule(15,'parallel',['gc-analysis'],'ALWAYS',['shell']));
 assert.throws(()=>encodeSchedule(15,'parallel',['gc-analysis'],'UNSUPPORTED',['gc-analysis']));
});

import {auditEvents,filterEvents,exportAudit,review} from '../src/policy-review.ts';
test('audit filters project only approved fields; export omits runtime IDs',()=>{
 const event={occurredMs:1000,role:'INGEST',action:'sample',instanceId:sample.instanceId,other:'never-export'};
 const events=auditEvents({events:[event,{...event,role:'READ',action:'inventory',instanceId:null}]});
 assert.equal(filterEvents(events,'INGEST','sample','000001').length,1);
 assert.equal(filterEvents(events,'READ','','000001').length,0);
 assert.equal(filterEvents(events,'','inventory','').length,1);
 assert.equal(filterEvents(events,'','','').length,2);
 const text=exportAudit(events);
 assert.equal(text.includes(sample.instanceId),false);assert.equal(text.includes('never-export'),false);
 assert.deepEqual(JSON.parse(text).events[0],{occurredMs:1000,role:'INGEST',action:'sample'});
 for(const invalid of [{occurredMs:0},{occurredMs:1e20},{role:'READ\n'},{action:'bad action'},{instanceId:'not-a-uuid'}])
  assert.throws(()=>auditEvents({events:[{...event,...invalid}]}));
 assert.throws(()=>auditEvents({events:Array(101).fill(event)}));
});
test('missing policy data is unknown rather than a match',()=>{
 assert.ok(review(null,null,null,null).every(x=>x.result==='Unknown'));
 const result=review(null,{killSwitchActive:false,bankingMode:false,auditEntries:0,auditHeadHash:'0'.repeat(64),auditIntegrityOk:true},null,null);
 assert.equal(result[0].result,'Review');
 assert.equal(result[1].result,'Unknown');
});

import {decodeSchedule} from '../src/workflow.ts';
test('schedule templates round-trip without authority or unknown fields',()=>{
 const valid=encodeSchedule(1440,'parallel',['gc-analysis'],'ATTENTION',['thread-analysis']);
 const plan=JSON.parse(valid);
 assert.deepEqual(decodeSchedule(valid),plan);
 assert.deepEqual(decodeSchedule(JSON.stringify(plan)),plan);
 for(const patch of [{mode:'other'},{condition:'NEVER'},{steps:[]},{intervalMinutes:'15'},
     {format:'wrong'},{followUp:['unknown']},{instanceId:'jvm'},{active:true},{condition:'ALWAYS',followUp:[]}]){
  assert.throws(()=>decodeSchedule(JSON.stringify({...plan,...patch})));
 }
 assert.throws(()=>decodeSchedule(valid.replace('{','{"mode":"parallel",')));
 assert.throws(()=>decodeSchedule(' '.repeat(4096)+valid));
});

import {countMatches,decodeJdkSelection,jdkInventory,MAX_JDK_REPORT_BYTES} from '../src/jdk-selection.ts';
const jdkReport={source:'PROJECT_PIN',version:'17',resolution:'AMBIGUOUS',
 pin:'C:\\private-project\\.openveyra-java-version',previousDefault:'1.8.0_452',
 candidates:['C:\\private-project\\jdk17a','C:\\private-project\\jdk17b']};
test('JDK explain reduces both Windows and Linux paths to metadata, never returning file names',()=>{
 assert.deepEqual(decodeJdkSelection(JSON.stringify(jdkReport)),
  {source:'PROJECT_PIN',version:'17',resolution:'AMBIGUOUS',previousDefault:'1.8.0_452',matches:2});
 assert.equal(decodeJdkSelection(JSON.stringify({...jdkReport,pin:'/project/.openveyra-java-version',
  candidates:['/usr/lib/test:1/"JDK"'],resolution:'UNIQUE'})).matches,1);
 assert.equal(decodeJdkSelection(JSON.stringify({...jdkReport,source:'BUILT_IN',version:'21',pin:null,previousDefault:null,
  candidates:[],resolution:'MISSING'})).matches,0);
});
test('inconsistent, oversized, duplicate and extended JDK reports are refused',()=>{
 for(const patch of [{pin:null},{pin:'/wrong'},{version:'21 && foo'},{version:'17\n'},{version:'1'.repeat(33)},
  {previousDefault:17},{source:'USER_DEFAULT'},{source:'SYSTEM'},{resolution:'UNIQUE'},
  {candidates:['relative','/jdk']},{candidates:['/jdk','/jdk']},{candidates:['/a\n','/b']},
  {candidates:Array.from({length:257},(_,i)=>'/jdk'+i)},{unexpected:true}]){
  assert.throws(()=>decodeJdkSelection(JSON.stringify({...jdkReport,...patch})));
 }
 const report=JSON.stringify(jdkReport);
 assert.throws(()=>decodeJdkSelection(report.replace('{','{"version":"11",')));
 assert.throws(()=>decodeJdkSelection(' '.repeat(MAX_JDK_REPORT_BYTES)+report));
});
test('collector metadata: decimal major, exact patch and unknown inventory are distinct',()=>{
 const rows=jdkInventory([{major:17,version:'17.0.11',default:true},{major:17,version:'17.0.12',default:false},
  {major:8,version:'1.8.0_452',default:false}]);
 assert.equal(countMatches(rows,'17'),2);
 assert.equal(countMatches(rows,'17.0.11'),1);
 assert.equal(countMatches(rows,'17.0'),0);
 assert.equal(countMatches(rows,'8'),1);
 assert.equal(countMatches(null,'8'),null);
 assert.equal(countMatches([],'8'),0);
 assert.throws(()=>jdkInventory([{major:8,version:'17.0.11',default:false}]));
 assert.throws(()=>jdkInventory([{major:8,version:'1.8.0_452',default:'true'}]));
});

import {decodeCustomAgent,encodeCustomAgent,validateCustomAgent,MAX_CUSTOM_AGENT_BYTES} from '../src/custom-agent.ts';
import {readFileSync} from 'node:fs';
const customAgent={format:'openveyra.custom-agent.v1',name:'Heap Watch',mode:'parallel',
 steps:['jvm-diagnostic','memory-analysis'],maxSteps:2,maxSamples:2,capability:'telemetry.read'} as const;
test('custom agent template is local declarative data with a fixed capability and sample budget',()=>{
 const text=encodeCustomAgent('Heap Watch','parallel',['jvm-diagnostic','memory-analysis'],2);
 assert.deepEqual(decodeCustomAgent(text),customAgent);
 assert.equal(text,readFileSync(new URL('./fixtures/custom-agent.json',import.meta.url),'utf8'));
 assert.deepEqual(decodeCustomAgent(JSON.stringify(customAgent)),customAgent);
 assert.deepEqual(validateCustomAgent(customAgent),customAgent);
 assert.equal(decodeCustomAgent(text.replace('Heap Watch','A')).name,'A');
 assert.equal(decodeCustomAgent(text.replace('Heap Watch','A'.repeat(48))).name.length,48);
});
test('custom agent parser refuses duplicate keys, noncanonical numbers and unsupported data',()=>{
 const valid=JSON.stringify(customAgent);
 for(const patch of [{name:''},{name:'a '},{name:' a'},{name:'a\n'},{name:'a.b'},{name:'x'.repeat(49)},
  {mode:'serial'},{steps:[]},{steps:['shell']},{steps:['jvm-diagnostic','jvm-diagnostic']},
  {maxSteps:1},{maxSteps:7},{maxSteps:0},{maxSteps:2.5},{maxSamples:1},{capability:'network'},
  {token:'private'},{instanceId:'private'},{command:'shell'},{url:'https://example.invalid'},{format:'v2'}]){
  assert.throws(()=>decodeCustomAgent(JSON.stringify({...customAgent,...patch})));
 }
 for(const invalid of [valid.replace('{','{"name":"Ignored",'),valid.replace('"maxSteps":2','"maxSteps":2.0'),
  valid.replace('"maxSamples":2','"maxSamples":2e0'),valid.replace('Heap Watch','Heap\\u0020Watch'),
  '\uFEFF'+valid,' '.repeat(MAX_CUSTOM_AGENT_BYTES)+valid]){
  assert.throws(()=>decodeCustomAgent(invalid));
 }
});

import {blankExperiment,blankPair,encodeExperiment,integer,workloadValid,MAX_PAIRS,MIN_PAIRS} from '../src/tuning.ts';
import type {ExperimentDraft} from '../src/tuning.ts';
function tuningDraft():ExperimentDraft{
 const draft=blankExperiment();
 Object.assign(draft,{workload:'orders',memoryBudgetMiB:'2048',maxP99Micros:'50000',maxErrorPpm:'100'});
 for(const [i,pair] of draft.pairs.entries()){
  pair.baseline={throughput:String(1000+i*10),p99Micros:String(4000+i*50),errorPpm:'0',rssMiB:'512'};
  pair.candidate={throughput:String(1100+i*10),p99Micros:String(3900+i*50),errorPpm:'0',rssMiB:'530'};
 }
 return draft;
}
test('tuning worksheet exports exactly the paired synthetic CLI fixture without unapproved metadata',()=>{
 const draft=tuningDraft();
 Object.assign(draft,{token:'do not export',instanceId:'do not export'});
 Object.assign(draft.pairs[0].baseline,{arbitrary:'do not export'});
 const text=encodeExperiment(draft);
 assert.equal(text,readFileSync(new URL('./fixtures/tuning.json',import.meta.url),'utf8'));
 assert.equal(JSON.parse(text).baseline.length,MIN_PAIRS);
 assert.equal(JSON.parse(text).candidate[2].throughput,1120);
 assert.throws(()=>encodeExperiment(blankExperiment()));
});
test('bounded integer and workload validation does not accept blanks, whitespace, floats or exponents',()=>{
 for(const bad of ['',' ','1\n',' 1','1.0','1e1','01','+1','-1','NaN','Infinity','1000000001','9007199254740993'])
  assert.equal(integer(bad,0,1000000000),null);
 assert.equal(integer('0',0,1000000000),0);
 assert.equal(integer('0',1,1000000000),null);
 assert.equal(integer('1000000000',1,1000000000),1000000000);
 for(const bad of ['',' foo','x\n','foo bar','-foo','a'.repeat(49),'☃'])assert(!workloadValid(bad));
 assert(workloadValid('a'.repeat(48)));assert(workloadValid('A.0_1-2'));
});
test('tuning worksheet refuses unsupported JDK/change, out-of-bounds budgets or missing paired measurements',()=>{
 for(const patch of [{change:'SHELL'},{jdk:19},{jdk:8,change:'UNIFIED_LOGGING'},{maxErrorPpm:'1000001'},
  {memoryBudgetMiB:'0'},{memoryBudgetMiB:'16777217'},{maxP99Micros:'0'},{maxP99Micros:'1000000001'}])
  assert.throws(()=>encodeExperiment({...tuningDraft(),...patch}));
 for(const patch of [{rssMiB:'0'},{rssMiB:'16777217'},{errorPpm:'1000001'},{p99Micros:'0'},{throughput:'0'},{throughput:'1e6'}]){
  const draft=tuningDraft();Object.assign(draft.pairs[0].candidate,patch);assert.throws(()=>encodeExperiment(draft));
 }
 const draft=tuningDraft();
 draft.pairs.pop();assert.throws(()=>encodeExperiment(draft));
 draft.pairs.push(blankPair());assert.throws(()=>encodeExperiment(draft));
 draft.pairs=Array.from({length:MAX_PAIRS},()=>tuningDraft().pairs[0]);
 assert.equal(JSON.parse(encodeExperiment(draft)).baseline.length,MAX_PAIRS);
 draft.pairs.push(tuningDraft().pairs[0]);assert.throws(()=>encodeExperiment(draft));
 assert.equal(JSON.parse(encodeExperiment({...tuningDraft(),jdk:11,change:'UNIFIED_LOGGING'})).jdk,11);
});

import {offlineCommand,offlineSignals,localAiProviders,providerChoice,profileCommand} from '../src/local-ai.ts';
test('offline AI instructions use all nine unique fixed signals in stable catalog order',()=>{
 const ordered=['heap_pressure','deadlock','thread_pressure','cpu_saturation','high_gc','allocation_pressure',
  'latency_regression','pool_pressure','vulnerability_review'];
 assert.deepEqual(offlineSignals.map(([id])=>id),ordered);
 assert.equal(offlineCommand(['high_gc','heap_pressure']),'openveyra manage ai offline heap_pressure,high_gc');
 assert.equal(offlineCommand([...ordered].reverse()),'openveyra manage ai offline '+ordered.join(','));
 for(const bad of [[],['heap_pressure','heap_pressure'],['heap_pressure;echo x'],['heap_pressure,high_gc'],
  ['heap_pressure\n'],['deadlock','--allow-external'],['Deadlock'],[{}],[null],Array(10).fill('high_gc')]){
  assert.equal(offlineCommand(bad),null);
 }
});
import {decodePastedTriageReport,decodeTriageReport,MAX_TRIAGE_REPORT_BYTES,MAX_TRIAGE_SIGNALS,reviewSteps,selectedReview,triageModes} from '../src/local-ai.ts';
test('triage JSON recognizes distinct fixed offline priority and preserves repeated model/fallback observations',()=>{
 const ordered=reviewSteps.map(step=>step.id);
 assert.equal(new Set(ordered).size,9);
 assert.deepEqual(new Set(ordered),new Set(offlineSignals.map(([id])=>id)));
 for(const mode of triageModes){
  const signals=mode==='OFFLINE_RULES'?ordered:['high_gc','heap_pressure','deadlock','heap_pressure'];
  const report={schemaVersion:1,kind:'openveyra-ai-triage',mode,orderedSignals:signals};
  assert.deepEqual(decodeTriageReport(JSON.stringify(report)),{mode,orderedSignals:signals});
 }
 const repeat=Array(MAX_TRIAGE_SIGNALS).fill('vulnerability_review');
 const bounded=JSON.stringify({schemaVersion:1,kind:'openveyra-ai-triage',mode:'PROVIDER_FALLBACK',orderedSignals:repeat});
 assert(new TextEncoder().encode(bounded).length<MAX_TRIAGE_REPORT_BYTES);
 assert.equal(decodeTriageReport(bounded).orderedSignals.length,MAX_TRIAGE_SIGNALS);
 assert.deepEqual(selectedReview(['high_gc','heap_pressure','deadlock','heap_pressure']).map(step=>step.id),['deadlock','heap_pressure','high_gc']);
});
test('triage report rejects unknown fields, invalid types, oversize, and impossible offline ordering',()=>{
 const valid={schemaVersion:1,kind:'openveyra-ai-triage',mode:'OFFLINE_RULES',orderedSignals:['deadlock','high_gc']};
 const text=JSON.stringify(valid);
 for(const invalid of [null,[],{...valid,schemaVersion:'1'},{...valid,mode:'EXECUTE'},
  {...valid,mode:['OFFLINE_RULES']},{...valid,orderedSignals:'deadlock'}, {...valid,orderedSignals:null},
  {...valid,orderedSignals:[]},{...valid,orderedSignals:['high_gc','deadlock']},
  {...valid,orderedSignals:['deadlock','deadlock']},{...valid,orderedSignals:['deadlock',{}]},
  {...valid,orderedSignals:['deadlock',null]},{...valid,orderedSignals:['deadlock',0]},
  {...valid,orderedSignals:['deadlock','private-secret']},{...valid,secret:'private-secret'},
  {...valid,mode:'MODEL_ORDERED',orderedSignals:Array(MAX_TRIAGE_SIGNALS+1).fill('high_gc')}])
  assert.throws(()=>decodeTriageReport(JSON.stringify(invalid)));
 for(const invalid of [text.replace('{','{\"mode\":\"BUDGET_DENIED\",'),text.replace('"schemaVersion":1','"schemaVersion":1.0'),
  text.replace('deadlock','dead\\u006cock'),text+' '.repeat(MAX_TRIAGE_REPORT_BYTES)])
  assert.throws(()=>decodeTriageReport(invalid));
});

test('masked terminal handoff admits one complete ASCII report line only',()=>{
 const line=JSON.stringify({schemaVersion:1,kind:'openveyra-ai-triage',mode:'MODEL_ORDERED',orderedSignals:['high_gc']});
 assert.deepEqual(decodePastedTriageReport(line),{mode:'MODEL_ORDERED',orderedSignals:['high_gc']});
 for(const invalid of [line+'\n',line+'\r',line+'\t',line+'\0',line+'\u2028','prompt: '+line,
  line+' private terminal text',JSON.stringify({schemaVersion:1,kind:'openveyra-ai-triage',mode:'MODEL_ORDERED',orderedSignals:['high_gc'],secret:'private'}),
  line+' '.repeat(MAX_TRIAGE_REPORT_BYTES)])assert.throws(()=>decodePastedTriageReport(invalid));
});

test('local AI profile check instructions permit only catalog provider IDs and static host placeholder',()=>{
 assert.equal(localAiProviders.length,14);
 assert.equal(new Set(localAiProviders.map(p=>p.id)).size,14);
 assert.deepEqual(localAiProviders.filter(p=>p.local).map(p=>p.id),['ollama','lm-studio','llama-cpp']);
 assert.deepEqual(localAiProviders.filter(p=>p.host).map(p=>p.id),['azure-openai','aws-bedrock','custom-openai-compatible']);
 for(const p of localAiProviders){
  assert.equal(profileCommand(p.id),'openveyra manage ai check '+p.id+(p.host?' --host CONFIGURED_DNS_HOST':''));
  assert.equal(providerChoice(p.id),p);
 }
 for(const bad of ['',null,'unknown','openai;echo x','ollama --allow-external','AZURE-OPENAI','azure-openai\n',{}]){
  assert.equal(profileCommand(bad),null);
  assert.equal(providerChoice(bad),undefined);
 }
});

import {decodeRecoveryReceipt,decodePastedRecoveryReceipt,recoveryActions,actionDetails,compareRecovery,recoveryCommand,MAX_RECOVERY_RECEIPT_BYTES} from '../src/backup-recovery.ts';
test('backup recovery receipts enforce action, role, selected ID and family before comparison',()=>{
 const id='a'.repeat(64),other='b'.repeat(64);
 const format=(action:string,selection:string,snapshotId:string|null)=>JSON.stringify({schemaVersion:1,kind:'openveyra-recovery-receipt',action,selection,snapshotId});
 for(const action of recoveryActions){
  const details=actionDetails[action],slot=details.backup?'backup':'result';
  const receipt=decodeRecoveryReceipt(format(action,details.backup?'CREATED':'PINNED',id),slot);
  assert.equal(receipt.family,details.family);assert.equal(receipt.snapshotId,id);
  assert.throws(()=>decodeRecoveryReceipt(format(action,details.backup?'CREATED':'PINNED',id),details.backup?'result':'backup'));
  if(!details.backup&&details.family==='H2')assert.equal(decodeRecoveryReceipt(format(action,'UNPINNED',null),'result').snapshotId,null);
  else assert.throws(()=>decodeRecoveryReceipt(format(action,'UNPINNED',null),slot));
 }
 const backup=decodeRecoveryReceipt(format('H2_BACKUP','CREATED',id),'backup');
 assert.equal(compareRecovery(backup,null),'INCOMPLETE');
 assert.equal(compareRecovery(backup,decodeRecoveryReceipt(format('H2_CHECK','PINNED',id),'result')),'SAME_ID');
 assert.equal(compareRecovery(backup,decodeRecoveryReceipt(format('H2_VERIFY','PINNED',other),'result')),'DIFFERENT_ID');
 assert.equal(compareRecovery(backup,decodeRecoveryReceipt(format('H2_VERIFY','UNPINNED',null),'result')),'UNPINNED');
 assert.equal(compareRecovery(backup,decodeRecoveryReceipt(format('CONFIG_VERIFY','PINNED',id),'result')),'DIFFERENT_FAMILY');
});
test('receipt parser refuses invalid JSON types, extra/duplicate fields, malformed IDs and impossible selections',()=>{
 const valid={schemaVersion:1,kind:'openveyra-recovery-receipt',action:'H2_VERIFY',selection:'PINNED',snapshotId:'a'.repeat(64)},text=JSON.stringify(valid);
 for(const invalid of [null,[],{...valid,schemaVersion:'1'},{...valid,action:['H2_VERIFY']},{...valid,action:'EXECUTE'},
  {...valid,selection:'CREATED'},{...valid,selection:['PINNED']},{...valid,snapshotId:null},{...valid,snapshotId:42},
  {...valid,snapshotId:'A'.repeat(64)},{...valid,snapshotId:'a'.repeat(63)},{...valid,selection:'UNPINNED'},
  {...valid,action:'CONFIG_VERIFY',selection:'UNPINNED',snapshotId:null},{...valid,path:'private-secret'}])
  assert.throws(()=>decodeRecoveryReceipt(JSON.stringify(invalid),'result'));
 for(const invalid of [text.replace('{','{\"selection\":\"UNPINNED\",'),text.replace('"schemaVersion":1','"schemaVersion":1.0'),
  text.replace('H2_VERIFY','H2_\\u0056ERIFY'),text+' '.repeat(MAX_RECOVERY_RECEIPT_BYTES)])
  assert.throws(()=>decodeRecoveryReceipt(invalid,'result'));
});
test('terminal recovery handoff accepts only one bounded receipt line in the appropriate slot',()=>{
 const id='a'.repeat(64),format=(action:string,selection:string)=>JSON.stringify({schemaVersion:1,kind:'openveyra-recovery-receipt',action,selection,snapshotId:id});
 const backup=format('CONFIG_BACKUP','CREATED'),result=format('CONFIG_VERIFY','PINNED');
 const created=decodePastedRecoveryReceipt(backup,'backup'),verified=decodePastedRecoveryReceipt(result,'result');
 assert.equal(compareRecovery(created,verified),'SAME_ID');
 assert.throws(()=>decodePastedRecoveryReceipt(backup,'result'));
 assert.throws(()=>decodePastedRecoveryReceipt(result,'backup'));
 // Existing JSON file import may include formatting; terminal input cannot.
 const pretty=result.replace(',',',\n');assert.equal(decodeRecoveryReceipt(pretty,'result').snapshotId,id);
 for(const input of [pretty,result+'\n',result+'\r',result+'\r\n','private-terminal-prompt '+result,
  result+'\n'+backup,result+' '.repeat(MAX_RECOVERY_RECEIPT_BYTES),result.replace('"schemaVersion":1','"schemaVersion":1.0')]){
  assert.throws(()=>decodePastedRecoveryReceipt(input,'result'));
 }
 const exact=result+' '.repeat(MAX_RECOVERY_RECEIPT_BYTES-result.length);
 assert.equal(decodePastedRecoveryReceipt(exact,'result').snapshotId,id);
 assert.throws(()=>decodePastedRecoveryReceipt(exact+' ','result'));
});
test('backup command templates use only fixed action and inert placeholders, never a receipt ID or a path',()=>{
 for(const action of recoveryActions){
  const command=recoveryCommand(action,true,actionDetails[action].dbUser)!;
  assert(command.startsWith('openveyra manage recovery '));assert(command.endsWith(' --json'));
  assert(command.includes('"--REPLACE;SNAPSHOT_DIR"'));
  assert(command.includes('"--REPLACE;PRIVATE_KEY_DIR"'));
  assert.equal(command.includes('SAVED_ID'),!actionDetails[action].backup);
  assert.equal(command.includes('--db-user DB_USER'),actionDetails[action].dbUser);
  if(!actionDetails[action].dbUser)assert.equal(recoveryCommand(action,false,true),null);
 }
 for(const value of ['',null,'H2_BACKUP;execute','--json',{},[]])assert.equal(recoveryCommand(value,false,false),null);
 assert.equal(recoveryCommand('H2_VERIFY','true',false),null);
 assert.equal(recoveryCommand('H2_VERIFY',false,'true'),null);
});

import {decodeUpdateRecovery,MAX_RECOVERY_REPORT_BYTES,recoveryGuidance,recoveryPhases} from '../src/update-recovery.ts';
test('update recovery inspection preserves exact Java long sequences and all CLI recovery phases',()=>{
 for(const phase of recoveryPhases){
  const text='{"installedSequence":9223372036854775807,"phase":"'+phase+'","activationPerformed":false}\n';
  assert.deepEqual(decodeUpdateRecovery(text),{installedSequence:'9223372036854775807',phase,activationPerformed:false});
 }
 assert.equal(decodeUpdateRecovery('{"phase":"CLEAR","activationPerformed":false,"installedSequence":0}').installedSequence,'0');
 assert.equal(decodeUpdateRecovery('{"installedSequence":9007199254740993,"phase":"MANUAL_REVIEW","activationPerformed":false}').installedSequence,'9007199254740993');
 assert.match(recoveryGuidance.CLEAR.description,/does not verify/);
 assert.match(recoveryGuidance.CHECK_COMMITTED.steps.join(' '),/Do not downgrade/);
 assert.match(recoveryGuidance.MANUAL_REVIEW.steps.join(' '),/Do not reset/);
});
test('legacy native recovery reports require the original trusted maintenance version and manual review',()=>{
 const report=decodeUpdateRecovery('{"installedSequence":1,"phase":"LEGACY_NATIVE","activationPerformed":false}');
 assert.equal(report.phase,'LEGACY_NATIVE');
 assert.match(recoveryGuidance.LEGACY_NATIVE.description,/cannot inspect or recover/);
 assert.match(recoveryGuidance.LEGACY_NATIVE.steps.join(' '),/trusted maintenance CLI version that recorded/);
 assert.match(recoveryGuidance.LEGACY_NATIVE.steps.join(' '),/Do not replace the journal, reset state, downgrade/);
 assert.doesNotMatch(recoveryGuidance.LEGACY_NATIVE.steps.join(' '),/recover-msi|recover-deb|confirm-bundle/);
 assert.throws(()=>decodeUpdateRecovery('{"installedSequence":0,"phase":"LEGACY_NATIVE","activationPerformed":false}'));
});
import {decodeBundleInspection,MAX_BUNDLE_INSPECTION_BYTES,bundleActions} from '../src/bundle-inspection.ts';
test('EXE inspection accepts only three redacted read-only CLI outcomes',()=>{
 for(const nextAction of bundleActions){
  const report={nextAction,activated:false,journalChanged:false};
  assert.deepEqual(decodeBundleInspection(JSON.stringify(report)),report);
 }
 const report={nextAction:'confirm-bundle',activated:false,journalChanged:false},text=JSON.stringify(report);
 for(const invalid of [{...report,nextAction:'prepare-bundle'},{...report,nextAction:['confirm-bundle']},{...report,nextAction:'confirm-bundle; command'},
  {...report,activated:true},{...report,journalChanged:true},{...report,journalChanged:'false'},{...report,keyId:'secret'},
  {...report,nextAction:'CLEAR'},{nextAction:'MANUAL_REVIEW',activated:false}])assert.throws(()=>decodeBundleInspection(JSON.stringify(invalid)));
 for(const invalid of [text.replace('{','{"activated":true,'),text.replace('confirm-bundle','confirm-\\u0062undle'),text+' '.repeat(MAX_BUNDLE_INSPECTION_BYTES)])
  assert.throws(()=>decodeBundleInspection(invalid));
});

import {decodeNativeInspection,MAX_NATIVE_INSPECTION_BYTES,nativeGuidance} from '../src/native-inspection.ts';
test('native package inspection accepts the exact platform-specific redacted CLI shape',()=>{
 for(const kind of ['MSI','DEB'] as const)for(const jdkMajor of [8,11,17,21,25]){
  for(const nextAction of ['CONFIRM_PREVIOUS','REINSTALL_PREVIOUS','CONFIRM_COMMITTED']){
   const report={jdkMajor,nextAction,activationPerformed:false};
   assert.deepEqual(decodeNativeInspection(JSON.stringify(report),kind),report);
  }
 }
 const previous={jdkMajor:21,nextAction:'CONFIRM_PREVIOUS',activationPerformed:false};
 assert.deepEqual(decodeNativeInspection(JSON.stringify(previous),'MSI'),previous);
 assert.deepEqual(decodeNativeInspection(JSON.stringify(previous),'DEB'),previous);
 assert.match(nativeGuidance.MSI.REINSTALL_PREVIOUS!.description,/reported absent/);
 assert.match(nativeGuidance.DEB.REINSTALL_PREVIOUS!.description,/Do not reinstall/);
 assert.match(nativeGuidance.DEB.CONFIRM_PREVIOUS!.description,/without running dpkg/);
 assert.match(nativeGuidance.DEB.CONFIRM_COMMITTED!.description,/Never downgrade/);
});
test('native inspection rejects non-CLI fields, duplicate keys, noncanonical numbers, actions and unsafe content',()=>{
 const valid={jdkMajor:21,nextAction:'REINSTALL_PREVIOUS',activationPerformed:false},text=JSON.stringify(valid);
 for(const invalid of [{...valid,jdkMajor:99},{...valid,jdkMajor:'21'},{...valid,activationPerformed:true},
  {...valid,nextAction:'MANUAL_REVIEW'},{...valid,nextAction:'ACTIVATE'},{...valid,nextAction:['REINSTALL_PREVIOUS']},
  {...valid,keyId:'private-secret'},{...valid,activationPerformed:'false'},{jdkMajor:21,nextAction:'CONFIRM_COMMITTED'},
  null,[],{nextAction:'confirm-bundle',activated:false,journalChanged:false}])assert.throws(()=>decodeNativeInspection(JSON.stringify(invalid),'MSI'));
 for(const invalid of [text.replace('{','{\"jdkMajor\":17,'),text.replace('21','21.0'),text.replace('21','2.1e1'),
  text.replace('REINSTALL_PREVIOUS','REINSTALL_\\u0050REVIOUS'),text+' '.repeat(MAX_NATIVE_INSPECTION_BYTES)])
  assert.throws(()=>decodeNativeInspection(invalid,'DEB'));
});

test('offline EXE recovery phases offer only operator-confirmation guidance, never an installer action',()=>{
 for(const phase of ['BUNDLE_PENDING','BUNDLE_COMMITTED'] as const){
  assert.deepEqual(decodeUpdateRecovery(JSON.stringify({installedSequence:1,phase,activationPerformed:false})),
   {installedSequence:'1',phase,activationPerformed:false});
 }
 const pending=recoveryGuidance.BUNDLE_PENDING.steps.join(' ');
 assert.match(pending,/prepare-bundle/);
 assert.match(pending,/confirm-bundle-rollback/);
 assert.match(pending,/signed inventories and actual installation/);
 assert.match(pending,/does not run an installer, uninstall or downgrade/);
 assert.match(pending,/recover-msi\) does not apply to EXE bundles/);
 const committed=recoveryGuidance.BUNDLE_COMMITTED.steps.join(' ');
 assert.match(committed,/confirm-bundle operation to recheck only the exact installed candidate/);
 assert.doesNotMatch(committed,/confirm-bundle-rollback|prepare-bundle/);
 assert.match(committed,/Do not attempt to restore a prior version or lower the committed floor/);
});
test('update recovery refuses malformed, duplicate, oversized, unbounded or non-CLI reports',()=>{
 const valid='{"installedSequence":7,"phase":"CLEAR","activationPerformed":false}';
 for(const patch of [{activationPerformed:true},{activationPerformed:'false'},{phase:'UNKNOWN'},{phase:'CLEAR\n'},
   {phase:[]},{installedSequence:'7'},{installedSequence:null},{installedSequence:-1},{installedSequence:1.5},
   {phase:'RESTORE_PREVIOUS',installedSequence:0},{phase:'CHECK_COMMITTED',installedSequence:0},
   {phase:'BUNDLE_PENDING',installedSequence:0},{phase:'BUNDLE_COMMITTED',installedSequence:0},
   {state:'/private/state'},{rawError:'secret'},{revokedKeyIds:[]}]){
  assert.throws(()=>decodeUpdateRecovery(JSON.stringify({...JSON.parse(valid),...patch})));
 }
 for(const invalid of [valid.replace('{','{"phase":"CLEAR",'),valid.replace('"installedSequence":7','"installedSequence":7e0'),
  valid.replace('"installedSequence":7','"installedSequence":7.0'),valid.replace('"installedSequence":7','"installedSequence":-0'),
  valid.replace('"installedSequence":7','"installedSequence":9223372036854775808'),valid.replace('"installedSequence":7','"installedSequence":999999999999999999999'),
  valid.replace('"phase"','"ph\\u0061se"'),valid.replace('"CLEAR"','"CLE\\u0041R"'),
  valid.replace(',"activationPerformed":false',''),valid+'\nraw error',' '.repeat(MAX_RECOVERY_REPORT_BYTES)+valid,
  '\uFEFF'+valid,'[]','null','{}']){
  assert.throws(()=>decodeUpdateRecovery(invalid));
 }
});

import {hikariGauges,hasMemoryMetrics,hasOperationMetrics} from '../src/metrics.ts';
const hikari={hikariPools:2,hikariActive:7,hikariIdle:0,hikariWaiting:3};
function poolSample(version:number){
 const result={...sample,schemaVersion:version} as typeof sample & Record<string,number|string>;
 const base=version>4?version-4:version;
 if(base===2||base===4){
  for(const prefix of ['http','jdbc','pool','kafkaPublish','kafkaConsume'])
   for(const suffix of ['Count','Errors','TotalMicros','MaxMicros','Le1ms','Le10ms','Le100ms','Le1000ms','Over1000ms'])result[prefix+suffix]=0;
 }
 if(base===3||base===4)Object.assign(result,{nonHeapUsedBytes:1048576,nonHeapCommittedBytes:2097152,nonHeapMaxBytes:-1,
   metaspaceUsedBytes:-1,metaspaceCommittedBytes:-1,metaspaceMaxBytes:-1,directBufferUsedBytes:1024,directBufferCapacityBytes:1024,directBufferCount:2});
 if(version>=5)Object.assign(result,hikari);
 return result;
}
test('schema 5–8 adds Hikari gauges while preserving schemas 1–4 operations and memory',()=>{
 for(let version=1;version<=8;version++){
  const latest=poolSample(version);
  assert.equal(validateFleet({instances:[{latest,history:[sample,latest]}]}).length,1);
  assert.equal(hasMemoryMetrics(latest),[3,4,7,8].includes(version));
  assert.equal(hasOperationMetrics(latest),[2,4,6,8].includes(version));
  assert.equal(memoryRows(latest).length,[3,4,7,8].includes(version)?2:0);
  assert.equal(operationRows(latest).length,[2,4,6,8].includes(version)?5:0);
  assert.deepEqual(hikariGauges(latest),version>=5?{pools:2,active:7,idle:0,waiting:3}:null);
 }
 const zero={...poolSample(5),hikariPools:1,hikariActive:0,hikariIdle:0,hikariWaiting:0};
 assert.deepEqual(hikariGauges(zero),{pools:1,active:0,idle:0,waiting:0});
 assert.equal(validateFleet({instances:[{latest:zero,history:[]}]}).length,1);
 const upper={...poolSample(8),hikariPools:64,hikariActive:1000000,hikariIdle:1000000,hikariWaiting:1000000};
 assert.equal(validateFleet({instances:[{latest:upper,history:[]}]}).length,1);
});
test('Hikari gauges reject missing, malformed, unexpected old-schema and out-of-range fields',()=>{
 for(let version=1;version<=4;version++){
  for(const field of Object.keys(hikari)){
   const latest={...poolSample(version),[field]:null};
   assert.throws(()=>validateFleet({instances:[{latest,history:[]}]}));
  }
 }
 for(let version=5;version<=8;version++){
  const latest=poolSample(version);
  for(const field of Object.keys(hikari)){
   const missing={...latest};delete missing[field];
   assert.throws(()=>validateFleet({instances:[{latest:missing,history:[]}]}));
   assert.equal(hikariGauges(missing),null);
   for(const invalid of [-1,1.5,NaN,Infinity,'1',null,field==='hikariPools'?65:1000001]){
    const bad={...latest,[field]:invalid};
    assert.throws(()=>validateFleet({instances:[{latest,history:[bad]}]}));
    assert.equal(hikariGauges(bad),null);
   }
  }
 }
 const validate=(latest:unknown)=>validateFleet({instances:[{latest,history:[]}]});
 assert.throws(()=>validate({...poolSample(5),hikariPools:0}));
 assert.throws(()=>validate({...poolSample(5),schemaVersion:6})); // missing required operation counters
 assert.throws(()=>validate({...poolSample(5),schemaVersion:7})); // missing required memory counters
 assert.throws(()=>validate({...poolSample(6),schemaVersion:8}));
 assert.throws(()=>validate({...poolSample(7),schemaVersion:8}));
 assert.throws(()=>validate({...poolSample(8),schemaVersion:9}));
});

import {decodeAiUsage,MAX_AI_USAGE_BYTES} from '../src/ai-usage.ts';
const aiUsage={schemaVersion:1,kind:'openveyra-ai-usage',utcDate:'2028-02-29',externalLimit:20,externalAttempts:2,
 localAttempts:'9223372036854775807',recentCompleted:1,recentFallback:2,recentReserved:1,recentDenied:0,recentLimitChanges:0};
test('AI usage keeps exact long counts and distinguishes the daily budget from recent events',()=>{
 assert.deepEqual(decodeAiUsage(JSON.stringify(aiUsage,null,2)+'\r\n'),{...aiUsage,remaining:18});
 const lowered={...aiUsage,externalAttempts:1000000,externalLimit:0,recentDenied:60,localAttempts:'0'};
 assert.deepEqual(decodeAiUsage(JSON.stringify(lowered)),{...lowered,remaining:0});
});
test('AI usage refuses non-CLI reports, duplicate keys, unexpected fields and invalid counts',()=>{
 const raw=JSON.stringify(aiUsage);
 for(const changes of [{utcDate:'2027-02-29'},{utcDate:'2028-01-01Z'},{utcDate:'2028-13-01'},{kind:'other'},
   {schemaVersion:2},{externalLimit:1000001},{externalAttempts:-1},{externalLimit:'20'},{provider:'extra'},
   {recentFallback:undefined},{recentLimitChanges:61},{recentDenied:65},{recentCompleted:1.5},
   {localAttempts:3},{localAttempts:'01'},{localAttempts:'9223372036854775808'},{localAttempts:'-1'}])
  assert.throws(()=>decodeAiUsage(JSON.stringify({...aiUsage,...changes})));
 for(const text of ['{}','[]','null',raw.replace('{','{"externalLimit":22,'),raw.replace('20,','2e1,'),
  raw.replace('20,','20.0000000000000001,'),raw.replace('20,','-0,'),raw.replace('kind','\\u006bind'),
  raw+' '.repeat(MAX_AI_USAGE_BYTES)])assert.throws(()=>decodeAiUsage(text));
});

import {heapHandoff,heapCommand,sameHeapHandoff,MAX_HEAP_SAMPLE_AGE_MS} from '../src/heap-handoff.ts';
test('isolated heap handoff targets exact uniquely retained local measurement and survives new telemetry',()=>{
 const now=2000000,endpoint={protocol:'http:',hostname:'127.0.0.1',port:'9199'};
 const last={...sample,receivedAtEpochMs:now-100};
 const vm={latest:last,history:[last]};
 const initial=heapHandoff([vm],last.instanceId,endpoint,now)!;
 assert.equal(heapCommand(initial),'openveyra diagnose --isolated-heap --instance '+last.instanceId+' --port 9199 --received-at 1999900 --json');
 const next={...last,receivedAtEpochMs:now,heapUsedBytes:92};
 assert(sameHeapHandoff(initial,heapHandoff([{latest:next,history:[last,next]}],last.instanceId,endpoint,now,initial.receivedAtEpochMs)));
 assert(!sameHeapHandoff(initial,heapHandoff([{latest:next,history:[next]}],last.instanceId,endpoint,now,initial.receivedAtEpochMs)));
 assert(!sameHeapHandoff(initial,heapHandoff([{latest:next,history:[{...last,heapUsedBytes:91},next]}],last.instanceId,endpoint,now,initial.receivedAtEpochMs)));
 assert.equal(heapHandoff([{latest:next,history:[next,last]}],last.instanceId,endpoint,now,initial.receivedAtEpochMs),null);
 assert.equal(heapHandoff([{latest:next,history:[...Array(60).fill(last),next]}],last.instanceId,endpoint,now),null);
});
test('isolated heap handoff rejects unsafe endpoints and ambiguous, expired or inconsistent samples',()=>{
 const now=2000000,endpoint={protocol:'http:',hostname:'127.0.0.1',port:'9199'};
 const last={...sample,receivedAtEpochMs:now};
 const vm={latest:last,history:[last]};
 for(const where of [{...endpoint,protocol:'https:'},{...endpoint,hostname:'localhost'},{...endpoint,hostname:'127.0.0.1.evil'},{...endpoint,port:''},{...endpoint,port:'0'},{...endpoint,port:'65536'},{...endpoint,port:'00081'},{...endpoint,port:'80 --flag'}])
  assert.equal(heapHandoff([vm],last.instanceId,where,now),null);
 const badSamples=[{...last,heapMaxBytes:-1},{...last,heapMaxBytes:0},{...last,heapMaxBytes:94},{...last,heapUsedBytes:96},{...last,heapCommittedBytes:95.1},{...last,heapUsedBytes:-1},{...last,heapMaxBytes:Number.MAX_SAFE_INTEGER+1},{...last,receivedAtEpochMs:now+1},{...last,receivedAtEpochMs:0},{...last,receivedAtEpochMs:now-.5},{...last,receivedAtEpochMs:now-MAX_HEAP_SAMPLE_AGE_MS-1},{...last,instanceId:'a'.repeat(36)},{...last,instanceId:'ABCDEFAB-0000-0000-0000-000000000000'}];
 for(const bad of badSamples)assert.equal(heapHandoff([{latest:bad,history:[bad]}],bad.instanceId,endpoint,now),null);
 for(const bad of [{latest:last,history:[]},{latest:last,history:[last,last]},{latest:last,history:[{...last,heapMaxBytes:101}]},{latest:last,history:[last,{...last,receivedAtEpochMs:now-1,instanceId:'00000000-0000-0000-0000-000000000002'}]}])
  assert.equal(heapHandoff([bad],last.instanceId,endpoint,now),null);
 assert.equal(heapHandoff([vm,vm],last.instanceId,endpoint,now),null);
 const boundary={...last,receivedAtEpochMs:now-MAX_HEAP_SAMPLE_AGE_MS};
 assert(heapHandoff([{latest:boundary,history:[boundary]}],last.instanceId,endpoint,now));
});

import {diagnosticReadiness,diagnosticInstances,diagnosticAgentAvailable} from '../src/diagnostic-readiness.ts';
test('diagnostic readiness uses one explicitly selected current JVM and one ready catalog entry per step',()=>{
 const vm={latest:sample,history:[sample]},other={latest:{...sample,instanceId:'00000000-0000-0000-0000-000000000002'},history:[]};
 const agents=[{id:'memory-analysis',execution:'telemetry'}],plan=['memory-analysis'];
 assert.equal(diagnosticReadiness(true,true,[vm,other],agents,sample.instanceId,plan),'');
 for(const fleet of [[],[other],[vm,vm,other]])assert.match(diagnosticReadiness(true,true,fleet,agents,sample.instanceId,plan),/uniquely listed JVM/);
 assert.deepEqual(diagnosticInstances([vm,vm,other]),[other]);
 assert.match(diagnosticReadiness(true,true,[vm],agents,'',plan),/Select/);
 assert.match(diagnosticReadiness(false,true,[vm],agents,sample.instanceId,plan),/Fleet telemetry is unavailable/);
 assert.match(diagnosticReadiness(true,false,[vm],agents,sample.instanceId,plan),/catalog is unavailable/);
 assert.match(diagnosticReadiness(true,true,[vm],agents,sample.instanceId,[]),/Choose/);
 for(const catalog of [[],[...agents,...agents],[{id:'memory-analysis',execution:'archive-required'}]]) {
  assert(!diagnosticAgentAvailable(catalog,'memory-analysis'));
  assert.match(diagnosticReadiness(true,true,[vm],catalog,sample.instanceId,plan),/selected diagnostic agent is unavailable/);
 }
 assert.deepEqual(plan,['memory-analysis']);
});

import {diagnosticCatalog} from '../src/workflow.ts';
test('refuse ambiguous or malformed catalogs and unknown telemetry handlers',()=>{
 const agent={id:'memory-analysis',name:'Memory Analysis Agent',execution:'telemetry'};
 const archive={id:'java-security',name:'Java Security Agent',execution:'archive-required'};
 assert.deepEqual(diagnosticCatalog([{...agent,version:'1.0'},archive]),[agent,archive]);
 for(const bad of [null,[null],[agent,agent],[{...agent,id:'other'}],[{...agent,name:''}],
    [{...archive,execution:'telemetry'}],[{...agent,execution:'unknown'}]])assert.throws(()=>diagnosticCatalog(bad));
});

import {decodeExperiment,MAX_EXPERIMENT_BYTES} from '../src/tuning.ts';
import {decodeTuningReview,MAX_TUNING_REVIEW_BYTES,rollbackText} from '../src/tuning-review.ts';
test('reopen exported tuning experiments exactly; every pair becomes an editable independent draft',()=>{
 const original=JSON.parse(readFileSync(new URL('./fixtures/tuning.json',import.meta.url),'utf8'));
 const imported=decodeExperiment(JSON.stringify(original));
 assert.deepEqual(JSON.parse(encodeExperiment(imported)),original);
 imported.pairs[0].baseline.throughput='1050';
 assert.equal(JSON.parse(encodeExperiment(imported)).baseline[0].throughput,1050);
 assert.equal(original.baseline[0].throughput,1000);
 assert.equal(imported.pairs[1].baseline.throughput,'1010');
 const maximum={...original,baseline:Array(20).fill(original.baseline[0]),candidate:Array(20).fill(original.candidate[0])};
 assert.equal(decodeExperiment(JSON.stringify(maximum)).pairs.length,20);
});
test('reopen refuses duplicate, unknown, malformed, extended and noncanonical experiment data',()=>{
 const original=JSON.parse(readFileSync(new URL('./fixtures/tuning.json',import.meta.url),'utf8'));
 const valid=JSON.stringify(original);
 for(const value of [{...original,jdk:8,change:'UNIFIED_LOGGING'},{...original,workload:'foo/bar'},{...original,jdk:'21'},
  {...original,baseline:original.baseline.slice(1)},{...original,baseline:[...original.baseline.slice(0,2),{...original.baseline[0],secret:'x'}]},
  {...original,baseline:[...original.baseline.slice(0,2),{...original.baseline[0],errorPpm:-1}]},
  {...original,candidate:[...original.candidate.slice(0,2),{...original.candidate[0],rssMiB:16777217}]},
  {...original,baseline:Array(21).fill(original.baseline[0]),candidate:Array(21).fill(original.candidate[0])},{...original,token:'secret'}])
  assert.throws(()=>decodeExperiment(JSON.stringify(value)));
 for(const text of [' '+valid+' '.repeat(MAX_EXPERIMENT_BYTES),valid.replace('"jdk":21','"jdk":21,"jdk":21'),
  valid.replace('"throughput":1000','"throughput":999,"throughput":1000'),valid.replace('"jdk":21','"jdk":2.1e1'),
  valid.replace('"errorPpm":0','"errorPpm":-0'),valid.replace('"throughput":1000','"throughput":1000.00000000000001'),
  valid.replace('"workload":"orders"','"workload":"ord\\u0065rs"')])assert.throws(()=>decodeExperiment(text));
});
test('CLI tuning review distinguishes advisory outcomes; rejects inconsistent and authority-bearing reports',()=>{
 const input=readFileSync(new URL('./fixtures/tuning-review.json',import.meta.url),'utf8'),original=JSON.parse(input);
 assert.equal(decodeTuningReview(input).decision,'REVIEW_REQUIRED');
 for(const [decision,reasons] of [
  ['ROLLBACK_RECOMMENDED',['THROUGHPUT_REGRESSION','MEMORY_BUDGET']],
  ['INCONCLUSIVE_BASELINE',['BASELINE_OUTSIDE_BUDGET']],
  ['NO_CLEAR_GAIN',['INSUFFICIENT_REPEATABLE_GAIN']]
 ])assert.equal(decodeTuningReview(JSON.stringify({...original,decision,reasons,throughputWins:1})).decision,decision);
 assert.equal(decodeTuningReview(JSON.stringify({...original,change:'UNIFIED_LOGGING',activation:'DYNAMIC_IF_SUPPORTED'})).activation,'DYNAMIC_IF_SUPPORTED');
 for(const invalid of [{...original,approved:true},{...original,autoMutation:true},{...original,pairs:2},{...original,latencyWins:4},
  {...original,reasons:['REPEATED_GAIN','REPEATED_GAIN']},{...original,decision:['REVIEW_REQUIRED']},
  {...original,throughputWins:1},{...original,decision:'NO_CLEAR_GAIN',reasons:['INSUFFICIENT_REPEATABLE_GAIN']},
  {...original,decision:'ROLLBACK_RECOMMENDED',reasons:['THROUGHPUT_REGRESSION']},
  {...original,change:'UNIFIED_LOGGING',jdk:8,activation:'DYNAMIC_IF_SUPPORTED'},
  {...original,activation:'DYNAMIC_IF_SUPPORTED'},{...original,rollback:'Apply settings'},{...original,secret:'token'}])
  assert.throws(()=>decodeTuningReview(JSON.stringify(invalid)));
 assert.equal(original.rollback,rollbackText);
 for(const invalid of [input+' '.repeat(MAX_TUNING_REVIEW_BYTES),input.replace('"pairs":3','"pairs":3,"pairs":3'),input.replace('"pairs":3','"pairs":3e0')])
  assert.throws(()=>decodeTuningReview(invalid));
});

import {scheduleTarget,scheduleCommands,MAX_SCHEDULE_TARGET_AGE_MS} from '../src/schedule-maintenance.ts';
test('schedule maintenance prepares only separate literal commands for an explicitly current local JVM',()=>{
 const now=2000000,endpoint={protocol:'http:',hostname:'127.0.0.1',port:'18021'};
 const latest={...sample,receivedAtEpochMs:now},vm={latest,history:[latest]};
 const target=scheduleTarget([vm],latest.instanceId,endpoint,now);
 const old='00000000-0000-0000-0000-000000000099';
 assert.deepEqual(scheduleCommands('my-watch',old,target),['pause my-watch','list','rebind my-watch '+old+' '+latest.instanceId,'list','resume my-watch'].map(s=>'openveyra manage flow '+s));
 for(const name of ['', 'x;whoami','two words','a'.repeat(41),'name\n','$(echo x)'])assert.equal(scheduleCommands(name,old,target),null);
 for(const previous of [latest.instanceId,old+'\n','ABCDEF00-0000-0000-0000-000000000099','bad-id'])assert.equal(scheduleCommands('my-watch',previous,target),null);
 for(const unsafe of [{...endpoint,hostname:'localhost'},{...endpoint,protocol:'https:'},{...endpoint,port:''},{...endpoint,port:'00080'}])
  assert.equal(scheduleTarget([vm],latest.instanceId,unsafe,now),null);
 for(const fleet of [[],[vm,vm],[{latest,history:[]}],[{latest,history:[latest,latest]}],[{latest,history:[{...latest,instanceId:old}]}]])
  assert.equal(scheduleTarget(fleet,latest.instanceId,endpoint,now),null);
 assert.equal(scheduleTarget([vm],latest.instanceId,endpoint,now-1),null);
 assert.equal(scheduleTarget([vm],latest.instanceId,endpoint,now+MAX_SCHEDULE_TARGET_AGE_MS+1),null);
 assert(scheduleTarget([vm],latest.instanceId,endpoint,now+MAX_SCHEDULE_TARGET_AGE_MS));
});

import {decodeProfileStatus,MAX_AI_STATUS_BYTES} from '../src/local-ai.ts';
test('profile status binds to a known provider and discards all file guidance',()=>{
 const sample={schemaVersion:1,kind:'openveyra-ai-status',provider:'ollama',state:'ABSENT',guidance:'do not render'};
 for(const [state,hint] of Object.entries({ABSENT:'OS account',INCOMPLETE:'backup',BUSY_OR_INTERRUPTED:'Do not delete',PRESENT_UNVERIFIED:'profile check'})){
  const result=decodeProfileStatus(JSON.stringify({...sample,state}),'ollama');
  assert.equal(result.state,state);
  assert.ok(result.advice.includes(hint));
  assert.ok(!JSON.stringify(result).includes(sample.guidance));
 }
 const body=JSON.stringify(sample);
 assert.throws(()=>decodeProfileStatus(body,'openai'));
 for(const patch of [{state:'constructor'},{state:'UNKNOWN'},{guidance:null},{provider:'other'},{kind:'other'},{secret:'unexpected'}]){
  assert.throws(()=>decodeProfileStatus(JSON.stringify({...sample,...patch}),'ollama'));
 }
 for(const bad of [body.replace('{','{"state":"ABSENT",'),body.replace(':1',':1.0'),body+' '.repeat(MAX_AI_STATUS_BYTES),'{']){
  assert.throws(()=>decodeProfileStatus(bad,'ollama'));
 }
});

import {profileReportCommand,decodeProfileCheck,MAX_AI_CHECK_BYTES} from '../src/local-ai.ts';
test('profile check report requires a selected provider and source and only fixed success data',()=>{
 const sample={schemaVersion:1,kind:'openveyra-ai-check',provider:'ollama',source:'BACKUP',state:'LOCAL_VERIFIED'};
 const body=JSON.stringify(sample);
 assert.deepEqual(decodeProfileCheck(body,'ollama','BACKUP'),{source:'BACKUP',state:'LOCAL_VERIFIED'});
 assert.deepEqual(decodeProfileCheck(JSON.stringify({...sample,source:'ACTIVE'}),'ollama','ACTIVE'),{source:'ACTIVE',state:'LOCAL_VERIFIED'});
 assert.equal(profileReportCommand('ollama','ACTIVE'),'openveyra manage ai check ollama --json');
 assert.equal(profileReportCommand('azure-openai','BACKUP'),'openveyra manage ai check azure-openai --backup-root BACKUP_ROOT_ABSOLUTE_PATH --host CONFIGURED_DNS_HOST --json');
 for(const bad of ['','openai; ls',null])assert.equal(profileReportCommand(bad,'BACKUP'),null);
 assert.equal(profileReportCommand('ollama','backup path'),null);
 assert.throws(()=>decodeProfileCheck(body,'openai','BACKUP'));
 assert.throws(()=>decodeProfileCheck(body,'ollama','ACTIVE'));
 for(const patch of [{state:'FAILED'},{path:'/private/backup'},{host:'private'},{provider:'other'},{kind:'other'},{source:'other'}])
  assert.throws(()=>decodeProfileCheck(JSON.stringify({...sample,...patch}),'ollama','BACKUP'));
 for(const bad of [body.replace('{','{"source":"ACTIVE",'),body.replace(':1',':1.0'),body+' '.repeat(MAX_AI_CHECK_BYTES),'{'])
  assert.throws(()=>decodeProfileCheck(bad,'ollama','BACKUP'));
});

import {profileBackupCommand} from '../src/local-ai.ts';
test('profile backup command contains only literal provider and local substitution placeholders',()=>{
 assert.equal(profileBackupCommand('ollama'),'openveyra manage ai backup ollama --to NEW_BACKUP_ROOT_ABSOLUTE_PATH --json');
 assert.equal(profileBackupCommand('azure-openai'),'openveyra manage ai backup azure-openai --to NEW_BACKUP_ROOT_ABSOLUTE_PATH --host CONFIGURED_DNS_HOST --json');
 for(const bad of ['',null,'ollama; echo private','../profile'])assert.equal(profileBackupCommand(bad),null);
});

import {profileRestoreCommand} from '../src/local-ai.ts';
test('profile restore command contains only fixed provider, confirmation and terminal path placeholders',()=>{
 assert.equal(profileRestoreCommand('ollama'),'openveyra manage ai restore ollama --backup-root BACKUP_ROOT_ABSOLUTE_PATH --confirm-offline --json');
 assert.equal(profileRestoreCommand('azure-openai'),'openveyra manage ai restore azure-openai --backup-root BACKUP_ROOT_ABSOLUTE_PATH --confirm-offline --host CONFIGURED_DNS_HOST --json');
 for(const bad of ['',null,'ollama; echo private','../profile'])assert.equal(profileRestoreCommand(bad),null);
});

import {decodeJdkIntegrity,MAX_JDK_INTEGRITY_BYTES} from '../src/jdk-integrity.ts';
test('launcher integrity report distinguishes actual hash result from unresolved selection',()=>{
 const sample={schemaVersion:1,kind:'openveyra-jdk-integrity',source:'PROJECT_PIN',requestedVersion:'17',
  resolution:'UNIQUE',matches:1,selectedVersion:'17.0.10',major:17,result:'MATCH'};
 const body=JSON.stringify(sample);
 assert.equal(decodeJdkIntegrity(body).result,'MATCH');
 assert.equal(decodeJdkIntegrity(JSON.stringify({...sample,result:'MISMATCH'})).result,'MISMATCH');
 for(const [resolution,matches] of [['MISSING',0],['AMBIGUOUS',2]]){
  assert.equal(decodeJdkIntegrity(JSON.stringify({...sample,resolution,matches,result:resolution,selectedVersion:null,major:null})).result,resolution);
 }
 for(const patch of [{digest:'private'},{path:'/private'},{result:'VERIFIED'},{major:21},{matches:2},
  {requestedVersion:'17.0.12'},{source:'BUILT_IN'},{selectedVersion:'21.0.1'},{result:'MISSING'}])
  assert.throws(()=>decodeJdkIntegrity(JSON.stringify({...sample,...patch})));
 for(const bad of [body.replace('{','{"result":"MATCH",'),body.replace(':1',':1.0'),body+' '.repeat(MAX_JDK_INTEGRITY_BYTES),'{'])
  assert.throws(()=>decodeJdkIntegrity(bad));
});

import {decodeEvaluationComparison} from '../src/ai-evaluation.ts';
function evaluationComparisonFixture(){
 return {schemaVersion:1,kind:'openveyra-ai-evaluation-comparison',evidence:'DECLARED_ONLY',fallbackCause:'NOT_OBSERVED',
  sameDeclaredProvider:true,sameDeclaredRuntime:false,sameDeclaredSettings:false,
  left:{modelOrders:4,exactOrders:2,providerFallbacks:0,unavailable:1,untested:1,identicalModelPairs:2,doubleFallbackPairs:0,outcomes:[['EXACT','EXACT'],['OTHER_ORDER','OTHER_ORDER'],['UNAVAILABLE','UNTESTED']]},
  right:{modelOrders:0,exactOrders:0,providerFallbacks:2,unavailable:0,untested:4,identicalModelPairs:0,doubleFallbackPairs:1,outcomes:[['FALLBACK','FALLBACK'],['UNTESTED','UNTESTED'],['UNTESTED','UNTESTED']]}};
}
test('evaluation review distinguishes scores and incomplete observations',()=>{
 const data=decodeEvaluationComparison(JSON.stringify(evaluationComparisonFixture()));
 assert.equal(data.left.exactOrders,2);assert.equal(data.left.identicalModelPairs,2);
 assert.equal(data.right.providerFallbacks,2);assert.equal(data.right.untested,4);
 assert.equal(data.sameDeclaredRuntime,false);
 assert.deepEqual(data.left.outcomes[2],['UNAVAILABLE','UNTESTED']);
});
test('evaluation review rejects impossible summaries, unknown data and ambiguous encodings',()=>{
 const source=evaluationComparisonFixture(),text=JSON.stringify(source);
 for(const bad of [
  text.replace('"schemaVersion":1','"schemaVersion":1.0'),text.replace('"modelOrders":4','"modelOrders":4e0'),
  text.replace('"sameDeclaredProvider":true','"sameDeclaredProvider":false,"sameDeclaredProvider":true'),text.replace('"modelOrders":4','"modelOrders":4,"modelOrders":4'),
  text.replace('"exactOrders":2','"exactOrders":3'),text.replace('"identicalModelPairs":2','"identicalModelPairs":0'),
  text.replace('"identicalModelPairs":2','"identicalModelPairs":3'),text.replace('"doubleFallbackPairs":1','"doubleFallbackPairs":0'),
  text.replace('"FALLBACK"','"UNSUPPORTED"'),text.replace('"DECLARED_ONLY"','"VERIFIED"'),
  text.replace('"NOT_OBSERVED"','"UNSUPPORTED"'),text.replace('"sameDeclaredProvider":true','"sameDeclaredProvider":"true"'),
  JSON.stringify({...source,raw:'private-secret'}),JSON.stringify({...source,left:{...source.left,outcomes:[['EXACT','EXACT']]}}),
  text+' '.repeat(4096),text+'{}',text.replace('EXACT','\\u0045XACT')
 ]) assert.throws(()=>decodeEvaluationComparison(bad),bad.slice(0,150));
});

import {pairedSlotCounts} from '../src/ai-evaluation.ts';
function repeatedEvaluationFixture(){
 const base=evaluationComparisonFixture();
 return {...base,kind:'openveyra-ai-evaluation-repeat-comparison',sameDeclaredModel:true,
  left:{modelOrders:3,exactOrders:1,providerFallbacks:1,unavailable:1,untested:1,identicalModelPairs:1,doubleFallbackPairs:0,
   outcomes:[['OTHER_ORDER','OTHER_ORDER'],['EXACT','UNTESTED'],['FALLBACK','UNAVAILABLE']]},
  right:{modelOrders:3,exactOrders:1,providerFallbacks:1,unavailable:1,untested:1,identicalModelPairs:0,doubleFallbackPairs:0,
   outcomes:[['OTHER_ORDER','OTHER_ORDER'],['UNAVAILABLE','EXACT'],['FALLBACK','UNTESTED']]},
  pairedSlots:[['IDENTICAL_MODEL_ORDER','DIFFERENT_MODEL_ORDER'],['LEFT_MODEL_ONLY','RIGHT_MODEL_ONLY'],['BOTH_FALLBACK','NO_MODEL_ORDER']]};
}
test('same declared model review compares only valid corresponding model orders and preserves inconclusive slots',()=>{
 const original=decodeEvaluationComparison(JSON.stringify(evaluationComparisonFixture()));
 assert.equal(original.sameDeclaredModel,undefined);assert.equal(original.pairedSlots,undefined);
 const fixture=repeatedEvaluationFixture();
 const report=decodeEvaluationComparison(JSON.stringify(fixture));
 assert.equal(report.sameDeclaredModel,true);
 assert.deepEqual(report.pairedSlots,fixture.pairedSlots);
 assert.deepEqual(pairedSlotCounts(report.pairedSlots!).map(row=>row.count),[1,1,1,1,1,1]);
 assert.equal(report.sameDeclaredRuntime,false);
 for(const bad of [
  {...fixture,sameDeclaredModel:false},{...fixture,sameDeclaredModel:'true'},{...fixture,kind:'openveyra-ai-evaluation-comparison'},
  {...fixture,pairedSlots:[['IDENTICAL_MODEL_ORDER','DIFFERENT_MODEL_ORDER'],['LEFT_MODEL_ONLY','RIGHT_MODEL_ONLY']]},
  {...fixture,pairedSlots:[['IDENTICAL_MODEL_ORDER','DIFFERENT_MODEL_ORDER'],['BOTH_FALLBACK','RIGHT_MODEL_ONLY'],['BOTH_FALLBACK','NO_MODEL_ORDER']]},
  {...fixture,pairedSlots:[['IDENTICAL_MODEL_ORDER','DIFFERENT_MODEL_ORDER'],['LEFT_MODEL_ONLY','RIGHT_MODEL_ONLY'],['IDENTICAL_MODEL_ORDER','NO_MODEL_ORDER']]},
  {...fixture,pairedSlots:[['IDENTICAL_MODEL_ORDER','DIFFERENT_MODEL_ORDER'],['LEFT_MODEL_ONLY','RIGHT_MODEL_ONLY'],['BOTH_FALLBACK','DIFFERENT_MODEL_ORDER']]},
  {...fixture,pairedSlots:[['IDENTICAL_MODEL_ORDER','DIFFERENT_MODEL_ORDER'],['LEFT_MODEL_ONLY','RIGHT_MODEL_ONLY'],['BOTH_FALLBACK','UNSUPPORTED']]},
  {...fixture,modelSha256:'a'.repeat(64)}
 ])assert.throws(()=>decodeEvaluationComparison(JSON.stringify(bad)));
 const bothExact={...structuredClone(fixture),left:{...fixture.left,exactOrders:3,outcomes:[['EXACT','EXACT'],['EXACT','UNTESTED'],['FALLBACK','UNAVAILABLE']]},
  right:{...fixture.right,exactOrders:3,identicalModelPairs:1,outcomes:[['EXACT','EXACT'],['UNAVAILABLE','EXACT'],['FALLBACK','UNTESTED']]}};
 assert.throws(()=>decodeEvaluationComparison(JSON.stringify(bothExact))); // same expected order cannot differ
 bothExact.pairedSlots[0][1]='IDENTICAL_MODEL_ORDER';
 assert.equal(decodeEvaluationComparison(JSON.stringify(bothExact)).pairedSlots?.[0][1],'IDENTICAL_MODEL_ORDER');
 // Cross-run equivalences must be feasible with the within-file identical
 // pair totals, even when OTHER_ORDER categories conceal exact sequences.
 const bothPairedIdentical=structuredClone(fixture);
 bothPairedIdentical.pairedSlots[0][1]='IDENTICAL_MODEL_ORDER';
 assert.throws(()=>decodeEvaluationComparison(JSON.stringify(bothPairedIdentical))); // left repeated, right not
 bothPairedIdentical.right.identicalModelPairs=1;
 assert(decodeEvaluationComparison(JSON.stringify(bothPairedIdentical)).pairedSlots);
 const conflictingWithinTotals=structuredClone(fixture);
 conflictingWithinTotals.right.identicalModelPairs=1;
 assert.throws(()=>decodeEvaluationComparison(JSON.stringify(conflictingWithinTotals))); // one cross match and one mismatch, both sides repeated
 conflictingWithinTotals.pairedSlots[0][0]='DIFFERENT_MODEL_ORDER';
 assert(decodeEvaluationComparison(JSON.stringify(conflictingWithinTotals)).pairedSlots); // repeated A versus repeated B is possible
 const line=JSON.stringify(fixture);
 assert.throws(()=>decodeEvaluationComparison(line.replace('"sameDeclaredModel":true','"sameDeclaredModel":false,"sameDeclaredModel":true')));
 assert.throws(()=>decodeEvaluationComparison(line.replace('IDENTICAL_MODEL_ORDER','IDENTICAL_MODEL_\\u004fRDER')));
});

import {evaluationCommands,decodePastedEvaluationComparison} from '../src/ai-evaluation.ts';
test('evaluation commands use only the fixed loopback provider and preserves synthetic multiplicity',()=>{
 for(const provider of ['ollama','llama-cpp','lm-studio']){
  const commands=evaluationCommands(provider);
  assert.deepEqual(commands,[
   'openveyra manage ai triage '+provider+' high_gc,heap_pressure,deadlock,heap_pressure --json',
   'openveyra manage ai triage '+provider+' thread_pressure,latency_regression,pool_pressure --json',
   'openveyra manage ai triage '+provider+' allocation_pressure,cpu_saturation,vulnerability_review --json'
  ]);
 }
 for(const bad of ['openai','azure-openai','ollama --allow-external','llama-cpp; echo private','',null,{},['ollama']])assert.deepEqual(evaluationCommands(bad),[]);
});
test('evaluation terminal paste accepts one receipt line only',()=>{
 const body=JSON.stringify(evaluationComparisonFixture());
 for(const suffix of ['','\n','\r\n'])assert.deepEqual(decodePastedEvaluationComparison(body+suffix),decodeEvaluationComparison(body));
 for(const bad of ['terminal log\n'+body,body+'\nterminal log',body+'\n\n',body.replace(',"kind"',',\n"kind"'),JSON.stringify({kind:'openveyra-ai-evaluation',provider:'ollama'}),body+' '.repeat(4096)])assert.throws(()=>decodePastedEvaluationComparison(bad));
});

import {decodeRuntimeCorrelation} from '../src/runtime-inventory.ts';
function runtimeCorrelationFixture(){
 const row=(archiveIndex:number,sha256:string,reportedLoadedClassCount:number|null)=>({archiveIndex,sha256,snapshotArchiveMatch:reportedLoadedClassCount!==null,reportedLoadedClassCount});
 return {source:'operator-supplied-runtime-inventory',snapshotAuthenticated:false,vulnerabilityReachabilityEstablished:false,
  observedClasses:5,unknownOriginClasses:1,truncated:true,
  archives:[row(1,'a'.repeat(64),3),row(2,'b'.repeat(64),null),row(3,'a'.repeat(64),3)]};
}
test('runtime archive correlation preserves duplicates and distinguishes missing from zero',()=>{
 const r=decodeRuntimeCorrelation(JSON.stringify(runtimeCorrelationFixture()));
 assert.equal(r.archives.length,3);assert.equal(r.archives[1].reportedLoadedClassCount,null);
 assert.equal(r.archives[2].reportedLoadedClassCount,3);assert.equal(r.truncated,true);
});
test('runtime archive correlation refuses inconsistent declarations, private fields and ambiguous JSON',()=>{
 const fixture=runtimeCorrelationFixture(),body=JSON.stringify(fixture);
 for(const bad of [
  body.replace('"observedClasses":5','"observedClasses":5.0'),body.replace('"observedClasses":5','"observedClasses":5e0'),
  body.replace('"truncated":true','"truncated":false,"truncated":true'),
  body.replace('"archiveIndex":1','"archiveIndex":1,"archiveIndex":1'),
  body.replace('"reportedLoadedClassCount":3','"reportedLoadedClassCount":0'),
  body.replace('"reportedLoadedClassCount":3','"reportedLoadedClassCount":4'),
  body.replace('"snapshotArchiveMatch":false','"snapshotArchiveMatch":true'),
  body.replace('"reportedLoadedClassCount":null','"reportedLoadedClassCount":0'),
  body.replace('"archiveIndex":2','"archiveIndex":3'),body.replace('a'.repeat(64),'A'.repeat(64)),
  JSON.stringify({...fixture,source:'private-host'}),JSON.stringify({...fixture,snapshotAuthenticated:true}),
  JSON.stringify({...fixture,vulnerabilityReachabilityEstablished:true}),JSON.stringify({...fixture,unknownOriginClasses:3}),
  JSON.stringify({...fixture,archives:[aWithDifferentDigest(),...fixture.archives.slice(1)]}),
  JSON.stringify({...fixture,archives:[]}),JSON.stringify({...fixture,archives:Array(17).fill(fixture.archives[0])}),
  body.replace('"sha256"','"path"'),body+'{}',body+' '.repeat(8192),body.replace('"source"','"\\u0073ource"')
 ])assert.throws(()=>decodeRuntimeCorrelation(bad),bad.slice(0,130));
 function aWithDifferentDigest(){return {...fixture.archives[0],sha256:'c'.repeat(64)}}
});

import {decodePackageDoctor} from '../src/package-doctor.ts';
function doctorFixture(){
 return {healthy:true,qualificationStatus:'DEV-FIXTURE-NOT-FOR-RELEASE',appJdkPresent:true,appJdkVersion:'21.0.5',
  mgmtRuntimeVersion:'17.0.13',studioBundled:true,studioAssetsReady:true,appJdkBundled:true,appCompilerBundled:true,
  managementRuntimeBundled:true,healthReason:'OK',discoveredJdks:2,externalDepsRequired:false};
}
test('doctor report accepts independent component failures and keeps layout separate from qualification',()=>{
 const d=doctorFixture();
 assert.equal(decodePackageDoctor(JSON.stringify(d)).qualificationStatus,'DEV-FIXTURE-NOT-FOR-RELEASE');
 const variants=[
  {...d,healthy:false,healthReason:'INCOMPLETE_DEV_PACKAGE',qualificationStatus:'INCOMPLETE_DEV_PACKAGE',appJdkPresent:false,appJdkBundled:false,appCompilerBundled:false,appJdkVersion:'MISSING'},
  {...d,healthy:false,healthReason:'APP_JDK_PROBE_FAILED',qualificationStatus:'APP_JDK_PROBE_FAILED',appJdkVersion:'UNKNOWN'},
  {...d,healthy:false,healthReason:'APP_JDK_SELECTION_INVALID',qualificationStatus:'APP_JDK_SELECTION_INVALID'},
  {...d,healthy:false,healthReason:'APP_JDK_VERSION_MISMATCH',qualificationStatus:'APP_JDK_VERSION_MISMATCH'},
  {...d,healthy:false,healthReason:'APP_JDK_NOT_BUNDLED',appJdkBundled:false},
  {...d,healthy:false,healthReason:'APP_COMPILER_NOT_BUNDLED',appJdkBundled:false,appCompilerBundled:false},
  {...d,healthy:false,healthReason:'MANAGEMENT_RUNTIME_NOT_BUNDLED',managementRuntimeBundled:false,externalDepsRequired:true},
  {...d,healthy:false,healthReason:'STUDIO_NOT_BUNDLED',studioBundled:false,studioAssetsReady:false},
  {...d,healthy:false,healthReason:'STUDIO_ASSETS_INCOMPLETE',studioAssetsReady:false}
 ];
 for(const variant of variants)assert.equal(decodePackageDoctor(JSON.stringify(variant)).healthReason,variant.healthReason);
});
test('doctor report rejects fabricated readiness, unknown fields and ambiguous encodings',()=>{
 const d=doctorFixture(),body=JSON.stringify(d);
 for(const bad of [
  {...d,healthy:false},{...d,studioBundled:false},{...d,appCompilerBundled:false},{...d,externalDepsRequired:true},
  {...d,qualificationStatus:'private-package-path'},{...d,appJdkVersion:'/private/java'},
  {...d,appJdkVersion:'MISSING'},{...d,appJdkVersion:'UNKNOWN'},{...d,qualificationStatus:'INCOMPLETE_DEV_PACKAGE'},
  {...d,healthReason:'APP_COMPILER_NOT_BUNDLED',healthy:false,appJdkBundled:false},
  {...d,healthReason:'STUDIO_NOT_BUNDLED',healthy:false,studioBundled:false,studioAssetsReady:false,managementRuntimeBundled:false,externalDepsRequired:true},
  {...d,discoveredJdks:10001},{...d,appJdkLocation:'/private/path'}
 ])assert.throws(()=>decodePackageDoctor(JSON.stringify(bad)));
 for(const bad of [body.replace('"discoveredJdks":2','"discoveredJdks":2.0'),body.replace('"discoveredJdks":2','"discoveredJdks":2e0'),
  body.replace('"healthy":true','"healthy":false,"healthy":true'),body.replace('"healthy"','"\\u0068ealthy"'),body+'{}',body+' '.repeat(2048)
 ])assert.throws(()=>decodePackageDoctor(bad));
});

import {prepareMaintenance,compareMaintenance} from '../src/jdk-maintenance.ts';
import type {JdkSelection} from '../src/jdk-selection.ts';
function preferenceReport(patch:Partial<JdkSelection>={}):JdkSelection{
 return {...{source:'BUILT_IN',version:'21',previousDefault:null,resolution:'UNIQUE',matches:1} as JdkSelection,...patch};
}
test('checked JDK maintenance compares independently reported target, scope and rollback history',()=>{
 const before=preferenceReport();
 const select=prepareMaintenance(before,'SELECT','17.0.10')!;
 assert.equal(select.command,'openveyra jdk select-installed 17.0.10');
 const selected=preferenceReport({source:'USER_DEFAULT',version:'17.0.10',previousDefault:'21'});
 assert.deepEqual(compareMaintenance(select,selected),[]);
 assert.equal(compareMaintenance(select,preferenceReport({source:'PROJECT_PIN',version:'17.0.10',previousDefault:'21'})).length,1);
 assert.equal(compareMaintenance(select,{...selected,previousDefault:null}).length,1);
 assert.equal(compareMaintenance(select,{...selected,resolution:'AMBIGUOUS',matches:2}).length,1);
 const rollback=prepareMaintenance(selected,'ROLLBACK','')!;
 assert.equal(rollback.command,'openveyra jdk rollback-installed');
 const rolled=preferenceReport({source:'USER_DEFAULT',version:'21'});
 assert.deepEqual(compareMaintenance(rollback,rolled),[]);
 assert.equal(compareMaintenance(rollback,selected).length,2);
 const pin=prepareMaintenance(rolled,'PIN','17.0.10')!;
 assert.equal(pin.command,'openveyra jdk pin-installed 17.0.10 --project .');
 assert.deepEqual(compareMaintenance(pin,preferenceReport({source:'PROJECT_PIN',version:'17.0.10'})),[]);
});
test('preference handoff refuses hidden scope, unavailable history, shell input and unsupported/major-only targets',()=>{
 const pin=preferenceReport({source:'PROJECT_PIN',version:'17.0.10',previousDefault:'21'});
 for(const action of ['PIN','SELECT','ROLLBACK'])assert.equal(prepareMaintenance(pin,action,'21.0.5'),null);
 for(const invalid of ['17','1.8','21-evil','21.0.5;echo x','21.0.5 & bad','21.0.5\n','26.0.1','21.0.5\x00','21..5',{},['21.0.5']])
  assert.equal(prepareMaintenance(preferenceReport(),'SELECT',invalid),null);
 assert.equal(prepareMaintenance(null,'SELECT','21.0.5'),null);
 assert.equal(prepareMaintenance(preferenceReport(),'ROLLBACK',''),null);
 assert.equal(prepareMaintenance(preferenceReport({source:'USER_DEFAULT',previousDefault:'21'}),'ROLLBACK',''),null);
 assert.equal(prepareMaintenance(preferenceReport({source:'USER_DEFAULT',version:'17',previousDefault:'26'}),'ROLLBACK',''),null);
 assert.equal(prepareMaintenance(preferenceReport({source:'USER_DEFAULT',version:'21.0.5'}),'SELECT','21.0.5'),null);
 assert.equal(prepareMaintenance(preferenceReport(),'PIN','1.8.0_392')?.target,'1.8.0_392');
});

import {recoveryHandoff,reviewRecovery} from '../src/local-ai.ts';
function recoveryStatus(state:string,provider='ollama',directoryState=state==='ABSENT'?'MISSING':'PRESENT'){
 return decodeProfileStatus(JSON.stringify({schemaVersion:1,kind:'openveyra-ai-directory-status',provider,state,directoryState,guidance:'discarded'}),provider);
}
function recoveryCheck(source:'BACKUP'|'ACTIVE',provider='ollama'){
 return decodeProfileCheck(JSON.stringify({schemaVersion:1,kind:'openveyra-ai-check',provider,source,state:'LOCAL_VERIFIED'}),provider,source);
}
test('guided offline recovery requires independently reported absence and backup verification',()=>{
 for(const provider of ['ollama','llama-cpp','lm-studio']){
  const plan=recoveryHandoff(provider,recoveryStatus('ABSENT',provider),recoveryCheck('BACKUP',provider));
  assert.deepEqual(plan,[
   'openveyra manage ai status '+provider+' --directory-state --json',
   'openveyra manage ai check '+provider+' --backup-root BACKUP_ROOT_ABSOLUTE_PATH --json',
   'openveyra manage ai restore '+provider+' --backup-root BACKUP_ROOT_ABSOLUTE_PATH --confirm-offline --json',
   'openveyra manage ai status '+provider+' --directory-state --json',
   'openveyra manage ai check '+provider+' --json'
  ]);
 }
 for(const state of ['BUSY_OR_INTERRUPTED','INCOMPLETE','PRESENT_UNVERIFIED'])assert.equal(recoveryHandoff('ollama',recoveryStatus(state),recoveryCheck('BACKUP')),null);
 assert.equal(recoveryHandoff('ollama',null,recoveryCheck('BACKUP')),null);
 assert.equal(recoveryHandoff('ollama',recoveryStatus('ABSENT','ollama','PRESENT'),recoveryCheck('BACKUP')),null);
 const older=decodeProfileStatus(JSON.stringify({schemaVersion:1,kind:'openveyra-ai-status',state:'ABSENT',provider:'ollama',guidance:'discard'}),'ollama');
 assert.equal(older.directoryState,'UNKNOWN');assert.match(older.advice,/inconclusive/);
 assert.equal(recoveryHandoff('ollama',older,recoveryCheck('BACKUP')),null);
 assert.equal(recoveryHandoff('ollama',recoveryStatus('ABSENT'),null),null);
 assert.equal(recoveryHandoff('ollama',recoveryStatus('ABSENT'),recoveryCheck('ACTIVE')),null);
 assert.equal(recoveryHandoff('openai',recoveryStatus('ABSENT','openai'),recoveryCheck('BACKUP','openai')),null);
 assert.equal(recoveryHandoff('ollama;invalid',recoveryStatus('ABSENT'),recoveryCheck('BACKUP')),null);
});
test('offline after-review distinguishes incomplete evidence, conflicts and preserve state',()=>{
 assert.equal(reviewRecovery(null,recoveryCheck('ACTIVE')),'MISSING');
 assert.equal(reviewRecovery(recoveryStatus('PRESENT_UNVERIFIED'),null),'MISSING');
 assert.equal(reviewRecovery(recoveryStatus('PRESENT_UNVERIFIED'),recoveryCheck('BACKUP')),'MISSING');
 assert.equal(reviewRecovery(recoveryStatus('ABSENT'),recoveryCheck('ACTIVE')),'CONFLICT');
 assert.equal(reviewRecovery(recoveryStatus('ABSENT'),null),'STILL_ABSENT');
 assert.equal(reviewRecovery(recoveryStatus('ABSENT','ollama','PRESENT'),null),'PRESERVE');
 for(const state of ['BUSY_OR_INTERRUPTED','INCOMPLETE'])assert.equal(reviewRecovery(recoveryStatus(state),recoveryCheck('ACTIVE')),'PRESERVE');
 assert.equal(reviewRecovery(recoveryStatus('PRESENT_UNVERIFIED'),recoveryCheck('ACTIVE')),'REPORTED');
});

test('directory status distinguishes absent files from missing directory and rejects contradictions',()=>{
 const sample={schemaVersion:1,kind:'openveyra-ai-directory-status',provider:'ollama',state:'ABSENT',directoryState:'PRESENT',guidance:'discard'};
 const body=JSON.stringify(sample);
 const report=decodeProfileStatus(body,'ollama');
 assert.equal(report.directoryState,'PRESENT');assert.match(report.advice,/Preserve/);
 for(const patch of [{directoryState:'UNKNOWN'},{directoryState:null},{kind:'openveyra-ai-status'},
  {kind:'new'},{state:'INCOMPLETE',directoryState:'MISSING'},{state:'PRESENT_UNVERIFIED',directoryState:'MISSING'},
  {path:'/private/path'}])assert.throws(()=>decodeProfileStatus(JSON.stringify({...sample,...patch}),'ollama'));
 assert.throws(()=>decodeProfileStatus(body.replace('{','{"directoryState":"MISSING",'),'ollama'));
 assert.equal(recoveryStatus('BUSY_OR_INTERRUPTED','ollama','MISSING').state,'BUSY_OR_INTERRUPTED');
});

import {fallbackOfflineSelection,offlineCommand as fallbackCommand} from '../src/local-ai.ts';
test('failed provider receipt can prepare distinct fixed offline signals without mutating observations',()=>{
 for(const mode of ['PROVIDER_FALLBACK','BUDGET_DENIED'] as const){
  const receipt=decodeTriageReport(JSON.stringify({schemaVersion:1,kind:'openveyra-ai-triage',mode,orderedSignals:['high_gc','deadlock','high_gc']}));
  const selected=fallbackOfflineSelection(receipt);
  assert.deepEqual(selected,['deadlock','high_gc']);
  assert.equal(fallbackCommand(selected!),'openveyra manage ai offline deadlock,high_gc');
  assert.deepEqual(receipt.orderedSignals,['high_gc','deadlock','high_gc']);
 }
 for(const mode of ['OFFLINE_RULES','MODEL_ORDERED'] as const)assert.equal(fallbackOfflineSelection({mode,orderedSignals:['deadlock']}),null);
 assert.equal(fallbackOfflineSelection(null),null);
 assert.equal(fallbackOfflineSelection({mode:'PROVIDER_FALLBACK',orderedSignals:[]}),null);
 assert.equal(fallbackOfflineSelection({mode:'PROVIDER_FALLBACK',orderedSignals:['deadlock;unexpected' as never]}),null);
});

import {profilePassphrasePlan,passphraseReviewReady} from '../src/local-ai.ts';
test('loopback passphrase handoff requires explicit detailed present metadata and the selected verification scope',()=>{
 for(const provider of ['ollama','lm-studio','llama-cpp']){
  assert.deepEqual(profilePassphrasePlan(provider),[
   'openveyra manage ai status '+provider+' --directory-state --json',
   'openveyra manage ai backup '+provider+' --to NEW_BACKUP_ROOT_ABSOLUTE_PATH --json',
   'openveyra manage ai check '+provider+' --backup-root BACKUP_ROOT_ABSOLUTE_PATH --json',
   'openveyra manage ai change-passphrase '+provider,
   'openveyra manage ai check '+provider+' --json'
  ]);
  const present=recoveryStatus('PRESENT_UNVERIFIED',provider,'PRESENT');
  assert(passphraseReviewReady(provider,present,recoveryCheck('ACTIVE',provider),'ACTIVE'));
  assert(passphraseReviewReady(provider,present,recoveryCheck('BACKUP',provider),'BACKUP'));
  assert(!passphraseReviewReady(provider,present,recoveryCheck('ACTIVE',provider),'BACKUP'));
  assert(!passphraseReviewReady(provider,present,null,'ACTIVE'));
 }
 for(const state of ['ABSENT','INCOMPLETE','BUSY_OR_INTERRUPTED'])
  assert(!passphraseReviewReady('ollama',recoveryStatus(state),recoveryCheck('ACTIVE'),'ACTIVE'));
 const older=decodeProfileStatus(JSON.stringify({schemaVersion:1,kind:'openveyra-ai-status',provider:'ollama',state:'PRESENT_UNVERIFIED',guidance:'discard'}),'ollama');
 assert(!passphraseReviewReady('ollama',older,recoveryCheck('ACTIVE'),'ACTIVE'));
 for(const provider of ['openai','ollama;command','null',null]){
  assert.equal(profilePassphrasePlan(provider),null);
  assert(!passphraseReviewReady(provider,recoveryStatus('PRESENT_UNVERIFIED'),recoveryCheck('ACTIVE'),'ACTIVE'));
 }
});

import {profileEnrollmentPlan,enrollmentReady,enrollmentVerified} from '../src/local-ai.ts';
test('new local profile handoff needs detailed missing directory and independently reviewed active check after setup',()=>{
 for(const provider of ['ollama','lm-studio','llama-cpp']){
  assert.deepEqual(profileEnrollmentPlan(provider),[
   'openveyra manage ai status '+provider+' --directory-state --json',
   'openveyra manage ai configure-new '+provider+' LOCAL_MODEL_NAME',
   'openveyra manage ai check '+provider+' --json',
   'openveyra manage ai backup '+provider+' --to NEW_BACKUP_ROOT_ABSOLUTE_PATH --json'
  ]);
  assert(enrollmentReady(provider,recoveryStatus('ABSENT',provider,'MISSING')));
  assert(!enrollmentReady(provider,recoveryStatus('ABSENT',provider,'PRESENT')));
  for(const state of ['PRESENT_UNVERIFIED','INCOMPLETE','BUSY_OR_INTERRUPTED'])assert(!enrollmentReady(provider,recoveryStatus(state,provider)));
  assert(enrollmentVerified(provider,recoveryStatus('PRESENT_UNVERIFIED',provider),recoveryCheck('ACTIVE',provider)));
  assert(!enrollmentVerified(provider,recoveryStatus('PRESENT_UNVERIFIED',provider),recoveryCheck('BACKUP',provider)));
  assert(!enrollmentVerified(provider,recoveryStatus('ABSENT',provider),recoveryCheck('ACTIVE',provider)));
 }
 const older=decodeProfileStatus(JSON.stringify({schemaVersion:1,kind:'openveyra-ai-status',provider:'ollama',state:'ABSENT',guidance:'discard'}),'ollama');
 assert(!enrollmentReady('ollama',older));
 for(const provider of ['openai','ollama;command',null]){
  assert.equal(profileEnrollmentPlan(provider),null);
  assert(!enrollmentReady(provider,recoveryStatus('ABSENT')));
  assert(!enrollmentVerified(provider,recoveryStatus('PRESENT_UNVERIFIED'),recoveryCheck('ACTIVE')));
 }
});

import {compareNativeRecovery,nativeComparisonCopy} from '../src/native-inspection.ts';
test('interrupted MSI absence never authorizes reinstall, even without a state report',()=>{
 const receipt=decodeNativeInspection('{"jdkMajor":21,"nextAction":"REINSTALL_PREVIOUS","activationPerformed":false}','MSI');
 assert.equal(compareNativeRecovery(null,'MSI',receipt,false),'LEGACY_REINSTALL');
 assert.match(nativeGuidance.MSI.REINSTALL_PREVIOUS!.description,/Do not reinstall.*per-user H2/);
});
test('native comparison checks only reported phase and action, not exact sequence, host or JDK identity',()=>{
 for(const phase of ['CLEAR','RESTORE_PREVIOUS','CHECK_COMMITTED','BUNDLE_PENDING','BUNDLE_COMMITTED','LEGACY_NATIVE','MANUAL_REVIEW'] as const){
  const state=decodeUpdateRecovery(JSON.stringify({installedSequence:2,phase,activationPerformed:false}));
  for(const kind of ['MSI','DEB'] as const){
   for(const nextAction of ['CONFIRM_PREVIOUS','REINSTALL_PREVIOUS','CONFIRM_COMMITTED'] as const){
    const receipt={jdkMajor:21 as const,nextAction,activationPerformed:false as const};
    const legacy=nextAction==='REINSTALL_PREVIOUS';
    const compatible=
      (phase==='RESTORE_PREVIOUS'&&nextAction==='CONFIRM_PREVIOUS'||phase==='CHECK_COMMITTED'&&nextAction==='CONFIRM_COMMITTED');
    assert.equal(compareNativeRecovery(state,kind,receipt,false),legacy?'LEGACY_REINSTALL':compatible?'COMPATIBLE':'CONFLICT');
    assert.equal(compareNativeRecovery(state,kind,receipt,true),'MIXED_ADAPTERS');
   }
  }
 }
 const state=decodeUpdateRecovery('{"installedSequence":9223372036854775807,"phase":"CHECK_COMMITTED","activationPerformed":false}');
 const receipt=decodeNativeInspection('{"jdkMajor":8,"nextAction":"CONFIRM_COMMITTED","activationPerformed":false}','DEB');
 assert.equal(compareNativeRecovery(state,'DEB',receipt,false),'COMPATIBLE');
 assert.equal(compareNativeRecovery(null,'DEB',receipt,false),'NEEDS_STATE');
 assert.equal(compareNativeRecovery(null,'DEB',{...receipt,nextAction:'REINSTALL_PREVIOUS'},false),'LEGACY_REINSTALL');
 assert.equal(compareNativeRecovery(state,'DEB',null,false),'NO_NATIVE');
 assert.equal(compareNativeRecovery(null,'DEB',receipt,true),'MIXED_ADAPTERS');
 assert.match(nativeComparisonCopy.COMPATIBLE,/cannot be matched/);
});

import {compareBundleRecovery,bundleComparisonCopy} from '../src/bundle-inspection.ts';
test('EXE next action is compatible only within pending or committed EXE phase',()=>{
 for(const phase of ['CLEAR','RESTORE_PREVIOUS','CHECK_COMMITTED','BUNDLE_PENDING','BUNDLE_COMMITTED','LEGACY_NATIVE','MANUAL_REVIEW'] as const){
  const state=decodeUpdateRecovery(JSON.stringify({installedSequence:2,phase,activationPerformed:false}));
  for(const nextAction of ['confirm-bundle','confirm-bundle-rollback','MANUAL_REVIEW'] as const){
   const inspection={nextAction,activated:false as const,journalChanged:false as const};
   const expected=nextAction==='MANUAL_REVIEW'?'MANUAL_REVIEW':phase==='BUNDLE_PENDING'||(phase==='BUNDLE_COMMITTED'&&nextAction==='confirm-bundle')?'COMPATIBLE':'CONFLICT';
   assert.equal(compareBundleRecovery(state,inspection),expected);
  }
 }
 assert.equal(compareBundleRecovery(null,{nextAction:'confirm-bundle',activated:false,journalChanged:false}),'NEEDS_STATE');
 assert.equal(compareBundleRecovery(null,{nextAction:'MANUAL_REVIEW',activated:false,journalChanged:false}),'MANUAL_REVIEW');
 assert.equal(compareBundleRecovery(null,null),'NO_BUNDLE');
 assert.match(bundleComparisonCopy.COMPATIBLE,/cannot be matched/);
});
