import assert from 'node:assert/strict';
import {spawn,execFileSync,spawnSync} from 'node:child_process';
import {mkdtempSync,mkdirSync,readdirSync,realpathSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {createServer} from 'node:net';
import {resolve,delimiter} from 'node:path';
import {createHash} from 'node:crypto';
import {readFile,readdir} from 'node:fs/promises';
import {chromium} from 'playwright';
import axe from 'axe-core';

const server=createServer();await new Promise(r=>server.listen(0,'127.0.0.1',r));const port=server.address().port;await new Promise(r=>server.close(r));
const read='synthetic-console-reader-token',ingest='synthetic-console-ingest-token';
const root='http://127.0.0.1:'+port;
// Discover content-hashed Angular chunks from this exact built console.
// An eagerly compiled panel (including one moved only into main.js) fails
// this gate, as does requesting its actual chunk on initial Fleet load.
const built=resolve('dist/browser');
const chunks=(await readdir(built)).filter(name=>/^chunk-.*\.js$/.test(name));
const lazyChunk=async marker=>{
 const matches=[];
 for(const name of chunks)if((await readFile(resolve(built,name),'utf8')).includes(marker))matches.push(name);
 assert.equal(matches.length,1,'Expected unique deferred chunk for '+marker);
 return matches[0];
};
const observeChunk=await lazyChunk('Compare running JVMs');
const trendsChunk=await lazyChunk('JVM interval trends');
const archiveChunk=await lazyChunk('Offline archive reports');
const backupChunk=await lazyChunk('Compare backup and recovery receipts');
assert.equal(new Set([observeChunk,trendsChunk,archiveChunk,backupChunk]).size,4,'Independent deferred panels');
const child=spawn('java',['-jar',resolve('../enterprise/target/openveyra-enterprise-0.1.0-SNAPSHOT.jar')],{env:{...process.env,OPENVEYRA_PORT:String(port),OPENVEYRA_READ_TOKEN:read,OPENVEYRA_INGEST_TOKEN:ingest},stdio:['ignore','inherit','inherit']});
let browser;
const wait=ms=>new Promise(r=>setTimeout(r,ms));
try{
 let ready=false;for(let i=0;i<160;i++){try{if((await fetch(root+'/health')).ok){ready=true;break}}catch{}await wait(250)}
 assert(ready,'collector must start');
 const id='00000000-0000-0000-0000-000000000001';
 for(const n of [0,1]){
  const result=await fetch(root+'/api/v1/metrics',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+ingest},body:JSON.stringify({schemaVersion:1,instanceId:id,timestampEpochMs:Date.now(),uptimeMs:n*20000,heapUsedBytes:90*1048576,heapCommittedBytes:95*1048576,heapMaxBytes:100*1048576,liveThreads:7,gcCollections:n,gcCollectionTimeMs:n*3000,processCpuTimeNs:n*100})});
  assert.equal(result.status,204);
 }
 browser=await chromium.launch({headless:true,...(process.env.CHROMIUM_PATH?{executablePath:process.env.CHROMIUM_PATH}:{})});const page=await browser.newPage();
 const loadedAssets=new Set();
 page.on('request',req=>{
  if(req.url().startsWith(root+'/console/'))loadedAssets.add(new URL(req.url()).pathname.split('/').pop());
 });
 const errors=[];page.on('pageerror',error=>errors.push(error.message));
 const indexResponse=await page.goto(root+'/console/index.html');
 assert.equal(indexResponse?.headers()['content-security-policy'],
  "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
  'Studio CSP must not change for deferred chunks');
 await page.getByLabel('Read token').fill('bad-token-length-long');
 await page.getByRole('button',{name:'Connect',exact:true}).click();
 await page.getByRole('alert').getByText('Invalid read token').waitFor();
 await page.getByLabel('Read token').fill(read);
 await page.getByRole('button',{name:'Connect',exact:true}).click();
 await page.getByRole('heading',{name:'Instance details'}).waitFor();
 assert([observeChunk,trendsChunk,archiveChunk,backupChunk].every(chunk=>!loadedAssets.has(chunk)),'Fleet must not fetch deferred panels');
 await page.getByText(id,{exact:true}).first().waitFor();
 await page.getByText('Heap pressure',{exact:true}).waitFor();
 await page.getByText('High GC collection time',{exact:true}).waitFor();
 assert.equal(await page.locator('tbody tr').count(),2);
 assert.equal(await page.locator('progress').getAttribute('value'),'90');
 await page.getByText('No HikariCP gauges received in the latest sample. Pool pressure is unknown.',{exact:true}).waitFor();
 await page.getByLabel('Filter by instance ID').fill('not-present');
 await page.getByText('No matching telemetry instances.').waitFor();
 await page.getByLabel('Filter by instance ID').clear();
 await page.getByText(id,{exact:true}).first().waitFor();
 await page.evaluate(axe.source);const report=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(report.violations.map(x=>({id:x.id,impact:x.impact})),[],'WCAG automated checks');
 // The isolated heap handoff is local text only, pinned to one retained measurement.
 const heapPanel=page.locator('ov-heap-handoff'),prepareHeap=heapPanel.getByRole('button',{name:'Prepare heap command'});
 const command=heapPanel.locator('.heap-command p:first-child code');
 const instanceUrl=root+'/api/v1/instances';
 await page.getByRole('tab',{name:'Settings',exact:true}).click();
 await page.getByLabel('Automatic refresh',{exact:true}).selectOption('0');
 await page.getByRole('tab',{name:'Fleet',exact:true}).click();
 const snapshot=await (await fetch(instanceUrl,{headers:{Authorization:'Bearer '+read}})).json();
 const original=snapshot.instances[0],picked=original.latest;
 const expected='openveyra diagnose --isolated-heap --instance '+id+' --port '+port+' --received-at '+picked.receivedAtEpochMs+' --json';
 assert.equal(await command.count(),0);
 const heapRequests=[];const logHeap=req=>heapRequests.push(req.url());page.on('request',logHeap);
 await prepareHeap.click();await heapPanel.getByText(expected,{exact:true}).waitFor();
 const schedulePanel=page.locator('ov-schedule-maintenance'),prepareSchedule=schedulePanel.getByRole('button',{name:'Prepare schedule handoff'});
 const scheduleRows=schedulePanel.locator('ol li code'),oldScheduleId='00000000-0000-0000-0000-000000000099';
 const fillSchedule=async()=>{
  await schedulePanel.getByLabel('Existing schedule name').fill('my-watch');
  await schedulePanel.getByLabel('Expected previous instance UUID').fill(oldScheduleId);
 };
 assert(await prepareSchedule.isDisabled());
 await fillSchedule();
 await schedulePanel.getByLabel('Existing schedule name').fill('bad;name');assert(await prepareSchedule.isDisabled());
 await fillSchedule();await schedulePanel.getByLabel('Expected previous instance UUID').fill(id);assert(await prepareSchedule.isDisabled());
 await fillSchedule();await prepareSchedule.click();
 await scheduleRows.first().waitFor();
 const expectedSchedule=['pause my-watch','list','rebind my-watch '+oldScheduleId+' '+id,'list','resume my-watch'].map(v=>'openveyra manage flow '+v);
 assert.deepEqual(await scheduleRows.allTextContents(),expectedSchedule);
 await schedulePanel.getByLabel('Existing schedule name').fill('another');await scheduleRows.first().waitFor({state:'detached'});
 await fillSchedule();await prepareSchedule.click();await scheduleRows.first().waitFor();

 assert.equal(await command.textContent(),expected);
 assert.equal(await command.textContent().then(v=>v.includes(read)),false);
 assert.equal(await page.evaluate(()=>localStorage.length+sessionStorage.length),0);
 await heapPanel.getByText('openveyra-21',{exact:true}).waitFor();
 await page.setViewportSize({width:390,height:844});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true,'heap handoff mobile overflow');
 const heapAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(heapAxe.violations.map(x=>x.id),[]);
 await page.setViewportSize({width:1280,height:720});
 page.off('request',logHeap);
 assert(heapRequests.every(url=>url.startsWith(root+'/api/v1/platform/')||url===root+'/api/v1/audit'),'preparing text never sends a request');
 let response={instances:[{latest:{...picked,receivedAtEpochMs:Date.now(),heapUsedBytes:picked.heapUsedBytes+1},history:[]}]};
 response.instances[0].history=[...original.history,response.instances[0].latest];
 let responseStatus=200;
 await page.route(instanceUrl,route=>route.fulfill({status:responseStatus,json:response}));
 const reloadHeap=async()=>{
  const reply=page.waitForResponse(r=>r.url()===instanceUrl);
  await page.getByRole('button',{name:'Refresh',exact:true}).click();await reply;
  await page.getByRole('button',{name:'Refresh',exact:true}).waitFor();
  await page.getByRole('button',{name:'Refresh',exact:true}).evaluate(el=>new Promise(resolve=>{
   if(!el.disabled)return resolve();const listener=new MutationObserver(()=>{if(!el.disabled){listener.disconnect();resolve();}});listener.observe(el,{attributes:true});
  }));
 };
 await reloadHeap();assert.equal(await command.textContent(),expected,'refresh pins the existing sample');
 assert.deepEqual(await scheduleRows.allTextContents(),expectedSchedule);
 await page.getByRole('tab',{name:'Observe',exact:true}).click();await heapPanel.waitFor({state:'detached'});
 await page.getByRole('tab',{name:'Fleet',exact:true}).click();assert.equal(await command.count(),0);
 assert.equal(await schedulePanel.getByLabel('Existing schedule name').inputValue(),'');assert.equal(await scheduleRows.count(),0);
 await fillSchedule();await prepareSchedule.click();await scheduleRows.first().waitFor();
 await prepareHeap.click();await command.waitFor();
 responseStatus=503;await reloadHeap();await command.waitFor({state:'detached'});assert(await prepareHeap.isDisabled());
 await scheduleRows.first().waitFor({state:'detached'});assert(await prepareSchedule.isDisabled());
 responseStatus=200;
 const secondId='00000000-0000-0000-0000-000000000002',secondSample={...picked,instanceId:secondId,receivedAtEpochMs:Date.now()};
 response={instances:[original,{latest:secondSample,history:[secondSample]}]};
 await reloadHeap();await prepareHeap.click();await command.waitFor();
 await prepareSchedule.click();await scheduleRows.first().waitFor();
 await page.getByRole('button',{name:new RegExp(secondId)}).click();await command.waitFor({state:'detached'});
 await scheduleRows.first().waitFor({state:'detached'});
 await page.getByRole('button',{name:new RegExp(id)}).click();
 await prepareHeap.click();await command.waitFor();
 response={instances:[{latest:{...picked,receivedAtEpochMs:Date.now()},history:[]}]};response.instances[0].history=[response.instances[0].latest];
 await reloadHeap();await command.waitFor({state:'detached'});
 const stale={...picked,receivedAtEpochMs:Date.now()-15*60*1000-100};
 response={instances:[{latest:stale,history:[stale]}]};await reloadHeap();assert(await prepareHeap.isDisabled());
 const expiring={...picked,receivedAtEpochMs:Date.now()-15*60*1000+5000};
 response={instances:[{latest:expiring,history:[expiring]}]};await reloadHeap();await prepareHeap.click();await command.waitFor();
 await prepareSchedule.click();await scheduleRows.first().waitFor();
 await command.waitFor({state:'detached',timeout:10000});assert(await prepareHeap.isDisabled(),'command expires even while refresh is paused');
 await scheduleRows.first().waitFor({state:'detached'});assert(await prepareSchedule.isDisabled());
 await page.unroute(instanceUrl);await reloadHeap();await prepareHeap.click();await command.waitFor();
 await prepareSchedule.click();await scheduleRows.first().waitFor();
 await page.getByRole('button',{name:'Disconnect'}).click();await heapPanel.waitFor({state:'detached'});
 await page.getByLabel('Read token').fill(read);await page.getByRole('button',{name:'Connect',exact:true}).click();await prepareHeap.waitFor();assert.equal(await command.count(),0);
 assert.equal(await schedulePanel.getByLabel('Existing schedule name').inputValue(),'');assert.equal(await scheduleRows.count(),0);
 // The same live samples drive every Observe lens; no extra instance requests.
 await page.getByRole('tab',{name:'Observe',exact:true}).click();
 await page.getByRole('cell',{name:'15.00%',exact:true}).waitFor();
 assert(loadedAssets.has(observeChunk)&&!loadedAssets.has(trendsChunk)&&!loadedAssets.has(archiveChunk),'Observe loads without unrelated panels');
 await page.getByRole('button',{name:'Memory',exact:true}).click();
 await page.getByRole('cell',{name:'10.0 MiB',exact:true}).waitFor();
 await page.getByRole('button',{name:'Threads',exact:true}).click();
 await page.getByText('Live',{exact:true}).waitFor();
 assert.equal(await page.getByRole('cell',{name:'7',exact:true}).count(),2);
 await page.getByLabel('Find a JVM').fill('not-a-match');
 await page.getByText('No matching JVMs.',{exact:true}).waitFor();
 await page.getByLabel('Find a JVM').clear();
 const observeAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(observeAxe.violations.map(x=>x.id),[]);
 await page.getByRole('button',{name:id,exact:true}).click();
 await page.getByRole('heading',{name:'Instance details'}).waitFor();
 await page.getByRole('tab',{name:'Observe',exact:true}).click();
 await page.getByRole('heading',{name:'Compare running JVMs'}).waitFor();
 assert.equal(await page.getByRole('button',{name:'Garbage collection',exact:true}).getAttribute('aria-pressed'),'true');
 assert.equal(await page.getByLabel('Find a JVM').inputValue(),'');
 await page.getByRole('tab',{name:'Settings',exact:true}).click();
 await page.getByLabel('Automatic refresh',{exact:true}).selectOption('0');
 await page.getByText(/Automatic refresh paused/).waitFor();
 const manualRefresh=page.waitForResponse(r=>r.url().endsWith('/api/v1/instances'));
 await page.getByRole('button',{name:'Refresh now'}).click();
 assert.equal((await manualRefresh).status(),200);
 await page.getByLabel('Automatic refresh',{exact:true}).selectOption('5');
 // Derive performance from the two actual retained telemetry samples.
 await page.getByRole('tab',{name:'Performance',exact:true}).click();
 await page.getByRole('heading',{name:'JVM interval trends'}).waitFor();
 assert(loadedAssets.has(trendsChunk)&&!loadedAssets.has(archiveChunk),'Performance loads independently');
 assert.equal(await page.locator('table').filter({hasText:'Adjacent retained samples'}).locator('tbody tr').count(),1);
 await page.getByRole('cell',{name:'15.00',exact:true}).waitFor();
 const trendDownload=page.waitForEvent('download');
 await page.getByRole('button',{name:'Export CSV'}).click();
 const trendFile=await trendDownload;
 const trendText=await readFile(await trendFile.path(),'utf8');
 const trendLines=trendText.trim().split(/\r?\n/);
 assert.equal(trendLines.length,2);
 assert.equal(trendLines[0],'receivedAtEpochMs,elapsedMs,heapDeltaBytes,liveThreads,threadDelta,gcCollections,gcTimePercent,cpuCores');
 const values=trendLines[1].split(',').map(Number);
 assert.equal(values[1],20000);
 assert.equal(values[5],1);
 assert.equal(values[6],15);
 const trendAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(trendAxe.violations.map(x=>({id:x.id,impact:x.impact})),[],'performance panel WCAG automated checks');
 // The tuning worksheet is a separate local draft, never submitted to the collector.
 const tune=page.locator('ov-tuning-worksheet');
 await tune.getByRole('heading',{name:'Local tuning experiment worksheet'}).waitFor();
 const tuneRequests=[];const tuneCheck=req=>tuneRequests.push([req.method(),req.url(),req.postData()||'']);
 page.on('request',tuneCheck);
 const tuneFixture=JSON.parse(await readFile(resolve('tests/fixtures/tuning.json'),'utf8'));
 const exportTuning=tune.getByRole('button',{name:'Export tuning experiment JSON'});
 assert(await exportTuning.isDisabled());
 await tune.getByLabel('Workload label').fill(tuneFixture.workload);
 await tune.getByLabel('Memory budget (MiB)').fill(String(tuneFixture.memoryBudgetMiB));
 await tune.getByLabel('Maximum p99 latency (µs)').fill(String(tuneFixture.maxP99Micros));
 await tune.getByLabel('Maximum error rate (ppm)').fill(String(tuneFixture.maxErrorPpm));
 const measurementLabels={throughput:'Requests/sec',p99Micros:'p99 (µs)',errorPpm:'Errors (ppm)',rssMiB:'RSS (MiB)'};
 for(const side of ['baseline','candidate'])for(let i=0;i<3;i++)
  for(const [key,label] of Object.entries(measurementLabels))
   await tune.getByLabel('Pair '+(i+1)+' '+side+' '+label,{exact:true}).fill(String(tuneFixture[side][i][key]));
 await tune.getByText(/All worksheet fields satisfy/).waitFor();
 await tune.getByRole('button',{name:'Add pair',exact:true}).click();
 await tune.getByLabel('Pair 4 baseline Requests/sec',{exact:true}).waitFor();
 assert(await exportTuning.isDisabled());
 await tune.getByRole('button',{name:'Remove last pair'}).click();
 await tune.getByText(/All worksheet fields satisfy/).waitFor();
 await tune.getByLabel('Pair 1 baseline Requests/sec',{exact:true}).fill('1e5');
 await tune.getByText(/Pair 1 baseline: Requests/).waitFor();
 assert(await exportTuning.isDisabled());
 await tune.getByLabel('Pair 1 baseline Requests/sec',{exact:true}).fill('1000');
 await tune.getByText(/All worksheet fields satisfy/).waitFor();
 // Reopen a prior worksheet only after explicit confirmation, never discard a draft on file selection.
 const tuneFile=tune.getByLabel('Experiment JSON (up to 64 KiB)',{exact:true});
 const replaceTune=tune.getByRole('button',{name:'Replace worksheet with imported experiment'});
 const loadTune=(body=JSON.stringify(tuneFixture))=>tuneFile.setInputFiles({name:'experiment.json',mimeType:'application/json',buffer:Buffer.from(body)});
 await tune.getByLabel('Workload label').fill('unsaved-work');
 await loadTune();await replaceTune.waitFor();
 assert.equal(await tune.getByLabel('Workload label').inputValue(),'unsaved-work');
 await tune.getByRole('button',{name:'Cancel experiment import'}).click();await replaceTune.waitFor({state:'detached'});
 assert.equal(await tune.getByLabel('Workload label').inputValue(),'unsaved-work');
 for(const bad of [JSON.stringify({...tuneFixture,token:'secret'}),Buffer.alloc(65537,32),Buffer.from([0xff,0xfe,0x41])]){
  await loadTune(bad);await tune.getByText('Experiment refused. Your worksheet is unchanged.',{exact:true}).waitFor();
  assert.equal(await tune.getByLabel('Workload label').inputValue(),'unsaved-work');assert.equal(await replaceTune.count(),0);
 }
 // A late read must not override a newer import.
 await tuneFile.evaluate(async(input,body)=>{
  const file=new File([body],'old.json');const bytes=await file.arrayBuffer();
  file.arrayBuffer=()=>new Promise(resolve=>{input.finishRead=()=>resolve(bytes);});
  Object.defineProperty(input,'files',{value:[file],configurable:true});
  try{input.dispatchEvent(new Event('change',{bubbles:true}));}finally{delete input.files;}
 },JSON.stringify({...tuneFixture,workload:'old-result'}));
 await tune.getByText('Reading local experiment...',{exact:true}).waitFor();
 await loadTune();await tune.getByText(/Ready to reopen orders/).waitFor();
 await tuneFile.evaluate(async input=>{input.finishRead();delete input.finishRead;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));});
 await tune.getByText(/Ready to reopen orders/).waitFor();
 assert.equal(await tune.getByLabel('Workload label').inputValue(),'unsaved-work');
 await replaceTune.click();
 // Angular renders the new input value on the same update as this confirmation.
 await tune.getByText('Imported experiment reopened for editing.',{exact:true}).waitFor();
 assert.equal(await tune.getByLabel('Workload label').inputValue(),'orders');
 await tune.getByLabel('Pair 1 baseline Requests/sec',{exact:true}).fill('1001');
 await tune.getByLabel('Pair 1 baseline Requests/sec',{exact:true}).fill('1000');
 const reviewFile=tune.getByLabel('Tuning review JSON (up to 2 KiB)',{exact:true});
 const reviewFixture=JSON.parse(await readFile(resolve('tests/fixtures/tuning-review.json'),'utf8'));
 const loadTuneReview=(body=JSON.stringify(reviewFixture))=>reviewFile.setInputFiles({name:'tuning-review.json',mimeType:'application/json',buffer:Buffer.from(body)});
 await loadTuneReview();await tune.getByRole('heading',{name:'Independent review required'}).waitFor();
 assert.equal(await tune.getByLabel('Workload label').inputValue(),'orders');
 assert.equal(await tune.getByText('Throughput wins',{exact:true}).locator('..').locator('dd').textContent(),'3');
 await loadTuneReview(JSON.stringify({...reviewFixture,approved:true}));
 await tune.getByText(/Review refused/).waitFor();assert.equal(await tune.getByRole('heading',{name:'Independent review required'}).count(),0);
 await loadTuneReview();await tune.getByRole('heading',{name:'Independent review required'}).waitFor();
 const tuningDownload=page.waitForEvent('download');
 await exportTuning.click();
 assert.deepEqual(JSON.parse(await readFile(await (await tuningDownload).path(),'utf8')),tuneFixture);
 await page.setViewportSize({width:390,height:844});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true,'tuning worksheet mobile overflow');
 await page.setViewportSize({width:1280,height:720});
 const tuneAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(tuneAxe.violations.map(x=>x.id),[]);
 await page.getByRole('tab',{name:'Fleet',exact:true}).click();
 await tune.waitFor({state:'detached'});
 await page.getByRole('tab',{name:'Performance',exact:true}).click();
 await tune.getByLabel('Workload label').waitFor();
 assert.equal(await tune.getByLabel('Workload label').inputValue(),'');
 assert(await tune.getByLabel('Pair 1 baseline Requests/sec',{exact:true}).inputValue()==='');
 assert.equal(await replaceTune.count(),0);
 assert.equal(await tune.getByRole('heading',{name:'Independent review required'}).count(),0);
 page.off('request',tuneCheck);
 assert(tuneRequests.every(([method,url,body])=>method==='GET'&&!url.includes('orders')&&!body),'worksheet data must stay local');
 await page.getByRole('tab',{name:'Policy review'}).click();
 await page.getByText('Dynamic attach',{exact:true}).waitFor();
 assert.equal(await page.locator('tbody tr').count(),9);
 await page.getByRole('tab',{name:/^Audit/}).click();
 await page.getByLabel('Filter by role').selectOption('INGEST');
 await page.getByLabel('Filter by action').selectOption('sample');
 await page.getByLabel('Audit instance ID').fill(id);
 await page.getByText('2 of ',{exact:false}).first().waitFor();
 const auditFile=page.waitForEvent('download');
 await page.getByRole('button',{name:'Export filtered JSON'}).click();
 const evidence=await readFile(await (await auditFile).path(),'utf8');
 assert.equal(JSON.parse(evidence).events.length,2);
 for(const forbidden of [id,read,ingest])assert(!evidence.includes(forbidden));
 await page.getByLabel('Audit instance ID').fill('absent');
 await page.getByText('No events match your filters.').waitFor();
 assert(await page.getByRole('button',{name:'Export filtered JSON'}).isDisabled());
 await page.getByRole('button',{name:'Clear audit filters'}).click();
 const auditAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(auditAxe.violations.map(x=>x.id),[]);
 // Local AI instructions and redacted snapshots never require profile access or model calls.
 await page.getByRole('tab',{name:/^AI Providers/}).click();
 const localAi=page.locator('ov-local-ai-review');
 await localAi.getByRole('heading',{name:'Local AI review'}).waitFor();
 const aiRequests=[]; const aiRequest=req=>aiRequests.push([req.method(),req.url(),req.postData()||'']);
 page.on('request',aiRequest);
 const offline=localAi.getByRole('region',{name:'Offline review command'});
 const check=localAi.getByRole('region',{name:'Profile check command'});
 assert.equal(await offline.count(),0);
 assert.equal(await check.count(),0);
 await localAi.getByRole('checkbox',{name:'High GC activity',exact:true}).check();
 await localAi.getByRole('checkbox',{name:'Heap pressure',exact:true}).check();
 await offline.getByText('openveyra manage ai offline heap_pressure,high_gc',{exact:true}).waitFor();
 await localAi.getByRole('checkbox',{name:'Heap pressure',exact:true}).uncheck();
 await offline.getByText('openveyra manage ai offline high_gc',{exact:true}).waitFor();
 const offlineJsonCommand=localAi.getByRole('region',{name:'Offline JSON report command'});
 await offlineJsonCommand.getByText('openveyra manage ai offline high_gc --json',{exact:true}).waitFor();
 const triageFile=localAi.getByLabel('AI triage JSON (up to 4 KiB)');
 const triagePaste=localAi.getByLabel('Paste a single redacted triage JSON line');
 const pasteTriage=(body,mode='clipboard')=>triagePaste.evaluate((input,{value,mode})=>{
  if(mode==='clipboard'){
   const data=new DataTransfer();data.setData('text/plain',value);
   if(input.dispatchEvent(new ClipboardEvent('paste',{clipboardData:data,bubbles:true,cancelable:true})))
    throw Error('Clipboard event did not prevent insertion');
  }else if(mode==='beforeinput'){
   if(input.dispatchEvent(new InputEvent('beforeinput',{data:value,inputType:'insertFromPaste',bubbles:true,cancelable:true})))
    throw Error('beforeinput did not prevent insertion');
  }else{
   input.value=value;input.dispatchEvent(new InputEvent('input',{inputType:'insertFromPaste',bubbles:true}));
  }
  if(input.value!=='')throw Error('Raw triage text remained in input');
 },{value:body,mode});
 const triageBody=(mode='PROVIDER_FALLBACK',orderedSignals=['high_gc','deadlock','high_gc'])=>JSON.stringify({schemaVersion:1,kind:'openveyra-ai-triage',mode,orderedSignals});
 const importTriage=(body=triageBody())=>triageFile.setInputFiles({name:'synthetic-triage.json',mimeType:'application/json',buffer:Buffer.from(body)});
 // Exercise the real packaged management entry point, under a new empty synthetic OS-user home.
 const cliHome=mkdtempSync(resolve(tmpdir(),'ov-studio-offline-'));
 let actualOffline;
 try{
  actualOffline=execFileSync('java',['-Duser.home='+cliHome,'-jar',resolve('../enterprise/target/openveyra-enterprise-0.1.0-SNAPSHOT.jar'),
   '--openveyra-local-ai','offline','high_gc','--json'],{env:{...process.env,OPENVEYRA_BANKING_MODE:'true',OPENVEYRA_AI_KILL_SWITCH:'false'},timeout:30000,maxBuffer:16384});
  assert.deepEqual(readdirSync(cliHome),[],'offline CLI must not create profile or usage files');
 }finally{rmSync(cliHome,{recursive:true,force:true});}
 await importTriage(actualOffline);await localAi.getByRole('heading',{name:'Reported offline rules review'}).waitFor();
 await localAi.getByText(/Distinct signal codes match your current selection/).waitFor();
 const reportedOrder=localAi.getByRole('list',{name:'Reported signal order'}),fixedReview=localAi.getByRole('list',{name:'Fixed offline review checklist'});
 assert.deepEqual(await reportedOrder.locator('li').allTextContents(),['High GC activity (high_gc)']);
 assert.match(await fixedReview.textContent(),/collection time deltas/);
 await importTriage();await localAi.getByRole('heading',{name:'Reported provider fallback'}).waitFor();
 await localAi.getByText(/Distinct signal codes differ from your current selection/).waitFor();
 assert.deepEqual(await reportedOrder.locator('li').allTextContents(),['High GC activity (high_gc)','Deadlock (deadlock)','High GC activity (high_gc)']);
 assert.equal(await fixedReview.locator('li').count(),2);
 assert.match(await fixedReview.locator('li').first().textContent(),/Deadlock/);
 const useFallback=localAi.getByRole('button',{name:'Use reported signals for offline command'});
 const fallbackCommand=localAi.getByRole('region',{name:'Fallback offline command'});
 assert(await useFallback.isEnabled());assert.equal(await fallbackCommand.count(),0);
 await localAi.getByRole('checkbox',{name:'Heap pressure',exact:true}).check();
 await useFallback.click();
 await localAi.getByText(/Distinct signal codes match your current selection/).waitFor();
 assert(await useFallback.isDisabled());
 assert.equal(await localAi.getByRole('checkbox',{name:'Heap pressure',exact:true}).isChecked(),false);
 const fallbackExpectedCommand='openveyra manage ai offline deadlock,high_gc --json';
 await fallbackCommand.getByText(fallbackExpectedCommand,{exact:true}).waitFor();
 await offlineJsonCommand.getByText(fallbackExpectedCommand,{exact:true}).waitFor();
 // The clicked handoff does not execute or rewrite the original repeated observations.
 assert.deepEqual(await reportedOrder.locator('li').allTextContents(),['High GC activity (high_gc)','Deadlock (deadlock)','High GC activity (high_gc)']);
 // Invoke only this exact allowlisted command in a fresh test home. No model,
 // profile, usage ledger, or network is needed even with Banking Mode on.
 const fallbackHome=mkdtempSync(resolve(tmpdir(),'ov-studio-offline-replay-'));
 let replay;
 try{
  const runFallback=env=>spawnSync('java',['-Duser.home='+fallbackHome,'-jar',resolve('../enterprise/target/openveyra-enterprise-0.1.0-SNAPSHOT.jar'),
   '--openveyra-local-ai','offline','deadlock,high_gc','--json'],
   {env:{...process.env,OPENVEYRA_BANKING_MODE:'true',...env},timeout:30000,maxBuffer:16384});
  const denied=runFallback({OPENVEYRA_AI_KILL_SWITCH:'true'});assert.equal(denied.status,2);assert.equal(denied.stdout.length,0);
  const OK=runFallback({OPENVEYRA_AI_KILL_SWITCH:'false'});assert.equal(OK.status,0);replay=OK.stdout;
  assert.deepEqual(JSON.parse(replay).orderedSignals,['deadlock','high_gc']);
  assert.deepEqual(readdirSync(fallbackHome),[]);
 }finally{rmSync(fallbackHome,{recursive:true,force:true});}
 await importTriage(replay);await localAi.getByRole('heading',{name:'Reported offline rules review'}).waitFor();
 assert.equal(await useFallback.count(),0);
 await localAi.getByText(/Distinct signal codes match your current selection/).waitFor();
 await localAi.getByRole('checkbox',{name:'Deadlock',exact:true}).uncheck();
 await importTriage(triageBody('BUDGET_DENIED'));await localAi.getByRole('heading',{name:'Reported external budget denial'}).waitFor();
 await localAi.getByText(/does not authorize a retry/).waitFor();
 await useFallback.click();await fallbackCommand.getByText(fallbackExpectedCommand,{exact:true}).waitFor();
 await localAi.getByRole('checkbox',{name:'Deadlock',exact:true}).uncheck();
 await importTriage(triageBody('MODEL_ORDERED'));await localAi.getByRole('heading',{name:'Reported model ordering'}).waitFor();
 assert.equal(await fixedReview.count(),0);assert.equal(await useFallback.count(),0);
 for(const mode of ['clipboard','beforeinput','input']){
  await pasteTriage(triageBody('PROVIDER_FALLBACK'),mode);await localAi.getByRole('heading',{name:'Reported provider fallback'}).waitFor();
  await pasteTriage('private-single-line-terminal-prompt',mode);await localAi.getByText(/Triage report refused/).waitFor();
  assert.equal(await triagePaste.inputValue(),'');assert.equal(await reportedOrder.count(),0);
 }
 await pasteTriage(triageBody('PROVIDER_FALLBACK'));await localAi.getByRole('heading',{name:'Reported provider fallback'}).waitFor();
 assert.equal(await triagePaste.inputValue(),'');assert.equal(await triagePaste.evaluate(el=>el.tagName),'TEXTAREA');
 for(const raw of ['private-terminal-prompt '+triageBody(),triageBody()+'\nprivate-terminal-text',triageBody()+'\n',triageBody().replace(',',',\n')]){
  await pasteTriage(raw);await localAi.getByText(/Triage report refused/).waitFor();
  assert.equal(await triagePaste.inputValue(),'');assert.equal(await reportedOrder.count(),0);
 }
 assert.equal(await localAi.getByText('private-terminal-prompt',{exact:false}).count(),0);
 // Even where beforeinput.data is unavailable, a textarea preserves the LF
 // and the strict decoder refuses this otherwise valid report.
 await triagePaste.evaluate((input,value)=>{
  input.value=value;input.dispatchEvent(new InputEvent('input',{inputType:'insertFromPaste',bubbles:true}));
 },triageBody().replace(',',',\n'));
 await localAi.getByText(/Triage report refused/).waitFor();assert.equal(await triagePaste.inputValue(),'');
 for(const invalid of [triageBody('OFFLINE_RULES',['high_gc','deadlock']),triageBody('PROVIDER_FALLBACK',['deadlock',{}]),
  triageBody('PROVIDER_FALLBACK',Array(129).fill('deadlock')),triageBody().replace('{','{\"mode\":\"OFFLINE_RULES\",'),
  JSON.stringify({schemaVersion:1,kind:'openveyra-ai-triage',mode:'MODEL_ORDERED',orderedSignals:['deadlock'],raw:'private-triage-secret'}),
  Buffer.alloc(4097,32),Buffer.from([255,254,0])]){
  await importTriage(invalid);await localAi.getByText(/Triage report refused/).waitFor();assert.equal(await reportedOrder.count(),0);
 }
 assert.equal(await localAi.getByText('private-triage-secret',{exact:false}).count(),0);
 await triageFile.evaluate(async(input,body)=>{
  const file=new File([body],'slow-triage.json'),bytes=await file.arrayBuffer();
  file.arrayBuffer=()=>new Promise(resolve=>{input.finishTriageRead=()=>resolve(bytes);});
  Object.defineProperty(input,'files',{value:[file],configurable:true});
  try{input.dispatchEvent(new Event('change',{bubbles:true}));}finally{delete input.files;}
 },triageBody('BUDGET_DENIED'));
 await localAi.getByText(/Reading triage report/).waitFor();
 await pasteTriage(actualOffline.toString().trimEnd());await localAi.getByRole('heading',{name:'Reported offline rules review'}).waitFor();
 await triageFile.evaluate(async input=>{input.finishTriageRead();delete input.finishTriageRead;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));});
 assert.equal(await localAi.getByRole('heading',{name:'Reported external budget denial'}).count(),0);
 await localAi.getByRole('button',{name:'Clear triage report'}).click();await localAi.getByText('No valid triage report loaded.',{exact:true}).waitFor();
 await importTriage();await localAi.getByRole('heading',{name:'Reported provider fallback'}).waitFor();
 // Real local management command with synthetic declared evaluation slots. No model starts.
 const evaluationRoot=mkdtempSync(resolve(tmpdir(),'ov-studio-evaluation-'));
 let actualEvaluation,actualRepeatedEvaluation,caseInputs;
 try{
  const evaluateCli=(args)=>execFileSync('java',['-Duser.home='+evaluationRoot,'-jar',
   resolve('../enterprise/target/openveyra-enterprise-0.1.0-SNAPSHOT.jar'),'--openveyra-local-ai',...args,'--json'],
   {env:{...process.env,OPENVEYRA_BANKING_MODE:'true',OPENVEYRA_AI_KILL_SWITCH:'false'},timeout:30000,maxBuffer:16384});
  const left=JSON.parse(evaluateCli(['evaluation-template'])),right=structuredClone(left);
  caseInputs=left.cases.map(c=>c.input.join(','));
  Object.assign(left,{provider:'ollama',modelSha256:'a'.repeat(64),runtimeSha256:'c'.repeat(64),settingsSha256:'d'.repeat(64)});
  Object.assign(right,{provider:'llama-cpp',modelSha256:'b'.repeat(64),runtimeSha256:'c'.repeat(64),settingsSha256:'e'.repeat(64)});
  const receipt=(mode,orderedSignals)=>({schemaVersion:1,kind:'openveyra-ai-triage',mode,orderedSignals});
  left.cases[0].runs=[receipt('MODEL_ORDERED',left.cases[0].expected),'UNAVAILABLE'];
  right.cases[0].runs=[receipt('PROVIDER_FALLBACK',right.cases[0].input),'UNTESTED'];
  const a=resolve(evaluationRoot,'left.json'),b=resolve(evaluationRoot,'right.json');
  writeFileSync(a,JSON.stringify(left));writeFileSync(b,JSON.stringify(right));
  actualEvaluation=evaluateCli(['compare-evaluations',a,b]);
  // Same declared model across separate evaluation files. These are synthetic
  // order receipts only, not model qualification or independent live runs.
  right.modelSha256=left.modelSha256;right.provider=left.provider;right.runtimeSha256='f'.repeat(64);
  left.cases[0].runs=[receipt('MODEL_ORDERED',left.cases[0].input),receipt('MODEL_ORDERED',left.cases[0].input)];
  right.cases[0].runs=[receipt('MODEL_ORDERED',right.cases[0].input),receipt('MODEL_ORDERED',['heap_pressure','deadlock','high_gc','heap_pressure'])];
  left.cases[1].runs=[receipt('MODEL_ORDERED',left.cases[1].expected),'UNTESTED'];
  right.cases[1].runs=['UNAVAILABLE',receipt('MODEL_ORDERED',right.cases[1].expected)];
  left.cases[2].runs=[receipt('PROVIDER_FALLBACK',left.cases[2].input),'UNAVAILABLE'];
  right.cases[2].runs=[receipt('PROVIDER_FALLBACK',right.cases[2].input),'UNTESTED'];
  writeFileSync(a,JSON.stringify(left));writeFileSync(b,JSON.stringify(right));
  actualRepeatedEvaluation=evaluateCli(['compare-evaluations',a,b,'--same-model']);
  const repeat=JSON.parse(actualRepeatedEvaluation);
  assert.deepEqual(repeat.pairedSlots,[['IDENTICAL_MODEL_ORDER','DIFFERENT_MODEL_ORDER'],['LEFT_MODEL_ONLY','RIGHT_MODEL_ONLY'],['BOTH_FALLBACK','NO_MODEL_ORDER']]);
  assert.equal(repeat.sameDeclaredModel,true);assert.equal(repeat.sameDeclaredRuntime,false);
  assert(!actualRepeatedEvaluation.toString().includes('a'.repeat(64)));
  assert.deepEqual(readdirSync(evaluationRoot).sort(),['left.json','right.json']);
 }finally{rmSync(evaluationRoot,{recursive:true,force:true});}
 const evaluationProvider=localAi.getByLabel('Local evaluation CLI provider');
 const evaluationCommands=localAi.getByRole('list',{name:'Local evaluation commands'});
 assert.equal(await evaluationCommands.count(),0);
 for(const provider of ['ollama','llama-cpp','lm-studio']){
  await evaluationProvider.selectOption(provider);await evaluationCommands.waitFor();
  assert.deepEqual(await evaluationCommands.locator('code').allTextContents(),
   caseInputs.map(inputs=>'openveyra manage ai triage '+provider+' '+inputs+' --json'));
 }
 await evaluationProvider.evaluate(el=>{
  const option=new Option('Untrusted','openai --allow-external');el.append(option);el.value=option.value;
  el.dispatchEvent(new Event('change',{bubbles:true}));option.remove();
 });
 await evaluationCommands.waitFor({state:'detached'});
 await evaluationProvider.selectOption('ollama');
 await evaluationCommands.waitFor();
 const evaluationFile=localAi.getByLabel('Evaluation comparison JSON (up to 4 KiB)');
 const evaluationSummary=localAi.getByRole('heading',{name:'Declared evaluation comparison'});
 const importEvaluation=(body=actualEvaluation)=>evaluationFile.setInputFiles({name:'synthetic-summary.json',mimeType:'application/json',buffer:Buffer.from(body)});
 const evaluationPaste=localAi.getByLabel('Paste a redacted evaluation comparison JSON line');
 const pasteEvaluation=(body,mode='clipboard')=>evaluationPaste.evaluate((input,{text,mode})=>{
  if(mode==='clipboard'){
   const data=new DataTransfer();data.setData('text/plain',text);
   const event=new ClipboardEvent('paste',{clipboardData:data,bubbles:true,cancelable:true});
   if(input.dispatchEvent(event))throw Error('Clipboard text was not intercepted');
  }else if(mode==='beforeinput'){
   const event=new InputEvent('beforeinput',{data:text,inputType:'insertFromPaste',bubbles:true,cancelable:true});
   if(input.dispatchEvent(event))throw Error('beforeinput did not prevent insertion');
  }else{
   input.value=text;input.dispatchEvent(new InputEvent('input',{data:null,inputType:'insertFromPaste',bubbles:true}));
  }
 },{text:body,mode});

 await importEvaluation();await evaluationSummary.waitFor();
 await localAi.getByText(/Declared conditions differ/).waitFor();
 await localAi.getByText(/unsupported output, timeout and policy denial cannot be distinguished/).waitFor();
 assert.match(await localAi.getByRole('list',{name:'left scenario outcomes'}).textContent(),/Expected order; Run 2 · Unavailable receipt/);
 assert.match(await localAi.getByRole('list',{name:'right scenario outcomes'}).textContent(),/Provider fallback; Run 2 · Untested/);
 assert.equal(await evaluationFile.inputValue(),'');
 const sameModelHeading=localAi.getByRole('heading',{name:'Same declared model · repeat comparison'});
 const pairedOutcomes=localAi.getByRole('list',{name:'Paired scenario outcomes'});
 await localAi.getByRole('region',{name:'Evaluation comparison commands'}).getByText('openveyra manage ai compare-evaluations LEFT_ABSOLUTE_PATH RIGHT_ABSOLUTE_PATH --same-model --json',{exact:true}).waitFor();
 assert.equal(await pairedOutcomes.count(),0);
 await importEvaluation(actualRepeatedEvaluation);await sameModelHeading.waitFor();
 assert.deepEqual(await pairedOutcomes.locator('li').allTextContents(),[
  'Scenario 1: Run 1 · Identical reported model order; Run 2 · Different reported model order',
  'Scenario 2: Run 1 · Only left reported a model order; Run 2 · Only right reported a model order',
  'Scenario 3: Run 1 · Both reported fallback; Run 2 · Neither reported a model order'
 ]);
 await localAi.getByText(/cannot verify independent files, actual model identity/).waitFor();
 await localAi.getByText(/Declared conditions differ/).waitFor();
 assert.equal(await localAi.getByText('a'.repeat(64),{exact:true}).count(),0);
 for(const mode of ['clipboard','beforeinput','input']){
  await pasteEvaluation(actualRepeatedEvaluation.toString(),mode);await sameModelHeading.waitFor();
  assert.equal(await evaluationPaste.inputValue(),'');
 }
 const forged=JSON.parse(actualRepeatedEvaluation);forged.pairedSlots[2][0]='IDENTICAL_MODEL_ORDER';
 await importEvaluation(JSON.stringify(forged));await localAi.getByText(/Evaluation comparison refused/).waitFor();
 assert.equal(await pairedOutcomes.count(),0);
 // The actual repeated receipt has one cross-match and one cross-mismatch
 // in scenario 1. Both within-file pairs cannot simultaneously be identical.
 const forgedTotals=JSON.parse(actualRepeatedEvaluation);forgedTotals.right.identicalModelPairs=1;
 await importEvaluation(JSON.stringify(forgedTotals));await localAi.getByText(/Evaluation comparison refused/).waitFor();
 assert.equal(await pairedOutcomes.count(),0);
 await importEvaluation();await evaluationSummary.waitFor();assert.equal(await sameModelHeading.count(),0);
 for(const mode of ['clipboard','beforeinput','input']){
  await localAi.getByRole('button',{name:'Clear evaluation comparison'}).click();
  await evaluationSummary.waitFor({state:'detached'});
  await pasteEvaluation(actualEvaluation.toString(),mode);await evaluationSummary.waitFor();
  assert.equal(await evaluationPaste.inputValue(),'');
 }
 await pasteEvaluation('private-evaluation-secret\n'+actualEvaluation.toString(),'clipboard');
 await localAi.getByText(/Evaluation comparison refused/).waitFor();assert.equal(await evaluationSummary.count(),0);
 assert.equal(await evaluationPaste.inputValue(),'');
 await importEvaluation();await evaluationSummary.waitFor();

 await localAi.getByRole('button',{name:'Clear evaluation comparison'}).click();
 await evaluationSummary.waitFor({state:'detached'});
 await importEvaluation(actualEvaluation.toString().replace('"DECLARED_ONLY"','"private-evaluation-secret"'));
 await localAi.getByText(/Evaluation comparison refused/).waitFor();assert.equal(await evaluationSummary.count(),0);
 assert.equal(await localAi.getByText('private-evaluation-secret',{exact:true}).count(),0);
 await importEvaluation(Buffer.alloc(4097,32));await localAi.getByText(/Evaluation comparison refused/).waitFor();
 const delayEvaluation=body=>evaluationFile.evaluate(async(input,body)=>{
  const file=new File([body],'delayed.json'),bytes=await file.arrayBuffer();
  file.arrayBuffer=()=>new Promise(resolve=>{input.finishEvaluationRead=()=>resolve(bytes)});
  Object.defineProperty(input,'files',{value:[file],configurable:true});
  try{input.dispatchEvent(new Event('change',{bubbles:true}));}finally{delete input.files;}
 },body);
 const finishEvaluation=()=>evaluationFile.evaluate(async input=>{input.finishEvaluationRead();delete input.finishEvaluationRead;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));});
 await delayEvaluation('private-evaluation-secret');
 await localAi.getByText(/Reading evaluation comparison/).waitFor();
 await pasteEvaluation(actualEvaluation.toString());await evaluationSummary.waitFor();
 await finishEvaluation();
 assert.equal(await evaluationSummary.count(),1);
 assert.equal(await localAi.getByText(/Evaluation comparison refused/).count(),0);
 await delayEvaluation(actualEvaluation.toString());
 await localAi.getByText(/Reading evaluation comparison/).waitFor();
 await localAi.getByRole('button',{name:'Clear local AI selection'}).click();
 await finishEvaluation();
 assert.equal(await evaluationSummary.count(),0);
 assert.equal(await evaluationProvider.inputValue(),'');
 assert.equal(await evaluationPaste.inputValue(),'');
 await importEvaluation();await evaluationSummary.waitFor();
 await localAi.getByRole('checkbox',{name:'High GC activity',exact:true}).check();
 await importTriage();await localAi.getByRole('heading',{name:'Reported provider fallback'}).waitFor();
 const profilePicker=localAi.getByLabel('Local CLI profile provider');
 await profilePicker.selectOption('ollama');
 const backupCommand=localAi.getByRole('region',{name:'Profile backup command'});
 const restoreCommand=localAi.getByRole('region',{name:'Profile restore command'});
 assert.equal(await restoreCommand.count(),0);
 await backupCommand.getByText('openveyra manage ai backup ollama --to NEW_BACKUP_ROOT_ABSOLUTE_PATH --json',{exact:true}).waitFor();
 await check.getByText('openveyra manage ai check ollama',{exact:true}).waitFor();
 await profilePicker.selectOption('azure-openai');
 await check.getByText('openveyra manage ai check azure-openai --host CONFIGURED_DNS_HOST',{exact:true}).waitFor();
 await backupCommand.getByText('openveyra manage ai backup azure-openai --to NEW_BACKUP_ROOT_ABSOLUTE_PATH --host CONFIGURED_DNS_HOST --json',{exact:true}).waitFor();
 assert.equal(await restoreCommand.count(),0);
 await localAi.getByText(/This external-provider profile check is refused/).waitFor();
 await page.getByText(/collector catalog describes adapter availability/).waitFor();
 assert.equal(await localAi.locator('input:not([type=checkbox]):not([type=file]),textarea:not(#ai-triage-paste):not(#ai-evaluation-paste)').count(),0);
 assert.equal(await localAi.locator('input[type=file]').count(),5);
 await profilePicker.selectOption('ollama');
 await localAi.getByText('openveyra manage ai status ollama --directory-state --json',{exact:true}).waitFor();
 const statusFile=localAi.getByLabel('Profile status JSON (up to 1 KiB)');
 const statusAdvice=localAi.getByText(/Do not delete the marker/);
 const loadStatus=(provider='ollama')=>statusFile.setInputFiles({name:'profile-state.json',mimeType:'application/json',
  buffer:Buffer.from(JSON.stringify({schemaVersion:1,kind:'openveyra-ai-status',provider,state:'BUSY_OR_INTERRUPTED',guidance:'untrusted-guidance'}))});
 await loadStatus();
 await statusAdvice.waitFor();
 assert.equal(await statusFile.inputValue(),'');
 assert.equal(await localAi.getByText(/untrusted-guidance/).count(),0);
 await loadStatus('openai');
 await localAi.getByText(/Profile status refused/).waitFor();
 assert.equal(await statusAdvice.count(),0);
 await loadStatus();
 await statusAdvice.waitFor();
 await profilePicker.selectOption('lm-studio');
 await statusAdvice.waitFor({state:'detached'});
 await profilePicker.selectOption('ollama');
 await loadStatus();
 await statusAdvice.waitFor();
 const sourcePicker=localAi.getByLabel('Profile check source');
 const profileReportCommand=localAi.getByRole('region',{name:'Profile report command'});
 await profileReportCommand.getByText('openveyra manage ai check ollama --json',{exact:true}).waitFor();
 await sourcePicker.selectOption('BACKUP');
 await profileReportCommand.getByText('openveyra manage ai check ollama --backup-root BACKUP_ROOT_ABSOLUTE_PATH --json',{exact:true}).waitFor();
 const checkFile=localAi.getByLabel('Profile check JSON (up to 1 KiB)');
 const checkReport=localAi.getByText('Ollama · Backup local verification reported',{exact:true});
 const checkBody=JSON.stringify({schemaVersion:1,kind:'openveyra-ai-check',provider:'ollama',source:'BACKUP',state:'LOCAL_VERIFIED'});
 const loadCheck=(body=checkBody)=>checkFile.setInputFiles({name:'offline-check.json',mimeType:'application/json',buffer:Buffer.from(body)});
 await loadCheck();
 await checkReport.waitFor();
 assert.equal(await checkFile.inputValue(),'');
 await loadCheck(checkBody.replace('BACKUP','ACTIVE'));
 await localAi.getByText(/Profile check refused/).waitFor();
 assert.equal(await checkReport.count(),0);
 await loadCheck();
 await checkReport.waitFor();
 await sourcePicker.selectOption('ACTIVE');
 await checkReport.waitFor({state:'detached'});
 await sourcePicker.selectOption('BACKUP');
 // Delayed report reading must not survive a change of scope.
 await checkFile.evaluate(async(input,body)=>{
  const file=new File([body],'slow-check.json');
  const bytes=await file.arrayBuffer();
  file.arrayBuffer=()=>new Promise(resolve=>{input.finishRead=()=>resolve(bytes);});
  Object.defineProperty(input,'files',{value:[file],configurable:true});
  try{input.dispatchEvent(new Event('change',{bubbles:true}));}finally{delete input.files;}
 },checkBody);
 await localAi.getByText(/Reading profile check/).waitFor();
 await sourcePicker.selectOption('ACTIVE');
 await checkFile.evaluate(async input=>{input.finishRead();delete input.finishRead;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));});
 assert.equal(await checkReport.count(),0);
 assert.equal(await localAi.getByText(/Profile check refused/).count(),0);
 await sourcePicker.selectOption('BACKUP');
 await loadCheck();
 await checkReport.waitFor();
 // Run the actual hidden-prompt terminal CLI against throwaway profiles on
 // hosted Linux. No provider or model is invoked. Windows browser-only runs
 // use the equivalent redacted fixture shape; live PTY acceptance is Linux.
 const receiptStatus=state=>({schemaVersion:1,kind:'openveyra-ai-status',provider:'ollama',state,guidance:'discard'});
 const detailedStatus=(state,directoryState)=>({...receiptStatus(state),kind:'openveyra-ai-directory-status',directoryState});
 const receiptCheck=source=>({schemaVersion:1,kind:'openveyra-ai-check',provider:'ollama',source,state:'LOCAL_VERIFIED'});
 // Actual read-only CLI marker observations using only synthetic private
 // placeholder bytes, not keys or a live profile. No writer operation runs.
 let markerOnly=detailedStatus('BUSY_OR_INTERRUPTED','PRESENT'),markerWithPair=markerOnly;
 if(process.platform!=='win32'){
  const markerHome=mkdtempSync(resolve(tmpdir(),'ov-key-marker-status-'));
  try{
   const dir=resolve(markerHome,'.openveyra','ai','ollama');mkdirSync(dir,{recursive:true,mode:0o700});
   const marker=resolve(dir,'master.key.creating');
   writeFileSync(marker,'synthetic-marker-only',{mode:0o600});
   const snapshot=()=>JSON.parse(execFileSync('java',['-Duser.home='+markerHome,'-jar',
    resolve('../enterprise/target/openveyra-enterprise-0.1.0-SNAPSHOT.jar'),'--openveyra-local-ai',
    'status','ollama','--directory-state','--json'],{env:{...process.env,OPENVEYRA_BANKING_MODE:'true',OPENVEYRA_AI_KILL_SWITCH:'false'},timeout:30000,maxBuffer:16384}));
   markerOnly=snapshot();assert.equal(markerOnly.state,'BUSY_OR_INTERRUPTED');assert.equal(markerOnly.directoryState,'PRESENT');
   for(const file of ['master.key','profile.vault'])writeFileSync(resolve(dir,file),'synthetic-not-profile',{mode:0o600});
   markerWithPair=snapshot();assert.equal(markerWithPair.state,'BUSY_OR_INTERRUPTED');
   assert.deepEqual(readdirSync(dir).sort(),['master.key','master.key.creating','profile.vault']);
   assert(!JSON.stringify(markerWithPair).includes(markerHome)&&!JSON.stringify(markerWithPair).includes('synthetic-marker-only'));
  }finally{rmSync(markerHome,{recursive:true,force:true});}
 }
 const recoveryReceipts=process.platform==='win32'?
  {absent:detailedStatus('ABSENT','MISSING'),older:receiptStatus('ABSENT'),empty:detailedStatus('ABSENT','PRESENT'),backup:receiptCheck('BACKUP'),present:detailedStatus('PRESENT_UNVERIFIED','PRESENT'),active:receiptCheck('ACTIVE'),rotationBackup:receiptCheck('BACKUP'),rotatedStatus:detailedStatus('PRESENT_UNVERIFIED','PRESENT'),rotatedActive:receiptCheck('ACTIVE'),enrollmentBefore:detailedStatus('ABSENT','MISSING'),enrollmentAfter:detailedStatus('PRESENT_UNVERIFIED','PRESENT'),enrollmentActive:receiptCheck('ACTIVE')}:
  JSON.parse(execFileSync('python3',[resolve('tests/fixtures/profile-recovery-receipts.py'),
    resolve('../enterprise/target/openveyra-enterprise-0.1.0-SNAPSHOT.jar')],{timeout:120000,maxBuffer:16384}));
 const recoveryPrepare=localAi.getByRole('button',{name:'Prepare offline recovery handoff'});
 const recoveryHandoff=localAi.getByRole('region',{name:'Offline profile recovery handoff'});
 const afterRecovery=localAi.getByRole('region',{name:'Post-recovery checks'});
 const afterVerified=localAi.getByRole('heading',{name:'Reported present and locally verified'});
 const importRecoveryStatus=receipt=>statusFile.setInputFiles({name:'recovery-status.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(receipt))});
 const importRecoveryCheck=receipt=>loadCheck(JSON.stringify(receipt));
 // First-time create-only enrollment and recovery are separate choices.
 // The Linux receipts above come from an actual hidden-terminal synthetic
 // configure-new, followed by a read-only status and active check.
 const enrollmentPrepare=localAi.getByRole('button',{name:'Prepare new local profile'});
 const enrollmentHandoff=localAi.getByRole('region',{name:'New local profile handoff'});
 const enrollmentAfter=localAi.getByRole('region',{name:'Post-enrollment checks'});
 const enrollmentVerified=localAi.getByRole('heading',{name:'Reported present and locally verified after setup review'});
 const enrollCommand=localAi.getByText('openveyra manage ai configure-new ollama LOCAL_MODEL_NAME',{exact:true});
 assert(await enrollmentPrepare.isDisabled());
 for(const refused of [recoveryReceipts.older,recoveryReceipts.empty,markerOnly,recoveryReceipts.present]){
  await importRecoveryStatus(refused);await localAi.getByText('Profile status loaded.',{exact:true}).waitFor();
  assert(await enrollmentPrepare.isDisabled());assert.equal(await enrollCommand.count(),0);
 }
 await importRecoveryStatus(recoveryReceipts.enrollmentBefore);await enrollmentPrepare.click();
 await enrollmentHandoff.waitFor();await enrollCommand.waitFor();
 assert(await recoveryPrepare.isDisabled());assert.equal(await restoreCommand.count(),0);
 assert.equal(await backupCommand.count(),0);assert.equal(await sourcePicker.inputValue(),'ACTIVE');
 await enrollmentHandoff.getByText(/reserved placeholder is refused/).waitFor();
 await enrollmentHandoff.getByText(/Never use the older configure command/).waitFor();
 await importRecoveryStatus(markerWithPair);await enrollCommand.waitFor({state:'detached'});
 await enrollmentHandoff.getByText(/Enrollment command withheld/).waitFor();
 await importRecoveryStatus(recoveryReceipts.enrollmentBefore);await enrollCommand.waitFor();
 // New setup review explicitly discards the old missing observation.
 await enrollmentHandoff.getByRole('button',{name:'Review fresh setup reports'}).click();
 await enrollmentAfter.waitFor();assert.equal(await enrollCommand.count(),0);
 assert.equal(await backupCommand.count(),0);assert.equal(await enrollmentVerified.count(),0);
 await importRecoveryStatus(recoveryReceipts.enrollmentAfter);
 assert.equal(await enrollmentVerified.count(),0);
 await importRecoveryCheck(recoveryReceipts.backup);await localAi.getByText(/Profile check refused/).waitFor();
 assert.equal(await enrollmentVerified.count(),0);
 await importRecoveryCheck(recoveryReceipts.enrollmentActive);await enrollmentVerified.waitFor();
 await enrollmentAfter.getByText(/do not prove a new profile was created/).waitFor();
 await enrollmentAfter.getByText('openveyra manage ai backup ollama --to NEW_BACKUP_ROOT_ABSOLUTE_PATH --json',{exact:true}).waitFor();
 const setupAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(setupAxe.violations.map(x=>x.id),[]);
 await page.setViewportSize({width:390,height:844});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),'AI enrollment mobile overflow');
 await page.setViewportSize({width:1280,height:720});
 await checkFile.evaluate(async(input,body)=>{
  const file=new File([body],'late-enrollment-check.json'),bytes=await file.arrayBuffer();
  file.arrayBuffer=()=>new Promise(resolve=>{input.finishEnrollmentRead=()=>resolve(bytes)});
  Object.defineProperty(input,'files',{value:[file],configurable:true});
  try{input.dispatchEvent(new Event('change',{bubbles:true}));}finally{delete input.files;}
 },JSON.stringify(recoveryReceipts.enrollmentActive));
 await localAi.getByText(/Reading profile check/).waitFor();
 await localAi.getByRole('button',{name:'Clear new profile review'}).click();
 await checkFile.evaluate(async input=>{input.finishEnrollmentRead();delete input.finishEnrollmentRead;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));});
 assert.equal(await enrollmentAfter.count(),0);assert.equal(await enrollmentVerified.count(),0);assert(await enrollmentPrepare.isDisabled());
 await importRecoveryStatus(recoveryReceipts.enrollmentBefore);await enrollmentPrepare.click();await enrollmentHandoff.waitFor();
 await sourcePicker.selectOption('BACKUP');await enrollmentHandoff.waitFor({state:'detached'});
 await profilePicker.selectOption('openai');assert.equal(await enrollmentPrepare.count(),0);
 await profilePicker.selectOption('ollama');assert(await enrollmentPrepare.isDisabled());
 await sourcePicker.selectOption('BACKUP');
 // Existing busy or interrupted evidence must not enable the handoff.
 assert(await recoveryPrepare.isDisabled());
 await importRecoveryStatus(markerOnly);await localAi.getByText(/key creation or publication interruption/).waitFor();
 assert(await recoveryPrepare.isDisabled());assert.equal(await restoreCommand.count(),0);assert.equal(await backupCommand.count(),0);
 await importRecoveryStatus(recoveryReceipts.older);
 await importRecoveryCheck(recoveryReceipts.backup);
 await localAi.getByText(/older status is inconclusive/).waitFor();
 assert(await recoveryPrepare.isDisabled());assert.equal(await restoreCommand.count(),0);
 await importRecoveryStatus(recoveryReceipts.empty);
 await localAi.getByText(/provider directory exists but neither profile file/).waitFor();
 assert(await recoveryPrepare.isDisabled());assert.equal(await restoreCommand.count(),0);
 await importRecoveryStatus(recoveryReceipts.absent);
 await restoreCommand.getByText('openveyra manage ai restore ollama --backup-root BACKUP_ROOT_ABSOLUTE_PATH --confirm-offline --json',{exact:true}).waitFor();
 await recoveryPrepare.click();
 await recoveryHandoff.getByText('openveyra manage ai restore ollama --backup-root BACKUP_ROOT_ABSOLUTE_PATH --confirm-offline --json',{exact:true}).waitFor();
 await recoveryHandoff.getByText(/point-in-time observation, not a lock/).waitFor();
 // A newly imported conflicting status invalidates the prepared handoff.
 await importRecoveryStatus(recoveryReceipts.empty);await recoveryHandoff.waitFor({state:'detached'});
 assert(await recoveryPrepare.isDisabled());
 await importRecoveryStatus(recoveryReceipts.absent);await recoveryPrepare.click();
 await recoveryHandoff.getByRole('button',{name:'Review fresh post-recovery reports'}).click();
 await afterRecovery.getByText('openveyra manage ai check ollama --json',{exact:true}).waitFor();
 assert.equal(await sourcePicker.inputValue(),'ACTIVE');assert.equal(await checkReport.count(),0);
 assert.equal(await afterVerified.count(),0);
 await importRecoveryStatus(recoveryReceipts.absent);
 await afterRecovery.getByText(/still reported absent/).waitFor();
 await importRecoveryCheck(recoveryReceipts.active);await afterRecovery.getByText(/absence status disagree/).waitFor();
 await importRecoveryStatus(receiptStatus('BUSY_OR_INTERRUPTED'));await afterRecovery.getByText(/Preserve the existing files/).waitFor();
 await importRecoveryStatus(recoveryReceipts.present);await afterVerified.waitFor();
 await importRecoveryCheck(recoveryReceipts.backup);await localAi.getByText(/Profile check refused/).waitFor();assert.equal(await afterVerified.count(),0);
 await importRecoveryCheck(recoveryReceipts.active);await afterVerified.waitFor();
 await afterRecovery.getByText(/not proof of a restore/).waitFor();
 // Keep successful review independent from provider and input scope changes.
 await sourcePicker.selectOption('BACKUP');await afterRecovery.waitFor({state:'detached'});
 await profilePicker.selectOption('openai');assert.equal(await recoveryPrepare.count(),0);
 await profilePicker.selectOption('ollama');assert(await recoveryPrepare.isDisabled());
 await sourcePicker.selectOption('BACKUP');await importRecoveryStatus(recoveryReceipts.absent);
 await importRecoveryCheck(recoveryReceipts.backup);await recoveryPrepare.click();
 await recoveryHandoff.getByRole('button',{name:'Review fresh post-recovery reports'}).click();
 await importRecoveryStatus(recoveryReceipts.present);await importRecoveryCheck(recoveryReceipts.active);await afterVerified.waitFor();
 const recoveryWorkflowAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(recoveryWorkflowAxe.violations.map(x=>x.id),[]);
 await page.setViewportSize({width:390,height:844});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),'AI recovery mobile overflow');
 await page.setViewportSize({width:1280,height:720});
 // Clear must cancel a late verification read and erase prior observations.
 await checkFile.evaluate(async(input,body)=>{
  const file=new File([body],'late-active-check.json'),bytes=await file.arrayBuffer();
  file.arrayBuffer=()=>new Promise(resolve=>{input.finishRecoveryRead=()=>resolve(bytes)});
  Object.defineProperty(input,'files',{value:[file],configurable:true});
  try{input.dispatchEvent(new Event('change',{bubbles:true}));}finally{delete input.files;}
 },JSON.stringify(recoveryReceipts.active));
 await localAi.getByText(/Reading profile check/).waitFor();
 await localAi.getByRole('button',{name:'Clear offline recovery review'}).click();
 await checkFile.evaluate(async input=>{input.finishRecoveryRead();delete input.finishRecoveryRead;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));});
 assert.equal(await afterVerified.count(),0);assert.equal(await afterRecovery.count(),0);
 assert.equal(await localAi.getByText('Ollama · Active local verification reported',{exact:true}).count(),0);
 // The separately guided passphrase-wrapper change requires detailed
 // present metadata, active verification, a new independent backup check,
 // and a separate post-change review. The Linux receipts above come from
 // actual hidden-terminal CLI rewrap with synthetic test passphrases only.
 const rotationPrepare=localAi.getByRole('button',{name:'Prepare local passphrase change'});
 const rotationBackup=localAi.getByRole('region',{name:'Passphrase change backup review'});
 const rotationCommand=localAi.getByRole('region',{name:'Passphrase change terminal command'});
 const rotationAfter=localAi.getByRole('region',{name:'Post-passphrase change checks'});
 const rotationVerified=localAi.getByRole('heading',{name:'Reported present and locally verified after change review'});
 assert(await rotationPrepare.isDisabled());
 await importRecoveryStatus(receiptStatus('PRESENT_UNVERIFIED'));await importRecoveryCheck(recoveryReceipts.active);
 await localAi.getByText('Ollama · Active local verification reported',{exact:true}).waitFor();
 assert(await rotationPrepare.isDisabled()); // older metadata cannot start a new handoff
 await importRecoveryStatus(recoveryReceipts.present);await rotationPrepare.click();
 await rotationBackup.waitFor();assert.equal(await sourcePicker.inputValue(),'BACKUP');
 assert.equal(await localAi.getByText('Ollama · Active local verification reported',{exact:true}).count(),0);
 assert.equal(await rotationCommand.count(),0);
 await rotationBackup.getByText(/Backup command withheld until/).waitFor();
 await rotationBackup.getByText('openveyra manage ai check ollama --backup-root BACKUP_ROOT_ABSOLUTE_PATH --json',{exact:true}).waitFor();
 await importRecoveryStatus(recoveryReceipts.present);
 await rotationBackup.getByText('openveyra manage ai backup ollama --to NEW_BACKUP_ROOT_ABSOLUTE_PATH --json',{exact:true}).waitFor();
 await importRecoveryCheck(recoveryReceipts.rotationBackup);
 await rotationCommand.getByText('openveyra manage ai change-passphrase ollama',{exact:true}).waitFor();
 await rotationCommand.getByText(/old protected key copies may still be unlocked/).waitFor();
 // A real CLI observation of an unresolved key writer invalidates the
 // passphrase-change handoff even if both file placeholders are present.
 await importRecoveryStatus(markerWithPair);await rotationCommand.waitFor({state:'detached'});
 await rotationBackup.getByText(/Backup command withheld until/).waitFor();
 assert.equal(await backupCommand.count(),0);assert.equal(await restoreCommand.count(),0);
 await importRecoveryStatus(recoveryReceipts.present);await rotationCommand.waitFor();
 await importRecoveryStatus(recoveryReceipts.absent);await rotationCommand.waitFor({state:'detached'});
 assert.equal(await restoreCommand.count(),0);assert(await recoveryPrepare.isDisabled());
 await importRecoveryStatus(receiptStatus('BUSY_OR_INTERRUPTED'));assert.equal(await rotationCommand.count(),0);
 await importRecoveryStatus(recoveryReceipts.present);await importRecoveryCheck(recoveryReceipts.active);
 await localAi.getByText(/Profile check refused/).waitFor();assert.equal(await rotationCommand.count(),0);
 await importRecoveryCheck(recoveryReceipts.rotationBackup);await rotationCommand.waitFor();
 await rotationCommand.getByRole('button',{name:'Review fresh post-change reports'}).click();
 await rotationAfter.waitFor();assert.equal(await sourcePicker.inputValue(),'ACTIVE');assert.equal(await rotationCommand.count(),0);
 assert.equal(await rotationVerified.count(),0);
 await importRecoveryStatus(recoveryReceipts.rotatedStatus);assert.equal(await rotationVerified.count(),0);
 await importRecoveryCheck(recoveryReceipts.rotatedActive);await rotationVerified.waitFor();
 await rotationAfter.getByText(/do not prove passphrase change occurred/).waitFor();
 await rotationAfter.getByText('openveyra manage ai backup ollama --to NEW_BACKUP_ROOT_ABSOLUTE_PATH --json',{exact:true}).waitFor();
 const rotationAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(rotationAxe.violations.map(x=>x.id),[]);
 await page.setViewportSize({width:390,height:844});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),'AI passphrase change mobile overflow');
 await page.setViewportSize({width:1280,height:720});
 // A delayed ACTIVE report cannot survive provider or review reset.
 await checkFile.evaluate(async(input,body)=>{
  const file=new File([body],'late-rotation-check.json'),bytes=await file.arrayBuffer();
  file.arrayBuffer=()=>new Promise(resolve=>{input.finishRotationRead=()=>resolve(bytes)});
  Object.defineProperty(input,'files',{value:[file],configurable:true});
  try{input.dispatchEvent(new Event('change',{bubbles:true}));}finally{delete input.files;}
 },JSON.stringify(recoveryReceipts.rotatedActive));
 await localAi.getByText(/Reading profile check/).waitFor();
 await localAi.getByRole('button',{name:'Clear passphrase change review'}).click();
 await checkFile.evaluate(async input=>{input.finishRotationRead();delete input.finishRotationRead;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));});
 assert.equal(await rotationAfter.count(),0);assert.equal(await rotationVerified.count(),0);assert(await rotationPrepare.isDisabled());
 await importRecoveryStatus(recoveryReceipts.present);await importRecoveryCheck(recoveryReceipts.active);await rotationPrepare.click();
 await rotationBackup.waitFor();await sourcePicker.selectOption('ACTIVE');await rotationBackup.waitFor({state:'detached'});
 await profilePicker.selectOption('openai');assert.equal(await rotationPrepare.count(),0);
 await profilePicker.selectOption('ollama');assert(await rotationPrepare.isDisabled());
 // Restore unrelated existing status and backup UI fixtures for remaining tests.
 await loadStatus();await statusAdvice.waitFor();
 await sourcePicker.selectOption('BACKUP');await loadCheck();await checkReport.waitFor();
 const aiFile=localAi.getByLabel('AI usage JSON (up to 1 KiB)');
 const aiSummary=localAi.getByRole('heading',{name:'Daily attempts · 2027-01-02 UTC'});
 const aiUsageBody=JSON.stringify({schemaVersion:1,kind:'openveyra-ai-usage',utcDate:'2027-01-02',
  externalLimit:1,externalAttempts:2,localAttempts:'9223372036854775807',
  recentCompleted:2,recentFallback:1,recentReserved:1,recentDenied:3,recentLimitChanges:1});
 const loadAiUsage=(data=aiUsageBody)=>aiFile.setInputFiles({name:'offline-counts.json',mimeType:'application/json',buffer:Buffer.from(data)});
 await localAi.getByText('openveyra manage ai usage --json',{exact:true}).waitFor();
 await loadAiUsage();
 await aiSummary.waitFor();
 assert.equal(await localAi.getByText('External attempts remaining',{exact:true}).locator('..').locator('dd').textContent(),'0');
 await localAi.getByText('9223372036854775807',{exact:true}).waitFor();
 assert.equal(await aiFile.inputValue(),'');
 await loadAiUsage(aiUsageBody.replace('{','{"recentCompleted":4,'));
 await localAi.getByText(/Usage report refused/).waitFor();
 assert.equal(await aiSummary.count(),0);
 await loadAiUsage();
 await aiSummary.waitFor();
 await loadAiUsage(Buffer.alloc(1025,32));
 await localAi.getByText(/Usage report refused/).waitFor();
 assert.equal(await aiSummary.count(),0);
 // Hold a file read open, then select another file. Late completion must not replace it.
 await aiFile.evaluate(async(input,body)=>{
  const file=new File([body.replace('2027-01-02','2027-01-01')],'slow.json');
  const bytes=await file.arrayBuffer();
  file.arrayBuffer=()=>new Promise(resolve=>{input.finishRead=()=>resolve(bytes);});
  Object.defineProperty(input,'files',{value:[file],configurable:true});
  try{input.dispatchEvent(new Event('change',{bubbles:true}));}finally{delete input.files;}
 },aiUsageBody);
 await localAi.getByText(/Reading usage report/).waitFor();
 await loadAiUsage();
 await aiSummary.waitFor();
 await aiFile.evaluate(async input=>{input.finishRead();delete input.finishRead;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));});
 assert.equal(await aiSummary.count(),1);
 const localAiAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(localAiAxe.violations.map(x=>x.id),[]);
 await page.setViewportSize({width:390,height:844});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true,'local AI mobile overflow');
 await page.setViewportSize({width:1280,height:720});
 await localAi.getByRole('button',{name:'Clear local AI selection'}).click();
 await check.waitFor({state:'detached'});
 await backupCommand.waitFor({state:'detached'});
 await restoreCommand.waitFor({state:'detached'});
 await offline.waitFor({state:'detached'});
 await aiSummary.waitFor({state:'detached'});
 await statusAdvice.waitFor({state:'detached'});
 await checkReport.waitFor({state:'detached'});
 await reportedOrder.waitFor({state:'detached'});
 await evaluationSummary.waitFor({state:'detached'});await importEvaluation();await evaluationSummary.waitFor();
 await importTriage();await localAi.getByRole('heading',{name:'Reported provider fallback'}).waitFor();
 await loadAiUsage();
 await aiSummary.waitFor();
 await localAi.getByRole('checkbox',{name:'Deadlock',exact:true}).check();
 await offline.getByText('openveyra manage ai offline deadlock',{exact:true}).waitFor();
 await page.getByRole('tab',{name:'Fleet',exact:true}).click();
 await localAi.waitFor({state:'detached'});
 await page.getByRole('tab',{name:/^AI Providers/}).click();
 await localAi.getByRole('heading',{name:'Local AI review'}).waitFor();
 assert.equal(await localAi.getByRole('checkbox',{name:'Deadlock',exact:true}).isChecked(),false);
 assert.equal(await profilePicker.inputValue(),'');
 assert.equal(await aiSummary.count(),0);
 await localAi.getByText('No valid triage report loaded.',{exact:true}).waitFor();
 assert.equal(await evaluationSummary.count(),0);
 assert.equal(await page.evaluate(()=>localStorage.length+sessionStorage.length),0);
 page.off('request',aiRequest);
 assert(aiRequests.every(([method,url,body])=>method==='GET'&&url.startsWith(root+'/')&&!url.includes('heap_pressure')&&!url.includes('azure-openai')&&!url.includes('9223372036854775807')&&!url.includes('offline-check')&&!url.includes('profile-state')&&!url.includes('untrusted-guidance')&&!url.includes('offline-counts')&&!url.includes('private-triage-secret')&&!url.includes('private-evaluation-secret')&&!url.includes('recovery-status')&&!url.includes('synthetic-summary')&&!url.includes('openveyra-ai-evaluation-comparison')&&!body),'AI handoffs must remain local');
 // Status endpoints are real collector APIs, not browser fixtures.
 await page.getByRole('tab',{name:'Shield & Sentinel'}).click();
 await page.getByText('HTTP requests inspected',{exact:true}).waitFor();
 await page.getByText('Audit chain integrity',{exact:true}).waitFor();
 assert.equal(await page.getByText('Shield status unavailable.',{exact:true}).count(),0);
 await page.getByRole('tab',{name:'Licensing'}).click();
 await page.getByText('Community',{exact:true}).waitFor();
 await page.getByText('Standard JVM',{exact:true}).waitFor();
 await page.getByRole('tab',{name:'Exchange'}).click();
 await page.getByText('Signed packages only',{exact:true}).waitFor();
 await page.getByText('Sentinel enforcement',{exact:true}).waitFor();
 // An endpoint failure clears only that DTO, not the unrelated fleet or Sentinel data.
 const shieldRoute='**/api/v1/platform/shield';
 await page.route(shieldRoute,route=>route.fulfill({status:503,body:'unavailable'}));
 await page.getByRole('tab',{name:'Shield & Sentinel'}).click();
 await page.getByText('Shield status unavailable.',{exact:true}).waitFor({timeout:15000});
 await page.getByText(/Unavailable platform data:.*Shield/).waitFor();
 await page.getByText('Audit chain integrity',{exact:true}).waitFor();
 await page.unroute(shieldRoute);
 await page.getByText('HTTP requests inspected',{exact:true}).waitFor({timeout:15000});
 await page.getByRole('tab',{name:/Advisories/}).click();
 await page.getByRole('heading',{name:'Fleet advisory alerts'}).waitFor();
 assert.equal(await page.getByText('Heap pressure',{exact:true}).count(),1);
 await page.getByRole('button',{name:'Inspect '+id,exact:true}).first().click();
 await page.getByRole('heading',{name:'Instance details'}).waitFor();
 // A local selection review must never send paths to the connected collector.
 await page.getByRole('tab',{name:/^JDKs/}).click();
 const jdkInput=page.getByLabel('JDK selection JSON (up to 64 KiB)');
 await jdkInput.waitFor();
 const privateDir='/private-synthetic-path';
 const jdkData={source:'PROJECT_PIN',version:'17',pin:privateDir+'/.openveyra-java-version',
  candidates:[privateDir+'/one',privateDir+'/two'],resolution:'AMBIGUOUS',previousDefault:'21'};
 const importJdk=patch=>jdkInput.setInputFiles({name:'jdk.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify({...jdkData,...patch}))});
 const localRequests=[];const requestCheck=req=>localRequests.push([req.method(),req.url(),req.postData()||'']);
 page.on('request',requestCheck);
 await importJdk({});
 await page.getByText(/Multiple JDKs match/).waitFor();
 await page.getByText('Project pin',{exact:true}).waitFor();
 await page.getByText('openveyra jdk rollback-installed',{exact:true}).waitFor();
 assert.equal((await page.content()).includes(privateDir),false);
 assert.equal(await jdkInput.inputValue(),'');
 const jdkAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(jdkAxe.violations.map(x=>x.id),[],'JDK review WCAG automated checks');
 await page.setViewportSize({width:390,height:844});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true,'JDK review mobile overflow');
 await page.setViewportSize({width:1280,height:720});
 await importJdk({resolution:'UNIQUE'});
 await page.getByText(/Selection report refused/).waitFor();
 assert.equal(await page.getByText('Project pin',{exact:true}).count(),0);
 await importJdk({resolution:'MISSING',candidates:[]});
 await page.getByText(/No matching JDK in the report/).waitFor();
 await page.getByRole('button',{name:'Clear selection report'}).click();
 await page.getByText('Project pin',{exact:true}).waitFor({state:'detached'});
 await importJdk({resolution:'UNIQUE',candidates:[privateDir+'/one']});
 await page.getByText(/One matching installation was reported/).waitFor();
 await page.getByRole('region',{name:'JDK launcher integrity command'}).getByText('openveyra jdk verify-selection --project . --sha256 EXPECTED_JAVA_SHA256 --json',{exact:true}).waitFor();
 const integrityFile=page.getByLabel('JDK launcher integrity JSON (up to 1 KiB)');
 const integrityData={schemaVersion:1,kind:'openveyra-jdk-integrity',source:'PROJECT_PIN',requestedVersion:'17',
  resolution:'UNIQUE',matches:1,selectedVersion:'17.0.10',major:17,result:'MATCH'};
 const importIntegrity=(patch={})=>integrityFile.setInputFiles({name:'integrity.json',mimeType:'application/json',
  buffer:Buffer.from(JSON.stringify({...integrityData,...patch}))});
 await importIntegrity();
 await page.getByText(/Launcher digest match reported/).waitFor();
 await page.getByText(/Selection metadata agrees/).waitFor();
 assert.equal(await integrityFile.inputValue(),'');
 await importIntegrity({result:'MISMATCH'});
 await page.getByText(/Launcher digest mismatch reported/).waitFor();
 await importIntegrity({requestedVersion:'21',selectedVersion:'21.0.5',major:21});
 await page.getByText(/selection and integrity reports disagree/).waitFor();
 await importIntegrity({digest:'private-synthetic-digest'});
 await page.getByText(/Integrity report refused/).waitFor();
 assert.equal((await page.content()).includes('private-synthetic-digest'),false);
 await importIntegrity();
 await page.getByText(/Launcher digest match reported/).waitFor();
 // Doctor is an actual installed-layout observation, not a collector API or a browser probe.
 const doctorRoot=mkdtempSync(resolve(tmpdir(),'ov-doctor-review-'));
 let actualDoctor,externalDoctor;
 try{
  const cp=[resolve('../cli/target/openveyra-cli-0.1.0-SNAPSHOT.jar'),resolve('../security-core/target/openveyra-security-core-0.1.0-SNAPSHOT.jar')].join(delimiter);
  const localDoctor=()=>spawnSync('java',['-Dopenveyra.home='+doctorRoot,'-Duser.home='+doctorRoot,'-cp',cp,'org.openveyra.cli.OpenVeyraCli','doctor','--json'],{timeout:30000,maxBuffer:16384});
  const absent=localDoctor();assert.equal(absent.status,2);actualDoctor=absent.stdout;
  const report=JSON.parse(actualDoctor);assert.equal(report.healthReason,'INCOMPLETE_DEV_PACKAGE');
  // Deliberately point the synthetic metadata outside its empty package at
  // the running VM. Its dev-only identity is not a bundled application JDK.
  // A non-dev reference must not trigger an off-package launcher probe.
  if(process.env.JAVA_HOME && process.platform!=='win32'){
   const probe=spawnSync('java',['-version'],{encoding:'utf8',timeout:10000});
   const version=/version "([^"]+)"/.exec(probe.stderr)?.[1];
   const major=version?.split(/[._+-]/)[0];
   assert(['17','21','25'].includes(major));
   writeFileSync(resolve(doctorRoot,'openveyra-runtime.properties'),'selectedJdkMajor='+major+'\nbuildMode=dev\nappJdkDir='+realpathSync(process.env.JAVA_HOME)+'\n');
   const external=localDoctor();assert.equal(external.status,2);externalDoctor=external.stdout;
   assert.equal(JSON.parse(externalDoctor).healthReason,'APP_JDK_NOT_BUNDLED');
   writeFileSync(resolve(doctorRoot,'openveyra-runtime.properties'),'selectedJdkMajor='+major+'\nbuildMode=release\nappJdkDir='+realpathSync(process.env.JAVA_HOME)+'\n');
   const refused=localDoctor();assert.equal(refused.status,2);
   assert.equal(JSON.parse(refused.stdout).healthReason,'APP_JDK_PROBE_FAILED');
   assert.equal(JSON.parse(refused.stdout).appJdkVersion,'UNKNOWN');
  }
 }finally{rmSync(doctorRoot,{recursive:true,force:true});}
 const doctorFile=page.getByLabel('Package doctor JSON (up to 2 KiB)');
 const loadDoctor=(body=actualDoctor)=>doctorFile.setInputFiles({name:'doctor-summary.json',mimeType:'application/json',buffer:Buffer.from(body)});
 await loadDoctor();await page.getByRole('heading',{name:'Reported package issue'}).waitFor();
 await page.getByText(/bundled application Java launcher is missing/).waitFor();
 assert.equal(await doctorFile.inputValue(),'');
 if(externalDoctor){
  await loadDoctor(externalDoctor);await page.getByText(/launcher is present but not confirmed bundled/).waitFor();
 }
 // A declaration of a healthy development layout is still not qualification.
 const declaredDoctor={healthy:true,qualificationStatus:'DEV-FIXTURE-NOT-FOR-RELEASE',appJdkPresent:true,appJdkVersion:'21.0.5',
  mgmtRuntimeVersion:'17.0.13',studioBundled:true,studioAssetsReady:true,appJdkBundled:true,appCompilerBundled:true,
  managementRuntimeBundled:true,healthReason:'OK',discoveredJdks:2,externalDepsRequired:false};
 await loadDoctor(JSON.stringify(declaredDoctor));
 const doctorHealthy=page.getByRole('heading',{name:'Reported layout checks passed'});
 await doctorHealthy.waitFor();await page.getByText(/Development fixture, not for release/).waitFor();
 await loadDoctor(JSON.stringify({...declaredDoctor,qualificationStatus:'QUALIFIED-CANDIDATE'}));
 await page.getByText(/reported qualification label is not evidence/).waitFor();
 await loadDoctor(JSON.stringify({...declaredDoctor,studioAssetsReady:false}));
 await page.getByText(/Package health report refused/).waitFor();assert.equal(await doctorHealthy.count(),0);
 await loadDoctor(Buffer.alloc(2049,32));await page.getByText(/Package health report refused/).waitFor();
 await loadDoctor(Buffer.from([0xff,0xfe]));await page.getByText(/Package health report refused/).waitFor();
 await loadDoctor(JSON.stringify({...declaredDoctor,appJdkLocation:'/private-doctor-path'}));
 await page.getByText(/Package health report refused/).waitFor();assert.equal(await page.getByText('/private-doctor-path',{exact:true}).count(),0);
 await doctorFile.evaluate(async(input,body)=>{
  const file=new File([body],'delayed-doctor.json'),bytes=await file.arrayBuffer();
  file.arrayBuffer=()=>new Promise(resolve=>{window.finishDoctorRead=()=>resolve(bytes)});
  Object.defineProperty(input,'files',{value:[file],configurable:true});
  try{input.dispatchEvent(new Event('change',{bubbles:true}));}finally{delete input.files;}
 },JSON.stringify(declaredDoctor));
 await page.getByText('Reading package health report…',{exact:true}).waitFor();
 await page.getByRole('button',{name:'Clear package health report'}).click();
 await page.evaluate(async()=>{window.finishDoctorRead();delete window.finishDoctorRead;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));});
 assert.equal(await doctorHealthy.count(),0);
 await loadDoctor(JSON.stringify(declaredDoctor));await doctorHealthy.waitFor();
 // The independent imported selection/integrity details remain in view.
 await page.getByText(/Launcher digest match reported/).waitFor();
 const integrityAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(integrityAxe.violations.map(x=>x.id),[]);
 await page.setViewportSize({width:390,height:844});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true,'JDK integrity mobile overflow');
 await page.setViewportSize({width:1280,height:720});
 // Hold a synthetic read open across navigation. The destroyed view
 // must not decode or expose that stale report in the new view.
 await integrityFile.evaluate(async(input,body)=>{
  const file=new File([body],'slow-integrity.json');
  const bytes=await file.arrayBuffer();
  file.arrayBuffer=()=>new Promise(resolve=>{window.finishIntegrityRead=()=>resolve(bytes);});
  Object.defineProperty(input,'files',{value:[file],configurable:true});
  try{input.dispatchEvent(new Event('change',{bubbles:true}));}finally{delete input.files;}
 },JSON.stringify(integrityData));
 await page.getByText(/Reading integrity report/).waitFor();
 await page.getByRole('tab',{name:'Fleet',exact:true}).click();
 await jdkInput.waitFor({state:'detached'});
 await page.getByRole('tab',{name:/^JDKs/}).click();
 await jdkInput.waitFor();
 await page.evaluate(async()=>{window.finishIntegrityRead();delete window.finishIntegrityRead;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));});
 assert.equal(await page.getByText('Project pin',{exact:true}).count(),0);
 assert.equal(await page.getByText(/Launcher digest match reported/).count(),0);
 assert.equal(await page.getByText(/Integrity report refused/).count(),0);
 // Real checked preference operation in a private synthetic OS home.
 // The fixtures have only metadata and inert launcher bytes; nothing in
 // either fake runtime is executed. The browser never receives their paths.
 const managementRoot=mkdtempSync(resolve(tmpdir(),'ov-pref-review-'));
 let preferenceBaseline,preferenceSelected,preferenceRolled,preferencePinned;
 try{
  const canonical=realpathSync(managementRoot);
  const roots=resolve(canonical,'jdks'),project=resolve(canonical,'project');
  mkdirSync(project);
  for(const version of ['17.0.10','21.0.5']){
   const home=resolve(roots,version);mkdirSync(resolve(home,'bin'),{recursive:true});
   writeFileSync(resolve(home,'release'),'JAVA_VERSION="'+version+'"\n');
   writeFileSync(resolve(home,'bin',process.platform==='win32'?'java.exe':'java'),'inert metadata fixture; never execute');
  }
  const cp=[resolve('../cli/target/openveyra-cli-0.1.0-SNAPSHOT.jar'),resolve('../security-core/target/openveyra-security-core-0.1.0-SNAPSHOT.jar')].join(delimiter);
  const cli=args=>execFileSync('java',['-Duser.home='+canonical,'-cp',cp,'org.openveyra.cli.OpenVeyraCli','jdk',...args,'--root',roots],
   {cwd:project,timeout:30000,maxBuffer:65536});
  const explain=()=>cli(['explain','--project','.','--json']);
  preferenceBaseline=explain();
  assert.equal(JSON.parse(preferenceBaseline).source,'BUILT_IN');
  cli(['select-installed','17.0.10']);preferenceSelected=explain();
  cli(['rollback-installed']);preferenceRolled=explain();
  cli(['pin-installed','17.0.10','--project','.']);preferencePinned=explain();
  assert.deepEqual([JSON.parse(preferenceSelected).version,JSON.parse(preferenceRolled).version,JSON.parse(preferencePinned).source],['17.0.10','21','PROJECT_PIN']);
 }finally{rmSync(managementRoot,{recursive:true,force:true});}
 const preferenceAction=page.getByLabel('Preference operation');
 const preferenceTarget=page.getByLabel('Verified exact application JDK version');
 const preparePreference=page.getByRole('button',{name:'Prepare preference handoff'});
 const preferenceHandoff=page.getByRole('region',{name:'JDK preference handoff'});
 const preferenceAfter=page.getByLabel('After-change JDK explain JSON (up to 64 KiB)');
 const importPreference=body=>jdkInput.setInputFiles({name:'before-preference.json',mimeType:'application/json',buffer:Buffer.from(body)});
 const importPreferenceAfter=body=>preferenceAfter.setInputFiles({name:'after-preference.json',mimeType:'application/json',buffer:Buffer.from(body)});
 const expectedPreference=page.getByRole('heading',{name:'Reported metadata agrees with plan'});
 const differentPreference=page.getByRole('heading',{name:'Reported preference differs from plan'});
 await importPreference(preferenceBaseline);await preferenceAction.selectOption('SELECT');
 await preferenceTarget.fill('17');assert(await preparePreference.isDisabled());
 await preferenceTarget.fill('17.0.10;echo x');assert(await preparePreference.isDisabled());assert.equal(await preferenceTarget.inputValue(),'');
 await preferenceTarget.fill('17.0.10');await preparePreference.click();
 await preferenceHandoff.getByText('openveyra jdk select-installed 17.0.10',{exact:true}).waitFor();
 await importPreferenceAfter(preferenceSelected);await expectedPreference.waitFor();
 await importPreferenceAfter(preferenceRolled);await differentPreference.waitFor();
 await page.getByText('Requested version differs.',{exact:true}).waitFor();
 await importPreferenceAfter(JSON.stringify({...JSON.parse(preferenceSelected),extra:'private-preference-secret'}));
 await page.getByText(/After-change report refused/).waitFor();assert.equal(await expectedPreference.count(),0);
 // A later edit invalidates the prepared command and any pending read.
 await preferenceAfter.evaluate(async(input,body)=>{
  const file=new File([body],'delayed-preference.json'),bytes=await file.arrayBuffer();
  file.arrayBuffer=()=>new Promise(resolve=>{window.finishPreferenceRead=()=>resolve(bytes)});
  Object.defineProperty(input,'files',{value:[file],configurable:true});
  try{input.dispatchEvent(new Event('change',{bubbles:true}));}finally{delete input.files;}
 },preferenceSelected.toString());
 await page.getByText('Reading after-change report…',{exact:true}).waitFor();
 await preferenceTarget.fill('21.0.5');await preferenceHandoff.waitFor({state:'detached'});
 await page.evaluate(async()=>{window.finishPreferenceRead();delete window.finishPreferenceRead;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));});
 assert.equal(await expectedPreference.count(),0);
 await importPreference(preferenceSelected);await preferenceAction.selectOption('ROLLBACK');await preparePreference.click();
 await preferenceHandoff.getByText('openveyra jdk rollback-installed',{exact:true}).waitFor();
 await importPreferenceAfter(preferenceRolled);await expectedPreference.waitFor();
 await importPreference(preferenceRolled);await preferenceAction.selectOption('PIN');await preferenceTarget.fill('17.0.10');await preparePreference.click();
 await preferenceHandoff.getByText('openveyra jdk pin-installed 17.0.10 --project .',{exact:true}).waitFor();
 await importPreferenceAfter(preferencePinned);await expectedPreference.waitFor();
 assert.equal((await page.content()).includes(managementRoot),false);
 const preferenceAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(preferenceAxe.violations.map(x=>x.id),[]);
 await page.setViewportSize({width:390,height:844});
 assert(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),'Preference workflow mobile overflow');
 await page.setViewportSize({width:1280,height:720});
 await importPreference(preferencePinned);assert.equal(await preferenceHandoff.count(),0);
 await page.getByText(/report does not distinguish a local pin/).waitFor();assert.equal(await preferenceAction.count(),0);
 await importPreference(preferenceBaseline);await preferenceAction.selectOption('SELECT');await preferenceTarget.fill('17.0.10');await preparePreference.click();
 await importPreferenceAfter(preferenceSelected);await expectedPreference.waitFor();
 await page.getByRole('tab',{name:'Fleet',exact:true}).click();await jdkInput.waitFor({state:'detached'});
 await page.getByRole('tab',{name:/^JDKs/}).click();await jdkInput.waitFor();
 assert.equal(await preferenceHandoff.count(),0);assert.equal(await expectedPreference.count(),0);
  page.off('request',requestCheck);
 assert.equal(await doctorHealthy.count(),0);assert.equal(await doctorFile.inputValue(),'');
 assert(localRequests.every(([method,url,body])=>method==='GET'&&!url.includes('doctor-summary')&&!url.includes('private-doctor-path')&&!url.includes('private-preference-secret')&&!url.includes(managementRoot)&&!url.includes('after-preference')&&!url.includes(privateDir)&&!url.includes('private-synthetic-digest')&&!body),'JDK report must stay local');
 // Read-only update recovery metadata never reveals paths or performs package work.
 await page.getByRole('tab',{name:'Update recovery',exact:true}).click();
 const rec=page.locator('ov-update-recovery-review');
 const recFile=rec.getByLabel('Update recovery JSON (up to 1 KiB)');
 await recFile.waitFor();
 await rec.getByText(/Recovery phase unknown/).waitFor();
 const recRequests=[];const recCheck=req=>recRequests.push([req.method(),req.url(),req.postData()||'']);
 page.on('request',recCheck);
 const importRecovery=(phase,extra='',sequence='9223372036854775807')=>recFile.setInputFiles({name:'synthetic-recovery.json',mimeType:'application/json',
  buffer:Buffer.from('{"installedSequence":'+sequence+',"phase":"'+phase+'","activationPerformed":false'+extra+'}')});
 await importRecovery('CLEAR');
 await rec.getByRole('heading',{name:'No pending marker reported'}).waitFor();
 await rec.getByText('9223372036854775807',{exact:true}).waitFor();
 await rec.getByText(/does not verify installed package health/).waitFor();
 await importRecovery('RESTORE_PREVIOUS');
 await rec.getByRole('heading',{name:'Previous sequence remains recorded'}).waitFor();
 await rec.getByText(/qualified local administrator can assess/).waitFor();
 await importRecovery('CHECK_COMMITTED');
 await rec.getByRole('heading',{name:'New sequence already recorded'}).waitFor();
 await rec.getByText(/Do not downgrade/).waitFor();
 await importRecovery('LEGACY_NATIVE');
 await rec.getByRole('heading',{name:'Legacy native journal requires review'}).waitFor();
 await rec.getByText(/trusted maintenance CLI version that recorded/).waitFor();
 await rec.getByText(/Do not replace the journal, reset state, downgrade/).waitFor();
 await importRecovery('BUNDLE_PENDING');
 await rec.getByRole('heading',{name:'Windows EXE maintenance pending'}).waitFor();
 await rec.getByText(/prepare-bundle operation creates/).waitFor();
 await rec.getByText(/confirm-bundle-rollback is the previous-version verification/).waitFor();
 await rec.getByText(/signed inventories and actual installation/).waitFor();
 await importRecovery('BUNDLE_COMMITTED');
 await rec.getByRole('heading',{name:'Windows EXE candidate sequence committed'}).waitFor();
 await rec.getByText(/recheck only the exact installed candidate/).waitFor();
 assert.equal(await rec.getByText(/confirm-bundle-rollback/).count(),0);
 await rec.getByText(/Do not attempt to restore a prior version/).waitFor();
 // Compare only reported EXE phase/action, never shared identity or sequence.
 const bundleFile=rec.getByLabel('Windows EXE inspection JSON (up to 1 KiB)',{exact:true});
 const bundleBody=(action='confirm-bundle')=>JSON.stringify({nextAction:action,activated:false,journalChanged:false});
 const importBundle=(body=bundleBody())=>bundleFile.setInputFiles({name:'inspection.json',mimeType:'application/json',buffer:Buffer.from(body)});
 await importBundle();
 const exeCompatible=rec.getByRole('heading',{name:'EXE phase/action compatible only'});
 const exeRefused=rec.getByRole('heading',{name:'EXE reports cannot be paired'});
 await rec.getByRole('heading',{name:'Candidate identity reported'}).waitFor();
 await rec.getByRole('heading',{name:'Windows EXE candidate sequence committed'}).waitFor();
 await rec.getByText(/cannot link them to each other/).waitFor();
 await exeCompatible.waitFor();
 await rec.getByText(/EXE inspection has no sequence or JDK major/).waitFor();
 await importBundle(bundleBody('confirm-bundle-rollback'));
 await rec.getByRole('heading',{name:'Previous identity reported'}).waitFor();
 await exeRefused.waitFor();
 assert.equal(await rec.getByText(/The report identifies the previous installation as eligible/).count(),0);
 assert.equal(await rec.getByRole('heading',{name:'Local operator review'}).count(),0);
 await rec.getByRole('heading',{name:'Windows EXE candidate sequence committed'}).waitFor();
 await importRecovery('BUNDLE_PENDING');await exeCompatible.waitFor();
 await rec.getByText(/The report identifies the previous installation as eligible/).waitFor();
 await importBundle();await exeCompatible.waitFor();
 await rec.getByText(/The report identifies the new candidate as eligible/).waitFor();
 await importRecovery('CLEAR');await exeRefused.waitFor();
 assert.equal(await rec.getByText(/The report identifies the new candidate as eligible/).count(),0);
 assert.equal(await rec.getByRole('heading',{name:'Local operator review'}).count(),0);
 await rec.getByRole('button',{name:'Clear recovery report'}).click();
 await rec.getByText(/No state receipt is loaded.*EXE phase\/action/).waitFor();
 assert.equal(await exeCompatible.count(),0);assert.equal(await rec.getByText(/The report identifies the new candidate as eligible/).count(),0);
 await importRecovery('BUNDLE_COMMITTED');await exeCompatible.waitFor();
 await importBundle(bundleBody('MANUAL_REVIEW'));
 await rec.getByRole('heading',{name:'EXE inspection requires manual review'}).waitFor();
 await rec.getByText(/EXE inspection identifies no eligible confirmation/).waitFor();
 assert.equal(await rec.getByRole('heading',{name:'Local operator review'}).count(),0);
 for(const invalid of [bundleBody().replace('{','{"activated":true,'),bundleBody().replace('false','true'),
  JSON.stringify({nextAction:'confirm-bundle',activated:false,journalChanged:false,keyId:'private-bundle-secret'}),Buffer.alloc(1025,32),Buffer.from([255,254,0])]){
  await importBundle(invalid);await rec.getByText(/EXE inspection refused/).waitFor();
  assert.equal(await rec.getByRole('heading',{name:'EXE inspection requires manual review'}).count(),0);
  await rec.getByRole('heading',{name:'Windows EXE candidate sequence committed'}).waitFor();
 }
 // An earlier in-flight read cannot replace the latest result.
 await bundleFile.evaluate(async(input,body)=>{
  const file=new File([body],'slow.json'),bytes=await file.arrayBuffer();
  file.arrayBuffer=()=>new Promise(resolve=>{input.finishRead=()=>resolve(bytes);});
  Object.defineProperty(input,'files',{value:[file],configurable:true});
  try{input.dispatchEvent(new Event('change',{bubbles:true}));}finally{delete input.files;}
 },bundleBody('MANUAL_REVIEW'));
 await rec.getByText(/Reading EXE inspection/).waitFor();
 await importBundle();await rec.getByRole('heading',{name:'Candidate identity reported'}).waitFor();
 await bundleFile.evaluate(async input=>{input.finishRead();delete input.finishRead;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));});
 assert.equal(await rec.getByRole('heading',{name:'EXE inspection requires manual review'}).count(),0);
 assert.equal(await rec.getByText('private-bundle-secret',{exact:false}).count(),0);
 await rec.getByRole('button',{name:'Clear EXE inspection'}).click();

 // Native direct MSI and DEB share a schema but the operator-selected type changes the interpretation.
 const native=rec.locator('ov-native-inspection-review'),nativeKind=native.getByLabel('Inspection installation type');
 const nativeFile=native.getByLabel('Native inspection JSON (up to 1 KiB)');
 const nativeBody=(action='REINSTALL_PREVIOUS')=>JSON.stringify({jdkMajor:21,nextAction:action,activationPerformed:false});
 const importNative=(body=nativeBody())=>nativeFile.setInputFiles({name:'native.json',mimeType:'application/json',buffer:Buffer.from(body)});
 assert(await nativeFile.isDisabled());
 await nativeKind.selectOption('MSI');await native.getByText(/inspect-msi MAJOR KEY_ID/).waitFor();
 await importNative('');await native.getByText(/Native inspection refused/).waitFor();
 await importNative(nativeBody('CONFIRM_PREVIOUS'));await native.getByRole('heading',{name:'Direct MSI previous identity reported'}).waitFor();
 const refusedPair=native.getByRole('heading',{name:'Reports cannot be paired'});
 const compatiblePair=native.getByRole('heading',{name:'Phase/action compatible only'});
 await refusedPair.waitFor();
 assert.equal(await rec.getByRole('heading',{name:'Local operator review'}).count(),0);
 assert.equal(await native.getByText(/Later explicit recovery may verify/).count(),0);
 // Replacing the state receipt with a compatible prior phase recomputes only phase/action.
 await importRecovery('RESTORE_PREVIOUS');await compatiblePair.waitFor();
 await native.getByText(/Exact sequence, adapter identity, installed instance/).waitFor();
 await native.getByText(/Later explicit recovery may verify/).waitFor();
 await rec.getByRole('heading',{name:'Local operator review'}).waitFor();
 await importNative();await native.getByRole('heading',{name:'Legacy MSI absence reported'}).waitFor();
 await native.getByText(/reported absent while the prior floor remains/).waitFor();
 await native.getByText(/Do not reinstall.*newer per-user H2 database/).waitFor();
 assert.equal(await compatiblePair.count(),0);
 assert.equal(await rec.getByRole('heading',{name:'Local operator review'}).count(),0);
 await nativeKind.selectOption('DEB');await native.getByText(/No valid native inspection loaded/).waitFor();
 await native.getByText(/inspect-deb MAJOR CANDIDATE_STAGE/).waitFor();
 await native.getByText(/independent maintenance JVM and CLI outside the installation/).waitFor();
 await native.getByText(/retain the previous collector JAR and a verified offline database backup/).waitFor();
 await native.getByText(/H2 engine and every migration match.*does not verify database contents/).waitFor();
 assert.equal(await native.getByRole('heading',{name:'Legacy MSI absence reported'}).count(),0);
 assert.equal(await compatiblePair.count(),0);
 await importNative(nativeBody('CONFIRM_PREVIOUS'));
 await native.getByRole('heading',{name:'DEB previous identity reported'}).waitFor();
 await compatiblePair.waitFor();
 await native.getByText(/without running dpkg to reinstall it/).waitFor();
 await importRecovery('CHECK_COMMITTED');await refusedPair.waitFor();
 assert.equal(await native.getByText(/without running dpkg to reinstall it/).count(),0);
 await importRecovery('RESTORE_PREVIOUS');await compatiblePair.waitFor();
 await importNative();await native.getByRole('heading',{name:'Legacy DEB inspection reported'}).waitFor();
 await native.getByText(/Do not reinstall from this observation/).waitFor();
 assert.equal(await compatiblePair.count(),0);
 assert.equal(await rec.getByRole('heading',{name:'Local operator review'}).count(),0);
 assert.equal(await native.getByText(/without running dpkg to reinstall it/).count(),0);
 await importNative(nativeBody('CONFIRM_PREVIOUS'));await compatiblePair.waitFor();
 await rec.getByRole('heading',{name:'Local operator review'}).waitFor();
 await importNative(nativeBody('CONFIRM_COMMITTED'));await native.getByRole('heading',{name:'Native committed candidate reported'}).waitFor();
 await refusedPair.waitFor();
 assert.equal(await native.getByText(/Never downgrade or lower the protected floor/).count(),0);
 await importRecovery('CHECK_COMMITTED');await compatiblePair.waitFor();
 await native.getByText(/Never downgrade or lower the protected floor/).waitFor();
 await native.getByText(/selected type is your own assertion/).waitFor();
 for(const phase of ['CLEAR','LEGACY_NATIVE','MANUAL_REVIEW','BUNDLE_PENDING','BUNDLE_COMMITTED']){
  await importRecovery(phase);await rec.getByText(phase,{exact:true}).waitFor();await refusedPair.waitFor();
  assert.equal(await compatiblePair.count(),0);assert.equal(await rec.getByRole('heading',{name:'Local operator review'}).count(),0);
  assert.equal(await native.getByText(/Never downgrade or lower the protected floor/).count(),0);
 }
 await importRecovery('CHECK_COMMITTED');await compatiblePair.waitFor();
 await importBundle();await refusedPair.waitFor();await exeRefused.waitFor();
 await native.getByText(/Direct MSI\/DEB and EXE inspections are separate adapter observations/).waitFor();
 assert.equal(await rec.getByText(/The report identifies the new candidate as eligible/).count(),0);
 assert.equal(await native.getByText(/Never downgrade or lower the protected floor/).count(),0);
 await rec.getByRole('button',{name:'Clear EXE inspection'}).click();await compatiblePair.waitFor();
 await importRecovery('CHECK_COMMITTED',',"raw":"fixture-state-private"');
 await rec.getByText(/Recovery report refused/).waitFor();await native.getByText(/No state receipt is loaded/).waitFor();
 assert.equal(await compatiblePair.count(),0);assert.equal(await native.getByText(/Never downgrade or lower the protected floor/).count(),0);
 await importRecovery('CHECK_COMMITTED');await compatiblePair.waitFor();
 // A late state receipt must not override a newer compatible pair.
 await recFile.evaluate(async(input)=>{
  const file=new File(['{"installedSequence":2,"phase":"RESTORE_PREVIOUS","activationPerformed":false}'],'slow-state.json');
  const bytes=await file.arrayBuffer();file.arrayBuffer=()=>new Promise(resolve=>{input.finishStateRead=()=>resolve(bytes);});
  Object.defineProperty(input,'files',{value:[file],configurable:true});
  try{input.dispatchEvent(new Event('change',{bubbles:true}));}finally{delete input.files;}
 });
 await rec.getByText(/Reading recovery report/).waitFor();await native.getByText(/No state receipt is loaded/).waitFor();
 await importRecovery('CHECK_COMMITTED');await compatiblePair.waitFor();
 await recFile.evaluate(async input=>{input.finishStateRead();delete input.finishStateRead;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));});
 assert.equal(await refusedPair.count(),0);await compatiblePair.waitFor();
 for(const invalid of [nativeBody().replace('{','{\"jdkMajor\":17,'),JSON.stringify({jdkMajor:21,nextAction:'CONFIRM_COMMITTED',activationPerformed:false,secret:'private-native-secret'}),Buffer.alloc(1025,32),Buffer.from([255,254,0])]){
  await importNative(invalid);await native.getByText(/Native inspection refused/).waitFor();await native.getByText(/No valid native inspection loaded/).waitFor();
 }
 assert.equal(await native.getByText('private-native-secret',{exact:false}).count(),0);
 // Changing the chosen type invalidates in-flight file reads.
 await importRecovery('RESTORE_PREVIOUS');
 await nativeFile.evaluate(async(input,body)=>{
  const file=new File([body],'slow-native.json'),bytes=await file.arrayBuffer();
  file.arrayBuffer=()=>new Promise(resolve=>{input.finishNativeRead=()=>resolve(bytes);});
  Object.defineProperty(input,'files',{value:[file],configurable:true});
  try{input.dispatchEvent(new Event('change',{bubbles:true}));}finally{delete input.files;}
 },nativeBody());
 await native.getByText(/Reading native inspection/).waitFor();
 await nativeKind.selectOption('MSI');await importNative(nativeBody('CONFIRM_PREVIOUS'));
 assert.equal(await native.getByText(/retain the previous collector JAR/).count(),0);
 await native.getByRole('heading',{name:'Direct MSI previous identity reported'}).waitFor();
 await nativeFile.evaluate(async input=>{input.finishNativeRead();delete input.finishNativeRead;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));});
 assert.equal(await native.getByRole('heading',{name:'Legacy DEB inspection reported'}).count(),0);
 await native.getByRole('heading',{name:'Direct MSI previous identity reported'}).waitFor();
 await native.getByRole('button',{name:'Clear native inspection'}).click();await native.getByText(/No valid native inspection loaded/).waitFor();
 await importNative();await native.getByRole('heading',{name:'Legacy MSI absence reported'}).waitFor();
 await native.getByText(/No native next-step guidance/).waitFor();
 assert.equal(await compatiblePair.count(),0);
 assert.equal(await rec.getByRole('heading',{name:'Local operator review'}).count(),0);
 await importNative(nativeBody('CONFIRM_PREVIOUS'));await compatiblePair.waitFor();
 await native.getByRole('button',{name:'Clear native inspection'}).click();
 await importRecovery('BUNDLE_COMMITTED');await importBundle();
 await rec.getByRole('heading',{name:'Candidate identity reported'}).waitFor();
 // Check the longer EXE-specific text in the mobile viewport and axe scan.
 await page.setViewportSize({width:390,height:844});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true,'EXE recovery mobile overflow');
 const bundleRecAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(bundleRecAxe.violations.map(x=>x.id),[]);
 await rec.getByRole('button',{name:'Clear EXE inspection'}).click();
 await rec.getByText(/No valid EXE inspection loaded/).waitFor();
 await rec.getByRole('heading',{name:'Windows EXE candidate sequence committed'}).waitFor();
 await importBundle();await rec.getByRole('heading',{name:'Candidate identity reported'}).waitFor();
 await page.setViewportSize({width:1280,height:720});
 for(const phase of ['BUNDLE_PENDING','BUNDLE_COMMITTED']){
  await importRecovery(phase);
  await rec.getByText(phase,{exact:true}).waitFor();
  await importRecovery(phase,'','0');
  await rec.getByText(/Recovery report refused/).waitFor();
  await rec.getByText(/Recovery phase unknown/).waitFor();
 }
 await rec.getByRole('button',{name:'Clear EXE inspection'}).click();
 await importRecovery('MANUAL_REVIEW');
 await rec.getByRole('heading',{name:'Manual review required'}).waitFor();
 await rec.getByText(/Do not reset or reinitialize/).waitFor();
 const recAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(recAxe.violations.map(x=>x.id),[]);
 await page.setViewportSize({width:390,height:844});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true,'recovery mobile overflow');
 await page.setViewportSize({width:1280,height:720});
 await importRecovery('CLEAR',',"rawError":"/private-state-secret"');
 await rec.getByText(/Recovery report refused/).waitFor();
 await rec.getByText(/Recovery phase unknown/).waitFor();
 assert.equal(await rec.getByText('/private-state-secret',{exact:false}).count(),0);
 await recFile.setInputFiles({name:'invalid.json',mimeType:'application/json',buffer:Buffer.from([255,254,0])});
 await rec.getByText(/Recovery report refused/).waitFor();
 await importRecovery('CLEAR');
 await rec.getByRole('heading',{name:'No pending marker reported'}).waitFor();
 await importBundle();await exeRefused.waitFor();
 await rec.getByRole('button',{name:'Clear recovery report'}).click();
 await rec.getByText(/Recovery phase unknown/).waitFor();
 await rec.getByRole('heading',{name:'Candidate identity reported'}).waitFor();
 await rec.getByText(/No state receipt is loaded.*EXE phase\/action/).waitFor();
 await importRecovery('CHECK_COMMITTED');
 await rec.getByRole('heading',{name:'New sequence already recorded'}).waitFor();
 await page.getByRole('tab',{name:'Fleet',exact:true}).click();
 await recFile.waitFor({state:'detached'});
 await page.getByRole('tab',{name:'Update recovery',exact:true}).click();
 await rec.getByText(/Recovery phase unknown/).waitFor();
 await rec.getByText(/No valid EXE inspection loaded/).waitFor();
 await native.getByText(/No valid native inspection loaded/).waitFor();assert(await nativeFile.isDisabled());
 page.off('request',recCheck);
 assert(recRequests.every(([method,url,body])=>method==='GET'&&url.startsWith(root+'/')&&!url.includes('9223372036854775807')&&!url.includes('private-state-secret')&&!url.includes('private-bundle-secret')&&!url.includes('private-native-secret')&&!body),'update recovery must stay local');
 // Protected data recovery handoff stays separate from signed update recovery.
 assert(!loadedAssets.has(backupChunk),'Backup recovery must remain lazy');
 await page.getByRole('tab',{name:'Backup recovery',exact:true}).click();
 const recovery=page.locator('ov-backup-recovery-review');
 await recovery.getByRole('heading',{name:'Local backup and recovery'}).waitFor();
 assert(loadedAssets.has(backupChunk),'Backup recovery loads on its own tab');
 const recoveryRequests=[],recoveryRequest=req=>recoveryRequests.push([req.method(),req.url(),req.postData()||'']);page.on('request',recoveryRequest);
 const operation=recovery.getByLabel('Recovery operation'),recoveryCommand=recovery.getByRole('region',{name:'Backup recovery command'});
 await operation.selectOption('H2_BACKUP');
 await recoveryCommand.getByText('openveyra manage recovery h2-backup "--REPLACE;DATABASE_BASE" "--REPLACE;SNAPSHOT_DIR" --json',{exact:true}).waitFor();
 await recovery.getByRole('checkbox',{name:'Use a non-default H2 database user'}).check();
 await recovery.getByRole('checkbox',{name:'Use a separately provisioned private Linux key directory'}).check();
 await recoveryCommand.getByText(/--db-user DB_USER --key-dir/).waitFor();
 await operation.selectOption('H2_VERIFY');await recoveryCommand.getByText(/--snapshot-id SAVED_ID --json/).waitFor();
 assert.equal(await recovery.getByRole('checkbox',{name:'Use a non-default H2 database user'}).count(),0);
 await operation.selectOption('CONFIG_RESTORE');await recoveryCommand.getByText('openveyra manage recovery config-restore "--REPLACE;SNAPSHOT_DIR" SAVED_ID "--REPLACE;NEW_DIRECTORY" --json',{exact:true}).waitFor();
 assert.equal(await recovery.locator('input:not([type=file]):not([type=checkbox])').count(),0);
 const backupPaste=recovery.getByLabel('Paste a single redacted backup creation JSON line'),resultPaste=recovery.getByLabel('Paste a single redacted recovery result JSON line');
 assert.equal(await recovery.locator('textarea').count(),2);
 const pasteReceipt=(locator,body)=>locator.evaluate((input,value)=>{
  const event=new InputEvent('beforeinput',{data:value,inputType:'insertFromPaste',bubbles:true,cancelable:true});
  if(input.dispatchEvent(event)){
   input.value=value;input.dispatchEvent(new InputEvent('input',{data:value,inputType:'insertFromPaste',bubbles:true}));
  }
 },body);
 for(const field of [backupPaste,resultPaste]){
  assert.equal(await field.getAttribute('autocomplete'),'off');assert.equal(await field.getAttribute('spellcheck'),'false');
  assert.equal(await field.evaluate(el=>getComputedStyle(el).webkitTextSecurity),'disc');
  assert.equal(await field.inputValue(),'');
 }
 const backupReceipt=recovery.getByLabel('Backup creation JSON (up to 1 KiB)'),resultReceipt=recovery.getByLabel('Recovery result JSON (up to 1 KiB)');
 const receiptId='a'.repeat(64),otherReceiptId='b'.repeat(64);
 const receiptBody=(action,selection,snapshotId)=>JSON.stringify({schemaVersion:1,kind:'openveyra-recovery-receipt',action,selection,snapshotId});
 const importReceipt=(locator,body)=>locator.setInputFiles({name:'synthetic-recovery-receipt.json',mimeType:'application/json',buffer:Buffer.from(body)});
 const created=receiptBody('H2_BACKUP','CREATED',receiptId),matching=receiptBody('H2_CHECK','PINNED',receiptId);
 await importReceipt(backupReceipt,created);await recovery.getByText('H2 backup reported',{exact:true}).waitFor();
 await recovery.getByRole('heading',{name:'Comparison unavailable'}).waitFor();
 await importReceipt(resultReceipt,receiptBody('H2_VERIFY','UNPINNED',null));await recovery.getByRole('heading',{name:'No independently selected H2 ID reported'}).waitFor();
 await importReceipt(resultReceipt,matching);await recovery.getByRole('heading',{name:'Same reported snapshot ID and family'}).waitFor();
 // Native one-shot text insertion and paste events both immediately clear the raw input.
 await pasteReceipt(backupPaste,matching);await recovery.getByText(/Backup creation receipt refused/).waitFor();
 await backupPaste.focus();await page.keyboard.insertText(created);
 await recovery.getByText('Backup creation receipt loaded.',{exact:true}).waitFor();
 await page.keyboard.press('Control+z');assert.equal(await backupPaste.inputValue(),'');
 await pasteReceipt(resultPaste,matching);await recovery.getByRole('heading',{name:'Same reported snapshot ID and family'}).waitFor();
 assert.equal(await backupPaste.inputValue(),'');assert.equal(await resultPaste.inputValue(),'');
 await pasteReceipt(backupPaste,receiptBody('CONFIG_BACKUP','CREATED',receiptId));
 await recovery.getByRole('heading',{name:'Different recovery families'}).waitFor();
 await pasteReceipt(resultPaste,receiptBody('CONFIG_VERIFY','PINNED',receiptId));
 await recovery.getByRole('heading',{name:'Same reported snapshot ID and family'}).waitFor();
 for(const invalid of [created,matching+'\n',matching+'\r',matching+'\nprivate-recovery-secret',
  matching.replace(',',',\n'),'private-recovery-secret '+matching,matching+' '.repeat(1025)]){
  await pasteReceipt(resultPaste,invalid);await recovery.getByText(/Recovery result receipt refused/).waitFor();
  await recovery.getByRole('heading',{name:'Comparison unavailable'}).waitFor();assert.equal(await resultPaste.inputValue(),'');
 }
 // Browsers may omit beforeinput.data; the textarea preserves embedded line breaks.
 await resultPaste.evaluate((input,value)=>{
  input.value=value;input.dispatchEvent(new InputEvent('input',{inputType:'insertFromPaste',bubbles:true}));
 },matching.replace(',',',\n'));
 await recovery.getByText(/Recovery result receipt refused/).waitFor();assert.equal(await resultPaste.inputValue(),'');
 await pasteReceipt(backupPaste,matching);await recovery.getByText(/Backup creation receipt refused/).waitFor();
 await pasteReceipt(backupPaste,created);
 await resultPaste.evaluate((input,value)=>{
  input.value=value;input.dispatchEvent(new InputEvent('input',{inputType:'insertFromPaste',bubbles:true}));
 },matching);
 await recovery.getByRole('heading',{name:'Same reported snapshot ID and family'}).waitFor();assert.equal(await resultPaste.inputValue(),'');
 assert.equal(await recovery.getByText(receiptId,{exact:false}).count(),0);assert.equal((await recoveryCommand.textContent()).includes(receiptId),false);
 await importReceipt(resultReceipt,receiptBody('H2_RESTORE','PINNED',otherReceiptId));await recovery.getByRole('heading',{name:'Different reported snapshot IDs'}).waitFor();
 await importReceipt(resultReceipt,receiptBody('CONFIG_RESTORE','PINNED',receiptId));await recovery.getByRole('heading',{name:'Different recovery families'}).waitFor();
 for(const invalid of [created,matching.replace('{','{\"action\":\"H2_VERIFY\",'),receiptBody('H2_CHECK','PINNED',receiptId.toUpperCase()),
  JSON.stringify({schemaVersion:1,kind:'openveyra-recovery-receipt',action:'H2_CHECK',selection:'PINNED',snapshotId:receiptId,path:'private-recovery-secret'}),
  Buffer.alloc(1025,32),Buffer.from([255,254,0])]){
  await importReceipt(resultReceipt,invalid);await recovery.getByText(/Recovery result receipt refused/).waitFor();
  await recovery.getByRole('heading',{name:'Comparison unavailable'}).waitFor();
 }
 await importReceipt(backupReceipt,matching);await recovery.getByText(/Backup creation receipt refused/).waitFor();
 await importReceipt(backupReceipt,created);await recovery.getByText('H2 backup reported',{exact:true}).waitFor();
 // A delayed receipt cannot overwrite a newer paste or an invalid replacement.
 const delayReceipt=(locator,body)=>locator.evaluate(async(input,value)=>{
  const file=new File([value],'slow-receipt.json'),bytes=await file.arrayBuffer();
  file.arrayBuffer=()=>new Promise(resolve=>{input.finishReceiptRead=()=>resolve(bytes);});
  Object.defineProperty(input,'files',{value:[file],configurable:true});
  try{input.dispatchEvent(new Event('change',{bubbles:true}));}finally{delete input.files;}
 },body);
 const finishReceipt=locator=>locator.evaluate(async input=>{input.finishReceiptRead();delete input.finishReceiptRead;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));});
 await delayReceipt(resultReceipt,receiptBody('H2_CHECK','PINNED',otherReceiptId));
 await recovery.getByText(/Reading recovery receipt/).waitFor();
 await pasteReceipt(resultPaste,matching);await recovery.getByRole('heading',{name:'Same reported snapshot ID and family'}).waitFor();
 await finishReceipt(resultReceipt);
 assert.equal(await recovery.getByRole('heading',{name:'Different reported snapshot IDs'}).count(),0);
 await delayReceipt(resultReceipt,matching);await recovery.getByText(/Reading recovery receipt/).waitFor();
 await pasteReceipt(resultPaste,matching+'\n');await recovery.getByText(/Recovery result receipt refused/).waitFor();
 await finishReceipt(resultReceipt);await recovery.getByRole('heading',{name:'Comparison unavailable'}).waitFor();
 await recovery.getByText('H2 backup reported',{exact:true}).waitFor();await pasteReceipt(resultPaste,matching);
 await recovery.getByRole('heading',{name:'Same reported snapshot ID and family'}).waitFor();
 assert.equal(await recovery.getByText('private-recovery-secret',{exact:false}).count(),0);
 await page.setViewportSize({width:390,height:844});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true,'backup recovery mobile overflow');
 const recoveryAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));assert.deepEqual(recoveryAxe.violations.map(x=>x.id),[]);
 await page.setViewportSize({width:1280,height:720});
 await delayReceipt(backupReceipt,created);await recovery.getByText(/Reading recovery receipt/).waitFor();
 await recovery.getByRole('button',{name:'Clear backup recovery review'}).click();await finishReceipt(backupReceipt);await recovery.getByRole('heading',{name:'Comparison unavailable'}).waitFor();assert.equal(await recovery.getByText('H2 backup reported',{exact:true}).count(),0);assert.equal(await recoveryCommand.count(),0);assert.equal(await backupPaste.inputValue(),'');assert.equal(await resultPaste.inputValue(),'');
 await pasteReceipt(backupPaste,created);await pasteReceipt(resultPaste,matching);await recovery.getByRole('heading',{name:'Same reported snapshot ID and family'}).waitFor();
 await page.getByRole('tab',{name:'Fleet',exact:true}).click();await recovery.waitFor({state:'detached'});
 await page.getByRole('tab',{name:'Backup recovery',exact:true}).click();await recovery.getByRole('heading',{name:'Comparison unavailable'}).waitFor();assert.equal(await operation.inputValue(),'');assert.equal(await backupPaste.inputValue(),'');assert.equal(await resultPaste.inputValue(),'');
 page.off('request',recoveryRequest);assert(recoveryRequests.every(([method,url,body])=>method==='GET'&&url.startsWith(root+'/')&&!url.includes(receiptId)&&!url.includes(otherReceiptId)&&!url.includes('private-recovery-secret')&&!body),'Recovery receipt review remains local');
 // Import a real CLI-generated scan of a synthetic Maven archive; no POST/file upload.
 await page.getByRole('tab',{name:'Archive reports',exact:true}).click();
 const requests=[];const observeRequest=req=>requests.push(req.method());
 page.on('request',observeRequest);
 const archiveInput=page.getByLabel('Scan report JSON (up to 8 MiB)');
 await archiveInput.setInputFiles(resolve('tests/fixtures/archive-scan.json'));
 await page.getByText('Local report imported.',{exact:true}).waitFor();
 assert(loadedAssets.has(archiveChunk),'Archive loads only upon opening');
 await page.getByText('Inventory only. No advisory dataset was evaluated; vulnerability status is unknown.',{exact:true}).waitFor();
 await page.getByRole('cell',{name:'demo',exact:true}).waitFor();
 await page.getByText('base-class-headers-within-target. Class headers do not establish API, linkage or execution compatibility.',{exact:true}).waitFor();
 assert(requests.every(method=>method==='GET'),'report import must not upload data');
 page.off('request',observeRequest);
 // Produce a real CLI correlation against two archive bytes and an operator-created synthetic snapshot.
 const correlationHome=mkdtempSync(resolve(tmpdir(),'ov-studio-correlation-'));
 let actualCorrelation,matchedDigest,otherDigest;
 try{
  const matched=resolve(correlationHome,'matched.jar'),other=resolve(correlationHome,'unmatched.jar');
  // Minimal empty ZIPs, one with a comment. No executable or raw app input.
  const a=Buffer.from('504b0506000000000000000000000000000000000000','hex');
  const b=Buffer.from('504b050600000000000000000000000000000000010062','hex');
  writeFileSync(matched,a);writeFileSync(other,b);
  matchedDigest=createHash('sha256').update(a).digest('hex');
  otherDigest=createHash('sha256').update(b).digest('hex');
  const snapshot=resolve(correlationHome,'snapshot.json');
  writeFileSync(snapshot,JSON.stringify({observedClasses:5,unknownOriginClasses:1,truncated:true,
   archives:[{sha256:matchedDigest,loadedClassCount:4}]}));
  const cp=[resolve('../cli/target/openveyra-cli-0.1.0-SNAPSHOT.jar'),resolve('../security-core/target/openveyra-security-core-0.1.0-SNAPSHOT.jar')].join(delimiter);
  actualCorrelation=execFileSync('java',['-Duser.home='+correlationHome,'-cp',cp,'org.openveyra.cli.OpenVeyraCli',
   'inventory','correlate','--snapshot',snapshot,'--archive',matched,'--archive',other,'--archive',matched,'--json'],
   {timeout:30000,maxBuffer:16384});
  assert.deepEqual(JSON.parse(actualCorrelation).archives.map(r=>r.reportedLoadedClassCount),[4,null,4]);
 }finally{rmSync(correlationHome,{recursive:true,force:true});}
 const runtimeRequests=[];const runtimeRequest=req=>runtimeRequests.push([req.method(),req.url(),req.postData()||'']);page.on('request',runtimeRequest);
 const correlationInput=page.getByLabel('Runtime correlation JSON (up to 8 KiB)');
 const correlationTable=page.getByRole('region',{name:'Runtime archive association table'});
 const loadCorrelation=(body=actualCorrelation)=>correlationInput.setInputFiles({name:'runtime-summary.json',mimeType:'application/json',buffer:Buffer.from(body)});
 await loadCorrelation();await correlationTable.waitFor();
 await page.getByText('Reported truncation limits observation coverage.',{exact:true}).waitFor();
 const rows=correlationTable.locator('tbody tr');
 assert.equal(await rows.count(),3);assert.equal(await rows.nth(0).locator('td').first().textContent(),matchedDigest);
 assert.equal(await rows.nth(1).locator('td').first().textContent(),otherDigest);
 assert.equal(await rows.nth(1).locator('td').last().textContent(),'Unknown');
 assert.equal(await rows.nth(2).locator('td').last().textContent(),'4');
 await page.getByText(/missing match is not proof/).waitFor();
 assert.equal(await correlationInput.inputValue(),'');
 await page.getByRole('button',{name:'Clear runtime correlation'}).click();await correlationTable.waitFor({state:'detached'});
 // Keep the existing static scan independent.
 await page.getByRole('cell',{name:'demo',exact:true}).waitFor();
 const delayCorrelation=body=>correlationInput.evaluate(async(input,body)=>{
  const file=new File([body],'delayed-runtime.json'),bytes=await file.arrayBuffer();
  file.arrayBuffer=()=>new Promise(resolve=>{window.finishCorrelationRead=()=>resolve(bytes)});
  Object.defineProperty(input,'files',{value:[file],configurable:true});
  try{input.dispatchEvent(new Event('change',{bubbles:true}));}finally{delete input.files;}
 },body);
 const finishCorrelation=()=>page.evaluate(async()=>{window.finishCorrelationRead();delete window.finishCorrelationRead;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));});
 await delayCorrelation('private-runtime-secret');
 await page.getByText('Reading runtime correlation…',{exact:true}).waitFor();
 await loadCorrelation();await correlationTable.waitFor();await finishCorrelation();assert.equal(await correlationTable.count(),1);
 await loadCorrelation(actualCorrelation.toString().replace('"snapshotAuthenticated":false','"snapshotAuthenticated":true'));
 await page.getByText(/Runtime correlation refused/).waitFor();assert.equal(await correlationTable.count(),0);
 await loadCorrelation(Buffer.alloc(8193,32));await page.getByText(/Runtime correlation refused/).waitFor();
 await loadCorrelation(Buffer.from([0xff,0xfe]));await page.getByText(/Runtime correlation refused/).waitFor();
 await loadCorrelation();await correlationTable.waitFor();
 await page.setViewportSize({width:390,height:844});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true,'runtime correlation mobile overflow');
 await page.setViewportSize({width:1280,height:720});
 const archiveAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(archiveAxe.violations.map(x=>({id:x.id,impact:x.impact})),[],'archive report WCAG automated checks');
 await archiveInput.setInputFiles({name:'bad-report.json',mimeType:'application/json',buffer:Buffer.from('{}')});
 await page.getByText(/Report refused/).waitFor();
 assert.equal(await page.getByRole('cell',{name:'demo',exact:true}).count(),0);
 const archivePanel=page.locator('ov-archive-review');
 await archiveInput.setInputFiles(resolve('tests/fixtures/archive-scan.json'));
 await archivePanel.getByText('Local report imported.',{exact:true}).waitFor();
 await page.getByRole('tab',{name:'Fleet',exact:true}).click();
 await archivePanel.waitFor({state:'detached'});
 await page.getByRole('tab',{name:'Archive reports',exact:true}).click();
 await archiveInput.waitFor();
 assert.equal(await correlationTable.count(),0);
 assert.equal(await archivePanel.getByText('Local report imported.',{exact:true}).count(),0);
 // A delayed file read from a destroyed view must not populate the new one.
 const archiveBody=await readFile(resolve('tests/fixtures/archive-scan.json'),'utf8');
 await archiveInput.evaluate(async(input,body)=>{
  const file=new File([body],'slow-archive.json');
  const bytes=await file.arrayBuffer();
  file.arrayBuffer=()=>new Promise(resolve=>{window.finishArchiveRead=()=>resolve(bytes);});
  Object.defineProperty(input,'files',{value:[file],configurable:true});
  try{input.dispatchEvent(new Event('change',{bubbles:true}));}finally{delete input.files;}
 },archiveBody);
 await page.getByRole('tab',{name:'Fleet',exact:true}).click();
 await archivePanel.waitFor({state:'detached'});
 await page.getByRole('tab',{name:'Archive reports',exact:true}).click();
 await archiveInput.waitFor();
 await page.evaluate(async()=>{window.finishArchiveRead();delete window.finishArchiveRead;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));});
 assert.equal(await archivePanel.getByText('Local report imported.',{exact:true}).count(),0);
 assert.equal(await archivePanel.getByText(/Report refused/).count(),0);
 await archiveInput.setInputFiles({name:'invalid-utf8.json',mimeType:'application/json',buffer:Buffer.from([0xff,0xfe])});
 await archivePanel.getByText(/Report refused/).waitFor();
 await loadCorrelation();await correlationTable.waitFor();
 await delayCorrelation(actualCorrelation.toString());await page.getByText('Reading runtime correlation…',{exact:true}).waitFor();
 await page.getByRole('button',{name:'Disconnect'}).click();await page.getByLabel('Read token').waitFor();await archivePanel.waitFor({state:'detached'});
 await page.getByLabel('Read token').fill(read);await page.getByRole('button',{name:'Connect',exact:true}).click();
 await page.getByRole('tab',{name:'Archive reports',exact:true}).click();await correlationInput.waitFor();
 await finishCorrelation();assert.equal(await correlationTable.count(),0);
 assert.equal(await page.evaluate(()=>localStorage.length+sessionStorage.length),0);
 page.off('request',runtimeRequest);
 assert(runtimeRequests.every(([method,url,body])=>method==='GET'&&url.startsWith(root+'/')&&!url.includes(matchedDigest)&&!url.includes(otherDigest)&&!url.includes('runtime-summary')&&!url.includes('private-runtime-secret')&&!body),'Runtime correlation review remains local');
 await page.getByRole('tab',{name:/Agents/}).click();
 // Custom draft import, validation and export stay separate from the executable editor.
 const custom=page.locator('ov-custom-agent-studio');
 const customInput=custom.getByLabel('Import custom agent JSON (up to 4 KiB)');
 await customInput.waitFor();
 const draftRequests=[];const draftCheck=req=>draftRequests.push([req.method(),req.url(),req.postData()||'']);
 page.on('request',draftCheck);
 const definition={format:'openveyra.custom-agent.v1',name:'Custom Memory Watch',mode:'parallel',
  steps:['jvm-diagnostic','memory-analysis'],maxSteps:2,maxSamples:2,capability:'telemetry.read'};
 const loadDefinition=async data=>customInput.setInputFiles({name:'custom.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(data))});
 await loadDefinition(definition);
 await custom.getByText(/Definition loaded for local editing/).waitFor();
 assert.equal(await custom.getByLabel('Custom agent name').inputValue(),definition.name);
 assert.equal(await page.getByLabel('Diagnostic instance').inputValue(),'');
 assert(await custom.getByRole('checkbox',{name:'GC Analysis',exact:true}).isDisabled());
 await custom.getByRole('button',{name:'Move custom memory-analysis earlier'}).click();
 await custom.getByText('1. memory-analysis',{exact:true}).waitFor();
 await custom.getByLabel('Maximum diagnostic steps (1–6)').selectOption('1');
 await custom.getByText(/The plan exceeds the step budget/).waitFor();
 assert(await custom.getByRole('button',{name:'Export custom agent',exact:true}).isDisabled());
 await loadDefinition({...definition,capability:'shell.execute'});
 await custom.getByText(/Custom agent definition refused/).waitFor();
 assert.equal(await custom.getByLabel('Maximum diagnostic steps (1–6)').inputValue(),'1');
 await custom.getByLabel('Maximum diagnostic steps (1–6)').selectOption('2');
 const definitionDownload=page.waitForEvent('download');
 await custom.getByRole('button',{name:'Export custom agent'}).click();
 const definitionFile=JSON.parse(await readFile(await (await definitionDownload).path(),'utf8'));
 assert.deepEqual(definitionFile,{...definition,steps:['memory-analysis','jvm-diagnostic']});
 const customAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(customAxe.violations.map(x=>x.id),[]);
 await page.getByRole('tab',{name:'Fleet',exact:true}).click();
 await customInput.waitFor({state:'detached'});
 await page.getByRole('tab',{name:/^Agents/}).click();
 await customInput.waitFor();
 assert.equal(await custom.getByLabel('Custom agent name').inputValue(),'Custom diagnostics');
 assert.equal(await page.evaluate(()=>localStorage.length+sessionStorage.length),0);
 page.off('request',draftCheck);
 assert(draftRequests.every(([method,url,body])=>method==='GET'&&!url.includes('/diagnostics/')&&!url.includes('Custom%20Memory%20Watch')&&!body),'custom draft must stay local');
 await page.getByRole('button',{name:'Add Memory Analysis Agent',exact:true}).waitFor();
 await page.getByLabel('Diagnostic instance').selectOption(id);
 await page.getByRole('button',{name:'Add Memory Analysis Agent',exact:true}).click();
 await page.getByRole('button',{name:'Add GC Analysis Agent',exact:true}).click();
 await page.getByRole('button',{name:'Move gc-analysis earlier'}).click();
 await page.getByText('1. gc-analysis',{exact:true}).waitFor();
 await page.getByRole('button',{name:'Move gc-analysis later'}).click();
 await page.getByText('1. memory-analysis',{exact:true}).waitFor();
 await page.getByText('Schedule locally',{exact:true}).click();
 await page.getByLabel('Run follow-up when').selectOption('ATTENTION');
 const exportPlan=page.getByRole('button',{name:'Export schedule',exact:true});
 await page.waitForFunction(()=>document.querySelector('.schedule button').disabled);
 await page.getByRole('checkbox',{name:'Thread Analysis Agent'}).check();
 const planDownload=page.waitForEvent('download');
 await exportPlan.click();
 const plan=JSON.parse(await readFile(await (await planDownload).path(),'utf8'));
 assert.deepEqual(plan,{format:'openveyra.schedule.v1',intervalMinutes:15,mode:'sequential',
  steps:['memory-analysis','gc-analysis'],condition:'ATTENTION',followUp:['thread-analysis']});
 const scheduleFile=page.getByLabel('Import schedule template');
 const loadPlan=async data=>scheduleFile.setInputFiles({name:'schedule.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(data))});
 await loadPlan({...plan,intervalMinutes:45,condition:'ALWAYS'});
 await page.getByText(/Schedule loaded for editing/).waitFor();
 assert.equal(await page.getByLabel('Diagnostic instance').inputValue(),'');
 assert.equal(await page.getByLabel('Run follow-up when').inputValue(),'ALWAYS');
 assert.equal(await page.getByLabel('Interval in minutes').inputValue(),'45');
 assert.equal(await page.getByRole('checkbox',{name:'Thread Analysis Agent'}).isChecked(),true);
 assert.equal(await page.getByRole('button',{name:'Run diagnostic workflow'}).isDisabled(),true);
 await loadPlan({...plan,instanceId:id});
 await page.getByText(/Schedule refused/).waitFor();
 assert.equal(await page.getByLabel('Interval in minutes').inputValue(),'45');
 await page.getByLabel('Diagnostic instance').selectOption(id);
 await page.getByText('Schedule locally',{exact:true}).click();
 await page.getByLabel('Workflow name').fill('Memory and GC');
 const downloaded=page.waitForEvent('download');
 await page.getByRole('button',{name:'Export workflow'}).click();
 const download=await downloaded;
 const template=JSON.parse(await readFile(await download.path(),'utf8'));
 assert.deepEqual(template,{schemaVersion:1,name:'Memory and GC',steps:['memory-analysis','gc-analysis']});
 await page.getByRole('button',{name:/Remove Memory Analysis Agent/}).click();
 await page.getByLabel('Import workflow file').setInputFiles({name:'workflow.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(template))});
 await page.getByText('Workflow imported. Select a JVM and run when ready.',{exact:true}).waitFor();
 await page.getByLabel('Import workflow file').setInputFiles({name:'invalid.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify({...template,steps:['exec-shell']}))});
 await page.getByText(/Workflow refused/).waitFor();
 assert.equal(await page.getByRole('button',{name:/Remove Memory Analysis Agent/}).count(),1);
 // The access filter still rejects all query strings. The old endpoint
 // defaults to sequential; the new mode segment is a strict allowlist.
 const diagnosticUrl=root+'/api/v1/platform/diagnostics/'+id+'/memory-analysis';
 const authHeaders={Authorization:'Bearer '+read};
 assert.equal((await fetch(diagnosticUrl+'?mode=parallel',{headers:authHeaders})).status,400);
 assert.equal((await fetch(diagnosticUrl+'/shell',{headers:authHeaders})).status,400);
 assert.equal((await fetch(diagnosticUrl+'/parallel')).status,401);
 const existingRoute=await fetch(diagnosticUrl,{headers:authHeaders});
 assert.equal(existingRoute.status,200);
 assert.equal((await existingRoute.json()).mode,'sequential');
 // Two controller calls above consume the existing two-per-tenant window.
 // Wait for the next window instead of weakening the analysis rate limiter.
 await wait(1100);
 const sequentialResponse=page.waitForResponse(r=>r.url().includes('/api/v1/platform/diagnostics/')&&r.url().endsWith('/sequential'));
 await page.getByRole('button',{name:'Run diagnostic workflow'}).click();
 assert.equal((await sequentialResponse).status(),200);
 await page.getByRole('heading',{name:'Diagnostic report'}).waitFor();
 assert.equal(await page.getByRole('heading',{name:'memory-analysis',exact:true}).count(),1);
 assert.equal(await page.getByRole('heading',{name:'gc-analysis',exact:true}).count(),1);
 await page.getByText('aggregateGcTimePct',{exact:true}).waitFor();
 assert.equal(await page.getByText('Attention recommended',{exact:true}).count(),2);
 await page.getByLabel('Execution mode',{exact:true}).selectOption('parallel');
 const parallelDownload=page.waitForEvent('download');
 await page.getByRole('button',{name:'Export workflow'}).click();
 const parallelTemplate=JSON.parse(await readFile(await (await parallelDownload).path(),'utf8'));
 assert.deepEqual(parallelTemplate,{schemaVersion:2,name:'Memory and GC',steps:['memory-analysis','gc-analysis'],mode:'parallel'});
 await page.getByLabel('Execution mode',{exact:true}).selectOption('sequential');
 await page.getByLabel('Import workflow file').setInputFiles({name:'parallel.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(parallelTemplate))});
 await page.waitForFunction(()=>document.getElementById('workflow-mode').value==='parallel');
 const parallelResponse=page.waitForResponse(r=>r.url().includes('/api/v1/platform/diagnostics/')&&r.url().endsWith('/parallel'));
 await page.getByRole('button',{name:'Run diagnostic workflow'}).click();
 assert.equal((await parallelResponse).status(),200);
 await page.getByText(/Completed · Parallel · Advisory only/).waitFor();
 assert.equal(await page.getByRole('heading',{name:'memory-analysis',exact:true}).count(),1);
 assert.equal(await page.getByRole('heading',{name:'gc-analysis',exact:true}).count(),1);
 // A refresh cannot silently retarget a draft or restore a stale report.
 const runWorkflow=page.getByRole('button',{name:'Run diagnostic workflow'}), diagnosticSelector=page.getByLabel('Diagnostic instance');
 const previousReport=page.getByRole('heading',{name:'Diagnostic report'});
 const liveInstances=root+'/api/v1/instances',liveAgents=root+'/api/v1/platform/agents';
 const savedFleet=await (await fetch(liveInstances,{headers:authHeaders})).json();
 const savedCatalog=await (await fetch(liveAgents,{headers:authHeaders})).json();
 const newId='00000000-0000-0000-0000-000000000003',another={latest:{...savedFleet.instances[0].latest,instanceId:newId},history:[]};
 let routedFleet=savedFleet,routedCatalog=savedCatalog,fleetStatus=200,catalogStatus=200;
 await page.route(liveInstances,route=>route.fulfill({status:fleetStatus,json:routedFleet}));
 await page.route(liveAgents,route=>route.fulfill({status:catalogStatus,json:routedCatalog}));
 await page.getByRole('tab',{name:'Settings',exact:true}).click();
 await page.getByLabel('Automatic refresh',{exact:true}).selectOption('0');
 const refreshWorkflow=async()=>{
  await page.getByRole('tab',{name:'Settings',exact:true}).click();
  const refresh=page.getByRole('button',{name:'Refresh now',exact:true});
  const reply=page.waitForResponse(r=>r.url()===liveInstances);
  await refresh.click();await reply;
  await page.waitForFunction(()=>[...document.querySelectorAll('button')].find(b=>b.textContent.trim()==='Refresh now')?.disabled===false);
  await page.getByRole('tab',{name:/^Agents/}).click();
 };
 routedFleet={instances:[another]};
 await refreshWorkflow();
 await page.getByText('Select a current, uniquely listed JVM.',{exact:true}).waitFor();
 assert.equal(await diagnosticSelector.inputValue(),'');assert(await runWorkflow.isDisabled());
 assert.equal(await previousReport.count(),0);
 await page.getByText('Workflow: memory-analysis · gc-analysis',{exact:true}).waitFor();
 assert.equal(await page.getByLabel('Workflow name').inputValue(),'Memory and GC');
 assert.equal(await page.getByLabel('Execution mode',{exact:true}).inputValue(),'parallel');
 routedFleet=savedFleet;await refreshWorkflow();
 await page.getByText('Select a current, uniquely listed JVM.',{exact:true}).waitFor();
 assert.equal(await diagnosticSelector.inputValue(),'');assert(await runWorkflow.isDisabled());
 await diagnosticSelector.selectOption(id);
 await page.waitForFunction(()=>[...document.querySelectorAll('button')].find(b=>b.textContent.trim()==='Run diagnostic workflow')?.disabled===false);
 // A slow diagnostic response must not restore the report once inventory becomes ambiguous.
 let releaseDiagnostic;const heldDiagnostic=new Promise(resolve=>{releaseDiagnostic=resolve;});
 const delayedUrl=root+'/api/v1/platform/diagnostics/'+id+'/memory-analysis,gc-analysis/parallel';
 const startedDiagnostic=page.waitForRequest(delayedUrl);
 await page.route(delayedUrl,async route=>{await heldDiagnostic;await route.fulfill({json:{
  instanceId:id,source:'tenant-telemetry',mode:'parallel',advisoryOnly:true,succeeded:true,reports:[]}}).catch(()=>{});});
 await runWorkflow.click();await startedDiagnostic;
 routedFleet={instances:[savedFleet.instances[0],savedFleet.instances[0],another]};await refreshWorkflow();
 await page.getByText('Select a current, uniquely listed JVM.',{exact:true}).waitFor();
 releaseDiagnostic();await page.unroute(delayedUrl);assert(await runWorkflow.isDisabled());
 assert.equal(await previousReport.count(),0);assert.equal(await diagnosticSelector.inputValue(),'');
 routedFleet=savedFleet;await refreshWorkflow();await diagnosticSelector.selectOption(id);
 catalogStatus=503;await refreshWorkflow();
 await page.getByText('Diagnostic agent catalog is unavailable. Refresh before running diagnostics.',{exact:true}).waitFor();
 assert(await runWorkflow.isDisabled());assert.equal(await diagnosticSelector.inputValue(),id);
 await page.getByText('Workflow: memory-analysis · gc-analysis',{exact:true}).waitFor();
 catalogStatus=200;routedCatalog=[null];await refreshWorkflow();assert(await runWorkflow.isDisabled());
 routedCatalog=savedCatalog.filter(a=>a.id!=='memory-analysis');await refreshWorkflow();
 await page.getByText('A selected diagnostic agent is unavailable. Review or edit the workflow after refreshing.',{exact:true}).waitFor();
 assert(await runWorkflow.isDisabled());
 routedCatalog=savedCatalog;await refreshWorkflow();
 await page.waitForFunction(()=>[...document.querySelectorAll('button')].find(b=>b.textContent.trim()==='Run diagnostic workflow')?.disabled===false);
 assert.equal(await previousReport.count(),0);
 fleetStatus=503;await refreshWorkflow();
 await page.getByText('Fleet telemetry is unavailable. Refresh before running diagnostics.',{exact:true}).waitFor();
 assert(await runWorkflow.isDisabled());assert.equal(await diagnosticSelector.inputValue(),id);
 await page.unroute(liveInstances);await page.unroute(liveAgents);await refreshWorkflow();
 await page.waitForFunction(()=>[...document.querySelectorAll('button')].find(b=>b.textContent.trim()==='Run diagnostic workflow')?.disabled===false);
 await page.getByRole('tab',{name:'Settings',exact:true}).click();await page.getByLabel('Automatic refresh',{exact:true}).selectOption('5');
 await page.getByRole('tab',{name:/^Agents/}).click();
 const agentAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(agentAxe.violations.map(x=>({id:x.id,impact:x.impact})),[],'agent workflow WCAG automated checks');
 await page.setViewportSize({width:390,height:844});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true,'mobile horizontal overflow');
 // Ingest a v8 sample after the existing v1-only assertions, keeping the same JVM history.
 const v8={schemaVersion:8,instanceId:id,timestampEpochMs:Date.now(),uptimeMs:40000,
  heapUsedBytes:90*1048576,heapCommittedBytes:95*1048576,heapMaxBytes:100*1048576,liveThreads:7,
  gcCollections:2,gcCollectionTimeMs:6000,processCpuTimeNs:200,
  hikariPools:2,hikariActive:7,hikariIdle:0,hikariWaiting:3,
  nonHeapUsedBytes:1048576,nonHeapCommittedBytes:2097152,nonHeapMaxBytes:-1,metaspaceUsedBytes:-1,
  metaspaceCommittedBytes:-1,metaspaceMaxBytes:-1,directBufferUsedBytes:1024,directBufferCapacityBytes:1024,directBufferCount:2};
 for(const prefix of ['http','jdbc','pool','kafkaPublish','kafkaConsume'])
  for(const suffix of ['Count','Errors','TotalMicros','MaxMicros','Le1ms','Le10ms','Le100ms','Le1000ms','Over1000ms'])v8[prefix+suffix]=0;
 assert.equal((await fetch(root+'/api/v1/metrics',{method:'POST',headers:{'Content-Type':'application/json',
  Authorization:'Bearer '+ingest},body:JSON.stringify(v8)})).status,204);
 await page.getByRole('tab',{name:'Fleet',exact:true}).click();
 await page.getByRole('button',{name:'Refresh',exact:true}).click();
 const poolRegion=page.getByRole('region',{name:'HikariCP connection pool gauges'});
 await poolRegion.getByText('Participating pools',{exact:true}).waitFor({timeout:15000});
 const gaugePairs=await poolRegion.locator('dl div').evaluateAll(nodes=>nodes.map(node=>[node.querySelector('dt').textContent,node.querySelector('dd').textContent]));
 assert.deepEqual(gaugePairs,[['Participating pools','2'],['Active connections','7'],['Idle connections','0'],['Waiting threads','3']]);
 await poolRegion.getByText(/do not establish saturation/).waitFor();
 await page.getByRole('cell',{name:'Non-heap',exact:true}).waitFor();
 await page.getByRole('cell',{name:'Connection acquisition',exact:true}).waitFor();
 const poolAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(poolAxe.violations.map(x=>x.id),[]);
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true,'Hikari gauges mobile overflow');
 await page.getByRole('tab',{name:'Performance',exact:true}).click();
 await tune.getByLabel('Workload label').fill('transient-draft');
 await loadTune();await replaceTune.waitFor();
 await loadTuneReview();await tune.getByRole('heading',{name:'Independent review required'}).waitFor();
 await page.getByRole('button',{name:'Disconnect'}).click();await page.getByLabel('Read token').waitFor();
 await tune.waitFor({state:'detached'});
 await page.getByLabel('Read token').fill(read);
 await page.getByRole('button',{name:'Connect',exact:true}).click();
 await page.getByRole('tab',{name:'Performance',exact:true}).click();
 await tune.getByLabel('Workload label').waitFor();
 assert.equal(await tune.getByLabel('Workload label').inputValue(),'');
 assert.equal(await replaceTune.count(),0);
 assert.equal(await tune.getByRole('heading',{name:'Independent review required'}).count(),0);
 await page.getByRole('tab',{name:/^AI Providers/}).click();
 await localAi.getByRole('checkbox',{name:'Deadlock',exact:true}).check();
 await profilePicker.selectOption('ollama');
 await check.getByText('openveyra manage ai check ollama',{exact:true}).waitFor();
 await loadAiUsage();
 await aiSummary.waitFor();
 await importTriage();await localAi.getByRole('heading',{name:'Reported provider fallback'}).waitFor();
 await evaluationProvider.selectOption('ollama');await pasteEvaluation(actualEvaluation.toString());await evaluationSummary.waitFor();
 await sourcePicker.selectOption('BACKUP');await importRecoveryStatus(recoveryReceipts.absent);await importRecoveryCheck(recoveryReceipts.backup);
 await recoveryPrepare.click();await recoveryHandoff.getByRole('button',{name:'Review fresh post-recovery reports'}).click();
 await importRecoveryStatus(recoveryReceipts.present);await importRecoveryCheck(recoveryReceipts.active);await afterVerified.waitFor();
 await page.getByRole('button',{name:'Disconnect'}).click();await page.getByLabel('Read token').waitFor();
 await localAi.waitFor({state:'detached'});
 await page.getByLabel('Read token').fill(read);
 await page.getByRole('button',{name:'Connect',exact:true}).click();
 await page.getByRole('tab',{name:/^AI Providers/}).click();
 await localAi.getByRole('heading',{name:'Local AI review'}).waitFor();
 assert.equal(await localAi.getByRole('checkbox',{name:'Deadlock',exact:true}).isChecked(),false);
 assert.equal(await profilePicker.inputValue(),'');
 assert.equal(await aiSummary.count(),0);
 await localAi.getByText('No valid triage report loaded.',{exact:true}).waitFor();
 assert.equal(await evaluationSummary.count(),0);
 assert.equal(await evaluationProvider.inputValue(),'');assert.equal(await evaluationPaste.inputValue(),'');
 assert.equal(await afterRecovery.count(),0);assert.equal(await afterVerified.count(),0);
 await profilePicker.selectOption('ollama');await importRecoveryStatus(recoveryReceipts.present);await importRecoveryCheck(recoveryReceipts.active);
 await rotationPrepare.click();await importRecoveryStatus(recoveryReceipts.present);await importRecoveryCheck(recoveryReceipts.rotationBackup);await rotationCommand.waitFor();
 await page.getByRole('button',{name:'Disconnect'}).click();await page.getByLabel('Read token').waitFor();await localAi.waitFor({state:'detached'});
 await page.getByLabel('Read token').fill(read);await page.getByRole('button',{name:'Connect',exact:true}).click();
 await page.getByRole('tab',{name:/^AI Providers/}).click();await localAi.getByRole('heading',{name:'Local AI review'}).waitFor();
 assert.equal(await profilePicker.inputValue(),'');assert.equal(await rotationCommand.count(),0);assert.equal(await rotationBackup.count(),0);
 await profilePicker.selectOption('ollama');assert(await rotationPrepare.isDisabled());
 await importRecoveryStatus(recoveryReceipts.enrollmentBefore);await enrollmentPrepare.click();await enrollCommand.waitFor();
 await page.getByRole('button',{name:'Disconnect'}).click();await page.getByLabel('Read token').waitFor();await localAi.waitFor({state:'detached'});
 await page.getByLabel('Read token').fill(read);await page.getByRole('button',{name:'Connect',exact:true}).click();
 await page.getByRole('tab',{name:/^AI Providers/}).click();await localAi.getByRole('heading',{name:'Local AI review'}).waitFor();
 assert.equal(await enrollmentHandoff.count(),0);assert.equal(await enrollCommand.count(),0);
 await profilePicker.selectOption('ollama');assert(await enrollmentPrepare.isDisabled());
 await page.getByRole('tab',{name:'Update recovery',exact:true}).click();
 await recFile.waitFor();
 await importRecovery('CHECK_COMMITTED');
 await rec.getByRole('heading',{name:'New sequence already recorded'}).waitFor();
 await importBundle();await rec.getByRole('heading',{name:'Candidate identity reported'}).waitFor();
 await nativeKind.selectOption('DEB');await importNative();await native.getByRole('heading',{name:'Legacy DEB inspection reported'}).waitFor();
 await page.getByRole('button',{name:'Disconnect'}).click();await page.getByLabel('Read token').waitFor();
 await rec.waitFor({state:'detached'});
 await page.getByLabel('Read token').fill(read);
 await page.getByRole('button',{name:'Connect',exact:true}).click();
 await page.getByRole('tab',{name:'Update recovery',exact:true}).click();
 await rec.getByText(/Recovery phase unknown/).waitFor();
 await rec.getByText(/No valid EXE inspection loaded/).waitFor();
 await native.getByText(/No valid native inspection loaded/).waitFor();assert(await nativeFile.isDisabled());
 await page.getByRole('tab',{name:'Backup recovery',exact:true}).click();await recovery.getByRole('heading',{name:'Comparison unavailable'}).waitFor();
 await pasteReceipt(backupPaste,created);await pasteReceipt(resultPaste,matching);await recovery.getByRole('heading',{name:'Same reported snapshot ID and family'}).waitFor();
 await page.getByRole('button',{name:'Disconnect'}).click();await page.getByLabel('Read token').waitFor();await recovery.waitFor({state:'detached'});
 await page.getByLabel('Read token').fill(read);await page.getByRole('button',{name:'Connect',exact:true}).click();
 await page.getByRole('tab',{name:'Backup recovery',exact:true}).click();await recovery.getByRole('heading',{name:'Comparison unavailable'}).waitFor();
 assert.equal(await operation.inputValue(),'');assert.equal(await backupPaste.inputValue(),'');assert.equal(await resultPaste.inputValue(),'');
 await page.getByRole('tab',{name:/^JDKs/}).click();await doctorFile.waitFor();
 await importPreference(preferenceBaseline);await preferenceAction.selectOption('SELECT');await preferenceTarget.fill('17.0.10');await preparePreference.click();
 await preferenceAfter.evaluate(async(input,body)=>{
  const file=new File([body],'delayed-after-preference.json'),bytes=await file.arrayBuffer();
  file.arrayBuffer=()=>new Promise(resolve=>{window.finishPreferenceLogout=()=>resolve(bytes)});
  Object.defineProperty(input,'files',{value:[file],configurable:true});
  try{input.dispatchEvent(new Event('change',{bubbles:true}));}finally{delete input.files;}
 },preferenceSelected.toString());
 await page.getByText('Reading after-change report…',{exact:true}).waitFor();
 await loadDoctor(JSON.stringify(declaredDoctor));await doctorHealthy.waitFor();
 await doctorFile.evaluate(async(input,body)=>{
  const file=new File([body],'delayed-doctor.json'),bytes=await file.arrayBuffer();
  file.arrayBuffer=()=>new Promise(resolve=>{window.finishDoctorLogout=()=>resolve(bytes)});
  Object.defineProperty(input,'files',{value:[file],configurable:true});
  try{input.dispatchEvent(new Event('change',{bubbles:true}));}finally{delete input.files;}
 },JSON.stringify(declaredDoctor));
 await page.getByText('Reading package health report…',{exact:true}).waitFor();
 await page.getByRole('button',{name:'Disconnect'}).click();await page.getByLabel('Read token').waitFor();await doctorFile.waitFor({state:'detached'});
 await page.getByLabel('Read token').fill(read);await page.getByRole('button',{name:'Connect',exact:true}).click();
 await page.getByRole('tab',{name:/^JDKs/}).click();await doctorFile.waitFor();
 await page.evaluate(async()=>{window.finishDoctorLogout();delete window.finishDoctorLogout;window.finishPreferenceLogout();delete window.finishPreferenceLogout;await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));});
 assert.equal(await doctorHealthy.count(),0);assert.equal(await doctorFile.inputValue(),'');
 assert.equal(await preferenceHandoff.count(),0);assert.equal(await expectedPreference.count(),0);
 await page.getByRole('button',{name:'Disconnect'}).click();await page.getByLabel('Read token').waitFor();
 assert.equal(await page.evaluate(()=>localStorage.length+sessionStorage.length),0);
 assert.deepEqual(errors,[]);
 // An unavailable deferred asset fails closed with an accessible message,
 // not a partial component or a fallback to a remote script.
 const unavailablePage=await browser.newPage();
 try{
  await unavailablePage.route('**/'+archiveChunk,route=>route.abort());
  await unavailablePage.goto(root+'/console/index.html');
  await unavailablePage.getByLabel('Read token').fill(read);
  await unavailablePage.getByRole('button',{name:'Connect',exact:true}).click();
  await unavailablePage.getByRole('heading',{name:'Instance details'}).waitFor();
  await unavailablePage.getByRole('tab',{name:'Archive reports',exact:true}).click();
  await unavailablePage.getByRole('alert').getByText(/Archive review could not load/).waitFor();
  assert.equal(await unavailablePage.locator('ov-archive-review').count(),0);
 }finally{await unavailablePage.close();}
 console.log('Angular browser acceptance: auth, API, trends, advisories, filtering, WCAG automated checks, mobile and disconnect passed.');
}finally{await browser?.close();child.kill('SIGTERM');await Promise.race([new Promise(r=>child.once('exit',r)),wait(5000)]);if(child.exitCode===null)child.kill('SIGKILL')}
