import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {createServer} from 'node:net';
import {resolve} from 'node:path';
import {chromium} from 'playwright';
import axe from 'axe-core';

const server=createServer();await new Promise(r=>server.listen(0,'127.0.0.1',r));const port=server.address().port;await new Promise(r=>server.close(r));
const read='synthetic-console-reader-token',ingest='synthetic-console-ingest-token';
const root='http://127.0.0.1:'+port;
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
 browser=await chromium.launch({headless:true});const page=await browser.newPage();
 const errors=[];page.on('pageerror',error=>errors.push(error.message));
 await page.goto(root+'/console/index.html');
 await page.getByLabel('Read token').fill('bad-token-length-long');
 await page.getByRole('button',{name:'Connect',exact:true}).click();
 await page.getByRole('alert').getByText('Invalid read token').waitFor();
 await page.getByLabel('Read token').fill(read);
 await page.getByRole('button',{name:'Connect',exact:true}).click();
 await page.getByRole('heading',{name:'Instance details'}).waitFor();
 await page.getByText(id,{exact:true}).first().waitFor();
 await page.getByText('Heap pressure',{exact:true}).waitFor();
 await page.getByText('High GC collection time',{exact:true}).waitFor();
 assert.equal(await page.locator('tbody tr').count(),2);
 assert.equal(await page.locator('progress').getAttribute('value'),'90');
 await page.getByLabel('Filter by instance ID').fill('not-present');
 await page.getByText('No matching telemetry instances.').waitFor();
 await page.getByLabel('Filter by instance ID').clear();
 await page.getByText(id,{exact:true}).first().waitFor();
 await page.evaluate(axe.source);const report=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(report.violations.map(x=>({id:x.id,impact:x.impact})),[],'WCAG automated checks');
 await page.getByRole('tab',{name:/Agents/}).click();
 await page.getByRole('button',{name:'Add Memory Analysis Agent',exact:true}).waitFor();
 await page.getByLabel('Diagnostic instance').selectOption(id);
 await page.getByRole('button',{name:'Add Memory Analysis Agent',exact:true}).click();
 await page.getByRole('button',{name:'Add GC Analysis Agent',exact:true}).click();
 await page.getByRole('button',{name:'Run diagnostic workflow'}).click();
 await page.getByRole('heading',{name:'Diagnostic report'}).waitFor();
 assert.equal(await page.getByRole('heading',{name:'memory-analysis',exact:true}).count(),1);
 assert.equal(await page.getByRole('heading',{name:'gc-analysis',exact:true}).count(),1);
 await page.getByText('aggregateGcTimePct',{exact:true}).waitFor();
 assert.equal(await page.getByText('Attention recommended',{exact:true}).count(),2);
 const agentAxe=await page.evaluate(async()=>window.axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
 assert.deepEqual(agentAxe.violations.map(x=>({id:x.id,impact:x.impact})),[],'agent workflow WCAG automated checks');
 await page.setViewportSize({width:390,height:844});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true,'mobile horizontal overflow');
 await page.getByRole('button',{name:'Disconnect'}).click();await page.getByLabel('Read token').waitFor();
 assert.equal(await page.evaluate(()=>localStorage.length+sessionStorage.length),0);
 assert.deepEqual(errors,[]);
 console.log('Angular browser acceptance: auth, API, trends, advisories, filtering, WCAG automated checks, mobile and disconnect passed.');
}finally{await browser?.close();child.kill('SIGTERM');await Promise.race([new Promise(r=>child.once('exit',r)),wait(5000)]);if(child.exitCode===null)child.kill('SIGKILL')}
