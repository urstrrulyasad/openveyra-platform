// Optional browser smoke test: npm install playwright, install Chromium, then node tests/dashboard.cjs.
const {spawn}=require('node:child_process');
const path=require('node:path');
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..','target','local');
const read='synthetic-dashboard-reader', ingest='synthetic-dashboard-ingest';
const stop=p=>{if(p && p.exitCode===null)p.kill();};
(async()=>{
 let collector,workload,browser;
 try {
  collector=spawn('java',['-jar',path.join(root,'collector.jar')],{env:{...process.env,OPENVEYRA_PORT:'0',OPENVEYRA_INGEST_TOKEN:ingest,OPENVEYRA_READ_TOKEN:read}});
  const port=await new Promise((resolve,reject)=>{
   let buffer='';const timeout=setTimeout(()=>reject(new Error('collector startup timeout')),10000);
   collector.stdout.on('data',d=>{buffer+=d;const m=buffer.match(/127\.0\.0\.1:(\d+)/);if(m){clearTimeout(timeout);resolve(m[1]);}});
   collector.once('exit',code=>{clearTimeout(timeout);reject(new Error('collector exited '+code));});
  });
  workload=spawn('java',['-Xmx128m','-javaagent:'+path.join(root,'agent.jar'),'-jar',path.join(root,'demo.jar')],{env:{...process.env,OPENVEYRA_ENDPOINT:'http://127.0.0.1:'+port+'/api/v1/metrics',OPENVEYRA_TOKEN:ingest,OPENVEYRA_INTERVAL_SECONDS:'1'},stdio:'ignore'});
  browser=await chromium.launch({headless:true,...(process.env.CHROMIUM_PATH?{executablePath:process.env.CHROMIUM_PATH}:{}),args:['--no-sandbox']});
  const page=await browser.newPage({viewport:{width:1200,height:800}});
  const errors=[];page.on('pageerror',e=>errors.push(e.message));
  await page.goto('http://127.0.0.1:'+port);
  await page.locator('#token').fill('wrong-token');
  await page.locator('#connect').click();
  await page.waitForFunction(()=>document.querySelector('#error').textContent==='Read token rejected.');
  await page.locator('#token').fill(read);
  await page.locator('#connect').click();
  await page.waitForFunction(()=>document.querySelector('#connection').textContent==='Live'&&document.querySelector('#rows').children.length===1);
  assert.equal(await page.locator('#count').textContent(),'1');
  assert.match(await page.locator('#chart').getAttribute('aria-label'),/Heap history: \d+ samples/);
  assert.equal(await page.locator('#token').inputValue(),'');
  await page.setViewportSize({width:390,height:844});
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true);
  await page.locator('#disconnect').click();
  assert.equal(await page.locator('#connection').textContent(),'Not connected');
  assert.equal(await page.locator('#rows').count(),1);
  assert.equal(await page.locator('#rows tr').count(),0);
  assert.deepEqual(errors,[]);
  console.log('PASS: live dashboard, wrong-token rejection, real metrics, chart, mobile width, disconnect, no JS errors');
 } finally {if(browser)await browser.close();stop(workload);stop(collector);}
})().catch(e=>{console.error(e);process.exitCode=1;});
