'use strict';
const el = id => document.getElementById(id);
let token = '', timer = null, epoch = 0, instances = [], controller = null;
const mib = n => n < 0 ? 'n/a' : (n / 1048576).toFixed(1) + ' MiB';
const clock = n => new Date(n).toLocaleTimeString();
function show() {
  const previous = el('instance').value;
  el('rows').replaceChildren(); el('instance').replaceChildren();
  let heap = 0, threads = 0, last = 0;
  for (const entry of instances) {
    const m = entry.latest; heap += m.heapUsedBytes; threads += m.liveThreads;
    last = Math.max(last, m.receivedAtEpochMs);
    const row = document.createElement('tr');
    for (const val of [m.instanceId.slice(0, 8), mib(m.heapUsedBytes) + ' / ' + mib(m.heapMaxBytes),
      m.liveThreads, m.gcCollections, m.processCpuTimeNs < 0 ? 'n/a' : (m.processCpuTimeNs / 1e9).toFixed(2) + ' s', clock(m.receivedAtEpochMs)]) {
      const td = document.createElement('td'); td.textContent = val; row.append(td);
    }
    el('rows').append(row);
    const opt = document.createElement('option'); opt.value = m.instanceId; opt.textContent = m.instanceId; el('instance').append(opt);
  }
  el('count').textContent = instances.length;
  el('heap').textContent = mib(heap);
  el('threads').textContent = threads;
  el('last').textContent = last ? clock(last) : '—';
  el('empty').hidden = instances.length > 0;
  el('empty').textContent = 'No JVM samples received yet.';
  el('instance').disabled = instances.length === 0;
  if (instances.some(x => x.latest.instanceId === previous)) el('instance').value = previous;
  chart();
}
function chart() {
  const svg = el('chart'); svg.replaceChildren();
  const entry = instances.find(x => x.latest.instanceId === el('instance').value);
  if (!entry) { svg.setAttribute('aria-label','Heap history, no samples'); el('insight').textContent = 'No samples available.'; return; }
  const data = entry.history, m = entry.latest;
  const max = Math.max(1, ...data.map(x => x.heapUsedBytes), m.heapMaxBytes);
  const node = (tag, attrs) => { const n = document.createElementNS('http://www.w3.org/2000/svg', tag); for (const [k,v] of Object.entries(attrs)) n.setAttribute(k,v); svg.append(n); return n; };
  const points = data.map((x,i) => [55 + (data.length === 1 ? 0 : i * 550/(data.length-1)), 160 - x.heapUsedBytes/max*130]);
  for(let i=0;i<5;i++){const y=160-i*32.5;node('line',{x1:55,y1:y,x2:605,y2:y,stroke:'#314244'});const t=node('text',{x:2,y:y+4,fill:'#a8bab7','font-size':10});t.textContent=(max*i/4/1048576).toFixed(0)+' MiB';}
  node('polyline',{points:points.map(p=>p.join(',')).join(' '),fill:'none',stroke:'#8be1b1','stroke-width':3});
  for(const [x,y] of points) node('circle',{cx:x,cy:y,r:3,fill:'#8be1b1'});
  svg.setAttribute('aria-label','Heap history: '+data.length+' samples, latest '+mib(m.heapUsedBytes));
  const ratio = m.heapMaxBytes > 0 ? m.heapUsedBytes / m.heapMaxBytes : null;
  el('insight').textContent = ratio !== null && ratio >= .85 ? 'Heap usage is at least 85% of reported maximum. Investigate allocation patterns and GC before changing JVM settings.' : 'Latest heap: '+mib(m.heapUsedBytes)+'. No tuning action is automatically applied.';
}
function disconnect() {
  epoch++; clearTimeout(timer); controller?.abort(); token=''; instances=[]; el('token').value='';
  el('connect').disabled=false; el('disconnect').disabled=true; el('connection').textContent='Not connected';
  el('error').textContent=''; show(); for(const id of ['count','heap','threads'])el(id).textContent='—';
  el('empty').textContent='Connect a collector to view instances.';
}
async function poll(myEpoch) {
  const current = new AbortController(); controller=current; const timeout=setTimeout(()=>current.abort(),5000);
  try {
    const res = await fetch('/api/v1/instances',{headers:{Authorization:'Bearer '+token},cache:'no-store',signal:current.signal});
    if(myEpoch!==epoch)return;
    if(res.status===401){disconnect();el('error').textContent='Read token rejected.';return;}
    if(!res.ok)throw new Error('Collector response '+res.status);
    const data=await res.json();if(myEpoch!==epoch)return;
    instances=data.instances;show();el('connection').textContent='Live';el('error').textContent='';
  } catch(e){if(myEpoch===epoch){instances=[];show();el('connection').textContent='Unavailable';el('error').textContent='Collector unavailable. Retrying…';}}
  finally{clearTimeout(timeout);if(myEpoch===epoch)timer=setTimeout(()=>poll(myEpoch),3000);}
}
el('connect').addEventListener('click',()=>{token=el('token').value;el('token').value='';if(!token){el('error').textContent='Enter a read token.';return;}el('error').textContent='';el('connect').disabled=true;el('disconnect').disabled=false;el('connection').textContent='Connecting…';poll(++epoch);});
el('disconnect').addEventListener('click',disconnect);el('instance').addEventListener('change',chart);
