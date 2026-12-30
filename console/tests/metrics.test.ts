import test from 'node:test';
import assert from 'node:assert/strict';
import {alerts,heapPct,validateFleet} from '../src/metrics.ts';
const sample={instanceId:'00000000-0000-0000-0000-000000000001',schemaVersion:1,receivedAtEpochMs:1,timestampEpochMs:1,uptimeMs:0,heapUsedBytes:90,heapCommittedBytes:95,heapMaxBytes:100,liveThreads:5,gcCollections:1,gcCollectionTimeMs:0,processCpuTimeNs:1};
test('heap and GC advisory thresholds use observed metrics',()=>{const end={...sample,uptimeMs:10000,gcCollectionTimeMs:1000};assert.equal(heapPct(end),90);assert.equal(alerts({latest:end,history:[sample,end]}).length,2)});
test('unknown heap max and empty history stay unknown',()=>{assert.equal(heapPct({...sample,heapMaxBytes:-1}),null);assert.equal(alerts({latest:{...sample,heapMaxBytes:-1},history:[]}).length,0)});
test('reject malformed fleet and mixed instance history',()=>{assert.throws(()=>validateFleet({instances:[{latest:sample,history:[{...sample,instanceId:'00000000-0000-0000-0000-000000000002'}]}]}));assert.throws(()=>validateFleet({instances:[{latest:{...sample,heapUsedBytes:100},history:[]}]}));assert.deepEqual(validateFleet({instances:[]}),[])});
