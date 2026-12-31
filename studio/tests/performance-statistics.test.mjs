import test from 'node:test';
import assert from 'node:assert/strict';
import { pairedLatency, pairedTaskThroughput } from '../performance-statistics.js';

const row = (id, ms, ok = true) => ({ id, ms, ok });
const cases = [
  ['zero', [row('x', 0)], [row('x', 0)], {baselineMedianMs:0, candidateMedianMs:0, deltaMs:0}],
  ['odd/reordered', [row('a',100),row('b',2),row('c',10)], [row('b',4),row('c',8),row('a',30)], {baselineMedianMs:10,candidateMedianMs:8,deltaMs:-2}],
  ['even', [row('a',10),row('b',4)], [row('a',8),row('b',2)], {baselineMedianMs:7,candidateMedianMs:5,deltaMs:-2}],
  ['empty', [], [], null],
  ['nonarray', null, [], null],
  ['missing', [row('a',1)], [row('b',1)], null],
  ['unequal', [row('a',1),row('b',2)], [row('a',1)], null],
  ['duplicate baseline', [row('a',1),row('a',2)], [row('a',1),row('b',2)], null],
  ['duplicate candidate', [row('a',1),row('b',2)], [row('a',1),row('a',2)], null],
  ['failed', [row('a',1,false)], [row('a',1)], null],
  ['negative', [row('a',-1)], [row('a',1)], null],
  ['string ms', [row('a','1')], [row('a',1)], null],
  ['missing ms', [{id:'a',ok:true}], [row('a',1)], null],
  ['NaN', [row('a',NaN)], [row('a',1)], null],
  ['positive Infinity', [row('a',Infinity)], [row('a',1)], null],
  ['negative Infinity', [row('a',-Infinity)], [row('a',1)], null],
  ['empty ID', [row('',1)], [row('',1)], null],
  ['null row', [null], [row('a',1)], null],
  ['case sensitive', [row('a',1)], [row('A',1)], null],
  ['not boolean', [row('a',1,1)], [row('a',1)], null],
  ['huge finite', [row('a',Number.MAX_VALUE),row('b',Number.MAX_VALUE)], [row('a',Number.MAX_VALUE),row('b',Number.MAX_VALUE)], {baselineMedianMs:Number.MAX_VALUE,candidateMedianMs:Number.MAX_VALUE,deltaMs:0}],
  ['sparse input', Array(1), [row('a',1)], null],
  ['smallest positive values', [row('a',Number.MIN_VALUE),row('b',Number.MIN_VALUE)], [row('a',0),row('b',0)], {baselineMedianMs:Number.MIN_VALUE,candidateMedianMs:0,deltaMs:-Number.MIN_VALUE}],
  ['distinct subnormal midpoint', [row('a',Number.MIN_VALUE),row('b',2*Number.MIN_VALUE)], [row('a',0),row('b',0)], {baselineMedianMs:2*Number.MIN_VALUE,candidateMedianMs:0,deltaMs:-2*Number.MIN_VALUE}],
  ['negative zero normalized', [row('a',-0)], [row('a',0)], {baselineMedianMs:0,candidateMedianMs:0,deltaMs:0}],
  ['candidate failed', [row('a',1)], [row('a',1,false)], null],
  ['positive delta', [row('a',1)], [row('a',2)], {baselineMedianMs:1,candidateMedianMs:2,deltaMs:1}],
];
for (const [name,b,c,expected] of cases) {
  test('paired latency: ' + name, () => {
    const before = structuredClone([b,c]);
    for (const rows of [b,c]) if (Array.isArray(rows)) {
      for (const r of rows) if (r) Object.freeze(r);
      Object.freeze(rows);
    }
    assert.deepEqual(pairedLatency(b,c), expected);
    assert.deepEqual([b,c], before);
  });
}

const pin = n => n.toString(16).padStart(64, '0');
const batch = (id, wall, result, waste) => ({receipt_sha256:pin(id), context_sha256:pin(3),
  wall_ms:wall, tasks:[1,2].map((n,i)=>({id:String(n), input_sha256:pin(10+n),
    verifier_sha256:pin(20+n), terminal_receipt_sha256:pin(id*10+n),
    outcome:result[i], verified:result[i]==='passed', lead_ms:wall,
    verification_receipt_sha256:result[i]==='passed'?pin(id*100+n):null,
    waste_ms:waste[i],waste_receipt_sha256:waste[i]===null?null:pin(id*1000+n)}))});

test('whole batch throughput retains failures and overlapping task time',()=>{
  const b=batch(1,1000,['passed','failed'],[0,100]);
  const c=batch(2,500,['passed','failed'],[null,50]);
  const before=structuredClone([b,c]),r=pairedTaskThroughput(b,c,0.1);
  assert.equal(r.baseline.verified_tasks_per_hour,3600);
  assert.equal(r.candidate.verified_tasks_per_hour,7200);
  assert.equal(r.candidate.unverified,1);
  assert.equal(r.baseline.measured_waste_task_ms,100);
  assert.equal(r.candidate.measured_waste_task_ms,null);
  assert.equal(r.acceptance,'TARGET_MET_SUPPLIED_ONLY');
  assert.equal(r.evidence_maturity,'CALLER_ASSERTED_CONTRACT_ONLY');
  assert.equal(r.qualified,false);assert.equal(r.dispatch_allowed,false);
  assert.deepEqual([b,c],before);
});

test('paired regressions and missing verified baseline cannot claim gain',()=>{
  const b=batch(1,1000,['passed','failed'],[0,null]);
  const c=batch(2,500,['failed','passed'],[0,null]);
  assert.equal(pairedTaskThroughput(b,c,0.1).acceptance,'TARGET_NOT_MET');
  assert.equal(pairedTaskThroughput(b,c,0.1).paired_regressions,1);
  b.tasks[0].outcome='blocked';b.tasks[0].verified=false;b.tasks[0].verification_receipt_sha256=null;
  assert.equal(pairedTaskThroughput(b,c,0.1).acceptance,'NO_VERIFIED_BASELINE');
});

test('unmatched pins, reused receipts, invalid counters and unknown waste reject',()=>{
  const b=batch(1,1000,['passed','cancelled'],[0,null]);
  const c=batch(2,500,['passed','cancelled'],[0,null]);
  for (const mutate of [
    x=>x.context_sha256=pin(8), x=>x.wall_ms=0, x=>x.receipt_sha256=b.receipt_sha256,
    x=>x.tasks[0].input_sha256=pin(8), x=>x.tasks[0].verifier_sha256=pin(8),
    x=>x.tasks[0].terminal_receipt_sha256=b.tasks[0].terminal_receipt_sha256,
    x=>x.tasks[0].verification_receipt_sha256=b.tasks[0].verification_receipt_sha256,
    x=>x.tasks[0].lead_ms=501,x=>x.tasks[0].waste_ms=501,
    x=>x.tasks[1].outcome='unknown',x=>x.tasks[1].verified=true,
    x=>x.tasks[1].waste_receipt_sha256=pin(8),x=>x.tasks.pop()]) {
    const different=structuredClone(c);mutate(different);
    assert.equal(pairedTaskThroughput(b,different,0.1),null);
  }
  assert.equal(pairedTaskThroughput(b,c,NaN),null);
});

test('measured outside overhead affects time payback without fake default',()=>{
  const b=batch(1,1000,['passed','cancelled'],[0,null]);
  const c=batch(2,500,['passed','cancelled'],[0,null]);
  const costs={implementation_ms:900,external_maintenance_ms:100,external_telemetry_ms:50,
    cost_receipt_sha256:pin(999)};
  assert.equal(pairedTaskThroughput(b,c,0.1).time_payback,null);
  assert.equal(pairedTaskThroughput(b,c,0.1).optimization_assessment,'NET_BENEFIT_UNKNOWN');
  const positive=pairedTaskThroughput(b,c,0.1,costs);
  assert.equal(positive.optimization_assessment,'POSITIVE_NET_GAIN_SUPPLIED_ONLY');
  const p=positive.time_payback;
  assert.equal(p.gross_wall_savings_ms,500);
  assert.equal(p.net_savings_ms_per_batch,350);
  assert.equal(p.projected_break_even_batches,3);
  assert.equal(p.single_batch_time_return_fraction,(350-900)/900);
  assert.equal(pairedTaskThroughput(b,c,0.1,{...costs,external_telemetry_ms:null}).time_payback,null);
  const negative=pairedTaskThroughput(b,c,0.1,{...costs,external_maintenance_ms:1000});
  assert.equal(negative.time_payback.projected_break_even_batches,null);
  assert.equal(negative.optimization_assessment,'NO_POSITIVE_NET_GAIN');
  c.tasks[1].outcome='passed';c.tasks[1].verified=true;c.tasks[1].verification_receipt_sha256=pin(202);
  assert.equal(pairedTaskThroughput(b,c,0.1,costs).time_payback,null);
});
