import test from 'node:test';
import assert from 'node:assert/strict';
import { pairedLatency } from '../performance-statistics.js';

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
