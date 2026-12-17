// SPDX-License-Identifier: MIT
// Synthetic profiles only. No agent, network, environment or config is needed.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const {readFileSync} = require('node:fs');
const path = require('node:path');
const api = require('./permissions.js');
const {fields, format, sampleBefore, sampleAfter, parse, review} = api;
const minimum = {format, ...Object.fromEntries(fields.map(f => [f.key, f.levels[0].value]))};
const maximum = {format, ...Object.fromEntries(fields.map(f => [f.key, f.levels.at(-1).value]))};
const profile = (overrides={}) => JSON.stringify({...minimum, ...overrides});
const check = (changes, previous={}) => review(profile(previous), profile(changes));
const canary = 'SYNTHETIC_UNTRUSTED_VALUE';
function unknown(text) {
  const failure = parse(text);
  assert.equal(failure.ok, false);
  assert.equal(typeof failure.error, 'string');
  assert.equal(JSON.stringify(failure).includes(canary), false);
  for (const [a,b] of [[text,sampleBefore], [sampleBefore,text], [text,text]]) {
    const result = review(a,b);
    assert.deepEqual(result, {
      ok:false, decision:'unknown',
      errors: {before: a === sampleBefore ? null : failure.error, after: b === sampleBefore ? null : failure.error}
    });
    assert.equal(JSON.stringify(result).includes(canary), false);
  }
}

test('sample, immutable metadata, advisory findings and stable output', () => {
  assert.equal(format, 'kokeshi-permissions/1');
  assert.equal(fields.length, 8);
  assert.equal(new Set(fields.map(f=>f.key)).size, 8);
  const r = review(sampleBefore, sampleAfter);
  assert.equal(r.ok, true);
  assert.equal(r.decision, 'escalation');
  assert.equal(r.increases, 6);
  assert.equal(r.decreases, 0);
  assert.equal(r.changes.length, 8);
  assert.equal(r.findings.length, 9);
  assert.equal(r.findings.filter(f=>f.severity === 'high').length, 4);
  assert.ok(r.findings.every(f=>f.added && f.action && f.title));
  for (const object of [api, fields, fields[0], fields[1].levels, fields[2].levels[0],
                        r, r.changes, r.changes[0], r.findings, r.findings[0], parse(sampleBefore).profile]) {
    assert.ok(Object.isFrozen(object));
  }
  assert.deepEqual(review(sampleBefore, sampleAfter), r);
  const unordered = v => JSON.stringify(Object.fromEntries(Object.entries(JSON.parse(v)).reverse()));
  assert.equal(JSON.stringify(review(unordered(sampleBefore), unordered(sampleAfter))), JSON.stringify(r));
});

test('all single-field transitions preserve each scale and direction', () => {
  for (const {key,levels} of fields) {
    for (let i=0; i<levels.length; i++) for (let j=0; j<levels.length; j++) {
      const r = check({[key]:levels[j].value}, {[key]:levels[i].value});
      assert.equal(r.ok, true);
      assert.equal(r.increases, Number(i<j));
      assert.equal(r.decreases, Number(i>j));
      const record = r.changes.find(c=>c.key===key);
      assert.equal(record.direction, i<j?'increase':i>j?'decrease':'same');
      assert.equal(record.before, levels[i].label);
      assert.equal(record.after, levels[j].label);
      if (i < j) assert.equal(r.decision, 'escalation');
    }
  }
});

test('mixed changes cannot cancel an increase, and prior warnings stay visible', () => {
  assert.equal(check({}).decision, 'unchanged');
  assert.equal(check({}, maximum).decision, 'reduced');
  assert.equal(check(maximum, maximum).decision, 'review');
  const mixed = check({messages:'send'}, {...maximum, messages:'none'});
  assert.equal(mixed.increases, 1);
  assert.equal(mixed.decreases, 7);
  assert.equal(mixed.decision, 'escalation');
  const retained = check({network:'any'}, maximum);
  assert.equal(retained.decision, 'review');
  assert.deepEqual(retained.findings.map(f=>[f.id,f.added]), [['any-network',false]]);
  const combo = check({commands:'approved',network:'approved'}, {commands:'approved'});
  assert.equal(combo.findings.find(f=>f.id==='commands-network').added, true);
  assert.equal(combo.findings.find(f=>f.id==='approved-commands').added, false);
});

test('enumerate all 8,748 supported profiles and exercise each rule', () => {
  const ids = new Set();
  let count=0;
  function visit(i, next) {
    if (i<fields.length) {
      const {key,levels} = fields[i];
      for (const {value} of levels) visit(i+1, {...next, [key]:value});
      return;
    }
    count++;
    const text = profile(next);
    assert.deepEqual(parse(text).profile, {format,...next});
    const same = review(text,text);
    assert.equal(same.increases+same.decreases, 0);
    assert.equal(same.decision, same.findings.length ? 'review' : 'unchanged');
    assert.ok(same.findings.every(f=>!f.added));
    const names = new Set(same.findings.map(f=>f.id));
    assert.equal(names.size,same.findings.length);
    assert.equal(names.has('data-outbound'), next.sensitive==='full' && (next.messages==='send'||next.network!=='none'));
    assert.equal(names.has('autonomous-spend'), next.spending!=='none' && next.approval!=='always');
    assert.equal(names.has('autonomous-send'), next.messages==='send' && next.approval!=='always');
    assert.equal(names.has('persistent-private'), next.sensitive==='full' && next.retention==='persistent');
    assert.equal(names.has('commands-network'), next.commands!=='none' && next.network!=='none');
    for (const id of names) ids.add(id);
  }
  visit(0,{});
  assert.equal(count,8748);
  assert.equal(ids.size,17);
});

test('missing, unrecognized and nonstring values never become defaults', () => {
  unknown('{}');
  unknown(profile({format:'kokeshi-permissions/2'}));
  for (const key of Object.keys(minimum)) {
    for (const value of [undefined,null,[],{},true,false,0,1,canary,'',minimum[key].toUpperCase()]) {
      unknown(profile({[key]:value}));
    }
  }
  for(const key of ['__proto__','constructor','prototype','toString','hasOwnProperty',canary]) {
    unknown(profile({[key]:canary}));
  }
  for(const v of [undefined,{},[],null,false,1,Symbol(canary),{toString(){throw Error(canary);}}]) unknown(v);
});

test('escaped valid strings, duplicate keys, unexpected content and malformed JSON', () => {
  const raw = profile();
  const escaped = raw.replace('"files"', '"f\\u0069les"').replace('"none"', '"n\\u006fne"');
  assert.deepEqual(parse(escaped).profile,minimum);
  for(const v of [
    raw.replace('{','{"files":"system",'),
    raw.replace('{','{"f\\u0069les":"none",'),
    escaped.replace('{','{"files":"none",'),
    raw.replace('{','{"format":"kokeshi-permissions/1",'),
    raw.replace('"files"', '"files\\n"'), raw.replace('"files"', '"files\n"'),
    raw.replace('"files"', '"f\\x69les"'), raw.replace('"files"', '"f\\u0z69les"'),
    raw.replace('"files"', '"f\\\"iles"'), raw.replace('"files"', '"f\\\\iles"'),
    raw.slice(0,-1), raw + raw, raw.replace('}',',}'), raw.replace(',', ' '), raw.replace(':',''),
    '\u00a0'+raw, '\ufeff'+raw, '/*'+canary+'*/'+raw, raw+'//'+canary, '[{'+canary+'}]',
    '{"'+canary+'\\', '{"files":"'+canary+'\\', '{"files":"<b>'+canary+'</b>"}',
    '', '1', 'null', '[]', '[[]]', '{[', '[[['.repeat(2000)
  ]) unknown(v);
  assert.deepEqual(parse(' \t\r\n'+raw+'\n ').profile, minimum);
  assert.equal(parse(raw.padEnd(api.maxLength)).ok, true);
  unknown(raw.padEnd(api.maxLength+1));
});

test('classic browser script needs no imports, DOM, storage, network or process', () => {
  const context = Object.create(null);
  const source=readFileSync(path.join(__dirname,'permissions.js'),'utf8');
  vm.runInNewContext(source,context,{timeout:2000});
  assert.deepEqual(Object.keys(context),['KokeshiReview']);
  const api2 = context.KokeshiReview;
  assert.equal(JSON.stringify(api2.review(sampleBefore,sampleAfter)),JSON.stringify(review(sampleBefore,sampleAfter)));
});
