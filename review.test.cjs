// SPDX-License-Identifier: MIT
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const api = require('./permissions.js');
const script = path.join(__dirname,'review.cjs');
const marker = 'SYNTHETIC_FILENAME_MARKER';

function exercise(args, code) {
  const {status,stdout,stderr,error} = spawnSync(process.execPath, [script,...args], {
    encoding:'utf8', timeout:10000, windowsHide:true
  });
  assert.ifError(error);
  assert.equal(status,code);
  assert.equal(stderr,'');
  assert.equal(stdout.includes(marker),false);
  const r = JSON.parse(stdout);
  assert.equal(r.format,'kokeshi-review/1');
  if (code===1) {
    assert.equal(r.ok,false);
    assert.equal(r.decision,'unknown');
    assert.equal('changes' in r || 'findings' in r,false);
  } else assert.equal(r.ok,true);
  return r;
}
function files(t) {
  const folder=fs.mkdtempSync(path.join(os.tmpdir(),marker));
  t.after(()=>fs.rmSync(folder,{recursive:true,force:true}));
  const before=path.join(folder,'current.json'), after=path.join(folder,'proposal.json');
  fs.writeFileSync(before,api.sampleBefore);
  fs.writeFileSync(after,api.sampleAfter);
  return {folder,before,after};
}

test('example agrees with the browser report and --check signals escalation', ()=>{
  const expected={format:'kokeshi-review/1',example:true,...api.review(api.sampleBefore,api.sampleAfter)};
  assert.deepEqual(exercise(['--example'],0),expected);
  assert.deepEqual(exercise(['--check','--example'],2),expected);
  assert.deepEqual(exercise(['--example','--check'],2),expected);
});

test('file comparisons reproduce the engine and preserve the inputs', t=>{
  const {before,after}=files(t);
  const r=exercise([before,after],0);
  assert.deepEqual(r,{format:'kokeshi-review/1',example:false,...api.review(api.sampleBefore,api.sampleAfter)});
  assert.deepEqual(exercise([before,after,'--check'],2),r);
  assert.equal(exercise(['--check',after,after],2).decision,'review');
  assert.equal(exercise(['--check',before,before],0).decision,'unchanged');
  assert.equal(exercise(['--check',after,before],0).decision,'reduced');
  assert.equal(fs.readFileSync(before,'utf8'),api.sampleBefore);
  assert.equal(fs.readFileSync(after,'utf8'),api.sampleAfter);
});

test('argument and input failures emit one fixed, path-free JSON report', t=>{
  const {folder,before,after}=files(t);
  for (const args of [[], ['--check'], [marker], ['--check','--check','--example'],
                      ['--example',after], ['--unknown',before], [before,after,marker]]) exercise(args,1);
  for (const bad of [folder,path.join(folder,'absent')]) {
    const r=exercise(['--check',before,bad],1);
    assert.equal(r.errors.before,null);
    assert.ok(r.errors.after);
  }
  for(const bad of ['', '{"sensitive":"'+marker+'"}', Buffer.from([0xff,0xfe,0x00,0x42]), '\ufeff'+api.sampleAfter]) {
    fs.writeFileSync(after,bad);
    const r=exercise([after,before],1);
    assert.equal(r.errors.after,null);
    assert.ok(r.errors.before);
  }
});

test('8,192 byte boundary, overlong and malformed UTF-8 files', t=>{
  const {before,after}=files(t);
  fs.writeFileSync(before,api.sampleBefore.padEnd(8192));
  assert.equal(exercise([before,after],0).decision,'escalation');
  fs.appendFileSync(before,' ');
  assert.match(exercise([before,after],1).errors.before,/8,192/);
  fs.writeFileSync(before,Buffer.concat([Buffer.from(api.sampleBefore),Buffer.from([0xc3,0x28])]));
  assert.match(exercise([before,after],1).errors.before,/UTF-8/);
});

test('a final symbolic link cannot stand in for a declaration', t=>{
  const {folder,before,after}=files(t);
  const link=path.join(folder,'link.json');
  try { fs.symlinkSync(before,link,'file'); }
  catch(err) {
    if (['EPERM','EACCES','ENOSYS'].includes(err.code)) return t.skip('File links unavailable in this environment.');
    throw err;
  }
  assert.ok(exercise([link,after],1).errors.before);
});
