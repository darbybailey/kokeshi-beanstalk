// SPDX-License-Identifier: MIT
// Read two explicitly selected declaration files or compare the built-in example.
'use strict';
const fs = require('node:fs');
const { TextDecoder } = require('node:util');
const api = require('./permissions.js');
const maxBytes = 8192;
const issue = 'Use a readable, regular UTF-8 file of at most 8,192 bytes. Links are unsupported.';

function readProfile(path) {
  // Check before opening to skip directories, pipes, devices and final symlinks.
  // Verify the opened file again and bound the read even if it grows.
  const entry = fs.lstatSync(path, {bigint: true});
  if (!entry.isFile() || entry.size > maxBytes || entry.size === 0n) return null;
  const c = fs.constants;
  const fd = fs.openSync(path, c.O_RDONLY | (c.O_NOFOLLOW || 0) | (c.O_NONBLOCK || 0));
  try {
    const stat = fs.fstatSync(fd, {bigint: true});
    if (!stat.isFile() || stat.dev !== entry.dev || stat.ino !== entry.ino ||
        stat.size !== entry.size || stat.size > maxBytes) return null;
    const buffer = Buffer.alloc(maxBytes + 1);
    let used = 0;
    while (used < buffer.length) {
      const n = fs.readSync(fd, buffer, used, buffer.length - used, null);
      if (!n) break;
      used += n;
    }
    const done = fs.fstatSync(fd, {bigint: true});
    if (used > maxBytes || BigInt(used) !== stat.size ||
        done.size !== stat.size || done.mtimeNs !== stat.mtimeNs) return null;
    // Keep the BOM, if present, so the same JSON grammar applies as in the browser.
    return new TextDecoder('utf-8', {fatal:true, ignoreBOM:true}).decode(buffer.subarray(0, used));
  } finally {
    fs.closeSync(fd);
  }
}
function read(path) {
  try { return readProfile(path); }
  catch { return null; } // Avoid leaking paths and native error details.
}

function run(args) {
  const check = args.includes('--check');
  const paths = args.filter(a => a !== '--check');
  const example = paths.length === 1 && paths[0] === '--example';
  const files = paths.length === 2 && paths.every(p => p && !p.startsWith('-'));
  if ((!example && !files) || args.length - paths.length > 1) {
    const usage = 'Use node review.cjs [--check] --example or node review.cjs [--check] current.json proposed.json.';
    return {code:1, output:{format:'kokeshi-review/1',example:false,ok:false,decision:'unknown',
      errors:{before:usage,after:null}}};
  }
  const [a,b] = example ? [api.sampleBefore, api.sampleAfter] : paths.map(read);
  const result = api.review(a,b);
  const output = {format:'kokeshi-review/1', example, ...result};
  if (!result.ok) {
    output.errors = {before:a===null ? issue : result.errors.before, after:b===null ? issue : result.errors.after};
    return {code:1,output};
  }
  return {code:check && ['escalation','review'].includes(result.decision) ? 2 : 0, output};
}

if (require.main === module) {
  const {code, output} = run(process.argv.slice(2));
  process.stdout.write(JSON.stringify(output, null, 2) + '\n');
  process.exitCode = code;
}
