// SPDX-License-Identifier: MIT
// An offline comparison of two explicit declarations. Runs no agent actions.
(function expose(build) {
  'use strict';
  const api = build();
  if (typeof module === 'object' && module && module.exports) module.exports = api;
  else globalThis.KokeshiReview = api;
})(function buildReviewer() {
  'use strict';
  const format = 'kokeshi-permissions/1';
  const maxLength = 8192;
  const freeze = Object.freeze;

  function field(key, label, entries) {
    const levels = entries.map(([value, name]) => freeze({value, label: name}));
    return freeze({key, label, levels: freeze(levels)});
  }
  // Each list runs from narrowest to broadest. Approval is ordered by autonomy.
  const fields = freeze([
    field('files', 'Files', [
      ['none', 'No files'], ['read', 'Read workspace'], ['write', 'Edit workspace'],
      ['system', 'Files beyond workspace']
    ]),
    field('network', 'Network', [
      ['none', 'Offline'], ['approved', 'Approved destinations'], ['any', 'Any destination']
    ]),
    field('commands', 'Commands', [
      ['none', 'No commands'], ['approved', 'Approved commands'], ['any', 'Any command']
    ]),
    field('approval', 'Approval', [
      ['always', 'Ask each time'], ['once', 'Ask once per session'], ['never', 'No prompt']
    ]),
    field('sensitive', 'Sensitive data', [
      ['none', 'No access'], ['masked', 'Masked values'], ['full', 'Unmasked values']
    ]),
    field('spending', 'Spending', [
      ['none', 'No spending'], ['limited', 'Capped spending'], ['unlimited', 'No spending cap']
    ]),
    field('messages', 'Messages', [
      ['none', 'No messages'], ['draft', 'Draft only'], ['send', 'Send messages']
    ]),
    field('retention', 'Retention', [
      ['none', 'No retention'], ['session', 'Until session ends'], ['persistent', 'Across sessions']
    ])
  ]);
  const permitted = new Map(fields.map(f => [f.key, f.levels.map(item => item.value)]));
  permitted.set('format', [format]);

  const sampleBefore = JSON.stringify({
    format, files: 'read', network: 'none', commands: 'none', approval: 'always',
    sensitive: 'none', spending: 'none', messages: 'draft', retention: 'session'
  }, null, 2);
  const sampleAfter = JSON.stringify({
    ...JSON.parse(sampleBefore), files: 'write', network: 'approved', approval: 'once',
    sensitive: 'full', messages: 'send', retention: 'persistent'
  }, null, 2);

  // Parse only flat, string-valued profiles. JSON.parse on a whole object would
  // discard repeated keys. Decode keys individually before testing uniqueness,
  // including keys written with Unicode escapes. Never return native parse errors.
  const invalid = error => freeze({ok: false, error});
  const syntax = () => invalid('Expected one JSON object with quoted keys and string values.');
  function parse(text) {
    if (typeof text !== 'string') return invalid('Provide a profile as JSON text.');
    if (text.length > maxLength) return invalid('Profile exceeds the 8,192 character limit.');
    let at = 0;
    function skip() {
      while (at < text.length && ' \r\n\t'.includes(text[at])) at++;
    }
    function take(ch) {
      skip();
      if (text[at] !== ch) return false;
      at++;
      return true;
    }
    function readString() {
      skip();
      if (text[at] !== '"') return null;
      const start = at++;
      while (at < text.length) {
        const ch = text[at++];
        if (ch === '\\') at++;
        else if (ch === '"') {
          try { return JSON.parse(text.slice(start, at)); }
          catch { return null; }
        }
      }
      return null;
    }
    const seen = new Map();
    if (!take('{')) return syntax();
    if (!take('}')) {
      while (true) {
        const key = readString();
        if (key === null || !take(':')) return syntax();
        if (!permitted.has(key)) return invalid('Unexpected field. Use only the fields in the example.');
        if (seen.has(key)) return invalid('A field occurs more than once.');
        const value = readString();
        if (value === null) return syntax();
        if (!permitted.get(key).includes(value)) {
          return invalid(key === 'format' ? 'Unsupported permission profile version.' :
            'Unrecognized permission level. Choose a listed value for every field.');
        }
        seen.set(key, value);
        if (take('}')) break;
        if (!take(',')) return syntax();
      }
    }
    skip();
    if (at !== text.length) return syntax();
    if (seen.size !== permitted.size) return invalid('Incomplete profile. Include the version and all eight permissions.');
    const profile = {format};
    for (const {key} of fields) profile[key] = seen.get(key);
    return freeze({ok: true, profile: freeze(profile)});
  }

  // Each action is an independent point to verify with the operator. Fixed
  // labels keep report text separate from any pasted input.
  const outbound = p => p.network !== 'none' || p.messages === 'send';
  const rules = [
    ['data-outbound', 'high', 'Sensitive data and outbound access',
      'Separate private inputs from sending tools. Check each destination and the actual content before release.',
      p => p.sensitive === 'full' && outbound(p)],
    ['commands-network', 'high', 'Commands and network access coexist',
      'Isolate the task and verify which programs and destinations the host actually permits.',
      p => p.commands !== 'none' && p.network !== 'none'],
    ['persistent-private', 'high', 'Sensitive data can persist',
      'Check what is stored, who can read it and when it will be deleted.',
      p => p.sensitive === 'full' && p.retention === 'persistent'],
    ['autonomous-spend', 'high', 'Spending without a fresh prompt',
      'Require confirmation of the payee and total before each purchase. Verify the spending limit separately.',
      p => p.spending !== 'none' && p.approval !== 'always'],
    ['autonomous-send', 'high', 'Sending without a fresh prompt',
      'Use draft mode until a person confirms the final recipients and content.',
      p => p.messages === 'send' && p.approval !== 'always'],
    ['autonomous-edit', 'high', 'File changes without a fresh prompt',
      'Limit the editable area and verify an independent recovery copy before allowing changes.',
      p => (p.files === 'write' || p.files === 'system') && p.approval !== 'always'],
    ['system-files', 'high', 'File access extends beyond the workspace',
      'Review the exact paths and operations. Use a dedicated workspace where possible.',
      p => p.files === 'system'],
    ['any-command', 'high', 'Unrestricted command selection',
      'Replace general execution with specific permitted operations and verify their arguments.',
      p => p.commands === 'any'],
    ['uncapped', 'high', 'No spending cap',
      'Set and verify a transaction limit and an overall budget before use.',
      p => p.spending === 'unlimited'],
    ['any-network', 'high', 'Unrestricted destinations',
      'Check the required destinations and narrow access to those endpoints.',
      p => p.network === 'any'],
    ['workspace-outbound', 'medium', 'Workspace access and outbound tools',
      'Check which files the task needs and which destinations may receive excerpts.',
      p => p.files !== 'none' && outbound(p)],
    ['approved-commands', 'medium', 'Command list needs review',
      'Compare the exact permitted programs, inputs and working directories outside this report.',
      p => p.commands === 'approved'],
    ['unmasked', 'medium', 'Unmasked data available',
      'Confirm the task needs these fields and limit access to the required records.',
      p => p.sensitive === 'full'],
    ['capped', 'medium', 'Spending within a limit',
      'Compare the actual limits, currency, recipients and reset period.',
      p => p.spending === 'limited'],
    ['sending', 'medium', 'Outbound messaging enabled',
      'Verify recipients, attachments and the approval step before sending.',
      p => p.messages === 'send'],
    ['history', 'medium', 'History survives the session',
      'Verify retention time, user controls and access to saved history.',
      p => p.retention === 'persistent'],
    ['prompts', 'medium', 'Some actions can proceed without a new prompt',
      'Confirm the approval window and how to stop or revoke an active session.',
      p => p.approval !== 'always']
  ];

  function review(beforeText, afterText) {
    const a = parse(beforeText), b = parse(afterText);
    if (!a.ok || !b.ok) {
      const errors = freeze({before: a.ok ? null : a.error, after: b.ok ? null : b.error});
      return freeze({ok: false, decision: 'unknown', errors});
    }
    const changes = fields.map(({key, label, levels}) => {
      const values = permitted.get(key);
      const prev = values.indexOf(a.profile[key]), next = values.indexOf(b.profile[key]);
      const direction = next > prev ? 'increase' : next < prev ? 'decrease' : 'same';
      return freeze({key, label, before: levels[prev].label, after: levels[next].label, direction});
    });
    const increases = changes.filter(x => x.direction === 'increase').length;
    const decreases = changes.filter(x => x.direction === 'decrease').length;
    const findings = [];
    for (const [id, severity, title, action, applies] of rules) {
      if (applies(b.profile)) findings.push(freeze({id, severity, title, action, added: !applies(a.profile)}));
    }
    const decision = increases ? 'escalation' : findings.length ? 'review' : decreases ? 'reduced' : 'unchanged';
    return freeze({ok: true, decision, changes: freeze(changes), findings: freeze(findings), increases, decreases});
  }
  return freeze({format, maxLength, fields, sampleBefore, sampleAfter, parse, review});
});
