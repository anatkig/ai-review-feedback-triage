import { createHash, randomUUID } from 'node:crypto';
import { readFileSync, statSync, openSync, closeSync, writeFileSync, renameSync, unlinkSync } from 'node:fs';

function check(value, message) { if (!value) throw new Error(message); }
function text(value, name, limit = 500) {
  check(typeof value === 'string' && value.trim().length > 0 && value.length <= limit, 'Invalid ' + name);
  return value.trim();
}
function day(value) {
  check(typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value), 'Invalid expiry date');
  const date = new Date(value + 'T00:00:00Z');
  check(Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value, 'Invalid expiry date');
  return value;
}
export function finding(input) {
  check(input && typeof input === 'object', 'Invalid finding');
  const ruleId = text(input.ruleId, 'ruleId', 200);
  const path = text(input.path, 'path', 1000).replaceAll('\\', '/').replace(/^\.\/+/, '');
  check(!path.startsWith('/') && !/^[a-z]:/i.test(path) && !path.split('/').includes('..') &&
    !path.split('/').some(part => !part || part === '.'), 'Use a repository-relative path');
  const message = text(input.message, 'message', 4000);
  if (input.line != null) check(Number.isSafeInteger(input.line) && input.line > 0, 'Invalid line');
  return { ruleId, path, message, line: input.line ?? null };
}
export function findings(input) {
  const rows = Array.isArray(input) ? input : input?.findings;
  check(Array.isArray(rows) && rows.length <= 10000, 'Expected up to 10000 findings');
  return rows.map(finding);
}
function fingerprint(row, scope) {
  const fields = scope === 'rule' ? [row.ruleId] : scope === 'file' ? [row.ruleId, row.path]
    : [row.ruleId, row.path, row.message.toLowerCase().replace(/\s+/g, ' ')];
  return createHash('sha256').update(JSON.stringify(fields)).digest('hex');
}
export function emptyState() { return { version: 1, events: [] }; }
export function readJson(path) {
  check(statSync(path).size <= 10 * 1024 * 1024, 'File exceeds 10 MiB');
  return JSON.parse(readFileSync(path, 'utf8'));
}
export function readState(path) {
  let state;
  try { state = readJson(path); } catch (error) { if (error.code === 'ENOENT') return emptyState(); throw error; }
  check(state?.version === 1 && Array.isArray(state.events), 'Invalid state file');
  for (const event of state.events) {
    check(event && typeof event.id === 'string' && ['dismissed','revoked'].includes(event.type), 'Invalid state event');
    if (event.type === 'dismissed') {
      check(['finding','file','rule'].includes(event.scope) && /^[a-f0-9]{64}$/.test(event.fingerprint), 'Invalid dismissal');
      day(event.expires);
      text(event.reason, 'reason', 1000);
    } else text(event.decisionId, 'decision ID', 100);
  }
  return state;
}
export function dismiss(state, input, { reason, scope = 'finding', expires, now = new Date() }) {
  const row = finding(input);
  check(['finding','file','rule'].includes(scope), 'Invalid scope');
  const today = now.toISOString().slice(0, 10);
  const expiry = expires ?? new Date(now.getTime() + 30 * 86400000).toISOString().slice(0, 10);
  check(day(expiry) >= today, 'Expiry must be today or later');
  const event = { id: randomUUID(), type: 'dismissed', at: now.toISOString(), scope,
    fingerprint: fingerprint(row, scope), finding: row, reason: text(reason, 'reason', 1000), expires: expiry };
  return { state: { ...state, events: [...state.events, event] }, event };
}
export function revoke(state, id, reason, now = new Date()) {
  check(state.events.some(e => e.type === 'dismissed' && e.id === id), 'Unknown dismissal');
  check(!state.events.some(e => e.type === 'revoked' && e.decisionId === id), 'Dismissal already revoked');
  const event = { id: randomUUID(), type: 'revoked', decisionId: id, at: now.toISOString(), reason: text(reason, 'reason', 1000) };
  return { state: { ...state, events: [...state.events, event] }, event };
}
export function report(rows, state, now = new Date()) {
  const today = now.toISOString().slice(0, 10);
  const revoked = new Set(state.events.filter(e => e.type === 'revoked').map(e => e.decisionId));
  const active = new Map();
  for (const e of state.events) {
    if (e.type === 'dismissed' && !revoked.has(e.id) && e.expires >= today) active.set(e.scope + ':' + e.fingerprint, e);
  }
  const results = rows.map((input, index) => {
    const row = finding(input);
    const match = ['finding','file','rule'].map(scope => active.get(scope + ':' + fingerprint(row, scope))).find(Boolean);
    return { index: index + 1, ...row, status: match ? 'possible-repeat' : 'new',
      decision: match ? { id: match.id, scope: match.scope, reason: match.reason, expires: match.expires } : null };
  });
  return { generated: now.toISOString(), total: results.length,
    possibleRepeats: results.filter(r => r.status === 'possible-repeat').length, findings: results };
}
export function updateState(path, operation) {
  const lock = path + '.lock';
  const fd = openSync(lock, 'wx');
  const temp = path + '.' + randomUUID() + '.tmp';
  try {
    const result = operation(readState(path));
    writeFileSync(temp, JSON.stringify(result.state, null, 2) + '\n', { flag: 'wx' });
    renameSync(temp, path);
    return result.event;
  } finally {
    closeSync(fd);
    try { try { unlinkSync(temp); } catch (error) { if (error.code !== 'ENOENT') throw error; } }
    finally { unlinkSync(lock); }
  }
}
