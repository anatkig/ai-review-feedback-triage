import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { finding, findings, emptyState, dismiss, revoke, report, updateState, readState } from './core.mjs';

const row = { ruleId: 'unused', path: 'src/a.js', message: 'Value is unused', line: 10 };
const now = new Date('2026-12-16T12:00:00Z');
test('finding matches survive line shifts and normalized whitespace', () => {
  const result = dismiss(emptyState(), row, { reason: 'Intentional API shape', expires: '2026-12-31', now });
  const rows = report([{ ...row, line: 20, message: 'Value  is unused' }, { ...row, path: 'src/b.js' }], result.state, now);
  assert.equal(rows.possibleRepeats, 1);
  assert.equal(rows.findings[0].status, 'possible-repeat');
  assert.equal(rows.findings[1].status, 'new');
});
test('scopes, expiry and revocation keep findings visible', () => {
  const file = dismiss(emptyState(), row, { reason: 'Generated file', scope: 'file', expires: '2026-12-20', now });
  const rule = dismiss(file.state, row, { reason: 'Rule disabled', scope: 'rule', expires: '2026-12-31', now });
  const other = { ...row, path: 'src/b.js', message: 'Different finding' };
  assert.equal(report([row, other], rule.state, now).findings[0].decision.id, file.event.id);
  assert.equal(report([other], rule.state, now).possibleRepeats, 1);
  const revoked = revoke(rule.state, rule.event.id, 'Rule enabled', now);
  assert.equal(report([other], revoked.state, now).possibleRepeats, 0);
  assert.equal(report([row], revoked.state, new Date('2026-12-21T00:00:00Z')).possibleRepeats, 0);
  assert.equal(revoked.state.events.length, 3);
});
test('invalid inputs and expired decisions are rejected', () => {
  assert.throws(() => finding({ ...row, path: '../secret' }), /relative/);
  assert.throws(() => finding({ ...row, path: 'C:\\secret' }), /relative/);
  assert.throws(() => findings({ findings: 'bad' }), /findings/);
  assert.throws(() => dismiss(emptyState(), row, { reason: '', now }), /reason/);
  assert.throws(() => dismiss(emptyState(), row, { reason: 'x', expires: '2026-02-30', now }), /expiry/);
});
test('state persists atomically and CLI reports errors', t => {
  const dir = mkdtempSync(join(tmpdir(), 'review-triage-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const state = join(dir, 'state.json');
  const event = updateState(state, s => dismiss(s, row, { reason: 'Accepted', now }));
  assert.equal(readState(state).events[0].id, event.id);
  updateState(state, s => revoke(s, event.id, 'Changed', now));
  assert.equal(readState(state).events.length, 2);
  const cli = fileURLToPath(new URL('./cli.mjs', import.meta.url));
  const run = spawnSync(process.execPath, [cli, 'report', join(dir, 'missing.json'), '--state', state], { encoding: 'utf8' });
  assert.equal(run.status, 1);
  assert.ok(run.stderr);
});
