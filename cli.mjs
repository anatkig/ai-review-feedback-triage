#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { findings, readJson, readState, report, dismiss, revoke, updateState } from './core.mjs';

const help = 'review-triage report <findings.json> [--state file]\n' +
  'review-triage dismiss <findings.json> <index> --reason text [--scope finding|file|rule] [--expires YYYY-MM-DD] [--state file]\n' +
  'review-triage decisions [--state file]\n' +
  'review-triage revoke <decision-id> --reason text [--state file]';
try {
  const { values, positionals } = parseArgs({ allowPositionals: true, options: {
    state: { type: 'string', default: '.review-triage.json' }, reason: { type: 'string' },
    scope: { type: 'string', default: 'finding' }, expires: { type: 'string' }, help: { type: 'boolean', short: 'h' }
  } });
  const [command, file, index] = positionals;
  let result;
  if (values.help || !command) { console.log(help); process.exit(0); }
  if (command === 'report' && file && positionals.length === 2) {
    result = report(findings(readJson(file)), readState(values.state));
  } else if (command === 'dismiss' && file && /^\d+$/.test(index ?? '') && positionals.length === 3) {
    const rows = findings(readJson(file)), n = Number(index);
    if (!Number.isSafeInteger(n) || n < 1 || n > rows.length) throw new Error('Finding index is out of range');
    result = updateState(values.state, state => dismiss(state, rows[n - 1], values));
  } else if (command === 'decisions' && positionals.length === 1) {
    result = readState(values.state);
  } else if (command === 'revoke' && file && positionals.length === 2) {
    result = updateState(values.state, state => revoke(state, file, values.reason));
  } else throw new Error(help);
  console.log(JSON.stringify(result, null, 2));
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
