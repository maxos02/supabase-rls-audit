import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { makeProject, vulnerableApp, cleanApp } from './helpers.js';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'cli.js');
const run = (...args) => spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } });

test('exit 1 and a readable report for a vulnerable app', async () => {
  const { root, cleanup } = await makeProject(vulnerableApp());
  try {
    const r = run(root);
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.stdout, /CRITICAL/);
    assert.match(r.stdout, /Verdict: Not safe to launch/);

    const json = run(root, '--format', 'json');
    const report = JSON.parse(json.stdout);
    assert.equal(report.summary.critical, 2, 'secret key in browser code + secret key in a VITE_ variable');
    assert.equal(report.verdict.level, 'critical');
    assert.equal(report.checks[0], 'repo');

    const out = path.join(root, 'report.md');
    const md = run(root, '--format', 'md', '--out', out);
    assert.equal(md.status, 1);
    const text = await readFile(out, 'utf8');
    assert.match(text, /^# Supabase security report/);
    assert.match(text, /```sql/);
  } finally {
    await cleanup();
  }
});

test('exit 0 for a fixed app, and --fail-on none never fails', async () => {
  const clean = await makeProject(cleanApp());
  const bad = await makeProject(vulnerableApp());
  try {
    assert.equal(run(clean.root).status, 0);
    assert.equal(run(bad.root, '--fail-on', 'none').status, 0);
  } finally {
    await clean.cleanup();
    await bad.cleanup();
  }
});

test('the live probe needs explicit ownership confirmation', async () => {
  const { root, cleanup } = await makeProject(vulnerableApp());
  try {
    const r = run(root, '--probe');
    assert.equal(r.status, 2);
    assert.match(r.stderr, /--i-own-this-project/);
  } finally {
    await cleanup();
  }
});

test('bad options exit 2', () => {
  assert.equal(run('--format', 'xml').status, 2);
  assert.equal(run('--fail-on', 'loud').status, 2);
  assert.equal(run('Z:/definitely/not/here').status, 2);
  assert.equal(run('--help').status, 0);
});
