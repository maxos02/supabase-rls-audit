import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanRepo } from '../src/repo.js';
import { makeProject, vulnerableApp, cleanApp, ANON, SERVICE, NEW_SECRET, REF } from './helpers.js';

const byId = (findings, id) => findings.filter((f) => f.id === id);

test('finds the known problems in a vulnerable app', async () => {
  const { root, cleanup } = await makeProject(vulnerableApp());
  try {
    const r = await scanRepo(root);
    const f = r.findings;

    const clientKey = byId(f, 'secret-key-in-client');
    assert.equal(clientKey.length, 1);
    assert.equal(clientKey[0].severity, 'critical');
    assert.match(clientKey[0].target, /^src\/lib\/admin\.ts:1 /);

    const serverKey = byId(f, 'secret-key-in-source');
    assert.equal(serverKey.length, 1);
    assert.match(serverKey[0].target, /supabase\/functions\/cleanup\/index\.ts:1/);

    assert.equal(byId(f, 'secret-key-public-env')[0]?.severity, 'critical');
    assert.match(byId(f, 'secret-key-public-env')[0].target, /\.env\.local:1 {2}VITE_SUPABASE_SERVICE_KEY/);
    assert.equal(byId(f, 'secret-key-committed-env')[0]?.severity, 'high');

    const noJwt = byId(f, 'function-no-jwt');
    assert.equal(noJwt.length, 1, 'only the function with verify_jwt = false');
    assert.match(noJwt[0].title, /stripe-webhook/);

    const rlsOff = byId(f, 'rls-disabled');
    assert.deepEqual(rlsOff.map((x) => x.target.split(' ')[0]), ['public.profiles']);
    assert.match(rlsOff[0].detail, /email/);

    const openRead = byId(f, 'policy-open-read');
    assert.equal(openRead.length, 1);
    assert.match(openRead[0].title, /Anyone with your public key can read every row of public\.orders/);

    assert.equal(byId(f, 'policy-any-user-write').length, 1);
    assert.match(byId(f, 'policy-any-user-write')[0].target, /Edit any todo/);
    assert.equal(byId(f, 'policy-user-metadata').length, 1);

    assert.deepEqual(byId(f, 'security-definer-function').map((x) => x.target.split(' ')[0]), ['public.wipe_todos()']);
    assert.equal(byId(f, 'function-search-path').length, 1);
    assert.deepEqual(byId(f, 'view-bypasses-rls').map((x) => x.target.split(' ')[0]), ['public.order_totals']);
    assert.deepEqual(byId(f, 'public-bucket').map((x) => x.title), ['Storage bucket "avatars" is public']);

    const all = JSON.stringify(f);
    assert.ok(!all.includes('commented_out') && !all.includes('also_commented') && !all.includes('inside_body'));
    assert.ok(!all.includes(SERVICE) && !all.includes(NEW_SECRET), 'keys must be redacted');

    assert.equal(r.project.url, `https://${REF}.supabase.co`);
    assert.equal(r.project.publishableKey, ANON);
    for (const t of ['profiles', 'orders', 'todos', 'order_items']) assert.ok(r.tables.includes(t), `table ${t}`);
    for (const t of ['avatars', 'abc', 'commented_out', 'inside_body']) assert.ok(!r.tables.includes(t), `not a table: ${t}`);
    assert.deepEqual(r.columnsByTable.get('public.profiles'), ['id', 'email', 'full_name']);
  } finally {
    await cleanup();
  }
});

test('a fixed app has nothing at high or above', async () => {
  const { root, cleanup } = await makeProject(cleanApp());
  try {
    const r = await scanRepo(root);
    const serious = r.findings.filter((x) => ['critical', 'high'].includes(x.severity));
    assert.deepEqual(serious, []);
    assert.deepEqual(r.findings, []);
    assert.match(r.project.publishableKey, /^sb_publishable_/);
  } finally {
    await cleanup();
  }
});

test('skips node_modules and build output', async () => {
  const { root, cleanup } = await makeProject({
    'node_modules/pkg/index.js': `const k = "${SERVICE}";`,
    'dist/assets/index.js': `const k = "${SERVICE}";`,
    'src/main.ts': 'console.log("hi")',
  });
  try {
    const r = await scanRepo(root);
    assert.deepEqual(r.findings, []);
    assert.equal(r.filesScanned, 1);
  } finally {
    await cleanup();
  }
});
