import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { probeProject } from '../src/probe.js';
import { audit } from '../src/index.js';
import { ANON, SERVICE, NEW_PUBLISHABLE, makeProject, vulnerableApp } from './helpers.js';

/** A tiny stand-in for the Supabase API that records every request. */
async function fakeSupabase({ openapi = false, signup = { disable_signup: false, mailer_autoconfirm: true } } = {}) {
  const requests = [];
  const server = http.createServer((req, res) => {
    requests.push({ method: req.method, url: req.url, apikey: req.headers.apikey, authorization: req.headers.authorization, range: req.headers.range, prefer: req.headers.prefer });
    const path = req.url.split('?')[0];
    if (path === '/rest/v1/' && req.method === 'GET') {
      if (!openapi) {
        res.writeHead(401, { 'content-type': 'application/json' });
        return res.end('{"message":"Access to schema is forbidden"}');
      }
      res.writeHead(200, { 'content-type': 'application/openapi+json' });
      return res.end(JSON.stringify({ paths: { '/': {}, '/listed': {}, '/rpc/do_thing': {} }, definitions: { listed: { properties: { id: {}, phone: {} } } } }));
    }
    if (path === '/auth/v1/settings') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify(signup));
    }
    if (req.method === 'HEAD') {
      const table = path.replace('/rest/v1/', '');
      const rows = { profiles: 42, orders: 0, listed: 3 }[table];
      if (table === 'secrets') {
        res.writeHead(401);
        return res.end();
      }
      if (rows === undefined) {
        res.writeHead(404);
        return res.end();
      }
      res.writeHead(rows ? 206 : 200, { 'content-range': rows ? `0-0/${rows}` : '*/0' });
      return res.end();
    }
    res.writeHead(405);
    res.end();
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${server.address().port}`;
  return { url, requests, close: () => new Promise((r) => server.close(r)) };
}

test('counts what an anonymous visitor can read, without reading or writing data', async () => {
  const api = await fakeSupabase();
  try {
    const r = await probeProject({
      url: api.url,
      key: ANON,
      tables: ['profiles', 'orders', 'secrets', 'missing'],
      columnsByTable: new Map([['public.profiles', ['id', 'email']]]),
    });
    const read = r.findings.filter((f) => f.id === 'anon-can-read');
    assert.equal(read.length, 1);
    assert.equal(read[0].target, 'public.profiles');
    assert.equal(read[0].severity, 'critical');
    assert.match(read[0].title, /42 rows/);
    assert.ok(r.findings.some((f) => f.id === 'open-signup-autoconfirm'));
    assert.deepEqual(
      r.passed.map((p) => p.target).filter((t) => t.startsWith('public.')).sort(),
      ['public.missing', 'public.orders', 'public.secrets'],
    );

    for (const q of api.requests) {
      assert.ok(['GET', 'HEAD'].includes(q.method), `only GET/HEAD, got ${q.method}`);
      assert.equal(q.apikey, ANON);
      if (q.method === 'GET') assert.ok(['/rest/v1/', '/auth/v1/settings'].includes(q.url), `no data GETs: ${q.url}`);
      else assert.equal(q.range, '0-0');
    }
    assert.ok(!api.requests.some((q) => q.url.includes('/rpc/')), 'never calls functions');
  } finally {
    await api.close();
  }
});

test('uses tables from an open OpenAPI description, and flags it', async () => {
  const api = await fakeSupabase({ openapi: true, signup: { disable_signup: true } });
  try {
    const r = await probeProject({ url: api.url, key: ANON, tables: [] });
    assert.ok(r.findings.some((f) => f.id === 'api-schema-public'));
    const read = r.findings.find((f) => f.id === 'anon-can-read');
    assert.equal(read.target, 'public.listed');
    assert.equal(read.severity, 'critical', 'phone column comes from the OpenAPI definition');
    assert.ok(!r.findings.some((f) => f.id === 'open-signup-autoconfirm'));
  } finally {
    await api.close();
  }
});

test('new publishable keys go in the apikey header only', async () => {
  const api = await fakeSupabase();
  try {
    await probeProject({ url: api.url, key: NEW_PUBLISHABLE, tables: ['orders'] });
    assert.ok(api.requests.every((q) => q.apikey === NEW_PUBLISHABLE && q.authorization === undefined));
  } finally {
    await api.close();
  }
});

test('full audit: repo scan feeds table names and the key into the probe', async () => {
  const api = await fakeSupabase();
  const { root, cleanup } = await makeProject(vulnerableApp());
  try {
    const r = await audit({ dir: root, probe: true, url: api.url });
    assert.deepEqual(r.checks, ['repo', 'api']);
    const live = r.findings.filter((f) => f.source === 'api').map((f) => `${f.id}:${f.target}:${f.severity}`);
    assert.ok(live.includes('anon-can-read:public.profiles:critical'), live.join('\n'));
    assert.ok(api.requests.every((q) => q.apikey === ANON), 'uses the publishable key found in the code');
    assert.ok(r.stats.tablesProbed >= 4);
  } finally {
    await cleanup();
    await api.close();
  }
});

test('refuses a secret key', async () => {
  await assert.rejects(probeProject({ url: 'https://x.supabase.co', key: SERVICE, tables: ['a'] }), /secret/);
});
