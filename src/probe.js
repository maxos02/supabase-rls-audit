import { makeFinding, qualified, sensitiveColumns } from './findings.js';
import { classifyKey } from './keys.js';

// The live probe asks your Supabase API what an anonymous visitor can see, using the
// public anon / publishable key (the same one your website ships to every browser).
// It only sends HEAD requests that return a row COUNT. It never downloads row contents,
// never writes, and never calls database functions.

function parseTotal(contentRange) {
  const m = /\/(\d+|\*)\s*$/.exec(contentRange || '');
  if (!m || m[1] === '*') return null;
  return Number(m[1]);
}

/**
 * @param {object} o
 * @param {string} o.url       https://<ref>.supabase.co
 * @param {string} o.key       anon / publishable key
 * @param {string[]} o.tables  table names to test (Supabase no longer lists them for the anon key)
 * @param {string[]} [o.schemas]
 * @param {Map<string,string[]>} [o.columnsByTable]
 * @param {typeof fetch} [o.fetchImpl]
 */
export async function probeProject({ url, key, tables = [], schemas = ['public'], columnsByTable = new Map(), fetchImpl = globalThis.fetch, timeoutMs = 15000 }) {
  if (!/^https?:\/\//.test(url || '')) throw new Error(`Not a project URL: ${url}`);
  const kind = classifyKey(key);
  if (kind === 'secret') {
    throw new Error('That is a secret (service_role) key. The probe must use the public anon / publishable key, so it sees exactly what a visitor sees.');
  }
  const base = url.replace(/\/+$/, '');
  const auth = { apikey: key };
  if (String(key).startsWith('eyJ')) auth.Authorization = `Bearer ${key}`;

  async function request(pathname, { method = 'GET', headers = {} } = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      return await fetchImpl(base + pathname, {
        method,
        headers: { ...auth, 'User-Agent': 'supabase-rls-audit', ...headers },
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
  }

  const findings = [];
  const passed = [];
  const errors = [];

  // 1. Can an anonymous visitor list the tables and columns?
  try {
    const res = await request('/rest/v1/', { headers: { Accept: 'application/openapi+json' } });
    if (res.ok) {
      const spec = await res.json().catch(() => null);
      const names = Object.keys(spec?.paths || {})
        .filter((p) => p !== '/' && !p.startsWith('/rpc/'))
        .map((p) => p.slice(1));
      for (const n of names) {
        if (!tables.includes(n)) tables = [...tables, n];
        const cols = Object.keys(spec?.definitions?.[n]?.properties || {});
        if (cols.length && !columnsByTable.has(`public.${n}`)) columnsByTable.set(`public.${n}`, cols);
      }
      if (names.length) {
        findings.push(
          makeFinding({
            id: 'api-schema-public',
            severity: 'low',
            source: 'api',
            target: `${base}/rest/v1/`,
            title: `Anyone can list your ${names.length} API tables and their columns`,
            detail: 'Supabase hides this for the anon key on current projects. Seeing it means an older or self-hosted setup.',
            fix: 'Upgrade the project / PostgREST settings so the OpenAPI description needs the secret key.',
          }),
        );
      }
    } else {
      passed.push({ check: 'Table list is hidden from anonymous visitors', target: `${base}/rest/v1/` });
    }
  } catch (e) {
    errors.push(`Could not reach ${base}/rest/v1/: ${e.message}`);
  }

  // 2. For each table: how many rows can an anonymous visitor read?
  const tested = [];
  for (const schema of schemas) {
    const profile = schema === 'public' ? {} : { 'Accept-Profile': schema };
    for (const table of tables) {
      let res;
      try {
        res = await request(`/rest/v1/${encodeURIComponent(table)}?select=*`, {
          method: 'HEAD',
          headers: { ...profile, Prefer: 'count=exact', 'Range-Unit': 'items', Range: '0-0' },
        });
      } catch (e) {
        errors.push(`${schema}.${table}: ${e.message}`);
        continue;
      }
      const target = `${schema}.${table}`;
      if (res.status === 200 || res.status === 206) {
        const total = parseTotal(res.headers.get('content-range'));
        tested.push({ table: target, status: res.status, rows: total });
        if (total && total > 0) {
          const cols = columnsByTable.get(target) || [];
          const sensitive = sensitiveColumns(cols);
          findings.push(
            makeFinding({
              id: 'anon-can-read',
              severity: sensitive.length ? 'critical' : 'high',
              source: 'api',
              target,
              title: `Anyone can read ${total} row${total === 1 ? '' : 's'} of ${target} with your public key`,
              detail:
                'Tested live with the anon / publishable key that ships in your website, exactly like a stranger would. ' +
                (sensitive.length
                  ? `Sensitive-looking columns: ${sensitive.join(', ')}.`
                  : 'If this is meant to be public (a product catalogue, blog posts), you can ignore this.'),
              fix: 'Turn RLS on and allow reading only the rows each user owns (or nothing, for internal tables).',
              sql: [
                `alter table ${qualified(schema, table)} enable row level security;`,
                `-- then drop any "using (true)" select policy and allow owners only:`,
                `create policy "owner can read" on ${qualified(schema, table)}`,
                '  for select to authenticated using ((select auth.uid()) = user_id);',
              ].join('\n'),
            }),
          );
        } else {
          passed.push({ check: 'No rows visible to anonymous visitors', target });
        }
      } else if (res.status === 401 || res.status === 403) {
        tested.push({ table: target, status: res.status, rows: null });
        passed.push({ check: 'Anonymous access refused', target });
      } else if (res.status === 404) {
        tested.push({ table: target, status: 404, rows: null });
        passed.push({ check: 'Not exposed through the API', target });
      } else {
        tested.push({ table: target, status: res.status, rows: null });
        errors.push(`${target}: unexpected HTTP ${res.status}`);
      }
    }
  }

  // 3. Can anyone become an "authenticated" user instantly?
  try {
    const res = await request('/auth/v1/settings');
    if (res.ok) {
      const s = await res.json().catch(() => ({}));
      if (s.disable_signup === false && (s.mailer_autoconfirm === true || s.phone_autoconfirm === true)) {
        findings.push(
          makeFinding({
            id: 'open-signup-autoconfirm',
            severity: 'medium',
            source: 'api',
            target: `${base}/auth/v1/settings`,
            title: 'Anyone can create an account and is signed in instantly',
            detail:
              'Sign-up is open and email/phone confirmation is off, so "authenticated" is not a trust boundary: a policy like "to authenticated using (true)" is effectively public.',
            fix: 'Turn on "Confirm email" (Authentication → Sign In / Providers → Email), and never treat "signed in" as "trusted" in policies.',
          }),
        );
      } else {
        passed.push({ check: 'Sign-up requires confirmation or is closed', target: `${base}/auth/v1/settings` });
      }
    }
  } catch (e) {
    errors.push(`Could not read auth settings: ${e.message}`);
  }

  if (!tables.length) {
    errors.push('No table names to test. Run inside your project folder (migrations, types.ts and .from() calls are read), or pass --tables a,b,c.');
  }

  return { findings, passed, errors, tested };
}
