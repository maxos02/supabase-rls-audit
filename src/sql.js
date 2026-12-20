import { makeFinding, qualified } from './findings.js';
import { assessPolicy, rlsOffFinding } from './rules.js';

// Static checks over SQL migrations. This is a quick signal, not a SQL parser:
// it can miss changes made in the dashboard, so the live probe has the final word.

const IDENT = String.raw`(?:"(?:[^"]|"")+"|[A-Za-z_][\w$]*)`;
const NAME = String.raw`${IDENT}(?:\s*\.\s*${IDENT})?`;
const NAME_LIST = String.raw`${NAME}(?:\s*,\s*${NAME})*`;

function unquote(part) {
  const p = part.trim();
  return p.startsWith('"') ? p.slice(1, -1).replace(/""/g, '"') : p.toLowerCase();
}

export function parseName(raw, defaultSchema = 'public') {
  const parts = raw.match(new RegExp(IDENT, 'g')).map(unquote);
  return parts.length === 2 ? { schema: parts[0], name: parts[1] } : { schema: defaultSchema, name: parts[0] };
}

function key(n) {
  return `${n.schema}.${n.name}`;
}

/** Remove comments and the bodies of dollar-quoted functions, then split into statements. */
export function splitStatements(sql) {
  const cleaned = sql
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/--[^\n]*/g, ' ')
    .replace(/\$([A-Za-z_][A-Za-z0-9_]*)?\$[\s\S]*?\$\1\$/g, "'<body>'");
  return cleaned
    .split(';')
    .map((s) => s.replace(/\s+/g, ' ').trim())
    .filter(Boolean);
}

/** Text inside the parentheses that follow `keyword`, with nesting. */
function parenAfter(text, keywordRe) {
  const m = keywordRe.exec(text);
  if (!m) return null;
  let i = m.index + m[0].length;
  while (i < text.length && text[i] !== '(') i += 1;
  if (i >= text.length) return null;
  let depth = 0;
  for (let j = i; j < text.length; j += 1) {
    if (text[j] === '(') depth += 1;
    else if (text[j] === ')') {
      depth -= 1;
      if (depth === 0) return text.slice(i + 1, j);
    }
  }
  return null;
}

function parsePolicy(stmt) {
  const m = new RegExp(String.raw`^create policy (${IDENT}) on (${NAME})(.*)$`, 'i').exec(stmt);
  if (!m) return null;
  const rest = m[3];
  // options (AS / FOR / TO) come before the USING / WITH CHECK expressions
  const head = rest.split(/\busing\b|\bwith check\b/i)[0];
  const permissive = !/\bas restrictive\b/i.test(head);
  const cmd = (/\bfor (all|select|insert|update|delete)\b/i.exec(head)?.[1] || 'all').toLowerCase();
  const toMatch = /\bto (.+)$/i.exec(head);
  const roles = toMatch ? toMatch[1].split(',').map((r) => unquote(r)) : ['public'];
  const using = parenAfter(rest, /\busing\b/i);
  const check = parenAfter(rest, /\bwith check\b/i);
  return { name: unquote(m[1]), table: parseName(m[2]), permissive, cmd, roles, using, check };
}

/**
 * @param {{rel: string, text: string}[]} files  migrations in the order they run
 * @param {{schemas?: string[], columnsByTable?: Map<string,string[]>}} opts
 */
export function analyzeMigrations(files, { schemas = ['public'], columnsByTable = new Map() } = {}) {
  const exposed = new Set(schemas);
  const tables = new Map(); // key -> { schema, name, rls, file, grantedToAnon, revoked }
  const policies = new Map(); // `${table} ${policy}` -> policy
  const functions = new Map(); // key -> { schema, name, definer, searchPath, revokedFromAnon, file }
  const views = new Map(); // key -> { schema, name, invoker, materialized, usesAuthUsers, file }
  const buckets = [];

  for (const { rel, text } of files) {
    for (const stmt of splitStatements(text)) {
      let m;
      if ((m = new RegExp(String.raw`^create (?:(?:global|local) )?(?:(?:temp|temporary|unlogged) )?table (?:if not exists )?(${NAME})`, 'i').exec(stmt))) {
        const n = parseName(m[1]);
        if (!tables.has(key(n))) tables.set(key(n), { ...n, rls: false, file: rel, grantedToAnon: false, revoked: false });
      } else if ((m = new RegExp(String.raw`^alter table (?:if exists )?(?:only )?(${NAME}) (.*)$`, 'i').exec(stmt))) {
        const n = parseName(m[1]);
        const t = tables.get(key(n));
        const body = m[2];
        if (t) {
          if (/\benable row level security\b/i.test(body)) t.rls = true;
          if (/\bdisable row level security\b/i.test(body)) t.rls = false;
          const rn = new RegExp(String.raw`^rename to (${IDENT})`, 'i').exec(body);
          if (rn) {
            tables.delete(key(n));
            const renamed = { ...t, name: unquote(rn[1]) };
            tables.set(key(renamed), renamed);
          }
        }
      } else if ((m = new RegExp(String.raw`^drop table (?:if exists )?(${NAME_LIST})`, 'i').exec(stmt))) {
        for (const part of m[1].split(',')) tables.delete(key(parseName(part)));
      } else if (/^create policy /i.test(stmt)) {
        const p = parsePolicy(stmt);
        if (p) policies.set(`${key(p.table)} ${p.name}`, { ...p, file: rel });
      } else if ((m = new RegExp(String.raw`^drop policy (?:if exists )?(${IDENT}) on (${NAME})`, 'i').exec(stmt))) {
        policies.delete(`${key(parseName(m[2]))} ${unquote(m[1])}`);
      } else if ((m = /^grant (.+?) on all tables in schema (\S+) to (.+)$/i.exec(stmt))) {
        if (/\b(anon|public)\b/i.test(m[3])) {
          const schema = unquote(m[2]);
          for (const t of tables.values()) if (t.schema === schema) t.grantedToAnon = true;
        }
      } else if ((m = new RegExp(String.raw`^grant (.+?) on (?:table )?(${NAME_LIST}) to (.+)$`, 'i').exec(stmt))) {
        if (/\b(anon|public)\b/i.test(m[3]) && !/\bfunction\b/i.test(m[1])) {
          for (const part of m[2].split(',')) {
            const t = tables.get(key(parseName(part)));
            if (t) t.grantedToAnon = true;
          }
        }
      } else if ((m = new RegExp(String.raw`^revoke (.+?) on function (${NAME})(?:\s*\(.*?\))? from (.+)$`, 'i').exec(stmt))) {
        const f = functions.get(key(parseName(m[2])));
        if (f && /\b(anon|public)\b/i.test(m[3])) f.revokedFromAnon = true;
      } else if ((m = new RegExp(String.raw`^revoke (.+?) on (?:table )?(${NAME_LIST}) from (.+)$`, 'i').exec(stmt))) {
        if (/\banon\b/i.test(m[3]) && /\bauthenticated\b/i.test(m[3])) {
          for (const part of m[2].split(',')) {
            const t = tables.get(key(parseName(part)));
            if (t) t.revoked = true;
          }
        }
      } else if ((m = new RegExp(String.raw`^create (?:or replace )?function (${NAME})\s*\(`, 'i').exec(stmt))) {
        const n = parseName(m[1]);
        const returnsTrigger = /\breturns trigger\b/i.test(stmt);
        if (!returnsTrigger) {
          functions.set(key(n), {
            ...n,
            file: rel,
            definer: /\bsecurity definer\b/i.test(stmt),
            searchPath: /\bset search_path\b/i.test(stmt),
            revokedFromAnon: false,
          });
        }
      } else if ((m = new RegExp(String.raw`^create (?:or replace )?(materialized )?view (?:if not exists )?(${NAME})(.*)$`, 'i').exec(stmt))) {
        const n = parseName(m[2]);
        const rest = m[3];
        const opts = /^\s*with\s*\(([^)]*)\)/i.exec(rest)?.[1] || '';
        views.set(key(n), {
          ...n,
          file: rel,
          materialized: Boolean(m[1]),
          invoker: /security_invoker\s*=\s*(true|on|1)/i.test(opts),
          usesAuthUsers: /\bauth\s*\.\s*users\b/i.test(rest),
        });
      } else if ((m = new RegExp(String.raw`^alter view (?:if exists )?(${NAME}) set \((.*)\)`, 'i').exec(stmt))) {
        const v = views.get(key(parseName(m[1])));
        if (v && /security_invoker\s*=\s*(true|on|1)/i.test(m[2])) v.invoker = true;
      } else if ((m = /^drop (materialized )?view (?:if exists )?(.+)$/i.exec(stmt))) {
        for (const part of m[2].split(',')) views.delete(key(parseName(part.replace(/\b(cascade|restrict)\b/gi, ''))));
      } else if (/^insert into storage\.buckets\b/i.test(stmt) && /\btrue\b/i.test(stmt)) {
        const id = /'([^']+)'/.exec(stmt)?.[1];
        if (id) buckets.push({ id, file: rel });
      }
    }
  }

  const findings = [];

  for (const t of tables.values()) {
    if (!exposed.has(t.schema) || t.rls) continue;
    findings.push(
      rlsOffFinding({
        schema: t.schema,
        table: t.name,
        file: t.file,
        explicitGrantToAnon: t.grantedToAnon,
        revokedFromApi: t.revoked,
        columns: columnsByTable.get(key(t)) || [],
      }),
    );
  }

  for (const p of policies.values()) {
    const isStorage = p.table.schema === 'storage' && p.table.name === 'objects';
    if (!exposed.has(p.table.schema) && !isStorage) continue;
    findings.push(
      ...assessPolicy({
        schema: p.table.schema,
        table: p.table.name,
        name: p.name,
        roles: p.roles,
        cmd: p.cmd,
        using: p.using,
        check: p.check,
        permissive: p.permissive,
        columns: columnsByTable.get(key(p.table)) || [],
        source: 'repo',
      }).map((f) => ({ ...f, target: `${f.target} (${p.file})` })),
    );
  }

  for (const f of functions.values()) {
    if (!exposed.has(f.schema)) continue;
    if (f.definer && !f.revokedFromAnon) {
      findings.push(
        makeFinding({
          id: 'security-definer-function',
          severity: 'high',
          source: 'repo',
          target: `${f.schema}.${f.name}() (${f.file})`,
          title: `${f.schema}.${f.name}() runs with admin rights and can be called through the API`,
          detail:
            'SECURITY DEFINER functions ignore RLS. Functions in an exposed schema can be called by anyone at /rest/v1/rpc/ unless you revoke EXECUTE.',
          fix: 'Revoke EXECUTE from anon (and authenticated if they do not need it), or make it SECURITY INVOKER, or move it to a private schema.',
          sql: `revoke execute on function ${qualified(f.schema, f.name)}(/* argument types */) from anon, public;`,
        }),
      );
    }
    if (f.definer && !f.searchPath) {
      findings.push(
        makeFinding({
          id: 'function-search-path',
          severity: 'low',
          source: 'repo',
          target: `${f.schema}.${f.name}() (${f.file})`,
          title: `${f.schema}.${f.name}() has no fixed search_path`,
          detail: 'A SECURITY DEFINER function without a fixed search_path can be tricked into calling the wrong objects.',
          fix: 'Pin the search_path.',
          sql: `alter function ${qualified(f.schema, f.name)}(/* argument types */) set search_path = '';`,
        }),
      );
    }
  }

  for (const v of views.values()) {
    if (!exposed.has(v.schema)) continue;
    if (v.usesAuthUsers) {
      findings.push(
        makeFinding({
          id: 'auth-users-exposed',
          severity: 'critical',
          source: 'repo',
          target: `${v.schema}.${v.name} (${v.file})`,
          title: `View ${v.schema}.${v.name} exposes auth.users through the API`,
          detail: 'auth.users holds every account email and login detail. A view in an exposed schema can make it readable with your public key.',
          fix: 'Drop the view, or move it to a private schema; keep public profile data in your own table instead.',
          sql: `drop view ${qualified(v.schema, v.name)};`,
        }),
      );
    } else if (v.materialized) {
      findings.push(
        makeFinding({
          id: 'materialized-view',
          severity: 'medium',
          source: 'repo',
          target: `${v.schema}.${v.name} (${v.file})`,
          title: `Materialized view ${v.schema}.${v.name} has no row level security`,
          detail: 'Materialized views cannot use RLS. If API roles can select from it, they see every row.',
          fix: 'Move it to a private schema or revoke select from anon and authenticated.',
          sql: `revoke select on ${qualified(v.schema, v.name)} from anon, authenticated;`,
        }),
      );
    } else if (!v.invoker) {
      findings.push(
        makeFinding({
          id: 'view-bypasses-rls',
          severity: 'high',
          source: 'repo',
          target: `${v.schema}.${v.name} (${v.file})`,
          title: `View ${v.schema}.${v.name} skips the RLS of the tables under it`,
          detail: 'By default a view runs with its owner\'s rights, so RLS on the underlying tables does not apply to API users.',
          fix: 'Make the view respect the caller\'s RLS (Postgres 15+).',
          sql: `alter view ${qualified(v.schema, v.name)} set (security_invoker = on);`,
        }),
      );
    }
  }

  for (const b of buckets) {
    findings.push(
      makeFinding({
        id: 'public-bucket',
        severity: 'medium',
        source: 'repo',
        target: `storage bucket "${b.id}" (${b.file})`,
        title: `Storage bucket "${b.id}" is public`,
        detail: 'Anyone with a file URL can download any file in it. Fine for logos and product photos, not for documents or user uploads.',
        fix: 'Make the bucket private and hand out signed URLs.',
        sql: `update storage.buckets set public = false where id = '${b.id.replace(/'/g, "''")}';`,
      }),
    );
  }

  return { findings, tables: [...tables.values()] };
}
