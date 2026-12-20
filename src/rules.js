import { makeFinding, qualified, quoteName, sensitiveColumns } from './findings.js';

export function isTrueExpr(expr) {
  if (expr == null) return false;
  const s = String(expr).replace(/[()\s]/g, '').toLowerCase();
  return s === 'true' || s === '1=1' || s === "'t'::boolean" || s === 'true::boolean';
}

/** Postgres role list -> lowercase array. No roles means PUBLIC (everyone). */
export function normalizeRoles(roles) {
  if (roles == null) return ['public'];
  let list = roles;
  if (typeof list === 'string') list = list.replace(/^\{|\}$/g, '').split(',');
  list = list.map((r) => String(r).trim().replace(/^"|"$/g, '').toLowerCase()).filter(Boolean);
  return list.length ? list : ['public'];
}

const EVERYONE = new Set(['anon', 'public']);

function ownerOnlySql(schema, table, policyName, cmd) {
  const target = qualified(schema, table);
  const owner = '((select auth.uid()) = user_id)';
  const lines = [`drop policy ${quoteName(policyName)} on ${target};`];
  lines.push(`create policy ${quoteName(`${policyName} (owner only)`)} on ${target}`);
  lines.push(`  for ${cmd} to authenticated`);
  if (cmd === 'insert') lines.push(`  with check ${owner};`);
  else if (cmd === 'select' || cmd === 'delete') lines.push(`  using ${owner};`);
  else lines.push(`  using ${owner}`, `  with check ${owner};`);
  lines.push('-- user_id: change to the column that stores who owns the row');
  return lines.join('\n');
}

/**
 * Judge one RLS policy. Works for policies parsed from migrations and from pg_policies.
 * @returns {object[]} findings
 */
export function assessPolicy({ schema, table, name, roles, cmd, using, check, permissive = true, columns = [], source }) {
  if (!permissive) return []; // restrictive policies only narrow access
  const r = normalizeRoles(roles);
  const c = String(cmd || 'all').toLowerCase();
  const where = `policy ${quoteName(name)} on ${schema}.${table}`;
  const out = [];

  if (/user_metadata|raw_user_meta_data/i.test(`${using ?? ''} ${check ?? ''}`)) {
    out.push(
      makeFinding({
        id: 'policy-user-metadata',
        severity: 'high',
        source,
        target: where,
        title: 'A policy trusts user_metadata, which every user can edit for themselves',
        detail:
          'Any signed-in user can change their own user_metadata with supabase.auth.updateUser(), so they can give themselves this access.',
        fix: 'Keep roles in app_metadata (only your server can change it) or in a separate table protected by RLS.',
        sql: "-- instead of auth.jwt() -> 'user_metadata' ->> 'role'\n-- use:       auth.jwt() -> 'app_metadata'  ->> 'role'",
      }),
    );
  }

  const everyone = r.some((x) => EVERYONE.has(x));
  const signedIn = r.includes('authenticated');
  if (!everyone && !signedIn) return out;

  const openUsing = isTrueExpr(using);
  const openCheck = isTrueExpr(check);
  const reads = (c === 'select' || c === 'all') && openUsing;
  const writes = (c === 'update' || c === 'delete' || c === 'all') && openUsing;
  const inserts = (c === 'insert' && openCheck) || (c === 'all' && (openCheck || (openUsing && check == null)));
  const sensitive = sensitiveColumns(columns);
  const sensitiveNote = sensitive.length ? ` Sensitive-looking columns: ${sensitive.join(', ')}.` : '';
  const who = everyone ? 'Anyone with your public key' : 'Any signed-in user';
  const target = `${schema}.${table}`;

  if (writes) {
    const verbs = c === 'all' ? 'read, change and delete' : c === 'update' ? 'change' : 'delete';
    out.push(
      makeFinding({
        id: everyone ? 'policy-open-write' : 'policy-any-user-write',
        severity: everyone ? 'critical' : 'high',
        source,
        target: where,
        title: `${who} can ${verbs} every row of ${target}`,
        detail:
          `The policy condition is "true", so it matches every row for every ${everyone ? 'visitor' : 'user'}.` +
          (everyone ? '' : ' If sign-up is open, anyone can become a signed-in user in seconds.') +
          sensitiveNote,
        fix: 'Limit the policy to the rows the user owns, or remove it.',
        sql: ownerOnlySql(schema, table, name, c),
      }),
    );
    return out;
  }
  if (reads) {
    const severity = everyone ? (sensitive.length ? 'critical' : 'high') : sensitive.length ? 'high' : 'medium';
    out.push(
      makeFinding({
        id: everyone ? 'policy-open-read' : 'policy-any-user-read',
        severity,
        source,
        target: where,
        title: `${who} can read every row of ${target}`,
        detail:
          'Fine for data that is meant to be public (a product catalogue, blog posts). Not fine for anything about your users or customers.' +
          sensitiveNote,
        fix: 'If this data is private, limit the policy to the rows the user owns.',
        sql: ownerOnlySql(schema, table, name, 'select'),
      }),
    );
  }
  if (inserts) {
    out.push(
      makeFinding({
        id: everyone ? 'policy-open-insert' : 'policy-any-user-insert',
        severity: everyone ? 'medium' : 'low',
        source,
        target: where,
        title: `${who} can add rows to ${target} without limits`,
        detail:
          'Expected for a contact or waitlist form. Otherwise people can fill the table with junk or rows that pretend to belong to someone else.',
        fix: 'Check ownership in WITH CHECK, and add rate limiting or a captcha for public forms.',
        sql: ownerOnlySql(schema, table, name, 'insert'),
      }),
    );
  }
  return out;
}

export function rlsOffFinding({ schema, table, file, explicitGrantToAnon, revokedFromApi, columns = [] }) {
  const sensitive = sensitiveColumns(columns);
  const severity = revokedFromApi ? 'low' : explicitGrantToAnon ? 'critical' : 'high';
  return makeFinding({
    id: 'rls-disabled',
    severity,
    source: 'repo',
    target: `${schema}.${table}${file ? ` (${file})` : ''}`,
    title: `Row Level Security is never turned on for ${schema}.${table}`,
    detail:
      (revokedFromApi
        ? 'API roles were revoked, so it is not reachable through the REST API right now.'
        : explicitGrantToAnon
          ? 'Your migrations grant this table to the anon role. With RLS off, anyone who opens your site can read, change and delete every row.'
          : 'If the anon role can reach this table (all tables created before late 2026 and any table you granted), anyone who opens your site can read, change and delete every row. Run with --probe to see what is reachable right now.') +
      (sensitive.length ? ` Sensitive-looking columns: ${sensitive.join(', ')}.` : ''),
    fix: 'Turn RLS on, then add only the policies your app needs.',
    sql: [
      `alter table ${qualified(schema, table)} enable row level security;`,
      '-- then, for example, let people read only their own rows:',
      `create policy "owner can read" on ${qualified(schema, table)}`,
      '  for select to authenticated using ((select auth.uid()) = user_id);',
    ].join('\n'),
  });
}
