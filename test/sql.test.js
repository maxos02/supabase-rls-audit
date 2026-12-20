import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeMigrations, splitStatements, parseName } from '../src/sql.js';
import { assessPolicy, isTrueExpr } from '../src/rules.js';

const run = (sql, opts) => analyzeMigrations([{ rel: 'm.sql', text: sql }], opts).findings;
const ids = (fs) => fs.map((f) => `${f.id}:${f.severity}`);

test('names: quotes, schemas and case', () => {
  assert.deepEqual(parseName('Profiles'), { schema: 'public', name: 'profiles' });
  assert.deepEqual(parseName('"public"."My Table"'), { schema: 'public', name: 'My Table' });
  assert.deepEqual(parseName('api . items'), { schema: 'api', name: 'items' });
});

test('dollar-quoted bodies and comments are ignored', () => {
  const s = splitStatements("create function f() returns int as $$ select 1; select 2; $$ language sql; -- x;\nselect 3;");
  assert.equal(s.length, 2);
});

test('true expressions', () => {
  for (const e of ['true', '(true)', ' ( TRUE ) ', '1 = 1']) assert.ok(isTrueExpr(e), e);
  for (const e of [null, 'false', 'auth.uid() = user_id']) assert.ok(!isTrueExpr(e), String(e));
});

test('policy severity matrix', () => {
  const p = (o) => ids(assessPolicy({ schema: 'public', table: 't', name: 'p', source: 'repo', ...o }));
  assert.deepEqual(p({ roles: ['anon'], cmd: 'select', using: 'true' }), ['policy-open-read:high']);
  assert.deepEqual(p({ roles: ['anon'], cmd: 'select', using: 'true', columns: ['email'] }), ['policy-open-read:critical']);
  assert.deepEqual(p({ roles: ['public'], cmd: 'all', using: 'true' }), ['policy-open-write:critical']);
  assert.deepEqual(p({ roles: null, cmd: 'delete', using: 'true' }), ['policy-open-write:critical']);
  assert.deepEqual(p({ roles: ['anon'], cmd: 'insert', check: 'true' }), ['policy-open-insert:medium']);
  assert.deepEqual(p({ roles: ['authenticated'], cmd: 'update', using: 'true' }), ['policy-any-user-write:high']);
  assert.deepEqual(p({ roles: ['authenticated'], cmd: 'select', using: 'true' }), ['policy-any-user-read:medium']);
  assert.deepEqual(p({ roles: ['authenticated'], cmd: 'insert', check: 'true' }), ['policy-any-user-insert:low']);
  assert.deepEqual(p({ roles: ['service_role'], cmd: 'all', using: 'true' }), []);
  assert.deepEqual(p({ roles: ['anon'], cmd: 'select', using: 'true', permissive: false }), []);
  assert.deepEqual(p({ roles: ['authenticated'], cmd: 'select', using: '(select auth.uid()) = user_id' }), []);
});

test('TO lists, quoted policy names and words inside expressions', () => {
  const f = run(`
    create table t (id int, status text);
    alter table t enable row level security;
    create policy "Read ""all"" rows" on t as permissive for select to authenticated, anon using (true);
    create policy p2 on t for select using (status = 'go to bed');
  `);
  assert.deepEqual(ids(f), ['policy-open-read:high']);
  assert.match(f[0].target, /policy "Read ""all"" rows" on public\.t/);
});

test('later migrations can fix earlier problems', () => {
  const f = analyzeMigrations([
    { rel: '1.sql', text: "create table a (id int); create policy p on a for select using (true); create view v as select 1; create function f() returns int language sql security definer as $$ select 1 $$;" },
    { rel: '2.sql', text: "alter table a enable row level security; drop policy if exists p on a; alter view v set (security_invoker = true); revoke execute on function f() from anon, public;" },
  ]).findings;
  assert.deepEqual(ids(f), ['function-search-path:low']);
});

test('grants decide how bad RLS-off is', () => {
  assert.deepEqual(ids(run('create table a (id int);')), ['rls-disabled:high']);
  assert.deepEqual(ids(run('create table a (id int); grant select on a to anon;')), ['rls-disabled:critical']);
  assert.deepEqual(ids(run('create table a (id int); grant all on all tables in schema public to anon, authenticated;')), ['rls-disabled:critical']);
  assert.deepEqual(ids(run('create table a (id int); revoke all on a from anon, authenticated;')), ['rls-disabled:low']);
});

test('renamed and dropped tables, private schemas', () => {
  assert.deepEqual(ids(run('create table a (id int); alter table a rename to b; alter table b enable row level security;')), []);
  assert.deepEqual(ids(run('create table a (id int); drop table a;')), []);
  assert.deepEqual(ids(run('create table private.secrets (id int);')), []);
  assert.deepEqual(ids(run('create table api.items (id int);', { schemas: ['public', 'api'] })), ['rls-disabled:high']);
});

test('views over auth.users are critical', () => {
  assert.deepEqual(ids(run('create view public.emails as select email from auth.users;')), ['auth-users-exposed:critical']);
  assert.deepEqual(ids(run('create materialized view public.stats as select 1;')), ['materialized-view:medium']);
});
