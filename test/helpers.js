import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

// Test keys are generated at runtime so no key-shaped strings live in the repository.
export function fakeJwt(payload) {
  const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  return `${enc({ alg: 'HS256', typ: 'JWT' })}.${enc(payload)}.${'x'.repeat(43)}`;
}

export const REF = 'abcdefghijklmnopqrst';
export const ANON = fakeJwt({ iss: 'supabase', ref: REF, role: 'anon', iat: 1700000000, exp: 2000000000 });
export const SERVICE = fakeJwt({ iss: 'supabase', ref: REF, role: 'service_role', iat: 1700000000, exp: 2000000000 });
export const NEW_SECRET = `sb_secret_${'T3st'.repeat(8)}`;
export const NEW_PUBLISHABLE = `sb_publishable_${'T3st'.repeat(8)}`;

export async function makeProject(files) {
  const root = await mkdtemp(path.join(tmpdir(), 'sra-'));
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, ...rel.split('/'));
    await mkdir(path.dirname(abs), { recursive: true });
    await writeFile(abs, content, 'utf8');
  }
  return { root, cleanup: () => rm(root, { recursive: true, force: true }) };
}

/** A small app in the shape Lovable generates, with a set of known problems. */
export function vulnerableApp() {
  return {
    '.gitignore': 'node_modules\ndist\n',
    '.env': [
      `VITE_SUPABASE_URL=https://${REF}.supabase.co`,
      `VITE_SUPABASE_PUBLISHABLE_KEY="${ANON}"`,
      `SUPABASE_SERVICE_ROLE_KEY=${SERVICE}`,
    ].join('\n'),
    '.env.local': `VITE_SUPABASE_SERVICE_KEY=${NEW_SECRET}\n`,
    'src/integrations/supabase/client.ts': [
      "import { createClient } from '@supabase/supabase-js';",
      `const SUPABASE_URL = "https://${REF}.supabase.co";`,
      `const SUPABASE_PUBLISHABLE_KEY = "${ANON}";`,
      'export const supabase = createClient(SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY);',
    ].join('\n'),
    'src/integrations/supabase/types.ts': [
      'export type Database = {',
      '  public: {',
      '    Tables: {',
      '      profiles: {',
      '        Row: {',
      '          id: string',
      '          email: string | null',
      '          full_name: string | null',
      '        }',
      '        Insert: { id: string }',
      '      }',
      '      orders: {',
      '        Row: {',
      '          id: number',
      '          total: number',
      '        }',
      '      }',
      '    }',
      '  }',
      '}',
    ].join('\n'),
    'src/lib/admin.ts': `export const adminKey = "${SERVICE}";\n`,
    'src/pages/Orders.tsx': [
      "const { data } = await supabase.from('orders').select('*');",
      "const files = supabase.storage.from('avatars');",
      "const letters = Array.from('abc');",
      "const items = await supabase\n  .from('order_items')\n  .select();",
    ].join('\n'),
    'supabase/functions/cleanup/index.ts': `const key = "${NEW_SECRET}";\n`,
    'supabase/config.toml': ['project_id = "demo"', '', '[functions.stripe-webhook]', 'verify_jwt = false', '', '[functions.send-email]', 'verify_jwt = true'].join('\n'),
    'supabase/migrations/20250101000000_init.sql': `
-- create table commented_out (id int);
/* create table also_commented (id int); */
create table public.profiles (
  id uuid primary key references auth.users,
  email text,
  full_name text
);

create table if not exists "public"."orders" (id bigint primary key, total numeric);
alter table public.orders enable row level security;
create policy "Anyone can read orders" on public.orders for select using (true);

create table public.todos (id bigint primary key, user_id uuid, title text);
alter table public.todos enable row level security;
create policy "Own todos" on public.todos for all to authenticated
  using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "Edit any todo" on public.todos for update to authenticated using (true);
create policy "Admins delete" on public.todos for delete to authenticated
  using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');

create or replace function public.wipe_todos() returns void
language plpgsql security definer as $$
begin
  create table inside_body (id int);
  delete from public.todos;
end;
$$;

create function public.touch() returns trigger language plpgsql security definer as $fn$ begin return new; end $fn$;

create view public.order_totals as select id, total from public.orders;
create view public.safe_todos with (security_invoker = on) as select id, title from public.todos;

insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true);
`,
  };
}

/** The same app with the problems fixed. */
export function cleanApp() {
  return {
    '.gitignore': 'node_modules\n.env*\n!.env.example\n',
    '.env': `SUPABASE_SERVICE_ROLE_KEY=${SERVICE}\nVITE_SUPABASE_URL=https://${REF}.supabase.co\n`,
    '.env.example': 'SUPABASE_SERVICE_ROLE_KEY=your-service-role-key\n',
    'src/integrations/supabase/client.ts': `const SUPABASE_URL = "https://${REF}.supabase.co";\nconst KEY = "${NEW_PUBLISHABLE}";\n`,
    'supabase/migrations/20250101000000_init.sql': `
create table public.profiles (id uuid primary key, email text);
alter table public.profiles enable row level security;
create policy "Own profile" on public.profiles for select to authenticated using ((select auth.uid()) = id);
create policy "Readable products" on public.profiles as restrictive for select using (true);
create function public.add(a int, b int) returns int language sql security invoker set search_path = '' as $$ select a + b $$;
`,
  };
}
