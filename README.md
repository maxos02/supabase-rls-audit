# supabase-rls-audit

[![test](https://github.com/maxos02/supabase-rls-audit/actions/workflows/test.yml/badge.svg)](https://github.com/maxos02/supabase-rls-audit/actions/workflows/test.yml)
![license: MIT](https://img.shields.io/badge/license-MIT-green)
![dependencies: 0](https://img.shields.io/badge/dependencies-0-blue)

**See your Supabase app the way an attacker does.** One command. No database password.

```bash
npx supabase-rls-audit
```

Built for apps made with Lovable, Bolt, v0, Cursor and friends — where the database is
Supabase, the anon key ships in every browser, and **Row Level Security is the only thing
standing between a stranger and your users' data.**

In 2025, a scan of apps built with Lovable found 170+ of them leaking user data through
missing or wrong RLS ([CVE-2025-48757](https://nvd.nist.gov/vuln/detail/CVE-2025-48757)).
The pattern is always the same: a table without RLS, a `using (true)` policy, or a
`service_role` key pasted into front-end code.

## What it checks

**Your repository** (always, offline):

| Check | Why it matters |
|---|---|
| `service_role` / `sb_secret_` key in browser code | Bypasses every RLS policy. Anyone can copy it from your JS bundle. |
| Secret key in `VITE_` / `NEXT_PUBLIC_` / `EXPO_PUBLIC_` … variables | These get bundled into the browser at build time. |
| Secret key in a committed `.env` or `.env.example` | Lives in git history forever. |
| Tables created in migrations without `enable row level security` | Anyone with the anon key may read, change and delete every row. |
| Policies with `using (true)` for `anon` / `public` / `authenticated` | "Everyone can see everything", often by accident. |
| Policies that trust `user_metadata` | Users can edit their own `user_metadata`. |
| `security definer` functions callable through `/rpc/` | They run with admin rights and ignore RLS. |
| Views without `security_invoker`, views over `auth.users`, materialized views | They skip the RLS of the tables underneath. |
| Public storage buckets | Every file is downloadable by URL. |
| Edge Functions with `verify_jwt = false` | Anyone on the internet can call them. |

**Your live project** (with `--probe`, only for projects you own):

- For every table it can find (migrations, `.from('…')` calls, generated `types.ts`),
  it asks the REST API **how many rows an anonymous visitor can read**, using the public
  anon / publishable key your site already ships. `HEAD` requests with a row count only:
  **it never downloads row contents, never writes and never calls functions.**
- Whether anyone can sign up and be signed in instantly (no email confirmation), which
  turns "`to authenticated`" into "to anyone".

Every finding comes with a plain-English explanation and the SQL to fix it.

## Usage

```bash
# scan the project in the current folder
npx supabase-rls-audit

# also test what an anonymous visitor can read right now (your own project only)
npx supabase-rls-audit --probe --i-own-this-project

# Markdown report for a client or a PR
npx supabase-rls-audit --probe --i-own-this-project --format md --out security-report.md
```

The project URL and anon / publishable key are picked up from your code. Override with
`--url` / `--key` or `SUPABASE_URL` / `SUPABASE_ANON_KEY`. Never pass the `service_role` /
secret key — the tool refuses it, because the point is to see what a stranger sees.

| Option | |
|---|---|
| `--probe` | Run the live API check |
| `--i-own-this-project` | Required with `--probe` |
| `--tables a,b,c` | Extra table names to test (Supabase no longer lists tables for the anon key) |
| `--schemas public,api` | Exposed schemas (default `public`) |
| `--format text\|md\|json` | Output format |
| `--out file` | Write the report to a file |
| `--fail-on critical\|high\|medium\|low\|none` | Exit 1 at this level or worse (default `high`) |

Exit codes: `0` passed, `1` problems at or above `--fail-on`, `2` usage or runtime error.

### Example

```
 CRITICAL  Secret (service_role) key in browser code
    src/lib/admin.ts:1  eyJhbGciOiJI…xxxx
    This key ignores every RLS policy. Anyone can copy it from your site's JavaScript
    and read, change or delete everything in your database.
    → 1) Rotate the key now … 2) Use only the anon / publishable key in the browser …

 HIGH  Any signed-in user can change every row of public.todos
    policy "Edit any todo" on public.todos (supabase/migrations/20250101000000_init.sql)
    → Limit the policy to the rows the user owns, or remove it.
      drop policy "Edit any todo" on public.todos;
      create policy "Edit any todo (owner only)" on public.todos
        for update to authenticated
        using ((select auth.uid()) = user_id)
        with check ((select auth.uid()) = user_id);

Summary: 2 critical · 8 high · 2 medium · 1 low
Verdict: Not safe to launch — fix the critical problems first.
```

## GitHub Action

Block pull requests that leak a secret key or add a table without RLS:

```yaml
# .github/workflows/supabase-security.yml
name: Supabase security
on: [pull_request, push]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: maxos02/supabase-rls-audit@v0.1.1
        with:
          fail-on: high
```

The report is added to the job summary. To include the live check, add
`probe: "true"`, `i-own-this-project: "true"` and pass your **anon** key with
`anon-key: ${{ vars.SUPABASE_ANON_KEY }}`.

## How it fits with Supabase's own tools

Supabase's **Security Advisor** (`supabase db advisors --type security`) looks at your
database **from the inside** and needs database access. This tool looks from the
**outside**: what a stranger can do with the key in your website, and what leaked into
your repository. Use both — the report reminds you to.

## Limits

- The live probe counts readable rows; it does not try to write, so it cannot prove that
  inserts, updates and deletes are blocked. The migration checks cover those policies.
- Migration checks are a fast static read of your SQL. Changes made in the dashboard are
  not in your migrations — that is what `--probe` and the Security Advisor are for.
- Table names come from your code. Tables your code never mentions are not probed;
  add them with `--tables`.

## Responsible use

Only run `--probe` against projects you own or have written permission to test. The tool
is deliberately limited to row counts with the public key, but pointing it at other
people's apps without permission may still be illegal where you live.

## License

MIT
