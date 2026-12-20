#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { readFile, writeFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { audit } from '../src/index.js';
import { toText, toMarkdown, toJson } from '../src/report.js';
import { failsThreshold, SEVERITIES } from '../src/findings.js';

const HELP = `supabase-rls-audit — see your Supabase app the way an attacker does

Usage:
  npx supabase-rls-audit [project-folder] [options]

What it checks:
  repository   always: secret keys in browser code or committed .env files,
               migrations without RLS, "using (true)" policies, SECURITY DEFINER
               functions, views that skip RLS, public buckets, Edge Functions
               with verify_jwt = false
  live API     with --probe: counts how many rows an anonymous visitor can read
               from each table, using your public anon / publishable key
               (HEAD requests only: no row contents, no writes)

Options:
  --probe                 run the live API check
  --i-own-this-project    required with --probe: you own the project or have
                          written permission to test it
  --url <url>             project URL (default: found in your code, or SUPABASE_URL)
  --key <key>             anon / publishable key (default: found in your code,
                          or SUPABASE_ANON_KEY / SUPABASE_PUBLISHABLE_KEY)
  --tables <a,b,c>        extra table names to test with --probe
  --schemas <a,b>         exposed schemas (default: public)
  --format <text|md|json> output format (default: text)
  --out <file>            write the report to a file
  --fail-on <level>       exit 1 if anything at this level or worse is found:
                          critical | high | medium | low | none (default: high)
  --no-color              plain output
  -h, --help              show this help
  -v, --version           show the version

Exit codes: 0 = passed, 1 = problems at or above --fail-on, 2 = usage or runtime error.
Only test projects you own or are allowed to test.`;

async function main() {
  const pkg = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
  let args;
  try {
    args = parseArgs({
      allowPositionals: true,
      options: {
        probe: { type: 'boolean', default: false },
        'i-own-this-project': { type: 'boolean', default: false },
        url: { type: 'string' },
        key: { type: 'string' },
        tables: { type: 'string' },
        schemas: { type: 'string' },
        format: { type: 'string', default: 'text' },
        out: { type: 'string' },
        'fail-on': { type: 'string', default: 'high' },
        'no-color': { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
        version: { type: 'boolean', short: 'v', default: false },
      },
    });
  } catch (e) {
    console.error(`${e.message}\n\n${HELP}`);
    return 2;
  }
  const { values: o, positionals } = args;
  if (o.help) {
    console.log(HELP);
    return 0;
  }
  if (o.version) {
    console.log(pkg.version);
    return 0;
  }
  if (!['text', 'md', 'markdown', 'json'].includes(o.format)) {
    console.error(`Unknown --format "${o.format}". Use text, md or json.`);
    return 2;
  }
  if (o['fail-on'] !== 'none' && !SEVERITIES.includes(o['fail-on'])) {
    console.error(`Unknown --fail-on "${o['fail-on']}". Use critical, high, medium, low or none.`);
    return 2;
  }
  if (o.probe && !o['i-own-this-project']) {
    console.error(
      'The live probe sends requests to a real project. Add --i-own-this-project to confirm that you own it\n' +
        'or have written permission to test it. Do not point this tool at other people\'s apps.',
    );
    return 2;
  }

  const dir = path.resolve(positionals[0] || '.');
  try {
    if (!(await stat(dir)).isDirectory()) throw new Error('not a folder');
  } catch {
    console.error(`Project folder not found: ${dir}`);
    return 2;
  }

  const result = await audit({
    dir,
    probe: o.probe,
    url: o.url || process.env.SUPABASE_URL,
    key: o.key || process.env.SUPABASE_ANON_KEY || process.env.SUPABASE_PUBLISHABLE_KEY,
    tables: o.tables ? o.tables.split(',').map((s) => s.trim()).filter(Boolean) : [],
    schemas: o.schemas ? o.schemas.split(',').map((s) => s.trim()).filter(Boolean) : ['public'],
  });

  const color = Boolean(!o['no-color'] && !o.out && process.stdout.isTTY && !process.env.NO_COLOR);
  const render = { text: toText, md: toMarkdown, markdown: toMarkdown, json: toJson }[o.format];
  const output = render(result, { color, version: pkg.version });
  if (o.out) {
    await writeFile(o.out, `${output}\n`, 'utf8');
    console.log(`Report written to ${o.out}`);
    if (o.format !== 'text') {
      const tty = Boolean(process.stdout.isTTY && !o['no-color'] && !process.env.NO_COLOR);
      console.log(toText(result, { color: tty, version: pkg.version }));
    }
  } else {
    console.log(output);
  }
  return failsThreshold(result.findings, o['fail-on']) ? 1 : 0;
}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (err) => {
    console.error(`Error: ${err.message}`);
    process.exitCode = 2;
  },
);
