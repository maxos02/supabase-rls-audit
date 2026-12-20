import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { makeFinding } from './findings.js';
import {
  JWT_PATTERN,
  SECRET_KEY_PATTERN,
  PUBLISHABLE_KEY_PATTERN,
  PROJECT_URL_PATTERN,
  classifyKey,
  redact,
} from './keys.js';
import { analyzeMigrations } from './sql.js';

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', '.next', '.nuxt', '.svelte-kit', '.output', 'out',
  'coverage', '.vercel', '.netlify', '.turbo', '.cache', 'vendor', '.venv', 'venv', '__pycache__',
]);
const TEXT_EXT = new Set([
  '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.vue', '.svelte', '.astro', '.html', '.json',
  '.toml', '.sql', '.yml', '.yaml', '.txt', '.py', '.rb', '.go', '.php', '.swift', '.kt', '.dart',
]);
const CODE_EXT = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.vue', '.svelte', '.astro']);
const LOCKFILES = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'npm-shrinkwrap.json']);
const MAX_FILE_BYTES = 1_000_000;
const MAX_FILES = 20_000;
const PUBLIC_ENV_PREFIX = /^(VITE_|NEXT_PUBLIC_|PUBLIC_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_|GATSBY_|VUE_APP_)/;
const EXAMPLE_ENV = /\.(example|sample|template|dist|defaults)$/i;

const SERVER_PATH = [
  /(^|\/)supabase\/functions\//,
  /(^|\/)(server|api|backend|scripts|migrations|seeds?|functions|lambda|netlify\/functions|cron)\//,
  /\.server\.[cm]?[jt]sx?$/,
  /(^|\/)app\/(.*\/)?route\.[jt]s$/,
  /(^|\/)pages\/api\//,
  /(^|\/)middleware\.[jt]s$/,
  /(^|\/)(tests?|__tests__|e2e)\//,
  /\.(test|spec)\.[cm]?[jt]sx?$/,
];
const CLIENT_PATH = [
  /(^|\/)(src|app|pages|components|lib|utils|hooks|public|static|assets|integrations|client)\//,
  /\.(html|vue|svelte|astro|jsx|tsx)$/,
];

export function isEnvFile(name) {
  return name === '.env' || name.startsWith('.env.') || name.endsWith('.env');
}

export function isClientSide(rel) {
  if (SERVER_PATH.some((re) => re.test(rel))) return false;
  return CLIENT_PATH.some((re) => re.test(rel));
}

function isMigration(rel) {
  return rel.endsWith('.sql') && /(^|\/)(supabase|db|database|migrations|prisma|sql)\//.test(rel);
}

async function listFiles(root) {
  const out = [];
  async function walk(dir) {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (out.length >= MAX_FILES) return;
      const abs = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) await walk(abs);
        continue;
      }
      if (!e.isFile()) continue;
      if (LOCKFILES.has(e.name) || /\.min\.js$/.test(e.name)) continue;
      if (!isEnvFile(e.name) && !TEXT_EXT.has(path.extname(e.name).toLowerCase())) continue;
      out.push(path.relative(root, abs).split(path.sep).join('/'));
    }
  }
  await walk(root);
  return out.sort();
}

function escapeRe(s) {
  return s.replace(/[.+^${}()|[\]\\?]/g, '\\$&');
}

async function loadGitignore(root) {
  let text;
  try {
    text = await readFile(path.join(root, '.gitignore'), 'utf8');
  } catch {
    return () => false;
  }
  const rules = [];
  for (let line of text.split(/\r?\n/)) {
    line = line.trim();
    if (!line || line.startsWith('#')) continue;
    const negate = line.startsWith('!');
    if (negate) line = line.slice(1);
    line = line.replace(/^\//, '').replace(/\/$/, '');
    const body = line.split('*').map(escapeRe).join('[^/]*').replace(/\\\?/g, '[^/]');
    rules.push({ negate, re: new RegExp(`^${body}$`), anchored: line.includes('/') });
  }
  return (rel) => {
    let ignored = false;
    for (const r of rules) {
      if (r.re.test(r.anchored ? rel : path.posix.basename(rel))) ignored = !r.negate;
    }
    return ignored;
  };
}

function lineOf(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i += 1) if (text.charCodeAt(i) === 10) line += 1;
  return line;
}

function secretInCode(rel, line, key) {
  const client = isClientSide(rel);
  return makeFinding({
    id: client ? 'secret-key-in-client' : 'secret-key-in-source',
    severity: client ? 'critical' : 'high',
    source: 'repo',
    target: `${rel}:${line}  ${redact(key)}`,
    title: client
      ? 'Secret (service_role) key in browser code'
      : 'Secret (service_role) key written directly in source code',
    detail: client
      ? 'This key ignores every RLS policy. Anyone can copy it from your site\'s JavaScript and read, change or delete everything in your database.'
      : 'Anyone who can see this repository gets full access to your database. Keys in git history stay there even after you delete the line.',
    fix: client
      ? '1) Rotate the key now (Supabase dashboard → Project Settings → API Keys) — the old one is already public. 2) Use only the anon / publishable key in the browser. 3) Move admin work into an Edge Function that reads the secret from an environment variable.'
      : 'Rotate the key, then load it from an environment variable that is not committed.',
  });
}

/**
 * Scan a project folder.
 * @returns {Promise<{findings: object[], project: {url: string|null, publishableKey: string|null},
 *   tables: string[], columnsByTable: Map<string,string[]>, filesScanned: number, migrations: number}>}
 */
export async function scanRepo(root, { schemas = ['public'] } = {}) {
  const files = await listFiles(root);
  const isIgnored = await loadGitignore(root);
  const findings = [];
  const project = { url: null, publishableKey: null };
  const publishableCandidates = [];
  const tableNames = new Set();
  const columnsByTable = new Map();
  const migrationFiles = [];
  let configToml = null;

  for (const rel of files) {
    let text;
    try {
      text = await readFile(path.join(root, rel), 'utf8');
    } catch {
      continue;
    }
    if (text.length > MAX_FILE_BYTES || text.includes('\u0000')) continue;
    const base = path.posix.basename(rel);
    const ext = path.posix.extname(rel).toLowerCase();

    const urlMatch = text.match(PROJECT_URL_PATTERN);
    if (urlMatch && !project.url) project.url = urlMatch[0];

    if (isMigration(rel)) migrationFiles.push({ rel, text });
    if (rel.endsWith('supabase/config.toml')) configToml = { rel, text };

    if (isEnvFile(base)) {
      for (const [i, raw] of text.split(/\r?\n/).entries()) {
        const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(raw);
        if (!m) continue;
        const name = m[1];
        const value = m[2].trim().replace(/^['"]|['"]$/g, '');
        const kind = classifyKey(value);
        if (kind === 'publishable') publishableCandidates.push({ key: value, rel });
        if (kind !== 'secret') continue;
        if (PUBLIC_ENV_PREFIX.test(name)) {
          findings.push(
            makeFinding({
              id: 'secret-key-public-env',
              severity: 'critical',
              source: 'repo',
              target: `${rel}:${i + 1}  ${name}`,
              title: `Secret key is in ${name}, which gets bundled into the browser`,
              detail: `Variables starting with ${PUBLIC_ENV_PREFIX.exec(name)[1]} are copied into your site's JavaScript at build time, so every visitor can read this key and bypass all RLS.`,
              fix: 'Rotate the key now, rename the variable so it has no public prefix, and only use it in server code or Edge Functions.',
            }),
          );
        } else if (EXAMPLE_ENV.test(base) || !isIgnored(rel)) {
          findings.push(
            makeFinding({
              id: 'secret-key-committed-env',
              severity: 'high',
              source: 'repo',
              target: `${rel}:${i + 1}  ${name}`,
              title: `Secret key in ${base}, which git will commit`,
              detail: EXAMPLE_ENV.test(base)
                ? 'Example env files are meant to be committed, so they must contain placeholders, never real keys.'
                : `${base} is not listed in .gitignore, so this key ends up in your repository.`,
              fix: 'Rotate the key, add .env* to .gitignore (keep a placeholder-only .env.example), and remove the file from git history if it was pushed.',
            }),
          );
        }
      }
      continue;
    }

    for (const pattern of [JWT_PATTERN, SECRET_KEY_PATTERN, PUBLISHABLE_KEY_PATTERN]) {
      for (const m of text.matchAll(pattern)) {
        const kind = classifyKey(m[0]);
        if (kind === 'secret') findings.push(secretInCode(rel, lineOf(text, m.index), m[0]));
        else if (kind === 'publishable') publishableCandidates.push({ key: m[0], rel, withUrl: Boolean(urlMatch) });
      }
    }

    if (CODE_EXT.has(ext)) {
      for (const m of text.matchAll(/\.from\(\s*['"`]([A-Za-z_][\w]*)['"`]\s*\)/g)) {
        const before = text.slice(Math.max(0, m.index - 40), m.index);
        if (/(storage|Array|Buffer|Object|String|Uint8Array)\s*$/.test(before)) continue;
        tableNames.add(m[1]);
      }
      if (/(^|\/)types\.ts$|database\.types\.ts$|supabase\.ts$/.test(rel) || text.includes('Tables: {')) {
        for (const m of text.matchAll(/([A-Za-z_]\w*)\s*:\s*\{\s*Row\s*:\s*\{([^}]*)\}/g)) {
          const cols = [...m[2].matchAll(/^\s*([A-Za-z_]\w*)\??\s*:/gm)].map((c) => c[1]);
          tableNames.add(m[1]);
          columnsByTable.set(`public.${m[1]}`, cols);
        }
      }
    }
  }

  const preferred = publishableCandidates.find((c) => c.withUrl) || publishableCandidates[0];
  if (preferred) project.publishableKey = preferred.key;

  if (configToml) {
    let fn = null;
    for (const [i, raw] of configToml.text.split(/\r?\n/).entries()) {
      const section = /^\s*\[functions\.(?:"([^"]+)"|([\w-]+))\]\s*$/.exec(raw);
      if (section) {
        fn = section[1] || section[2];
        continue;
      }
      if (/^\s*\[/.test(raw)) fn = null;
      if (fn && /^\s*verify_jwt\s*=\s*false\b/.test(raw)) {
        findings.push(
          makeFinding({
            id: 'function-no-jwt',
            severity: 'medium',
            source: 'repo',
            target: `${configToml.rel}:${i + 1}  functions.${fn}`,
            title: `Edge Function "${fn}" can be called without a signed-in user`,
            detail: 'verify_jwt = false is right for webhooks (Stripe, Twilio) that check their own signature. For anything else, anyone on the internet can call it — and Edge Functions often use the secret key.',
            fix: 'Turn verify_jwt back on, or check a webhook signature / the Authorization header inside the function.',
          }),
        );
      }
    }
  }

  const { findings: sqlFindings, tables: migratedTables } = analyzeMigrations(migrationFiles, { schemas, columnsByTable });
  findings.push(...sqlFindings);
  for (const t of migratedTables) if (schemas.includes(t.schema)) tableNames.add(t.name);

  return {
    findings,
    project,
    tables: [...tableNames].sort(),
    columnsByTable,
    filesScanned: files.length,
    migrations: migrationFiles.length,
  };
}
