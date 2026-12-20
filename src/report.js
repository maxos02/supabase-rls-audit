import { SEVERITIES, countBySeverity, sortFindings } from './findings.js';

const ICON = { critical: '🔴', high: '🟠', medium: '🟡', low: '🔵', info: '⚪' };
const ANSI = { critical: '\x1b[41;97m', high: '\x1b[31m', medium: '\x1b[33m', low: '\x1b[36m', info: '\x1b[90m' };
const RESET = '\x1b[0m';
const DIM = '\x1b[2m';
const BOLD = '\x1b[1m';
const SOURCE_LABEL = { repo: 'repository', api: 'live API (as an anonymous visitor)' };

export function verdict(findings) {
  const c = countBySeverity(findings);
  if (c.critical) return { level: 'critical', text: 'Not safe to launch — fix the critical problems first.' };
  if (c.high) return { level: 'high', text: 'Risky — fix the high-severity problems before you share the app.' };
  if (c.medium) return { level: 'medium', text: 'Mostly fine — review the medium items.' };
  return { level: 'ok', text: 'No serious problems found in what was checked.' };
}

function summaryLine(findings) {
  const c = countBySeverity(findings);
  return SEVERITIES.filter((s) => s !== 'info').map((s) => `${c[s]} ${s}`).join(' · ');
}

export function toText(result, { color = true, version = '' } = {}) {
  const paint = (code, s) => (color ? `${code}${s}${RESET}` : s);
  const findings = sortFindings(result.findings);
  const out = [];
  out.push(paint(BOLD, `supabase-rls-audit ${version}`.trim()));
  out.push(paint(DIM, `Checked: ${result.checks.map((c) => SOURCE_LABEL[c] || c).join(', ')}`));
  if (result.project?.url) out.push(paint(DIM, `Project: ${result.project.url}`));
  out.push('');
  if (!findings.length) out.push('  No problems found.');
  for (const f of findings) {
    out.push(`  ${paint(ANSI[f.severity], ` ${f.severity.toUpperCase()} `)} ${paint(BOLD, f.title)}`);
    if (f.target) out.push(`      ${paint(DIM, f.target)}`);
    if (f.detail) out.push(`      ${f.detail}`);
    if (f.fix) out.push(`      → ${f.fix}`);
    if (f.sql) out.push(...f.sql.split('\n').map((l) => `        ${paint(DIM, l)}`));
    out.push('');
  }
  for (const e of result.errors || []) out.push(paint(DIM, `  note: ${e}`));
  if (result.errors?.length) out.push('');
  const v = verdict(findings);
  out.push(`${paint(BOLD, 'Summary:')} ${summaryLine(findings)}`);
  out.push(`${paint(BOLD, 'Verdict:')} ${v.text}`);
  if (!result.checks.includes('api')) {
    out.push(paint(DIM, 'Tip: add --probe --i-own-this-project to test what an anonymous visitor can actually read.'));
  }
  out.push(paint(DIM, 'For database-side checks also run: supabase db advisors --type security'));
  return out.join('\n');
}

export function toMarkdown(result, { version = '', generatedAt = new Date() } = {}) {
  const findings = sortFindings(result.findings);
  const c = countBySeverity(findings);
  const v = verdict(findings);
  const md = [];
  md.push('# Supabase security report');
  md.push('');
  md.push(
    `Generated ${generatedAt.toISOString().slice(0, 16).replace('T', ' ')} UTC by supabase-rls-audit ${version}. ` +
      `Checked: ${result.checks.map((s) => SOURCE_LABEL[s] || s).join(', ')}.`,
  );
  if (result.project?.url) md.push(`Project: \`${result.project.url}\``);
  md.push('');
  md.push(`## Verdict: ${v.level === 'ok' ? '🟢' : ICON[v.level]} ${v.text}`);
  md.push('');
  md.push('| Severity | Count |');
  md.push('|---|---|');
  for (const s of SEVERITIES.filter((x) => x !== 'info')) md.push(`| ${ICON[s]} ${s} | ${c[s]} |`);
  md.push('');
  if (findings.length) {
    md.push('## Findings');
    md.push('');
    findings.forEach((f, i) => {
      md.push(`### ${i + 1}. ${ICON[f.severity]} ${f.title}`);
      md.push('');
      md.push(`**Severity:** ${f.severity} · **Found in:** ${SOURCE_LABEL[f.source] || f.source}${f.target ? ` · \`${f.target}\`` : ''}`);
      md.push('');
      if (f.detail) md.push(f.detail, '');
      if (f.fix) md.push(`**How to fix:** ${f.fix}`, '');
      if (f.sql) md.push('```sql', f.sql, '```', '');
    });
  }
  if (result.passed?.length) {
    md.push('## Passed');
    md.push('');
    for (const p of result.passed) md.push(`- ✅ ${p.check} — \`${p.target}\``);
    md.push('');
  }
  if (result.errors?.length) {
    md.push('## Notes');
    md.push('');
    for (const e of result.errors) md.push(`- ${e}`);
    md.push('');
  }
  md.push('## What this report does not cover');
  md.push('');
  md.push('- The live probe only counts rows an anonymous visitor can read. It never reads row contents, never writes and never calls functions, so it cannot prove that writes are blocked.');
  md.push('- Migration checks are a quick static read of your SQL files; changes made in the Supabase dashboard are not in them.');
  md.push('- Database-side checks: run `supabase db advisors --type security` (Supabase Security Advisor).');
  md.push('');
  return md.join('\n');
}

export function toJson(result, { version = '', generatedAt = new Date() } = {}) {
  const findings = sortFindings(result.findings);
  return JSON.stringify(
    {
      tool: 'supabase-rls-audit',
      version,
      generatedAt: generatedAt.toISOString(),
      checks: result.checks,
      project: result.project?.url ? { url: result.project.url } : undefined,
      summary: countBySeverity(findings),
      verdict: verdict(findings),
      findings,
      passed: result.passed || [],
      notes: result.errors || [],
    },
    null,
    2,
  );
}
