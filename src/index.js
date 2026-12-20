import { scanRepo } from './repo.js';
import { probeProject } from './probe.js';

export { scanRepo } from './repo.js';
export { probeProject } from './probe.js';
export { analyzeMigrations } from './sql.js';
export { toText, toMarkdown, toJson, verdict } from './report.js';
export { countBySeverity, failsThreshold, sortFindings, SEVERITIES } from './findings.js';

/**
 * Run every check the inputs allow.
 * @param {object} o
 * @param {string} o.dir           project folder
 * @param {boolean} [o.probe]      also test the live API (only for projects you own)
 * @param {string} [o.url]         project URL; found in code if omitted
 * @param {string} [o.key]         anon / publishable key; found in code if omitted
 * @param {string[]} [o.tables]    extra tables for the probe
 * @param {string[]} [o.schemas]
 * @param {typeof fetch} [o.fetchImpl]
 */
export async function audit({ dir, probe = false, url, key, tables = [], schemas = ['public'], fetchImpl }) {
  const repo = await scanRepo(dir, { schemas });
  const result = {
    checks: ['repo'],
    project: { url: url || repo.project.url || null },
    findings: [...repo.findings],
    passed: [],
    errors: [],
    stats: { filesScanned: repo.filesScanned, migrations: repo.migrations, tablesFound: repo.tables.length },
  };
  if (!repo.project.url && !repo.migrations && !repo.tables.length && !repo.findings.length) {
    result.errors.push(`No Supabase project found in ${dir} (no project URL, migrations or .from() calls). Is this the right folder?`);
  }
  if (!probe) return result;

  const projectUrl = url || repo.project.url;
  const anonKey = key || repo.project.publishableKey;
  if (!projectUrl || !anonKey) {
    result.errors.push(
      `Live probe skipped: ${!projectUrl ? 'project URL' : 'anon / publishable key'} not found in the code. Pass --url and --key.`,
    );
    return result;
  }
  const allTables = [...new Set([...repo.tables, ...tables])];
  const live = await probeProject({
    url: projectUrl,
    key: anonKey,
    tables: allTables,
    schemas,
    columnsByTable: repo.columnsByTable,
    ...(fetchImpl ? { fetchImpl } : {}),
  });
  result.checks.push('api');
  result.findings.push(...live.findings);
  result.passed.push(...live.passed);
  result.errors.push(...live.errors);
  result.stats.tablesProbed = live.tested.length;
  return result;
}
