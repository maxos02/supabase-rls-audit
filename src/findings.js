export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

export function severityRank(severity) {
  const i = SEVERITIES.indexOf(severity);
  return i === -1 ? SEVERITIES.length : i;
}

/**
 * One problem the audit found.
 * @param {object} f
 * @param {string} f.id        stable rule id, e.g. "rls-disabled"
 * @param {string} f.severity  critical | high | medium | low | info
 * @param {string} f.title     one plain-English sentence
 * @param {string} [f.target]  where: file:line, schema.table, policy name...
 * @param {string} [f.detail]  why it matters
 * @param {string} [f.fix]     what to do, in words
 * @param {string} [f.sql]     ready-to-edit SQL, if any
 * @param {string} f.source    repo | api | database
 */
export function makeFinding({ id, severity, title, target = '', detail = '', fix = '', sql = '', source }) {
  if (!SEVERITIES.includes(severity)) throw new Error(`Unknown severity: ${severity}`);
  return { id, severity, title, target, detail, fix, sql, source };
}

export function sortFindings(findings) {
  return [...findings].sort(
    (a, b) =>
      severityRank(a.severity) - severityRank(b.severity) ||
      String(a.source).localeCompare(String(b.source)) ||
      a.id.localeCompare(b.id) ||
      String(a.target).localeCompare(String(b.target)),
  );
}

export function countBySeverity(findings) {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  for (const f of findings) counts[f.severity] += 1;
  return counts;
}

/** True when at least one finding is at or above the given severity. */
export function failsThreshold(findings, failOn) {
  if (!failOn || failOn === 'none') return false;
  const limit = severityRank(failOn);
  return findings.some((f) => severityRank(f.severity) <= limit);
}

export function quoteIdent(name) {
  const s = String(name);
  return /^[a-z_][a-z0-9_$]*$/.test(s) ? s : `"${s.replace(/"/g, '""')}"`;
}

export function qualified(schema, name) {
  return `${quoteIdent(schema)}.${quoteIdent(name)}`;
}

export function quoteName(name) {
  return `"${String(name).replace(/"/g, '""')}"`;
}

const SENSITIVE_COLUMN =
  /(^|_)(e?mail|phone|mobile|password|passwd|pwd|hash|token|secret|api_?key|ssn|dob|birth(day|date)?|address|street|zip|postcode|iban|card|salary|passport|diagnosis|medical|health|ip)($|_)/i;

export function sensitiveColumns(columns = []) {
  return columns.filter((c) => SENSITIVE_COLUMN.test(String(c)));
}
