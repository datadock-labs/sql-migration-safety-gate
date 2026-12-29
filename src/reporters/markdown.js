import { escapeMarkdownCell } from '../core/utils.js';

const MAX_TABLE_ROWS = 50;

export function formatMarkdown(report) {
  const passed = report.status === 'pass';
  const badge = passed ? 'PASS' : 'FAIL';
  const icon = passed ? '\u2705' : '\u274c';
  const counts = report.counts || {};
  const engines = (report.enginesDetected || []).length > 0
    ? report.enginesDetected.map((e) => `\`${escapeMarkdownCell(e)}\``).join(', ')
    : 'none';
  const dialects = (report.dialectsDetected || []).length > 0
    ? report.dialectsDetected.map((d) => `\`${escapeMarkdownCell(d)}\``).join(', ')
    : 'none';

  const lines = [];
  lines.push(`## ${icon} SQL & DB Migration Safety Gate — **${badge}**`);
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| --- | --- |');
  lines.push(`| Dialect Setting | \`${escapeMarkdownCell(report.dialect || 'auto')}\` (detected: ${dialects}) |`);
  lines.push(`| Engines Detected | ${engines} |`);
  lines.push(`| Fail Threshold | \`${escapeMarkdownCell(report.failOn || 'error')}\`${report.strict ? ' (strict)' : ''} |`);
  lines.push(`| Files Scanned | ${counts.filesScanned ?? 0} (${counts.migrationFilesScanned ?? 0} migration file(s)) |`);
  lines.push(`| Safety Score | **${report.safetyScore ?? 100}/100** |`);
  lines.push(`| Findings | **${counts.total ?? 0}** (errors: ${counts.errors ?? 0}, warnings: ${counts.warnings ?? 0}) |`);
  lines.push(`| Risk Breakdown | critical: ${counts.critical ?? 0}, high: ${counts.high ?? 0}, medium: ${counts.medium ?? 0}, low: ${counts.low ?? 0} |`);
  lines.push(`| External Egress / PII | \`false\` / \`false\` |`);
  lines.push(`| Summary SHA-256 | \`${escapeMarkdownCell(report.summarySha256 || '')}\` |`);
  lines.push(`| Duration | ${report.durationMs ?? 0} ms |`);
  lines.push('');

  const findings = report.findings || [];
  if (findings.length === 0) {
    lines.push('All SQL, ORM, and Liquibase migration safety checks passed with zero findings.');
    lines.push('');
    return `${lines.join('\n')}`;
  }

  lines.push('### Findings');
  lines.push('');
  lines.push('| Severity | Rule | Location | Message | Remediation |');
  lines.push('| --- | --- | --- | --- | --- |');

  const visible = findings.slice(0, MAX_TABLE_ROWS);
  for (const f of visible) {
    const sevBadge = f.severity === 'error' ? '\ud83d\udd34 error' : '\ud83d\udfe1 warning';
    const location = `\`${escapeMarkdownCell(f.file)}:${f.line}\``;
    const message = escapeMarkdownCell(f.message);
    const remediation = escapeMarkdownCell(f.remediation || '-');
    lines.push(`| ${sevBadge} | \`${escapeMarkdownCell(f.ruleId)}\` | ${location} | ${message} | ${remediation} |`);
  }

  lines.push('');
  if (findings.length > MAX_TABLE_ROWS) {
    lines.push(
      `_Showing first ${MAX_TABLE_ROWS} of ${findings.length} findings. Use the JSON, CSV, or SARIF report for the full list._`,
    );
    lines.push('');
  }

  return `${lines.join('\n')}`;
}
